# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.FakeOrigin do
  @moduledoc false
  # Поддельный узел инстанса за `/files`: публичное одного издателя — из агента `:fake_origin`.
  use Plug.Router

  plug(:match)
  plug(:dispatch)

  defp state, do: Agent.get(:fake_origin, & &1)

  defp json(conn, body),
    do: conn |> put_resp_content_type("application/json") |> send_resp(200, Jason.encode!(body))

  get "/files/v1/public/namespaces" do
    s = state()
    json(conn, %{namespaces: [%{issuer: s.issuer, name: s.ns}]})
  end

  get "/files/v1/public/sources/:ns" do
    json(conn, %{sources: state().sources})
  end

  get "/files/v1/public/releases/:ns" do
    json(conn, %{pointers: state().pointers})
  end

  get "/files/v1/public/:hex" do
    case Map.fetch(state().blobs, hex) do
      {:ok, bytes} -> send_resp(conn, 200, bytes)
      :error -> send_resp(conn, 404, "")
    end
  end
end

defmodule Kitsunebi.MirrorTest do
  @moduledoc "Р307 KitsuLAN, В3: зеркало публичного — за кем следит, то и держит."
  use ExUnit.Case, async: false
  import Plug.Test

  alias Kitsunebi.{Index, Mirror, Native, Passport, Release}
  alias Kitsunebi.HTTP.Router

  setup do
    {public, private} = :crypto.generate_key(:eddsa, :ed25519)
    issuer = Passport.issuer(public)

    # Каталог данных тестов переживает прогоны: имена и содержимое — случайные, не счётчик.
    ns = "kitsulan:public:mirror" <> Base.encode16(:crypto.strong_rand_bytes(6), case: :lower)

    {:ok, _} =
      Agent.start_link(
        fn -> %{issuer: issuer, ns: ns, sources: [], pointers: [], blobs: %{}} end,
        name: :fake_origin
      )

    {:ok, server} = Bandit.start_link(plug: Kitsunebi.FakeOrigin, port: 0, startup_log: false)
    {:ok, {_, port}} = ThousandIsland.listener_info(server)

    # Свой подписант у зеркала — другой: издателю оно только следует.
    {own, _} = :crypto.generate_key(:eddsa, :ed25519)
    Application.put_env(:kitsunebi, :trusted_issuers, [Passport.issuer(own)])
    Application.put_env(:kitsunebi, :follow, ["#{issuer}@http://127.0.0.1:#{port}/files"])
    on_exit(fn -> Application.delete_env(:kitsunebi, :follow) end)

    %{issuer: issuer, private: private, ns: ns, seq: 0}
  end

  defp call(method, path), do: conn(method, path) |> Router.call(Router.init([]))

  defp hex(bytes), do: Base.encode16(Native.blake3_hash(bytes), case: :lower)

  defp jws(typ, claims, private) do
    input =
      Base.url_encode64(Jason.encode!(%{"alg" => "EdDSA", "typ" => typ}), padding: false) <>
        "." <> Base.url_encode64(Jason.encode!(claims), padding: false)

    input <>
      "." <>
      Base.url_encode64(:crypto.sign(:eddsa, :none, input, [private, :ed25519]), padding: false)
  end

  # Версия на источнике: файлы, манифест, указатель с номером `seq`.
  defp publish(ctx, seq, files) do
    manifest =
      Jason.encode!(%{
        format: "kitsunebi-release/1",
        name: "Сборка",
        version: "#{seq}",
        files:
          for(
            {path, bytes} <- files,
            do: %{path: path, blake3: hex(bytes), size: byte_size(bytes)}
          )
      })

    pointer =
      jws(
        "kitsunebi-release",
        %{
          "iss" => ctx.issuer,
          "namespace" => ctx.ns,
          "name" => "Сборка",
          "seq" => seq,
          "manifest" => hex(manifest),
          "withdrawn" => false,
          "iat" => System.system_time(:second)
        },
        ctx.private
      )

    blobs = Map.new([{hex(manifest), manifest} | for({_, b} <- files, do: {hex(b), b})])

    Agent.update(:fake_origin, fn s ->
      %{s | pointers: [pointer], blobs: Map.merge(s.blobs, blobs)}
    end)

    pointer
  end

  defp public(bytes), do: call(:get, "/v1/public/#{hex(bytes)}")

  defp unique(text), do: text <> " " <> Base.encode16(:crypto.strong_rand_bytes(8))

  defp release_path(ctx), do: "/v1/public/releases/#{ctx.ns}/#{URI.encode("Сборка")}"

  test "a mirror takes a release with its files and serves it like the instance's node", ctx do
    {a, b} = {:crypto.strong_rand_bytes(70_000), unique("config v1")}
    pointer = publish(ctx, 1, [{"mods/a.jar", a}, {"config/b.toml", b}])

    sources =
      jws(
        "kitsunebi-sources",
        %{
          "iss" => ctx.issuer,
          "namespace" => ctx.ns,
          "sources" => ["https://chat.example/files"],
          "seq" => 1,
          "iat" => 1
        },
        ctx.private
      )

    Agent.update(:fake_origin, &%{&1 | sources: [sources]})

    Mirror.sync_all()

    assert public(a).resp_body == a
    assert public(b).resp_body == b
    assert Jason.decode!(call(:get, release_path(ctx)).resp_body) == %{"pointers" => [pointer]}

    assert Jason.decode!(call(:get, "/v1/public/sources/#{ctx.ns}").resp_body) == %{
             "sources" => [sources]
           }

    # Повтор прохода ничего не меняет.
    Mirror.sync_all()
    assert public(a).status == 200
  end

  test "a new version replaces the old one on the mirror, a withdrawal clears it", ctx do
    {a, b, c} = {unique("mod a"), unique("config v1"), unique("config v2")}
    publish(ctx, 1, [{"a", a}, {"b", b}])
    Mirror.sync_all()

    publish(ctx, 2, [{"a", a}, {"b", c}])
    Mirror.sync_all()
    assert public(a).status == 200
    assert public(c).resp_body == c

    # Прежней версии нет: ссылку на её файл зеркало сняло.
    assert public(b).status == 404

    withdrawn =
      jws(
        "kitsunebi-release",
        %{
          "iss" => ctx.issuer,
          "namespace" => ctx.ns,
          "name" => "Сборка",
          "seq" => 3,
          "manifest" => nil,
          "withdrawn" => true,
          "iat" => 1
        },
        ctx.private
      )

    Agent.update(:fake_origin, &%{&1 | pointers: [withdrawn]})
    Mirror.sync_all()

    assert public(a).status == 404 and public(c).status == 404
    assert Jason.decode!(call(:get, release_path(ctx)).resp_body) == %{"pointers" => [withdrawn]}
  end

  test "bytes that do not match their address are not taken; the version waits", ctx do
    good = unique("the right bytes")
    publish(ctx, 1, [{"a", good}])
    Agent.update(:fake_origin, &%{&1 | blobs: Map.put(&1.blobs, hex(good), "wrong bytes!!")})

    Mirror.sync_all()
    assert public(good).status == 404
    assert Release.seq(Index.ns_key(ctx.issuer, ctx.ns), "Сборка") == nil

    Agent.update(:fake_origin, &%{&1 | blobs: Map.put(&1.blobs, hex(good), good)})
    Mirror.sync_all()
    assert public(good).resp_body == good
  end

  test "a pointer signed by someone the mirror does not follow is ignored", ctx do
    {_, stranger} = :crypto.generate_key(:eddsa, :ed25519)
    file = unique("stranger's file")
    publish(%{ctx | private: stranger}, 1, [{"a", file}])

    Mirror.sync_all()
    assert public(file).status == 404
    assert call(:get, release_path(ctx)).status == 404
  end
end

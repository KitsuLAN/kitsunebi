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

  get "/files/v1/public/replicas/:issuer" do
    json(conn, %{
      node: "http://127.0.0.1:#{conn.port}/files",
      group: Kitsunebi.ReleaseGroup.fingerprint(issuer),
      ready: state().pointers,
      declined: []
    })
  end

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
  defp publish(ctx, seq, files, includes \\ []) do
    manifest =
      Jason.encode!(%{
        format: "kitsunebi-release/1",
        name: "Сборка",
        includes: includes,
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

  test "nested includes survive collection, failed upgrade and disappear on replacement", ctx do
    bytes = unique("knowledge")

    leaf =
      Jason.encode!(%{
        format: "kitsunebi-release/1",
        name: "base",
        version: "1",
        files: [%{path: "base.pgknowledge", blake3: hex(bytes), size: byte_size(bytes)}]
      })

    mid =
      Jason.encode!(%{
        format: "kitsunebi-release/1",
        name: "mid",
        version: "1",
        files: [],
        includes: [hex(leaf)]
      })

    first = publish(ctx, 1, [], [hex(mid), hex(leaf)])

    Agent.update(:fake_origin, fn s ->
      %{s | blobs: Map.merge(s.blobs, Map.new([bytes, leaf, mid], &{hex(&1), &1}))}
    end)

    Mirror.sync_all()
    Kitsunebi.Store.collect(0)
    for data <- [mid, leaf, bytes], do: assert(public(data).resp_body == data)

    for {seq, missing} <- [{2, hex("absent")}, {3, "invalid"}] do
      publish(ctx, seq, [], [missing])
      Mirror.sync_all()
      assert Jason.decode!(call(:get, release_path(ctx)).resp_body) == %{"pointers" => [first]}
      assert public(bytes).resp_body == bytes
    end

    publish(ctx, 4, [{"other", unique("new")}])
    Mirror.sync_all()
    for data <- [mid, leaf, bytes], do: assert(public(data).status == 404)
  end

  test "failed graph bookkeeping rolls back pointer and both sets of references", ctx do
    before_file = unique("previous")
    after_file = unique("next")
    publish(ctx, 1, [{"file", before_file}])
    Mirror.sync_all()
    publish(ctx, 2, [{"file", after_file}])
    ns = Index.ns_key(ctx.issuer, ctx.ns)

    Index.query(
      "CREATE TEMP TRIGGER fail_graph BEFORE INSERT ON mirror_graphs BEGIN SELECT RAISE(ABORT, 'fixture'); END",
      []
    )

    try do
      Mirror.sync_all()
      assert Release.seq(ns, "Сборка") == 1
      assert public(before_file).resp_body == before_file
      assert public(after_file).status == 404
    after
      Index.query("DROP TRIGGER fail_graph", [])
    end

    Mirror.sync_all()
    assert Release.seq(ns, "Сборка") == 2
    assert public(after_file).resp_body == after_file
  end

  test "an old mirror can complete an unchanged signed version", ctx do
    data = unique("legacy dependency")

    child =
      Jason.encode!(%{
        format: "kitsunebi-release/1",
        name: "dep",
        version: "1",
        files: [%{path: "demo", blake3: hex(data), size: byte_size(data)}]
      })

    publish(ctx, 1, [], [hex(child)])

    Agent.update(:fake_origin, fn s ->
      %{s | blobs: Map.merge(s.blobs, Map.new([data, child], &{hex(&1), &1}))}
    end)

    Mirror.sync_all()
    ns = Index.ns_key(ctx.issuer, ctx.ns)
    Index.query("DELETE FROM mirror_graphs WHERE ns = ?1", [ns])

    for bytes <- [child, data] do
      hash = Native.blake3_hash(bytes)
      Index.query("DELETE FROM mirror_files WHERE ns = ?1 AND hash = ?2", [ns, {:blob, hash}])
      Kitsunebi.Store.unref(ns, hash)
    end

    Kitsunebi.Store.collect(0)
    assert public(data).status == 404
    Mirror.sync_all()
    assert public(data).resp_body == data
    assert Release.seq(ns, "Сборка") == 1
  end

  test "a pointer signed by someone the mirror does not follow is ignored", ctx do
    {_, stranger} = :crypto.generate_key(:eddsa, :ed25519)
    file = unique("stranger's file")
    publish(%{ctx | private: stranger}, 1, [{"a", file}])

    Mirror.sync_all()
    assert public(file).status == 404
    assert call(:get, release_path(ctx)).status == 404
  end

  defp group(ctx) do
    [{_, base}] = Kitsunebi.Follow.followed()
    me = "http://127.0.0.1:12345"
    rule = %{"copies" => 2, "origin" => base, "mirrors" => [me]}

    for {k, v} <- [public_url: me, release_groups: %{ctx.issuer => rule}] do
      old = Application.fetch_env(:kitsunebi, k)
      Application.put_env(:kitsunebi, k, v)

      on_exit(fn ->
        if old == :error,
          do: Application.delete_env(:kitsunebi, k),
          else: Application.put_env(:kitsunebi, k, elem(old, 1))
      end)
    end

    rule
  end

  test "release groups require an explicit local URL and distinct configured addresses", ctx do
    alias Kitsunebi.ReleaseGroup
    rule = group(ctx)
    assert :ok = ReleaseGroup.validate!(%{ctx.issuer => rule}, rule["origin"])

    for bad <- [
          Map.put(rule, "copies", 0),
          Map.put(rule, "copies", 3),
          Map.put(rule, "mirrors", [rule["origin"]]),
          Map.put(rule, "mirrors", ["https://a.example/path?secret=1"]),
          Map.put(rule, "mirrors", ["https://user:pass@a.example"])
        ] do
      assert_raise ArgumentError, fn ->
        ReleaseGroup.validate!(%{ctx.issuer => bad}, rule["origin"])
      end
    end
  end

  test "partial transfers and invalid signatures never announce a complete release", ctx do
    group(ctx)
    bytes = unique("new content")
    token = publish(ctx, 1, [{"demo", bytes}])

    Agent.update(:fake_origin, fn s ->
      %{s | pointers: [token <> "invalid"], blobs: Map.delete(s.blobs, hex(bytes))}
    end)

    Mirror.sync_all()
    path = "/v1/public/replicas/" <> ctx.issuer
    assert Jason.decode!(call(:get, path).resp_body)["ready"] == []
    assert Release.find(ctx.ns, "Сборка") == []
    Agent.update(:fake_origin, &%{&1 | pointers: [token]})
    Mirror.sync_all()
    assert Jason.decode!(call(:get, path).resp_body)["ready"] == []
    assert Release.find(ctx.ns, "Сборка") == []
    Agent.update(:fake_origin, &%{&1 | blobs: Map.put(&1.blobs, hex(bytes), bytes)})
    Mirror.sync_all()
    assert Jason.decode!(call(:get, path).resp_body)["ready"] == [token]
    assert public(bytes).resp_body == bytes
    ns = Index.ns_key(ctx.issuer, ctx.ns)
    Kitsunebi.Store.set_public(ns, ctx.issuer, ctx.ns, false)
    assert Jason.decode!(call(:get, path).resp_body)["ready"] == []
    assert call(:get, path <> "missing").status == 404
  end

  test "background accounting covers mirror and scrub while public reads bypass budgets", ctx do
    alias Kitsunebi.Resources
    on_exit(fn -> Resources.configure(nil) end)
    {:ok, _} = Resources.configure(%{"profile" => "archive"})
    data = :crypto.strong_rand_bytes(100_000)
    publish(ctx, 1, [{"payload", data}])
    Mirror.sync_all()
    before = Resources.report().granted_bytes
    assert before["mirror_bps"] >= byte_size(data)
    assert before["write_bps"] >= byte_size(data)
    assert public(data).resp_body == data
    assert Resources.report().granted_bytes == before
    Kitsunebi.Scrub.run(1)
    assert Resources.report().granted_bytes["read_bps"] > 0
  end

  if System.get_env("KN_CDN99") == "1" do
    @tag :cdn99
    @tag :tmp_dir
    @tag timeout: 120_000
    test "CDN under concurrent replication and restoration", ctx do
      alias Kitsunebi.{Store, Resources}
      on_exit(fn -> Resources.configure(nil) end)

      for {profile, i} <- Enum.with_index(["off", "cdn", "cdn", "off", "off", "cdn"], 1) do
        gen = fn seed ->
          :rand.bytes_s(2_097_152, :rand.seed_s(:exsss, {99, i, seed})) |> elem(0)
        end

        hot = gen.(1)
        backup = gen.(2)
        replica = gen.(3)
        file = Path.join(ctx.tmp_dir, "copy")
        File.write!(file, backup)
        {:ok, _} = Resources.configure(nil)
        publish(ctx, 2 * i - 1, [{"hot", hot}, {"copy", backup}])
        Mirror.sync_all()
        hash = Native.blake3_hash(backup)
        assert :ok = Store.release_copy(hash, :repair)
        publish(ctx, 2 * i, [{"hot", hot}, {"another", replica}])
        {:ok, _} = Resources.configure(%{"profile" => profile})
        path = "/v1/public/#{hex(hot)}"
        start = System.monotonic_time(:microsecond)

        tasks = [
          Task.async(fn -> Mirror.sync_all() end),
          Task.async(fn -> :ok = Store.restore(hash, file, nil, true) end)
        ]

        times =
          1..512
          |> Task.async_stream(
            fn n ->
              a = rem(n, 128) * 16384

              {us, resp} =
                :timer.tc(fn ->
                  conn(:get, path)
                  |> Plug.Conn.put_req_header("range", "bytes=#{a}-#{a + 16383}")
                  |> Router.call([])
                end)

              assert resp.status == 206
              assert resp.resp_body == binary_part(hot, a, 16384)
              us
            end,
            max_concurrency: 8
          )
          |> Enum.map(fn {:ok, t} -> t end)
          |> Enum.sort()

        foreground = System.monotonic_time(:microsecond) - start
        Enum.each(tasks, &Task.await(&1, 30_000))
        elapsed = System.monotonic_time(:microsecond) - start
        assert public(replica).resp_body == replica
        assert {:ok, %{on_node: true}} = Store.stat(Index.ns_key(ctx.issuer, ctx.ns), hash)

        IO.puts(
          "CDN99 " <>
            Jason.encode!(%{
              profile: profile,
              run: i,
              p50_us: Enum.at(times, 255),
              p95_us: Enum.at(times, 486),
              reads_us: foreground,
              all_us: elapsed,
              bytes: Resources.report().granted_bytes
            })
        )
      end
    end
  end
end

# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.ReleaseTest do
  @moduledoc "Р307 KitsuLAN: указатели релизов публичных неймспейсов."
  use ExUnit.Case, async: false
  import Plug.Test
  import Plug.Conn

  alias Kitsunebi.{Passport, Release}
  alias Kitsunebi.HTTP.Router

  # Общий вектор контракта (`docs/contracts/kitsunebi_release.md` в KitsuLAN, `kitsunebi-core`):
  # ключ из 32 байтов 7.
  @vector_issuer "kitsulan:ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c"
  @vector_token "eyJhbGciOiJFZERTQSIsInR5cCI6ImtpdHN1bmViaS1yZWxlYXNlIn0.eyJpYXQiOjE3OTYwODMyMDAsImlzcyI6ImtpdHN1bGFuOmVhNGE2YzYzZTI5YzUyMGFiZWY1NTA3YjEzMmVjNWY5OTU0Nzc2YWViZWJlN2I5MjQyMWVlYTY5MTQ0NmQyMmMiLCJtYW5pZmVzdCI6IjVhOGJlMmVjNTZmOWYyNGM3YzFhNGNkNTVhNWE4ZTNhOGExYzNhMmJlMWU1M2UxYmQzYTBiNmRiZTdlNThjMjIiLCJuYW1lIjoi0KHQsdC-0YDQutCwIFdvVyIsIm5hbWVzcGFjZSI6ImtpdHN1bGFuOnB1YmxpYzoxIiwic2VxIjozLCJ3aXRoZHJhd24iOmZhbHNlfQ.eo8wXDXQj__LRJq3JlILHAOLwbDOl10T2x7sh5CRt9OYjtKbi03-G-w-uQg7Qwdi5GjA25n3zSrEVcpTwFxHAg"

  setup do
    {public, private} = :crypto.generate_key(:eddsa, :ed25519)
    issuer = Passport.issuer(public)
    Application.put_env(:kitsunebi, :trusted_issuers, [issuer])
    now = System.system_time(:second)

    passport = fn ns, claims ->
      %{"iss" => issuer, "sub" => "core", "namespace" => ns, "iat" => now, "exp" => now + 300}
      |> Map.merge(claims)
      |> Passport.sign(private)
    end

    tag = System.unique_integer([:positive])

    %{
      ns: "kitsulan:public:#{tag}",
      private: private,
      issuer: issuer,
      passport: passport,
      now: now
    }
  end

  defp call(method, path, headers \\ [], body \\ "") do
    Enum.reduce(headers, conn(method, path, body), fn {k, v}, conn ->
      put_req_header(conn, k, v)
    end)
    |> Router.call(Router.init([]))
  end

  defp jws(header, claims, private) do
    input =
      Base.url_encode64(Jason.encode!(header), padding: false) <>
        "." <> Base.url_encode64(Jason.encode!(claims), padding: false)

    input <>
      "." <>
      Base.url_encode64(:crypto.sign(:eddsa, :none, input, [private, :ed25519]), padding: false)
  end

  defp pointer(ctx, fields) do
    %{
      "iss" => ctx.issuer,
      "namespace" => ctx.ns,
      "name" => "Сборка WoW",
      "seq" => 1,
      "manifest" => nil,
      "withdrawn" => true,
      "iat" => ctx.now
    }
    |> Map.merge(fields)
    |> then(&jws(%{"alg" => "EdDSA", "typ" => "kitsunebi-release"}, &1, ctx.private))
  end

  defp upload(ctx, data) do
    token = ctx.passport.(ctx.ns, %{"action" => "cas:upload", "max_bytes" => 1_000_000})
    conn = call(:put, "/v1/ns/#{ctx.ns}/blob", [{"authorization", "Bearer " <> token}], data)
    assert conn.status == 201
    Jason.decode!(conn.resp_body)["blake3"]
  end

  defp open_namespace(ctx) do
    token = ctx.passport.(ctx.ns, %{"action" => "ns:public"})

    assert call(
             :put,
             "/v1/ns/#{ctx.ns}/public",
             [{"authorization", "Bearer " <> token}],
             ~s({"public":true})
           ).status ==
             200
  end

  defp put_pointer(token), do: call(:put, "/v1/public/releases", [], token)

  defp error_of(conn), do: {conn.status, Jason.decode!(conn.resp_body)["error"]}

  defp release_path(ns, name), do: "/v1/public/releases/#{ns}/#{URI.encode(name)}"

  test "a signed pointer of a public namespace is kept and given back as it came", ctx do
    manifest = upload(ctx, ~s({"format":"kitsunebi-release/1"}))
    open_namespace(ctx)
    first = pointer(ctx, %{"manifest" => manifest, "withdrawn" => false})

    conn = put_pointer(first)
    assert {conn.status, Jason.decode!(conn.resp_body)} == {200, %{"seq" => 1}}

    conn =
      call(:get, release_path(ctx.ns, "Сборка WoW"), [{"origin", "https://elsewhere.example"}])

    assert conn.status == 200
    assert Jason.decode!(conn.resp_body) == %{"pointers" => [first]}
    assert get_resp_header(conn, "cache-control") == ["public, max-age=30"]
    assert get_resp_header(conn, "access-control-allow-origin") == ["*"]

    assert Jason.decode!(call(:get, "/v1/public/releases/#{ctx.ns}").resp_body) == %{
             "pointers" => [first]
           }

    # Повтор того же — не ошибка; другой указатель с тем же номером — устарел.
    assert put_pointer(first).status == 200
    other = pointer(ctx, %{"manifest" => manifest, "withdrawn" => false, "iat" => ctx.now + 1})
    assert error_of(put_pointer(other)) == {409, "stale"}

    # Отзыв — новый номер без манифеста.
    withdrawn = pointer(ctx, %{"seq" => 2})
    assert put_pointer(withdrawn).status == 200

    assert Jason.decode!(call(:get, release_path(ctx.ns, "Сборка WoW")).resp_body)["pointers"] ==
             [withdrawn]

    assert error_of(put_pointer(first)) == {409, "stale"}
  end

  test "a pointer is refused unless its namespace is public and holds its manifest", ctx do
    manifest = upload(ctx, "manifest")
    good = pointer(ctx, %{"manifest" => manifest, "withdrawn" => false})
    assert error_of(put_pointer(good)) == {409, "not_public"}

    open_namespace(ctx)
    missing = Base.encode16(:crypto.strong_rand_bytes(32), case: :lower)
    absent = pointer(ctx, %{"manifest" => missing, "withdrawn" => false})
    assert error_of(put_pointer(absent)) == {409, "manifest_missing"}

    # Закрытый неймспейс снова не отдаёт и прежние указатели.
    assert put_pointer(good).status == 200
    token = ctx.passport.(ctx.ns, %{"action" => "ns:public"})

    call(
      :put,
      "/v1/ns/#{ctx.ns}/public",
      [{"authorization", "Bearer " <> token}],
      ~s({"public":false})
    )

    assert call(:get, release_path(ctx.ns, "Сборка WoW")).status == 404

    assert Jason.decode!(call(:get, "/v1/public/releases/#{ctx.ns}").resp_body) == %{
             "pointers" => []
           }
  end

  test "a pointer is no passport, a passport is no pointer, and the fields are checked", ctx do
    open_namespace(ctx)
    manifest = upload(ctx, "manifest")

    {_, stranger} = :crypto.generate_key(:eddsa, :ed25519)

    bad = [
      # Подпись не издателя из `iss`.
      %{ctx | private: stranger} |> pointer(%{}),
      # Манифест и отзыв вместе, ни того ни другого.
      pointer(ctx, %{"manifest" => manifest, "withdrawn" => true}),
      pointer(ctx, %{"manifest" => nil, "withdrawn" => false}),
      # Название с «/», пробелом по краю, лишнее поле, нулевой номер.
      pointer(ctx, %{"name" => "a/b"}),
      pointer(ctx, %{"name" => " a"}),
      pointer(ctx, %{"extra" => 1}),
      pointer(ctx, %{"seq" => 0}),
      # Паспорт вместо указателя.
      ctx.passport.(ctx.ns, %{"action" => "cas:download", "resource" => "*"})
    ]

    for token <- bad, do: assert(error_of(put_pointer(token)) == {400, "pointer_invalid"})

    # Указатель вместо паспорта.
    as_passport = pointer(ctx, %{"manifest" => manifest, "withdrawn" => false})

    conn =
      call(:get, "/v1/ns/#{ctx.ns}/blob/#{manifest}", [{"kitsunebi-passport", as_passport}])

    assert error_of(conn) == {401, "passport_invalid"}
  end

  test "the contract's shared vector reads the same here as in kitsunebi-core", _ctx do
    Application.put_env(:kitsunebi, :trusted_issuers, [@vector_issuer])

    assert {:ok, pointer} = Release.verify(@vector_token)

    assert pointer == %{
             issuer: @vector_issuer,
             namespace: "kitsulan:public:1",
             name: "Сборка WoW",
             seq: 3,
             manifest:
               Base.decode16!("5a8be2ec56f9f24c7c1a4cd55a5a8e3a8a1c3a2be1e53e1bd3a0b6dbe7e58c22",
                 case: :lower
               )
           }

    # Подписанное здесь — та же строка: Jason пишет поля по возрастанию ключа, как вектор.
    {_, private} = :crypto.generate_key(:eddsa, :ed25519, :binary.copy(<<7>>, 32))

    claims = %{
      "iat" => 1_796_083_200,
      "iss" => @vector_issuer,
      "manifest" => "5a8be2ec56f9f24c7c1a4cd55a5a8e3a8a1c3a2be1e53e1bd3a0b6dbe7e58c22",
      "name" => "Сборка WoW",
      "namespace" => "kitsulan:public:1",
      "seq" => 3,
      "withdrawn" => false
    }

    assert jws(%{"alg" => "EdDSA", "typ" => "kitsunebi-release"}, claims, private) ==
             @vector_token
  end
end

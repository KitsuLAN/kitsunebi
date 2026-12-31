# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.PublicTest do
  @moduledoc "Р307 KitsuLAN: публичный неймспейс — его файлы читаются без паспорта, по адресу."
  use ExUnit.Case, async: false
  import Plug.Test
  import Plug.Conn

  alias Kitsunebi.Passport
  alias Kitsunebi.HTTP.Router

  setup do
    {public, private} = :crypto.generate_key(:eddsa, :ed25519)
    issuer = Passport.issuer(public)
    Application.put_env(:kitsunebi, :trusted_issuers, [issuer])
    now = System.system_time(:second)

    sign = fn ns, claims ->
      %{"iss" => issuer, "sub" => "core", "namespace" => ns, "iat" => now, "exp" => now + 300}
      |> Map.merge(claims)
      |> Passport.sign(private)
    end

    tag = System.unique_integer([:positive])
    %{public_ns: "kitsulan:public:#{tag}", private_ns: "kitsulan:guild:#{tag}", sign: sign}
  end

  defp call(method, path, headers \\ [], body \\ "") do
    Enum.reduce(headers, conn(method, path, body), fn {k, v}, conn ->
      put_req_header(conn, k, v)
    end)
    |> Router.call(Router.init([]))
  end

  defp upload(ctx, ns, data) do
    token = ctx.sign.(ns, %{"action" => "cas:upload", "max_bytes" => 10_000_000})
    conn = call(:put, "/v1/ns/#{ns}/blob", [{"authorization", "Bearer " <> token}], data)
    assert conn.status == 201
    Jason.decode!(conn.resp_body)["blake3"]
  end

  defp ref(ctx, ns, hex, action \\ "ref") do
    token = ctx.sign.(ns, %{"action" => "cas:" <> action, "resource" => "blake3:" <> hex})
    conn = call(:post, "/v1/ns/#{ns}/blob/#{hex}/#{action}", [{"kitsunebi-passport", token}])
    assert conn.status == 200
  end

  defp set_public(ctx, ns, public?, action \\ "ns:public") do
    token = ctx.sign.(ns, %{"action" => action})

    call(
      :put,
      "/v1/ns/#{ns}/public",
      [{"authorization", "Bearer " <> token}, {"content-type", "application/json"}],
      Jason.encode!(%{public: public?})
    )
  end

  defp passport_get(ctx, ns, hex, what, headers \\ []) do
    token = ctx.sign.(ns, %{"action" => "cas:download", "resource" => "*"})
    call(:get, "/v1/ns/#{ns}/blob/#{hex}#{what}", [{"kitsunebi-passport", token} | headers])
  end

  test "a public namespace's file is read by its address alone, and anything may cache it", ctx do
    data = :crypto.strong_rand_bytes(100_000)
    hex = upload(ctx, ctx.public_ns, data)

    # Пока неймспейс не публичный — как будто файла нет; публичный, но файл без ссылки (только
    # загружен) — тоже.
    assert call(:get, "/v1/public/#{hex}").status == 404
    assert set_public(ctx, ctx.public_ns, true).status == 200
    assert call(:get, "/v1/public/#{hex}").status == 404
    ref(ctx, ctx.public_ns, hex)

    conn = call(:get, "/v1/public/#{hex}", [{"origin", "https://elsewhere.example"}])
    assert conn.status == 200
    assert conn.resp_body == data
    assert get_resp_header(conn, "cache-control") == ["public, max-age=31536000, immutable"]
    assert get_resp_header(conn, "access-control-allow-origin") == ["*"]

    conn = call(:get, "/v1/public/#{hex}", [{"range", "bytes=10-19"}])
    assert {conn.status, conn.resp_body} == {206, binary_part(data, 10, 10)}
    assert call(:head, "/v1/public/#{hex}").status == 200

    # Дерево, проверяемые диапазоны и доказательство размера — те же, что по паспорту.
    for what <- ["/outboard", "/verified", "/size-proof"] do
      range = [{"range", "bytes=20000-40000"}]
      conn = call(:get, "/v1/public/#{hex}#{what}", range)
      assert conn.status == 200
      assert get_resp_header(conn, "cache-control") == ["public, max-age=31536000, immutable"]
      assert conn.resp_body == passport_get(ctx, ctx.public_ns, hex, what, range).resp_body
    end

    # По паспорту — как прежде, только браузеру.
    conn = passport_get(ctx, ctx.public_ns, hex, "")
    assert get_resp_header(conn, "cache-control") == ["private, max-age=31536000, immutable"]

    # Ссылку сняли (релиз снят) — файл больше не публичный, хоть сборщик его ещё не убрал.
    ref(ctx, ctx.public_ns, hex, "unref")
    assert call(:get, "/v1/public/#{hex}").status == 404
    ref(ctx, ctx.public_ns, hex)

    # Снова закрытый — снова нет.
    assert set_public(ctx, ctx.public_ns, false).status == 200
    assert call(:get, "/v1/public/#{hex}").status == 404
  end

  test "a file only in a private namespace and a missing one look the same", ctx do
    hidden = upload(ctx, ctx.private_ns, :crypto.strong_rand_bytes(50_000))
    missing = Base.encode16(:crypto.strong_rand_bytes(32), case: :lower)
    assert set_public(ctx, ctx.public_ns, true).status == 200

    replies =
      for hex <- [hidden, missing], what <- ["", "/outboard", "/verified", "/size-proof"] do
        conn = call(:get, "/v1/public/#{hex}#{what}")
        {conn.status, conn.resp_body, get_resp_header(conn, "content-type")}
      end

    assert Enum.uniq(replies) == [{404, "", []}]
    assert call(:get, "/v1/public/not-a-hash").status == 404
  end

  test "the same content in a public and a private namespace is public only through the first",
       ctx do
    data = :crypto.strong_rand_bytes(30_000)
    hex = upload(ctx, ctx.private_ns, data)
    assert ^hex = upload(ctx, ctx.public_ns, data)
    ref(ctx, ctx.public_ns, hex)
    assert set_public(ctx, ctx.public_ns, true).status == 200
    assert call(:get, "/v1/public/#{hex}").resp_body == data

    # Закрытый неймспейс по-прежнему только по паспорту.
    assert call(:get, "/v1/ns/#{ctx.private_ns}/blob/#{hex}").status == 401
  end

  test "only the namespace's own signer with ns:public may open it", ctx do
    assert set_public(ctx, ctx.public_ns, true, "cas:download").status == 403

    token = ctx.sign.(ctx.private_ns, %{"action" => "ns:public"})

    conn =
      call(
        :put,
        "/v1/ns/#{ctx.public_ns}/public",
        [{"authorization", "Bearer " <> token}],
        ~s({"public": true})
      )

    assert conn.status == 403
    assert call(:put, "/v1/ns/#{ctx.public_ns}/public", [], ~s({"public": true})).status == 401

    token = ctx.sign.(ctx.public_ns, %{"action" => "ns:public"})

    conn =
      call(
        :put,
        "/v1/ns/#{ctx.public_ns}/public",
        [{"authorization", "Bearer " <> token}],
        ~s({"public": "yes"})
      )

    assert conn.status == 400
  end

  test "public reads answer a preflight from any page", _ctx do
    conn =
      call(:options, "/v1/public/#{String.duplicate("ab", 32)}", [
        {"origin", "https://elsewhere.example"},
        {"access-control-request-headers", "range"}
      ])

    assert conn.status == 204
    assert get_resp_header(conn, "access-control-allow-origin") == ["*"]
    assert get_resp_header(conn, "access-control-allow-headers") == ["range"]
  end

  test "KNR1 cannot use a withdrawn public reference or exceed the rounded data limit", ctx do
    size = 4 * 1024 * 1024 + 1
    hex = upload(ctx, ctx.public_ns, :binary.copy(<<33>>, size))
    assert set_public(ctx, ctx.public_ns, true).status == 200
    ref(ctx, ctx.public_ns, hex)

    ranges = fn body ->
      call(
        :post,
        "/v1/public/#{hex}/ranges",
        [{"content-type", "application/octet-stream"}],
        body
      )
    end

    one = <<"KNR1", 1::16, 0::64, 1::64>>
    assert ranges.(one).status == 200
    assert ranges.(<<"KNR1", 1::16, 1::64, size::64>>).status == 413
    assert ranges.(<<"KNR1", 1::16, 2::64, 1::64>>).status == 416
    assert ranges.(<<"KNR1", 1::16>>).status == 400
    assert ranges.(<<"KNR2", 1::16, 0::64, 1::64>>).status == 400
    ref(ctx, ctx.public_ns, hex, "unref")
    assert ranges.(one).status == 404
  end

  test "warm data and Bao pairs cannot authorize a withdrawn or private object", ctx do
    ChunkCacheFixture.start!(2_000_000)
    data = :crypto.strong_rand_bytes(300_731)
    hex = upload(ctx, ctx.public_ns, data)
    assert set_public(ctx, ctx.public_ns, true).status == 200
    ref(ctx, ctx.public_ns, hex)
    headers = [{"range", "bytes=300000-300730"}]
    url = "/v1/public/#{hex}"
    assert call(:get, url, headers).resp_body == binary_part(data, 300_000, 731)
    proof = call(:get, url <> "/verified", headers)
    assert proof.status == 200

    assert proof.resp_body ==
             passport_get(ctx, ctx.public_ns, hex, "/verified", headers).resp_body

    stats = Kitsunebi.ChunkCache.stats()
    assert stats.entries >= 2
    ref(ctx, ctx.public_ns, hex, "unref")

    for suffix <- ["", "/verified"] do
      assert call(:get, url <> suffix, headers).status == 404
      assert call(:get, "/v1/ns/#{ctx.public_ns}/blob/#{hex}" <> suffix, headers).status == 401
    end

    assert Kitsunebi.ChunkCache.stats() == stats
  end
end

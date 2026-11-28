# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.HTTPTest do
  use ExUnit.Case, async: false
  import Plug.Test
  import Plug.Conn

  alias Kitsunebi.{Native, Passport}
  alias Kitsunebi.HTTP.Router

  setup do
    {public, private} = :crypto.generate_key(:eddsa, :ed25519)
    {_, stranger} = :crypto.generate_key(:eddsa, :ed25519)
    issuer = Passport.issuer(public)
    Application.put_env(:kitsunebi, :trusted_issuers, [issuer])
    Application.put_env(:kitsunebi, :cors_origins, ["https://chat.example"])
    ns = "kitsulan:guild:#{System.unique_integer([:positive])}"
    now = System.system_time(:second)

    passport = fn claims, key ->
      %{"iss" => issuer, "sub" => "1", "namespace" => ns, "iat" => now, "exp" => now + 300}
      |> Map.merge(claims)
      |> Passport.sign(key || private)
    end

    %{ns: ns, passport: passport, stranger: stranger}
  end

  defp call(method, path, body \\ "", headers \\ []) do
    conn = conn(method, path, body)

    headers
    |> Enum.reduce(conn, fn {k, v}, conn -> put_req_header(conn, k, v) end)
    |> Router.call(Router.init([]))
  end

  defp upload(%{ns: ns, passport: passport}, data, max \\ 10_000_000) do
    token = passport.(%{"action" => "cas:upload", "max_bytes" => max}, nil)
    call(:put, "/v1/ns/#{ns}/blob", data, [{"authorization", "Bearer " <> token}])
  end

  defp download_url(%{ns: ns, passport: passport}, hex, claims \\ %{}) do
    token = passport.(Map.merge(%{"action" => "cas:download", "resource" => "*"}, claims), nil)
    "/v1/ns/#{ns}/blob/#{hex}?passport=#{token}"
  end

  test "uploads, then serves the file with security headers and ranges", ctx do
    data = :crypto.strong_rand_bytes(400_000)
    conn = upload(ctx, data)
    assert conn.status == 201
    %{"blake3" => hex, "size" => 400_000} = Jason.decode!(conn.resp_body)
    assert hex == Base.encode16(Native.blake3_hash(data), case: :lower)

    conn = call(:get, download_url(ctx, hex))
    assert conn.status == 200
    assert conn.resp_body == data
    assert get_resp_header(conn, "content-length") == ["400000"]
    assert get_resp_header(conn, "x-content-type-options") == ["nosniff"]
    assert get_resp_header(conn, "content-security-policy") == ["default-src 'none'; sandbox"]
    assert get_resp_header(conn, "content-disposition") == ["attachment"]
    assert get_resp_header(conn, "cache-control") == ["private, max-age=31536000, immutable"]

    conn = call(:get, download_url(ctx, hex), "", [{"range", "bytes=1000-1009"}])
    assert conn.status == 206
    assert conn.resp_body == binary_part(data, 1000, 10)
    assert get_resp_header(conn, "content-range") == ["bytes 1000-1009/400000"]

    conn = call(:get, download_url(ctx, hex), "", [{"range", "bytes=-5"}])
    assert conn.resp_body == binary_part(data, 399_995, 5)

    assert call(:get, download_url(ctx, hex), "", [{"range", "bytes=500000-"}]).status == 416

    head = call(:head, download_url(ctx, hex))
    assert head.status == 200 and head.resp_body == ""
    assert get_resp_header(head, "content-length") == ["400000"]
  end

  test "pictures are shown in place, everything else is downloaded", ctx do
    png = <<0x89, "PNG", 0x0D, 0x0A, 0x1A, 0x0A>> <> :crypto.strong_rand_bytes(50)
    %{"blake3" => hex, "mime" => "image/png"} = Jason.decode!(upload(ctx, png).resp_body)
    conn = call(:get, download_url(ctx, hex))
    assert get_resp_header(conn, "content-disposition") == ["inline"]
    assert get_resp_header(conn, "content-type") == ["image/png"]
  end

  test "an upload over the passport limit is refused", ctx do
    conn = upload(ctx, :crypto.strong_rand_bytes(2_000_000), 1_000_000)
    assert conn.status == 413
    assert get_resp_header(conn, "kitsunebi-error") == ["too_large"]
  end

  test "passports are checked: signer, action, namespace, file and time", ctx do
    %{"blake3" => hex} = Jason.decode!(upload(ctx, "hello").resp_body)
    other_hex = String.duplicate("0", 64)

    # Без паспорта и с чужим подписантом.
    assert call(:get, "/v1/ns/#{ctx.ns}/blob/#{hex}").status == 401
    forged = ctx.passport.(%{"action" => "cas:download", "resource" => "*"}, ctx.stranger)
    assert call(:get, "/v1/ns/#{ctx.ns}/blob/#{hex}?passport=#{forged}").status == 401

    # Паспорт загрузки не открывает скачивание.
    upload_token = ctx.passport.(%{"action" => "cas:upload", "max_bytes" => 10}, nil)
    assert call(:get, "/v1/ns/#{ctx.ns}/blob/#{hex}?passport=#{upload_token}").status == 403

    # Паспорт другого неймспейса — тоже нет, даже с тем же файлом.
    token =
      ctx.passport.(
        %{"action" => "cas:download", "resource" => "*", "namespace" => "kitsulan:guild:0"},
        nil
      )

    assert call(:get, "/v1/ns/#{ctx.ns}/blob/#{hex}?passport=#{token}").status == 403

    # Паспорт на один файл не открывает другой.
    one = download_url(ctx, hex, %{"resource" => "blake3:" <> other_hex})
    assert call(:get, one).status == 403
    assert call(:get, download_url(ctx, hex, %{"resource" => "blake3:" <> hex})).status == 200

    # Истёкший — отдельной ошибкой, чтобы клиент продлил его у ядра.
    now = System.system_time(:second)
    expired = download_url(ctx, hex, %{"iat" => now - 7200, "exp" => now - 3600})
    conn = call(:get, expired)
    assert conn.status == 401
    assert get_resp_header(conn, "kitsunebi-error") == ["passport_expired"]

    # Без срока — недействителен.
    token = ctx.passport.(%{"action" => "cas:download", "resource" => "*", "exp" => nil}, nil)
    assert call(:get, "/v1/ns/#{ctx.ns}/blob/#{hex}?passport=#{token}").status == 401
  end

  test "references from the core: ref and unref of one file", ctx do
    %{"blake3" => hex} = Jason.decode!(upload(ctx, "attachment").resp_body)
    ref = ctx.passport.(%{"action" => "cas:ref", "resource" => "blake3:" <> hex}, nil)
    conn = call(:post, "/v1/ns/#{ctx.ns}/blob/#{hex}/ref", "", [{"kitsunebi-passport", ref}])

    assert %{"refs" => 1, "size" => 10, "mime" => "text/plain; charset=utf-8"} =
             Jason.decode!(conn.resp_body)

    # Паспорт ссылки на один файл не годится для другого и для снятия.
    other = String.duplicate("a", 64)

    assert call(:post, "/v1/ns/#{ctx.ns}/blob/#{other}/ref", "", [{"kitsunebi-passport", ref}]).status ==
             403

    assert call(:post, "/v1/ns/#{ctx.ns}/blob/#{hex}/unref", "", [{"kitsunebi-passport", ref}]).status ==
             403

    unref = ctx.passport.(%{"action" => "cas:unref", "resource" => "blake3:" <> hex}, nil)
    conn = call(:post, "/v1/ns/#{ctx.ns}/blob/#{hex}/unref", "", [{"kitsunebi-passport", unref}])
    assert %{"refs" => 0} = Jason.decode!(conn.resp_body)
  end

  test "CORS only for allowed origins", ctx do
    conn = call(:options, "/v1/ns/#{ctx.ns}/blob", "", [{"origin", "https://chat.example"}])
    assert conn.status == 204
    assert get_resp_header(conn, "access-control-allow-origin") == ["https://chat.example"]
    conn = call(:options, "/v1/ns/#{ctx.ns}/blob", "", [{"origin", "https://evil.example"}])
    assert get_resp_header(conn, "access-control-allow-origin") == []

    # Ответ `<img>` без Origin тоже зависит от него: кеш браузера не отдаст его `fetch`.
    assert get_resp_header(call(:get, "/health"), "vary") == ["origin"]
  end

  test "the real server sends Content-Length for a streamed file", ctx do
    data = :crypto.strong_rand_bytes(300_000)
    %{"blake3" => hex} = Jason.decode!(upload(ctx, data).resp_body)
    {:ok, server} = Bandit.start_link(plug: Router, port: 0, startup_log: false)
    {:ok, {_, port}} = ThousandIsland.listener_info(server)
    url = ~c"http://127.0.0.1:#{port}" ++ String.to_charlist(download_url(ctx, hex))

    {:ok, {{_, 200, _}, headers, body}} =
      :httpc.request(:get, {url, []}, [], body_format: :binary)

    assert body == data
    assert {~c"content-length", ~c"300000"} in headers
    refute List.keymember?(headers, ~c"transfer-encoding", 0)
  end
end

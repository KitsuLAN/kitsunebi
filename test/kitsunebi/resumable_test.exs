# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.ResumableTest do
  use ExUnit.Case, async: false
  import Plug.Test
  import Plug.Conn

  alias Kitsunebi.{Native, Passport}
  alias Kitsunebi.HTTP.Router

  setup do
    {public, private} = :crypto.generate_key(:eddsa, :ed25519)
    issuer = Passport.issuer(public)
    Application.put_env(:kitsunebi, :trusted_issuers, [issuer])
    ns = "kitsulan:guild:#{System.unique_integer([:positive])}"
    now = System.system_time(:second)

    passport =
      %{
        "iss" => issuer,
        "namespace" => ns,
        "action" => "cas:upload",
        "max_bytes" => 5_000_000,
        "iat" => now,
        "exp" => now + 300
      }
      |> Passport.sign(private)

    %{ns: ns, auth: {"authorization", "Bearer " <> passport}}
  end

  defp call(method, path, headers, body \\ "") do
    Enum.reduce(headers, conn(method, path, body), fn {k, v}, conn ->
      put_req_header(conn, k, v)
    end)
    |> Router.call(Router.init([]))
  end

  defp header(conn, name), do: conn |> get_resp_header(name) |> List.first()
  defp path_of(conn), do: conn |> header("location") |> URI.parse() |> Map.fetch!(:path)

  defp patch(path, offset, complete, body, extra \\ []) do
    call(
      :patch,
      path,
      [
        {"content-type", "application/partial-upload"},
        {"upload-offset", Integer.to_string(offset)},
        {"upload-complete", if(complete, do: "?1", else: "?0")}
        | extra
      ],
      body
    )
  end

  test "a browser creates an empty upload, appends in parts and resumes after a mismatch", ctx do
    data = :crypto.strong_rand_bytes(1_500_000)
    <<first::binary-size(600_000), rest::binary>> = data

    created =
      call(:put, "/v1/ns/#{ctx.ns}/blob", [
        ctx.auth,
        {"upload-complete", "?0"},
        {"upload-length", "1500000"}
      ])

    assert created.status == 201
    assert header(created, "upload-complete") == "?0"
    assert header(created, "upload-limit") =~ "max-size=5000000"
    path = path_of(created)
    assert path =~ ~r"^/v1/uploads/[A-Za-z0-9_-]{22}$"

    assert patch(path, 0, false, first).status == 204

    head = call(:head, path, [])

    assert {head.status, header(head, "upload-offset"), header(head, "upload-complete")} ==
             {204, "600000", "?0"}

    assert header(head, "cache-control") == "no-store"

    # Клиент думает, что дошло меньше: сервер называет своё смещение.
    conflict = patch(path, 100, false, "x")
    assert conflict.status == 409
    assert header(conflict, "upload-offset") == "600000"

    assert %{
             "type" =>
               "https://iana.org/assignments/http-problem-types#mismatching-upload-offset",
             "expected-offset" => 600_000,
             "provided-offset" => 100
           } =
             Jason.decode!(conflict.resp_body)

    done = patch(path, 600_000, true, rest)
    assert done.status == 201
    assert header(done, "upload-complete") == "?1"
    %{"blake3" => hex, "size" => 1_500_000} = Jason.decode!(done.resp_body)
    assert hex == Base.encode16(Native.blake3_hash(data), case: :lower)

    # Повтор последнего дописывания — тот же ответ.
    again = patch(path, 1_500_000, true, "")
    assert again.status == 201 and Jason.decode!(again.resp_body)["blake3"] == hex

    # Файл теперь есть в неймспейсе: второй раз его можно не грузить.
    assert call(:head, "/v1/ns/#{ctx.ns}/blob/#{hex}", [ctx.auth]).status == 204

    assert call(:head, "/v1/ns/#{ctx.ns}/blob/#{String.duplicate("0", 64)}", [ctx.auth]).status ==
             404
  end

  test "a client of the same draft gets 104 with the upload address; a whole body completes at once",
       ctx do
    data = "небольшой файл целиком"

    conn =
      call(
        :put,
        "/v1/ns/#{ctx.ns}/blob",
        [ctx.auth, {"upload-complete", "?1"}, {"upload-draft-interop-version", "11"}],
        data
      )

    assert conn.status == 201
    assert [{104, informed}] = sent_informs(conn)
    assert {"upload-draft-interop-version", "11"} in informed
    assert List.keymember?(informed, "location", 0)
    assert %{"size" => size} = Jason.decode!(conn.resp_body)
    assert size == byte_size(data)

    # Без версии совместимости 104 нет: клиент другого черновика его не поймёт.
    plain = call(:put, "/v1/ns/#{ctx.ns}/blob", [ctx.auth, {"upload-complete", "?1"}], "x")
    assert sent_informs(plain) == []
  end

  test "bad appends are refused without breaking the upload", ctx do
    created =
      call(:put, "/v1/ns/#{ctx.ns}/blob", [
        ctx.auth,
        {"upload-complete", "?0"},
        {"upload-length", "10"}
      ])

    path = path_of(created)

    assert patch(path, 0, false, "abc", [{"content-type", "application/octet-stream"}]).status ==
             415

    assert patch(path, 0, false, "abc", [{"content-encoding", "gzip"}]).status == 415

    assert call(:patch, path, [{"content-type", "application/partial-upload"}], "abc").status ==
             400

    # Больше заявленного размера — загрузка закрывается.
    too_long = patch(path, 0, true, :binary.copy("x", 20))
    assert too_long.status == 400
    assert Jason.decode!(too_long.resp_body)["type"] =~ "inconsistent-upload-length"
    assert call(:head, path, []).status == 404
  end

  test "a declared length over the passport limit is refused at creation; DELETE cancels", ctx do
    over =
      call(:put, "/v1/ns/#{ctx.ns}/blob", [
        ctx.auth,
        {"upload-complete", "?0"},
        {"upload-length", "9000000"}
      ])

    assert over.status == 413
    assert header(over, "kitsunebi-error") == "too_large"

    path = path_of(call(:put, "/v1/ns/#{ctx.ns}/blob", [ctx.auth, {"upload-complete", "?0"}]))
    assert call(:delete, path, []).status == 204
    assert call(:head, path, []).status == 404
    assert call(:head, "/v1/uploads/unknown", []).status == 404
  end

  test "the real server sends 104 and then the final answer", ctx do
    {:ok, server} = Bandit.start_link(plug: Router, port: 0, startup_log: false)
    {:ok, {_, port}} = ThousandIsland.listener_info(server)
    {:ok, socket} = :gen_tcp.connect(~c"127.0.0.1", port, [:binary, active: false])
    {"authorization", auth} = ctx.auth

    :ok =
      :gen_tcp.send(socket, [
        "PUT /v1/ns/#{ctx.ns}/blob HTTP/1.1\r\nhost: 127.0.0.1:#{port}\r\nauthorization: #{auth}\r\n",
        "upload-complete: ?1\r\nupload-draft-interop-version: 11\r\ncontent-length: 5\r\n\r\nhello"
      ])

    reply = receive_all(socket, "")
    assert reply =~ ~r"^HTTP/1.1 104 Upload Resumption Supported\r\n"
    assert reply =~ "location: http://127.0.0.1:#{port}/v1/uploads/"
    assert reply =~ "HTTP/1.1 201 Created"
  end

  defp receive_all(socket, acc) do
    case :gen_tcp.recv(socket, 0, 2000) do
      {:ok, data} ->
        acc = acc <> data
        if acc =~ ~s("blake3"), do: acc, else: receive_all(socket, acc)

      {:error, _} ->
        acc
    end
  end

  test "OPTIONS tells that resumable uploads are accepted", ctx do
    assert get_resp_header(call(:options, "/v1/ns/#{ctx.ns}/blob", []), "upload-limit") == [
             "min-size=0"
           ]
  end
end

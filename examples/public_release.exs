# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Example.PublicRelease do
  @moduledoc """
  Демонстрация для отдельного тестового узла. Все файлы пространства станут публичными.
  """
  alias Kitsunebi.{Native, Passport, Release}

  @ns "pagucha:demo"
  @name "demo"

  def run(base, public_key, private_key) do
    issuer = Passport.issuer(public_key)
    now = System.system_time(:second)
    base_claims = %{"iss" => issuer, "namespace" => @ns, "iat" => now}

    ticket = fn action, fields ->
      base_claims
      |> Map.merge(%{"sub" => "1", "exp" => now + 300, "action" => action})
      |> Map.merge(fields)
      |> Passport.sign(private_key)
    end

    file = "Kitsunebi v1\n"
    hash = upload(base, ticket, file)

    manifest =
      Jason.encode!(%{
        format: "kitsunebi-release/1",
        name: @name,
        version: "1",
        files: [%{path: "demo.txt", size: byte_size(file), blake3: hash}]
      })

    root = upload(base, ticket, manifest)

    # Чтение отдельного файла до открытия пространства.
    read = ticket.("cas:download", %{"resource" => "blake3:" <> hash})
    %{"key" => key} = request(base, :post, "/ns/#{@ns}/key", 200, read) |> Jason.decode!()
    ^file = request(base, :get, "/ns/#{@ns}/blob/#{hash}?key=#{key}", 200)
    request(base, :get, "/public/#{hash}", 404)
    request(base, :put, "/ns/#{@ns}/public", 200, ticket.("ns:public", %{}), ~s({"public":true}))

    sources =
      Passport.sign(
        Map.merge(base_claims, %{"seq" => 1, "sources" => [base]}),
        private_key,
        "kitsunebi-sources"
      )

    request(base, :put, "/public/sources", 200, nil, sources)

    %{"sources" => [^sources]} =
      request(base, :get, "/public/sources/#{@ns}", 200) |> Jason.decode!()

    {:ok, %{issuer: ^issuer, namespace: @ns, sources: [^base]}} = Release.verify_sources(sources)

    claims =
      Map.merge(base_claims, %{
        "name" => @name,
        "seq" => 1,
        "manifest" => root,
        "withdrawn" => false
      })

    pointer = Passport.sign(claims, private_key, "kitsunebi-release")
    path = "/public/releases/#{@ns}/#{@name}"
    for _ <- 1..2, do: request(base, :put, "/public/releases", 200, nil, pointer)
    %{"pointers" => [^pointer]} = request(base, :get, path, 200) |> Jason.decode!()

    {:ok, %{issuer: ^issuer, namespace: @ns, name: @name, seq: 1, manifest: digest}} =
      Release.verify(pointer)

    ^root = Base.encode16(digest, case: :lower)
    ^manifest = request(base, :get, "/public/#{root}", 200)
    ^file = request(base, :get, "/public/#{hash}", 200)

    withdrawal =
      Passport.sign(
        %{claims | "seq" => 2, "manifest" => nil, "withdrawn" => true},
        private_key,
        "kitsunebi-release"
      )

    request(base, :put, "/public/releases", 200, nil, withdrawal)
    %{"pointers" => [^withdrawal]} = request(base, :get, path, 200) |> Jason.decode!()

    %{"error" => "stale"} =
      request(base, :put, "/public/releases", 409, nil, pointer) |> Jason.decode!()

    # Отзыв не закрывает файлы. Завершаем демонстрацию отдельно.
    request(base, :put, "/ns/#{@ns}/public", 200, ticket.("ns:public", %{}), ~s({"public":false}))

    for h <- [root, hash] do
      request(
        base,
        :post,
        "/ns/#{@ns}/blob/#{h}/unref",
        200,
        ticket.("cas:unref", %{"resource" => "blake3:" <> h})
      )
    end

    %{
      issuer: issuer,
      namespace: @ns,
      name: @name,
      file: file,
      manifest: manifest,
      pointer: pointer,
      sources: sources,
      withdrawal: withdrawal
    }
  end

  defp upload(base, ticket, bytes) do
    auth = ticket.("cas:upload", %{"max_bytes" => byte_size(bytes)})
    hash = Base.encode16(Native.blake3_hash(bytes), case: :lower)

    %{"blake3" => ^hash} =
      request(base, :put, "/ns/#{@ns}/blob", 201, auth, bytes) |> Jason.decode!()

    request(
      base,
      :post,
      "/ns/#{@ns}/blob/#{hash}/ref",
      200,
      ticket.("cas:ref", %{"resource" => "blake3:" <> hash})
    )

    hash
  end

  defp request(base, method, path, status, token \\ nil, body \\ nil) do
    headers = if token, do: [{"authorization", "Bearer " <> token}], else: []

    response =
      Req.request!(
        url: base <> "/v1" <> path,
        method: method,
        body: body,
        headers: headers,
        retry: false,
        redirect: false,
        decode_body: false
      )

    ^status = response.status
    response.body
  end
end

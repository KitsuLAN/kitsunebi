# SPDX-License-Identifier: AGPL-3.0-or-later
# Local test fixture for Pagucha's tools/kitsunebi_trial.py. No production config.
unless Mix.env() == :test and
         not Enum.any?(System.get_env(), fn {k, _} -> String.starts_with?(k, "KITSUNEBI_") end),
       do: raise("use MIX_ENV=test without KITSUNEBI_* overrides")

defmodule Trial.Router do
  import Plug.Conn

  def init(opts), do: opts

  def call(conn, _) do
    conn
    |> register_before_send(fn response ->
      if response.method == "GET" do
        size =
          case get_resp_header(response, "content-length") do
            [n] -> String.to_integer(n)
            [] -> IO.iodata_length(response.resp_body || [])
          end

        :ets.update_counter(:traffic, :total, [{2, 1}, {3, size}], {:total, 0, 0})
      end

      response
    end)
    |> Kitsunebi.HTTP.Router.call([])
  end
end

defmodule Trial do
  alias Kitsunebi.{Native, Passport, Mirror, Store, Release}
  @ns "pagucha:demo"

  def run do
    :ets.new(:traffic, [:named_table, :public])
    {public, private} = :crypto.generate_key(:eddsa, :ed25519)
    issuer = Passport.issuer(public)
    Application.put_env(:kitsunebi, :trusted_issuers, [issuer])
    {pid, url} = listen()
    reply(%{issuer: issuer, base: url})

    Enum.reduce(IO.stream(:stdio, :line), {pid, url}, fn line, {pid, url} = state ->
      case Jason.decode!(line) do
        ["publish", seq, folder] when seq in [1, 2] ->
          publish(url, issuer, private, seq, folder)
          reply(:ok)
          state

        ["sync", key, "http://127.0.0.1:" <> port = base] ->
          true = Integer.to_string(String.to_integer(port)) == port
          Application.put_env(:kitsunebi, :follow, [key <> "@" <> base])
          :ok = Mirror.sync(key, [base])
          reply(:ok)
          state

        ["collect"] ->
          reply(Store.collect(0))
          state

        ["traffic"] ->
          reply(
            case :ets.take(:traffic, :total) do
              [] -> [0, 0]
              [{_, n, size}] -> [n, size]
            end
          )

          state

        ["stop"] ->
          :ok = Supervisor.stop(pid)
          reply(:ok)
          {nil, nil}

        ["start"] when is_nil(pid) ->
          {next, base} = listen()
          reply(base)
          {next, base}
      end
    end)
  end

  defp reply(value), do: IO.puts("K5 " <> Jason.encode!(value))

  defp listen do
    {:ok, pid} = Bandit.start_link(plug: Trial.Router, ip: {127, 0, 0, 1}, port: 0)
    {:ok, {_, port}} = ThousandIsland.listener_info(pid)
    {pid, "http://127.0.0.1:#{port}"}
  end

  defp publish(base, issuer, private_key, seq, folder) do
    base_claims = %{"iss" => issuer, "namespace" => @ns, "iat" => System.system_time(:second)}

    ticket = fn action, fields ->
      base_claims
      |> Map.merge(%{
        "sub" => "1",
        "exp" => System.system_time(:second) + 300,
        "action" => action
      })
      |> Map.merge(fields)
      |> Passport.sign(private_key)
    end

    if seq == 1,
      do:
        request(
          base,
          :put,
          "/ns/#{@ns}/public",
          200,
          ticket.("ns:public", %{}),
          ~s({"public":true})
        )

    # Keep one explicit source reference to every object of each test snapshot.
    manifest = fn name, version, includes ->
      path = name <> ".pgknowledge"
      data = File.read!(Path.join(folder, path))
      file = %{path: path, size: byte_size(data), blake3: upload(base, ticket, data)}

      bytes =
        Jason.encode!(%{
          format: "kitsunebi-release/1",
          name: name,
          version: to_string(version),
          files: [file],
          includes: includes
        })

      upload(base, ticket, bytes)
    end

    dep = manifest.("base", 1, [])
    root = manifest.("demo", seq, [dep])

    token =
      Passport.sign(
        Map.merge(base_claims, %{
          "name" => "demo",
          "seq" => seq,
          "manifest" => root,
          "withdrawn" => false
        }),
        private_key,
        "kitsunebi-release"
      )

    request(base, :put, "/public/releases", 200, nil, token)
    {:ok, _} = Release.verify(token)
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

  defp request(base, method, path, status, token, body \\ nil) do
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

Trial.run()

# SPDX-License-Identifier: AGPL-3.0-or-later
unless Mix.env() == :test and
         not Enum.any?(System.get_env(), fn {k, _} -> String.starts_with?(k, "KITSUNEBI_") end),
       do: raise("use MIX_ENV=test without KITSUNEBI_* overrides")

defmodule EventsBench do
  alias Kitsunebi.Passport
  alias Kitsunebi.SnapshotClient, as: Client
  @ns "bench:events"
  @last 13

  def run do
    {pub, key} = :crypto.generate_key(:eddsa, :ed25519)
    issuer = Passport.issuer(pub)
    Application.put_env(:kitsunebi, :trusted_issuers, [issuer])
    {:ok, pid} = Bandit.start_link(plug: Kitsunebi.HTTP.Router, ip: {127, 0, 0, 1}, port: 0)
    {:ok, {_, port}} = ThousandIsland.listener_info(pid)
    base = "http://127.0.0.1:#{port}/v1/ns/#{@ns}"
    url = base <> "/snapshots/main"
    now = System.system_time(:second)

    sign = fn fields ->
      Passport.sign(
        Map.merge(
          %{"iss" => issuer, "namespace" => @ns, "iat" => now, "exp" => now + 120},
          fields
        ),
        key
      )
    end

    upload = sign.(%{"action" => "cas:upload", "max_bytes" => 4096})
    read = sign.(%{"action" => "snapshot:read", "branch" => "main"})

    changes =
      Map.new(1..@last, fn n ->
        doc =
          Jason.encode!(%{
            format: "kitsunebi-release/1",
            name: "bench",
            version: to_string(n),
            files: []
          })

        root = send_body(:put, base <> "/blob", upload, doc)["blake3"]

        write =
          sign.(%{
            "action" => "snapshot:write",
            "branch" => "main",
            "sub" => "editor",
            "resource" => "blake3:" <> root
          })

        body = Jason.encode!(%{expected: n - 1, operation: "op-#{n}", manifest: root})

        {n,
         fn ->
           start = time()
           %{"revision" => ^n, "manifest" => ^root} = send_body(:post, url, write, body)
           start
         end}
      end)

    changes[1].()
    stream = Client.connect(url, read) |> Client.stream(1)
    poll = Client.connect(url, read)
    start = time()

    poll =
      Enum.reduce(0..15, poll, fn i, c ->
        pause(start + i * 1_000_000)
        {%{"revision" => 1}, c} = Client.poll(c)
        c
      end)

    pause(start + 16_000_000)
    {": keepalive", stream} = Client.frame(stream)
    idle = %{sse: Client.stats(stream), poll: Client.stats(poll)}
    IO.puts(Jason.encode!(%{phase: "idle", seconds: 16, clients: idle}))

    # Both observers follow the very same writes. Each reads a separate passive socket.
    start = time()

    sender =
      Task.async(fn ->
        Map.new(2..@last, fn n ->
          pause(start + 225_000 + (n - 2) * 1_250_000)
          {n, changes[n].()}
        end)
      end)

    polling =
      Task.async(fn ->
        Enum.reduce(0..15, {poll, %{}}, fn i, {c, seen} ->
          pause(start + i * 1_000_000)
          {row, c} = Client.poll(c)
          {c, Map.put_new(seen, row["revision"], time())}
        end)
      end)

    {stream, events} =
      Enum.reduce(2..@last, {stream, %{}}, fn n, {c, seen} ->
        {{"snapshot", %{"revision" => ^n}}, c} = Client.event(c)
        {c, Map.put(seen, n, time())}
      end)

    sent = Task.await(sender, 20_000)
    {poll, heads} = Task.await(polling, 20_000)

    for {kind, c, seen} <- [{:sse, stream, events}, {:poll, poll, heads}] do
      traffic = Map.new(Client.stats(c), fn {k, v} -> {k, v - idle[kind][k]} end)
      times = for n <- 2..@last, do: Map.fetch!(seen, n) - sent[n]

      IO.puts(
        Jason.encode!(%{phase: "active", transport: kind, traffic: traffic, delay_us: times})
      )

      Client.close(c)
    end
  end

  defp send_body(method, url, token, body) do
    r =
      Req.request!(
        method: method,
        url: url,
        headers: [{"authorization", "Bearer " <> token}],
        body: body,
        retry: false,
        redirect: false,
        decode_body: false
      )

    201 = r.status
    Jason.decode!(r.body)
  end

  defp time, do: System.monotonic_time(:microsecond)
  defp pause(deadline), do: Process.sleep(max(0, div(deadline - time(), 1000)))
end

Mix.Task.run("app.start")
EventsBench.run()

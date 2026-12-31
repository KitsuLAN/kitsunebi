# SPDX-License-Identifier: AGPL-3.0-or-later
unless Mix.env() == :test and
         not Enum.any?(System.get_env(), fn {k, _} -> String.starts_with?(k, "KITSUNEBI_") end),
       do: raise("use MIX_ENV=test without KITSUNEBI_* overrides")

defmodule QueueBench do
  alias Kitsunebi.{Passport, Native, WriteProbe}
  def init(opts), do: opts

  def call(conn, {counter, mode}) do
    :atomics.add(counter, 1, 1)
    if (ms = :atomics.get(counter, 2)) > 0, do: Process.sleep(ms)

    if mode == :storage do
      Kitsunebi.HTTP.Router.call(conn, Kitsunebi.HTTP.Router.init([]))
    else
      transport(conn, mode)
    end
  end

  # Control run on loopback. Only the fixed synthetic workload is supported.
  # No durable storage or quota accounting in this mode.
  defp transport(conn, mode) do
    import Plug.Conn
    ["Bearer " <> token] = get_req_header(conn, "authorization")

    if mode == :verify do
      {:ok, _} = Passport.verify(token, "cas:upload", "bench:queue", nil)
    end

    {:ok, body, conn} = read_body(conn, length: 38000)

    case {conn.method, conn.request_path, body} do
      {"POST", "/v1/ns/bench:queue/batch/upload", <<"KNB1", n::16, rows::binary>>}
      when n in 1..128 and byte_size(rows) == 292 * n ->
        reply =
          for <<hash::binary-size(32), 256::32, data::binary-size(256) <- rows>> do
            if mode == :verify, do: true = Native.blake3_hash(data) == hash
            <<hash::binary, 201::16, 0::32>>
          end

        true = length(reply) == n

        conn
        |> put_resp_content_type("application/octet-stream", nil)
        |> send_resp(200, [<<"KNB1", n::16>>, reply])

      {"PUT", "/v1/ns/bench:queue/blob", data} when byte_size(data) == 256 ->
        hash = Base.encode16(Native.blake3_hash(data), case: :lower)
        send_resp(conn, 201, Jason.encode!(%{blake3: hash, size: 256}))
    end
  end

  def run do
    backend =
      case System.argv() do
        ["small"] -> :storage
        ["million"] -> :storage
        [] -> :storage
        ["verify"] -> :verify
        ["http"] -> :http
      end

    binary = Path.expand("../kitsunebi-core/http/target/release/examples/queue_bench")
    true = File.regular?(binary)

    dir =
      Path.join(System.tmp_dir!(), "kn-queue-" <> Base.encode16(:crypto.strong_rand_bytes(12)))

    File.mkdir!(dir)

    try do
      Application.put_env(:kitsunebi, :data_dir, dir)
      Application.put_env(:kitsunebi, :disk_reserve_bytes, 8 * 1024 * 1024 * 1024)
      Application.put_env(:kitsunebi, :shard_layout, :packed)
      Application.put_env(:kitsunebi, :shard_max_bytes, 128 * 1024 * 1024)
      Mix.Task.run("app.start")
      {pub, key} = :crypto.generate_key(:eddsa, :ed25519)
      issuer = Passport.issuer(pub)
      Application.put_env(:kitsunebi, :trusted_issuers, [issuer])
      now = System.system_time(:second)

      claims = %{
        "iss" => issuer,
        "namespace" => "bench:queue",
        "action" => "cas:upload",
        "iat" => now,
        "exp" => now + 3600,
        "max_bytes" => 2_097_152
      }

      token = Passport.sign(claims, key)
      counter = :atomics.new(2, [])

      {:ok, pid} =
        Bandit.start_link(plug: {__MODULE__, {counter, backend}}, ip: {127, 0, 0, 1}, port: 0)

      {:ok, {_, port}} = ThousandIsland.listener_info(pid)

      for {label, f} <- [
            {:sign, fn -> Passport.sign(claims, key) end},
            {:verify,
             fn -> {:ok, _} = Passport.verify(token, "cas:upload", "bench:queue", nil) end},
            {:blake3, fn -> Native.blake3_hash(<<0::2048>>) end}
          ] do
        {us, _} = :timer.tc(fn -> Enum.each(1..10000, fn _ -> f.() end) end)
        IO.puts(Jason.encode!(%{operation: label, calls: 10000, us: us}))
      end

      modes = if backend == :storage, do: [{"queue", 0}], else: []

      sizes =
        case System.argv() do
          ["million"] -> [1_000_000]
          ["small"] -> [1024, 100_000]
          _ -> [1024, 100_000, 1_000_000]
        end

      for n <- sizes,
          {mode, delay} <-
            modes ++
              [{"queue", 0}, {"queue", 20}, {"queue", 100}] ++
              if(n == 1024, do: [{"single", 0}, {"single", 20}, {"single", 100}], else: []) do
        [[before]] = Kitsunebi.Index.query("SELECT COUNT(*) FROM objects")
        profile = backend == :storage and n == 100_000 and before == 1024
        if profile, do: WriteProbe.start()
        :atomics.put(counter, 1, 0)
        :atomics.put(counter, 2, delay)

        child =
          Port.open({:spawn_executable, binary}, [
            :binary,
            :exit_status,
            args: [to_string(port), to_string(n), mode]
          ])

        issued = System.system_time(:second)
        current = Passport.sign(%{claims | "iat" => issued, "exp" => issued + 3600}, key)
        true = Port.command(child, [current, "\n"])

        ms =
          receive do
            {^child, {:data, bytes}} -> bytes |> String.trim() |> String.to_integer()
            {^child, {:exit_status, status}} -> raise "benchmark exited #{status}"
          after
            3_600_000 -> raise "benchmark timeout"
          end

        receive do
          {^child, {:exit_status, 0}} -> :ok
        after
          10000 -> raise "benchmark failed"
        end

        if profile do
          IO.puts(Jason.encode!(WriteProbe.finish()))
          :ets.delete(WriteProbe)
        end

        [[total]] = Kitsunebi.Index.query("SELECT COUNT(*) FROM objects")

        IO.puts(
          Jason.encode!(%{
            backend: backend,
            mode: mode,
            count: n,
            ms: ms,
            delay: delay,
            requests: :atomics.get(counter, 1),
            added: total - before
          })
        )

        expected =
          if backend == :storage,
            do: Enum.sum(Enum.filter(sizes, &(&1 <= n))),
            else: 0

        true = total == expected

        if backend == :storage and total > before do
          scan = fn ->
            [[b]] = Kitsunebi.Index.query("SELECT COALESCE(SUM(size), 0) FROM chunks")
            b
          end

          bytes = total * 256

          for {kind, fun} <- [scan: scan, counter: &Kitsunebi.Store.live_bytes/0] do
            {us, _} = :timer.tc(fn -> Enum.each(1..20, fn _ -> ^bytes = fun.() end) end)
            IO.puts(Jason.encode!(%{lookup: kind, calls: 20, objects: total, us: us}))
          end
        end
      end
    after
      Application.stop(:kitsunebi)
      File.rm_rf!(dir)
    end
  end
end

QueueBench.run()

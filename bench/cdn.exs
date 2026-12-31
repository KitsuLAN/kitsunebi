# SPDX-License-Identifier: AGPL-3.0-or-later
unless Mix.env() == :test and is_nil(Process.whereis(Kitsunebi.Supervisor)),
  do: raise("use MIX_ENV=test mix run --no-start")

defmodule CdnAudit do
  alias Kitsunebi.{Store, Native, Passport, Quota, Release, Mirror, FakeS3}
  @name "bench:cdn"
  def init(opts), do: opts

  def call(conn, mode) do
    Process.put(:install_bench, true)
    if mode == :reference, do: Process.put(:verified_reference, true)
    :ets.update_counter(:install_bench, :requests, 1)
    n = :ets.update_counter(:install_bench, :active, 1)
    :ets.insert(:install_bench, {{:peak, n}, true})

    try do
      if mode == :delay, do: Process.sleep(20)

      if mode == :fail,
        do: Plug.Conn.send_resp(conn, 503, ""),
        else: Kitsunebi.HTTP.Router.call(conn, [])
    after
      :ets.update_counter(:install_bench, :active, -1)
      Process.delete(:install_bench)
      Process.delete(:verified_reference)
    end
  end

  def listen(mode) do
    {:ok, pid} =
      Bandit.start_link(plug: {__MODULE__, mode}, ip: {127, 0, 0, 1}, port: 0, startup_log: false)

    {:ok, {_, port}} = ThousandIsland.listener_info(pid)
    {pid, Integer.to_string(port)}
  end

  def emit(row), do: IO.puts("CDN94 " <> Jason.encode!(row))

  def reset do
    :ets.delete_all_objects(:install_bench)
    :ets.insert(:install_bench, [{:requests, 0}, {:reads, 0, 0}, {:active, 0}])
  end

  def count_start(_, _, _, _) do
    :ets.update_counter(:install_bench, :starts, 1, {:starts, 0})
  end

  def metrics do
    [{:reads, reads, storage}] = :ets.lookup(:install_bench, :reads)

    %{
      starts: :ets.lookup_element(:install_bench, :starts, 2, nil),
      http: :ets.lookup_element(:install_bench, :requests, 2),
      reads: reads,
      storage: storage,
      peak: Enum.max(for({{:peak, n}, _} <- :ets.tab2list(:install_bench), do: n), fn -> 0 end)
    }
  end

  def put(ns, data) do
    {:ok, u} = Store.feed(Store.upload(ns, byte_size(data)), data)
    {:ok, %{hash: hash}} = Store.finish(u)
    {:ok, _} = Store.ref(ns, hash)
    Base.encode16(hash, case: :lower)
  end

  def run(exe, args, label, ticket \\ "") do
    await_idle(100)
    reset()
    sampler = Task.async(fn -> sample_memory(0) end)
    {out, 0} = System.cmd(exe, args, env: [{"KN_CDN_TICKET", ticket}])
    send(sampler.pid, :stop)
    row = Jason.decode!(out) |> Map.put("beam_sample_bytes", Task.await(sampler))

    if row["requests"] do
      true = row["ok"] <= metrics().http and metrics().http <= row["requests"]
      true = row["ok"] + Enum.sum(Map.values(row["errors"])) == row["requests"]
    end

    row =
      if Kitsunebi.ChunkCache.enabled?(),
        do: Map.put(row, :cache, Kitsunebi.ChunkCache.stats()),
        else: row

    row =
      case :ets.match(:install_bench, {{:response, :_}, :"$1"}) do
        [] ->
          row

        times ->
          true = length(times) == row["ok"]
          Map.put(row, :server_p50_us, median(List.flatten(times)))
      end

    emit(Map.merge(row, metrics()) |> Map.put(:case, label))
    row
  end

  defp await_idle(n) do
    if :ets.lookup_element(:install_bench, :active, 2) > 0 do
      true = n > 0
      Process.sleep(10)
      await_idle(n - 1)
    end
  end

  defp sample_memory(high) do
    high = max(high, :erlang.memory(:total))

    receive do
      :stop -> high
    after
      20 -> sample_memory(high)
    end
  end

  def mirror([exe, port, issuer, hash, delayed, failed]) do
    source = "http://127.0.0.1:#{String.to_integer(port)}"
    Application.put_env(:kitsunebi, :follow, ["#{issuer}@#{source}"])

    for phase <- ["first", "unchanged"] do
      {us, :ok} = :timer.tc(fn -> Mirror.sync(issuer, [source]) end)
      [_] = Release.list(@name)
      root = Base.decode16!(hash, case: :lower)
      {:ok, ns} = Store.public_ns(root)
      {:ok, %{size: n, on_node: true}} = Store.stat(ns, root)

      ^root =
        Store.stream(ns, root, 0, n - 1)
        |> Enum.to_list()
        |> IO.iodata_to_binary()
        |> Native.blake3_hash()

      emit(%{case: "replica_" <> phase, us: us, bytes: n})
    end

    {pid, replica} = listen(:normal)

    try do
      for {label, p} <- [{"equal", port}, {"delay20", delayed}, {"503", failed}] do
        row = run(exe, [p, "mirror", replica], "mirror_" <> label)

        if label == "503",
          do: true = hd(row["nodes"])["failed"] > 0 and List.last(row["nodes"])["ok"] == 24
      end
    after
      Supervisor.stop(pid)
    end
  end

  def disk(data) do
    :ets.new(:fake_s3, [:named_table, :public])
    {:ok, s} = Bandit.start_link(plug: FakeS3, ip: {127, 0, 0, 1}, port: 0, startup_log: false)
    {:ok, {_, p}} = ThousandIsland.listener_info(s)

    Application.put_env(:kitsunebi, :s3,
      endpoint: "http://127.0.0.1:#{p}",
      bucket: "bench",
      access_key_id: "bench",
      secret_access_key: "bench"
    )

    try do
      for phase <- ["cold", "warm"] do
        before = FakeS3.count("GET")

        times =
          for i <- 1..32 do
            chunk = binary_part(data, (i - 1) * 65536, 65536)
            shard = 90_000_000 + i
            if phase == "cold", do: FakeS3.put(Kitsunebi.S3.shard_key(shard), chunk)

            {us, {:ok, [^chunk]}} =
              :timer.tc(fn -> Kitsunebi.Shards.Cache.fetch_run(shard, [{0, 65536}]) end)

            us
          end

        gets = FakeS3.count("GET") - before
        true = gets == if(phase == "cold", do: 32, else: 0)

        emit(%{
          case: "disk_" <> phase,
          gets: gets,
          bytes: Kitsunebi.Shards.Cache.bytes(),
          p50_us: Enum.at(Enum.sort(times), 15),
          p95_us: Enum.at(Enum.sort(times), 30)
        })
      end
    after
      Application.delete_env(:kitsunebi, :s3)
      Supervisor.stop(s)
    end
  end

  def origin(exe, opts) do
    {pub, key} = :crypto.generate_key(:eddsa, :ed25519)
    issuer = Passport.issuer(pub)
    Application.put_env(:kitsunebi, :trusted_issuers, [issuer])
    ns = Quota.bind(issuer, @name)
    :ok = Store.set_public(ns, issuer, @name, true)
    {data, 0} = System.cmd(exe, ["fixture"])
    4_194_304 = byte_size(data)
    hash = put(ns, data)

    manifest =
      put(
        ns,
        Jason.encode!(%{
          format: "kitsunebi-release/1",
          name: "cdn",
          version: "1",
          includes: [],
          files: [%{path: "fixture", size: byte_size(data), blake3: hash}]
        })
      )

    now = System.system_time(:second)

    signed =
      Passport.sign(
        %{
          "iss" => issuer,
          "namespace" => @name,
          "name" => "cdn",
          "seq" => 1,
          "iat" => now,
          "manifest" => manifest,
          "withdrawn" => false
        },
        key,
        "kitsunebi-release"
      )

    {:ok, 1} = Release.put(signed)

    private = Quota.bind(issuer, "bench:restricted")
    ^hash = put(private, data)

    ticket =
      Passport.sign(
        %{
          "iss" => issuer,
          "namespace" => "bench:restricted",
          "sub" => "bench",
          "action" => "cas:download",
          "resource" => "*",
          "iat" => now,
          "exp" => now + 900
        },
        key
      )

    {pid, port} = listen(:normal)

    try do
      emit(%{
        case: "fixture",
        hash: hash,
        schedulers: System.schedulers_online(),
        otp: System.otp_release()
      })

      root = Base.decode16!(hash, case: :lower)

      times =
        for _ <- 1..1000 do
          {us, {:ok, _}} =
            :timer.tc(fn ->
              Passport.verify(
                ticket,
                "cas:download",
                "bench:restricted",
                root
              )
            end)

          us
        end
        |> Enum.sort()

      emit(%{
        case: "verify_passport",
        runs: 1000,
        p50_us: Enum.at(times, 499),
        p95_us: Enum.at(times, 949)
      })

      run(exe, [port, "range", "1", "8"], "warmup")

      cond do
        opts == ["--stream"] ->
          stream_profile(exe, port, ns, root, byte_size(data))

        opts == ["--chunks"] ->
          chunks(exe, port)

        opts == ["--burst"] ->
          :ok =
            :telemetry.attach(
              "cdn-start",
              [:thousand_island, :connection, :start],
              &__MODULE__.count_start/4,
              nil
            )

          try do
            orders = [
              [0, 32, 64],
              [64, 32, 0],
              [32, 64, 0],
              [0, 64, 32],
              [64, 0, 32],
              [32, 0, 64]
            ]

            for {limits, n} <- Enum.with_index(orders, 1) do
              # 18,432 fresh sockets can exhaust ephemeral ports on macOS.
              # Let TIME_WAIT expire between halves, outside timed requests.
              if n == 4, do: Process.sleep(35_000)

              for limit <- limits, mode <- ["range", "verified", "full", "sdk"] do
                run(exe, [port, mode, "256", "1", Integer.to_string(limit)], "burst_#{n}_#{mode}")
              end
            end
          after
            :telemetry.detach("cdn-start")
          end

        true ->
          for {mode, count, rounds} <- [
                {"full", 1, 16},
                {"full", 8, 4},
                {"full", 32, 1},
                {"full", 256, 1},
                {"spread-full", 256, 1},
                {"full-verified", 8, 4},
                {"range", 1, 256},
                {"range", 16, 16},
                {"range", 64, 4},
                {"range", 256, 1},
                {"spread-range", 256, 1},
                {"verified", 16, 16},
                {"verified", 256, 1},
                {"spread-verified", 256, 1},
                {"private", 16, 16},
                {"private-verified", 16, 16}
              ] do
            run(exe, [port, mode, to_string(count), to_string(rounds)], mode, ticket)
          end

          cache = run(exe, [port, "cache"], "sdk_cache")
          8 = metrics().http

          [%{"hits" => 0}, %{"hits" => 8, "body" => 0}, %{"hits" => 8, "body" => 0}] =
            cache["phases"]

          disk(data)
          {slow, delayed} = listen(:delay)
          {down, failed} = listen(:fail)

          try do
            {out, 0} =
              System.cmd(System.find_executable("mix"), [
                "run",
                "--no-compile",
                "--no-start",
                __ENV__.file,
                "mirror",
                exe,
                port,
                issuer,
                hash,
                delayed,
                failed
              ])

            IO.write(out)
          after
            Supervisor.stop(slow)
            Supervisor.stop(down)
          end

          if opts != [], do: swarm(exe, port, opts)
      end
    after
      Supervisor.stop(pid)
    end
  end

  defp median(values), do: Enum.at(Enum.sort(values), div(length(values) - 1, 2))

  def response_time(_, %{resp_start_time: a, resp_end_time: b}, _, _) do
    :ets.insert(
      :install_bench,
      {{:response, make_ref()}, System.convert_time_unit(b - a, :native, :microsecond)}
    )
  end

  def response_time(_, _, _, _), do: :ok

  defp stream_profile(exe, port, ns, root, size) do
    :ok =
      :telemetry.attach(
        "cdn-response",
        [:bandit, :request, :stop],
        &__MODULE__.response_time/4,
        nil
      )

    {listener, reference} = listen(:reference)

    try do
      run(exe, [reference, "verified", "1", "8"], "warmup")
      run(exe, [port, "verified", "1", "8"], "warmup")

      orders = [
        [:old, :node, :both],
        [:both, :node, :old],
        [:node, :old, :both],
        [:both, :old, :node],
        [:old, :both, :node],
        [:node, :both, :old]
      ]

      for {order, n} <- Enum.with_index(orders, 1) do
        run(exe, [port, "full", "8", "4"], "stream_#{n}_plain_full_8")

        for variant <- order do
          Process.put(:verified_reference, variant == :old)
          target = if variant == :old, do: reference, else: port
          decoder = if variant == :both, do: "direct", else: "pieces"

          samples =
            for _ <- 1..16 do
              {prepare, {:ok, reply}} =
                :timer.tc(fn -> Kitsunebi.Verified.encode(ns, root, size, 0, size - 1) end)

              {consume, {bytes, count, largest}} =
                :timer.tc(fn ->
                  Enum.reduce(reply.body, {0, 0, 0}, fn part, {bytes, count, largest} ->
                    len = IO.iodata_length(part)
                    true = len > 0
                    {bytes + len, count + 1, max(largest, len)}
                  end)
                end)

              true = bytes == reply.length and bytes == 4_210_632
              {prepare, consume, count, largest}
            end

          [{_, _, parts, largest} | _] = samples

          emit(%{
            case: "stream_#{n}_#{variant}_build",
            prepare_us: median(Enum.map(samples, &elem(&1, 0))),
            consume_us: median(Enum.map(samples, &elem(&1, 1))),
            parts: parts,
            largest: largest
          })

          modes = [
            {"full-verified", 8, 4},
            {"full-verified", 1, 16},
            {"verified", 16, 16}
          ]

          for {mode, clients, rounds} <- if(rem(n, 2) == 1, do: modes, else: Enum.reverse(modes)) do
            row =
              run(
                exe,
                [target, mode, to_string(clients), to_string(rounds), "0", decoder],
                "stream_#{n}_#{variant}_#{mode}_#{clients}"
              )

            true = row["ok"] == clients * rounds
          end
        end
      end
    after
      Process.delete(:verified_reference)
      Supervisor.stop(listener)
      :telemetry.detach("cdn-response")
    end
  end

  defp chunks(exe, port) do
    for n <- 1..5, mode <- ["range", "verified"] do
      limits = if rem(n, 2) == 1, do: [0, 524_288, 8_388_608], else: [8_388_608, 524_288, 0]

      for limit <- limits do
        pid =
          if limit > 0 do
            {:ok, pid} = Kitsunebi.ChunkCache.start_link(limit)
            pid
          end

        try do
          for phase <- if(pid, do: ["cold", "repeat"], else: ["off"]) do
            label = "chunks_#{n}_#{mode}_#{limit}_#{phase}"
            %{"ok" => 256, "useful" => 4_194_304} = run(exe, [port, mode, "16", "16"], label)

            if limit == 8_388_608 do
              expected =
                if phase == "repeat",
                  do: 0,
                  else: 4_194_304 + if(mode == "verified", do: 16320, else: 0)

              ^expected = metrics().storage
            end
          end
        after
          if pid, do: GenServer.stop(pid)
        end
      end
    end
  end

  def swarm(exe, port, [test]) do
    sample = fn label ->
      run(exe, [port, "full", "8", "4"], label <> "_full")
      run(exe, [port, "verified", "16", "16"], label <> "_verified")
    end

    for _ <- 1..8, do: sample.("before")

    child =
      Port.open({:spawn_executable, Path.expand(test)}, [
        :binary,
        :exit_status,
        {:line, 8192},
        {:args, ["home_network_repair", "--ignored", "--nocapture"]}
      ])

    monitor_swarm(child, sample, "startup", false)
    for _ <- 1..8, do: sample.("after")
  end

  defp monitor_swarm(child, sample, phase, clean) do
    receive do
      {^child, {:data, {:eol, line}}} ->
        cond do
          String.starts_with?(line, "connected ") ->
            Process.send_after(self(), :measure, 1000)
            monitor_swarm(child, sample, "repair1", clean)

          String.starts_with?(line, "first_ms=") or String.starts_with?(line, "second_ms=") ->
            [key, value] = line |> String.split(" ") |> hd() |> String.split("=")
            emit(%{case: key, ms: String.to_integer(value)})

            monitor_swarm(
              child,
              sample,
              if(key == "first_ms", do: "repair2", else: "split"),
              clean
            )

          String.starts_with?(line, "helper_packed=0 ") ->
            monitor_swarm(child, sample, phase, true)

          true ->
            monitor_swarm(child, sample, phase, clean)
        end

      :measure ->
        if phase in ["repair1", "repair2"] do
          sample.(phase)
          Process.send_after(self(), :measure, 5000)
        end

        monitor_swarm(child, sample, phase, clean)

      {^child, {:exit_status, status}} ->
        true = clean and phase == "split" and status == 0
        emit(%{case: "swarm_ok", helper_packed: 0})
    after
      330_000 -> raise "swarm stalled"
    end
  end
end

dir = Path.join(System.tmp_dir!(), "kn-cdn-" <> Base.encode16(:crypto.strong_rand_bytes(16)))
File.mkdir!(dir)

for key <- [
      :s3,
      :peer_url,
      :peer_token,
      :peer_token_file,
      :peer_address,
      :trusted_issuers_file,
      :admin_issuers_file
    ],
    do: Application.delete_env(:kitsunebi, key)

for {key, value} <- [
      data_dir: dir,
      traffic_dir: dir,
      port: nil,
      snapshot_scheduler: false,
      mirror_interval_ms: :infinity,
      follow: [],
      trusted_issuers: []
    ],
    do: Application.put_env(:kitsunebi, key, value)

:ets.new(:install_bench, [:named_table, :public])
CdnAudit.reset()

try do
  {:ok, _} = Application.ensure_all_started(:kitsunebi)

  case System.argv() do
    ["mirror" | args] -> CdnAudit.mirror(args)
    [exe | opts] -> CdnAudit.origin(Path.expand(exe), opts)
  end
after
  Application.stop(:kitsunebi)
  File.rm_rf!(dir)
end

# SPDX-License-Identifier: AGPL-3.0-or-later
unless Mix.env() == :test and
         not Enum.any?(System.get_env(), fn {k, _} -> String.starts_with?(k, "KITSUNEBI_") end),
       do: raise("use MIX_ENV=test without KITSUNEBI_* overrides")

if List.last(System.argv()) in ["readers", "compare", "pool"] and
     String.to_integer(hd(System.argv())) < 1000,
   do: raise("readers, compare and pool require at least 1000 files")

case System.argv() do
  [_, "packed"] -> Application.put_env(:kitsunebi, :shard_layout, :packed)
  [_, "aligned"] -> Application.put_env(:kitsunebi, :shard_layout, :aligned)
  _ -> :ok
end

if List.last(System.argv()) in ["aligned", "packed"] do
  mib = System.get_env("PACKING_SHARD_MIB", "1") |> String.to_integer()
  true = mib in [1, 128]
  Application.put_env(:kitsunebi, :shard_max_bytes, mib * 1024 * 1024)
end

Mix.Task.run("app.start")
Kitsunebi.MetadataProbe.install()

defmodule SnapshotBench do
  alias Kitsunebi.{Native, Passport}
  @ns "bench:project"
  @workers 8
  @size 256
  def run(count) when count in 100..100_000 do
    {pub, key} = :crypto.generate_key(:eddsa, :ed25519)
    issuer = Passport.issuer(pub)
    Application.put_env(:kitsunebi, :trusted_issuers, [issuer])
    {:ok, pid} = Bandit.start_link(plug: Kitsunebi.HTTP.Router, ip: {127, 0, 0, 1}, port: 0)
    {:ok, {_, port}} = ThousandIsland.listener_info(pid)

    batch =
      case System.argv() do
        [_, mode] when mode in ["batch", "readers", "compare", "pool", "aligned", "packed"] ->
          true

        [] ->
          false

        [_] ->
          false

        _ ->
          raise "usage: snapshot_bench.exs [count [batch|readers|compare|pool|aligned|packed]]"
      end

    c = %{batch: batch, issuer: issuer, key: key, url: "http://127.0.0.1:#{port}/v1/ns/#{@ns}"}

    c =
      Map.merge(c, %{
        read: token(c, "snapshot:read", %{"branch" => "main"}),
        upload: token(c, "cas:upload", %{"max_bytes" => 32 * 1024 * 1024})
      })

    IO.puts(
      Jason.encode!(%{
        batch: batch,
        files: count,
        bytes_per_file: @size,
        workers: @workers,
        shard_max_bytes: Application.fetch_env!(:kitsunebi, :shard_max_bytes),
        otp: System.otp_release(),
        elixir: System.version(),
        arch: to_string(:erlang.system_info(:system_architecture)),
        data_dir: Application.fetch_env!(:kitsunebi, :data_dir)
      })
    )

    files = Enum.map(1..count, &file(&1, 1))

    profile =
      System.get_env("PACKING_PROFILE") == "1" and
        List.last(System.argv()) in ["aligned", "packed"]

    if profile, do: Kitsunebi.WriteProbe.start()
    upload(c, "files", files)

    if profile do
      times = Kitsunebi.WriteProbe.finish()
      [[^count]] = Kitsunebi.Index.query("SELECT COUNT(*) FROM objects")
      IO.puts(Jason.encode!(%{profile: times, layout: List.last(System.argv())}))
    else
      after_upload(c, files, count)
    end
  end

  defp after_upload(c, files, count) do
    [[^count, payload]] = Kitsunebi.Index.query("SELECT COUNT(*), SUM(size) FROM objects")
    [[span]] = Kitsunebi.Index.query("SELECT SUM(length) FROM shards")
    IO.puts(Jason.encode!(%{objects: count, payload: payload, shard_lengths: span}))
    layout = List.last(System.argv())
    if layout in ["packed", "aligned"], do: footprint(layout, "objects")
    root = publish(c, files, 1)

    cond do
      layout in ["packed", "aligned"] ->
        footprint(layout, "snapshot")
        entries = checkout(c, root, 1)
        ^count = length(entries)
        true = Enum.map(entries, & &1["blake3"]) == Enum.map(files, fn {f, _} -> f.blake3 end)
        fetch(c, "download", entries)
        [["ok"]] = Kitsunebi.Index.query("PRAGMA integrity_check")
        IO.puts(Jason.encode!(%{layout: layout, checked: count, root: root}))

      layout in ["readers", "compare", "pool"] ->
        changed = Enum.map(1..div(count, 100), &file(&1, 2))
        upload(c, "delta", changed)
        updated = changed ++ Enum.drop(files, length(changed))
        data = manifest(updated, 2, [])
        next = hash(data)
        upload(c, "manifest_2", [{%{blake3: next}, data}])

        publish = fn hex, v ->
          ticket =
            token(c, "snapshot:write", %{
              "branch" => "main",
              "resource" => "blake3:" <> hex,
              "sub" => "editor"
            })

          body = Jason.encode!(%{expected: v - 1, operation: "op-#{v}", manifest: hex})

          %{"revision" => ^v, "manifest" => ^hex} =
            request(c, :post, "/snapshots/main", ticket, 201, body) |> Jason.decode!()
        end

        if List.last(System.argv()) in ["compare", "pool"] do
          Kitsunebi.ReaderBench.compare(
            c,
            root,
            manifest(files, 1, []),
            next,
            publish,
            List.last(System.argv())
          )
        else
          Kitsunebi.ReaderBench.run(c, root, manifest(files, 1, []), next, publish)
        end

      true ->
        checkout_bench(c, root, files, count)
    end
  end

  # Compare allocated blocks and apparent length on the same filesystem.
  defp footprint(layout, phase) do
    alias Kitsunebi.Index
    [[0, 0, 0]] = Index.query("PRAGMA wal_checkpoint(TRUNCATE)")

    [[unique, blocks]] =
      Index.query("SELECT sum(size),sum((offset%4096+size+4095)/4096) FROM chunks")

    [[span]] = Index.query("SELECT sum(length) FROM shards")
    dir = Application.fetch_env!(:kitsunebi, :data_dir)

    {json, 0} =
      System.cmd("python3", [
        "-c",
        """
        import json, pathlib, sys
        root = pathlib.Path(sys.argv[1])
        shards = list((root / "shards").glob("*.shard"))
        def allocated(paths):
            return sum(f.stat().st_blocks * 512 for f in paths)
        print(json.dumps(dict(shards=len(shards), allocated=allocated(shards),
            index=allocated([root / "index.sqlite3"]), length=sum(f.stat().st_size for f in shards))))
        """,
        dir
      ])

    %{"length" => ^span} = usage = Jason.decode!(json)

    IO.puts(
      Jason.encode!(
        Map.merge(usage, %{
          layout: layout,
          phase: phase,
          unique_bytes: unique,
          block_touches: blocks
        })
      )
    )
  end

  defp checkout_bench(c, root, files, count) do
    first = checkout(c, root, 1)
    ^count = length(first)
    true = MapSet.size(MapSet.new(first, & &1["blake3"])) == count
    fetch(c, "download", first)
    poll(c, "idle", 1000, 1)
    changed = Enum.map(1..div(count, 100), &file(&1, 2))
    upload(c, "delta", changed)
    updated = changed ++ Enum.drop(files, length(changed))
    next = publish(c, updated, 2)
    second = checkout(c, next, 2)
    ^count = length(second)
    known = MapSet.new(first, & &1["blake3"])
    missing = Enum.reject(second, &MapSet.member?(known, &1["blake3"]))
    true = length(missing) == length(changed)
    fetch(c, "delta_read", missing)
    poll(c, "history", 100, 2)

    # Repeat the same two states with stable groups of 1000 entries.
    cache = split(c, files, 3, %{})
    split(c, updated, 4, cache)
  end

  defp split(c, files, v, cache) do
    parts =
      files
      |> Enum.chunk_every(1000)
      |> Enum.map(fn group ->
        data = manifest(group, 1, [])
        {%{blake3: hash(data)}, data}
      end)

    fresh = Enum.reject(parts, fn {meta, _} -> Map.has_key?(cache, meta.blake3) end)
    upload(c, "parts_#{v}", fresh)
    hashes = Enum.map(parts, fn {meta, _} -> meta.blake3 end)
    root = publish(c, [], v, hashes)
    poll(c, "head", 1, v)
    ^hashes = read_manifest(c, root, v)["includes"]

    {us, downloaded} =
      :timer.tc(fn ->
        hashes
        |> Enum.reject(&Map.has_key?(cache, &1))
        |> Task.async_stream(
          fn hex ->
            {time, bytes} = :timer.tc(fn -> request(c, :get, "/blob/" <> hex, c.read, 200) end)
            ^hex = hash(bytes)
            {hex, bytes, {time, 0, byte_size(bytes)}}
          end,
          max_concurrency: @workers,
          timeout: 180_000
        )
        |> Enum.map(fn {:ok, r} -> r end)
      end)

    report("parts_read_#{v}", us, Enum.map(downloaded, &elem(&1, 2)))

    cache =
      Enum.reduce(downloaded, cache, fn {hex, bytes, _}, acc -> Map.put(acc, hex, bytes) end)

    entries = Enum.flat_map(hashes, fn hex -> Jason.decode!(Map.fetch!(cache, hex))["files"] end)
    true = Enum.map(entries, & &1["blake3"]) == Enum.map(files, fn {meta, _} -> meta.blake3 end)
    cache
  end

  defp file(i, v) do
    data = :binary.copy(<<i::64, v::64>>, div(@size, 16))
    {%{path: "src/#{i}.bin", size: @size, blake3: hash(data)}, data}
  end

  defp hash(data), do: Base.encode16(Native.blake3_hash(data), case: :lower)

  defp token(c, action, fields) do
    now = System.system_time(:second)

    Passport.sign(
      Map.merge(
        %{
          "iss" => c.issuer,
          "namespace" => @ns,
          "action" => action,
          "iat" => now,
          "exp" => now + 3600
        },
        fields
      ),
      c.key
    )
  end

  defp request(c, method, path, token, status, body \\ nil) do
    r =
      Req.request!(
        url: c.url <> path,
        method: method,
        body: body,
        headers:
          [{"authorization", "Bearer " <> token}] ++
            if(String.starts_with?(path, "/batch/"),
              do: [{"content-type", "application/octet-stream"}],
              else: []
            ),
        retry: false,
        redirect: false,
        decode_body: false,
        receive_timeout: 120_000,
        finch: [pool_timeout: 120_000]
      )

    if r.status != status, do: raise("#{method} #{path} returned #{r.status}")
    r.body
  end

  # Only change the small file transport. The manifest operations remain identical.
  defp upload(%{batch: true} = c, label, items) when label in ["files", "delta"] do
    measure(label, Enum.chunk_every(items, 128), @workers, fn group ->
      records =
        for {meta, data} <- group do
          hash = Base.decode16!(meta.blake3, case: :lower)
          <<hash::binary, byte_size(data)::32, data::binary>>
        end

      send_batch(c, "upload", c.upload, records, group)
    end)
  end

  defp upload(c, label, items) do
    measure(label, items, @workers, fn {meta, data} ->
      body = request(c, :put, "/blob", c.upload, 201, data)
      true = Jason.decode!(body)["blake3"] == meta.blake3
      {byte_size(data), byte_size(body)}
    end)
  end

  defp manifest(items, v, includes) do
    Jason.encode!(%{
      format: "kitsunebi-release/1",
      name: "bench",
      version: to_string(v),
      files: Enum.map(items, &elem(&1, 0)),
      includes: includes
    })
  end

  defp publish(c, items, v, includes \\ []) do
    data = manifest(items, v, includes)

    root = hash(data)
    upload(c, "manifest_#{v}", [{%{blake3: root}, data}])

    ticket =
      token(c, "snapshot:write", %{
        "branch" => "main",
        "resource" => "blake3:" <> root,
        "sub" => "editor"
      })

    payload = Jason.encode!(%{expected: v - 1, operation: "op-#{v}", manifest: root})

    observer = if v > 1, do: Task.async(fn -> observe(c, v, []) end)

    for {label, status} <- [{"publish", 201}, {"replay", 200}] do
      measure("#{label}_#{v}", [v], 1, fn _ ->
        body = request(c, :post, "/snapshots/main", ticket, status, payload)

        true =
          Map.take(Jason.decode!(body), ["revision", "manifest"]) == %{
            "revision" => v,
            "manifest" => root
          }

        {byte_size(payload), byte_size(body)}
      end)
    end

    if observer do
      samples = Task.await(observer, 125_000)

      IO.puts(
        Jason.encode!(%{
          observer: v,
          requests: length(samples),
          interval_ms: 50,
          max_us: elem(Enum.max(samples), 0),
          down: Enum.sum(Enum.map(samples, &elem(&1, 1)))
        })
      )
    end

    root
  end

  defp observe(c, v, samples) do
    Process.sleep(50)
    {us, body} = :timer.tc(fn -> request(c, :get, "/snapshots/main", c.read, 200) end)
    samples = [{us, byte_size(body)} | samples]

    case Jason.decode!(body)["revision"] do
      ^v -> samples
      n when n == v - 1 and length(samples) < 2400 -> observe(c, v, samples)
    end
  end

  defp read_manifest(c, root, v) do
    {us, body} = :timer.tc(fn -> request(c, :get, "/blob/" <> root, c.read, 200) end)
    report("manifest_read_#{v}", us, [{us, 0, byte_size(body)}])
    ^root = hash(body)
    Jason.decode!(body)
  end

  defp checkout(c, root, v) do
    poll(c, "head", 1, v)
    read_manifest(c, root, v)["files"]
  end

  defp send_batch(c, kind, token, records, group) do
    n = length(group)
    body = IO.iodata_to_binary([<<"KNB1", n::16>>, records])
    reply = request(c, :post, "/batch/" <> kind, token, 200, body)
    <<"KNB1", ^n::16, rows::binary>> = reply

    <<>> =
      Enum.reduce(group, rows, fn item,
                                  <<hash::binary-size(32), status::16, len::32,
                                    data::binary-size(len), tail::binary>> ->
        hex = Base.encode16(hash, case: :lower)

        case item do
          {%{blake3: ^hex}, _} ->
            true = status == 201 and len == 0

          %{"blake3" => ^hex} ->
            true = status == 200 and len == @size and Native.blake3_hash(data) == hash
        end

        tail
      end)

    {byte_size(body), byte_size(reply)}
  end

  defp fetch(%{batch: true} = c, label, files) do
    measure(label, Enum.chunk_every(files, 128), @workers, fn group ->
      records = for item <- group, do: Base.decode16!(item["blake3"], case: :lower)
      send_batch(c, "download", c.read, records, group)
    end)
  end

  defp fetch(c, label, files) do
    measure(label, files, @workers, fn %{"blake3" => hex} ->
      body = request(c, :get, "/blob/#{hex}/verified", c.read, 200)
      <<@size::little-64, data::binary-size(@size)>> = body
      ^hex = hash(data)
      {0, byte_size(body)}
    end)
  end

  defp poll(c, label, n, v) do
    path = if label != "history", do: "/snapshots/main", else: "/snapshots/main/history"

    measure("#{label}_#{v}", 1..n, 1, fn _ ->
      body = request(c, :get, path, c.read, 200)
      doc = Jason.decode!(body)
      item = if label != "history", do: doc, else: hd(doc["items"])
      true = item["revision"] == v
      {0, byte_size(body)}
    end)
  end

  defp measure(label, items, workers, fun) do
    start = System.monotonic_time(:microsecond)

    {us, results} =
      :timer.tc(fn ->
        items
        |> Task.async_stream(
          fn item ->
            {time, {up, down}} = :timer.tc(fun, [item])
            {time, up, down}
          end,
          max_concurrency: workers,
          ordered: false,
          timeout: 180_000
        )
        |> Stream.with_index(1)
        |> Enum.map(fn {{:ok, r}, completed} ->
          if rem(completed, 10_000) == 0 do
            IO.puts(
              Jason.encode!(%{
                progress: label,
                completed: completed,
                elapsed_us: System.monotonic_time(:microsecond) - start
              })
            )
          end

          r
        end)
      end)

    report(label, us, results)
  end

  defp report(label, us, results) do
    n = length(results)
    times = Enum.sort(Enum.map(results, &elem(&1, 0)))

    IO.puts(
      Jason.encode!(%{
        phase: label,
        requests: n,
        wall_us: us,
        rps: Float.round(n * 1_000_000 / us, 3),
        p50_us: Enum.at(times, ceil(n * 0.50) - 1),
        p95_us: Enum.at(times, ceil(n * 0.95) - 1),
        p99_us: Enum.at(times, ceil(n * 0.99) - 1),
        up: Enum.sum(Enum.map(results, &elem(&1, 1))),
        down: Enum.sum(Enum.map(results, &elem(&1, 2)))
      })
    )
  end
end

SnapshotBench.run(String.to_integer(List.first(System.argv()) || "100000"))

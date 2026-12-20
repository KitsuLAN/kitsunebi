# SPDX-License-Identifier: AGPL-3.0-or-later
# Invoked by prune_matrix.py. Run each measurement in a fresh VM.
unless Mix.env() == :test and
         not Enum.any?(System.get_env(), fn {k, _} -> String.starts_with?(k, "KITSUNEBI_") end),
       do: raise("isolated test only")

Code.require_file("scheduled_prune.exs", __DIR__)

defmodule PruneBench do
  alias Kitsunebi.{
    Index,
    Native,
    Passport,
    Quota,
    SnapshotPreview,
    Snapshots,
    Store,
    WriteProbe
  }

  @branch "main"
  def start(dir, issuer) do
    Application.put_env(:kitsunebi, :data_dir, dir)
    Application.put_env(:kitsunebi, :shard_layout, :packed)
    Application.put_env(:kitsunebi, :trusted_issuers, [issuer])
    {:ok, _} = Application.ensure_all_started(:kitsunebi)
    Index.ns_key(issuer, "trial")
  end

  def seed(ns, issuer, n, revs, unique) when n in 100..100_000 and revs in 3..50_000 do
    ^ns = Quota.bind(issuer, "trial")

    files =
      1..n
      |> Enum.chunk_every(128)
      |> Enum.flat_map(fn batch ->
        entries =
          for i <- batch do
            data = :binary.copy(<<i::64>>, 32)
            {Native.blake3_hash(data), data}
          end

        {:ok, _} = Store.put_batch(ns, entries)

        for {i, {hash, _}} <- Enum.zip(batch, entries),
            do: %{path: "file-#{i}", size: 256, blake3: Base.encode16(hash, case: :lower)}
      end)

    if unique do
      true = n == 2 * revs
      unique_history(ns, files, revs)
    else
      repeated_history(ns, files, n, revs)
    end
  end

  @shared 16
  defp manifest(version, files, includes) do
    body =
      Jason.encode!(%{
        format: "kitsunebi-release/1",
        name: "bench",
        version: to_string(version),
        files: files,
        includes: includes
      })

    {Native.blake3_hash(body), body}
  end

  # Files 1..16 live in a common child. Each root replaces the translation,
  # and from revision 17 onwards also replaces the glossary.
  defp unique_history(ns, files, revs) do
    {shared, rest} = Enum.split(files, @shared)
    {translations, glossaries} = Enum.split(rest, revs)
    child = manifest("shared", shared, [])
    {:ok, _} = Store.put_batch(ns, [child])
    include = Base.encode16(elem(child, 0), case: :lower)
    glossary = List.duplicate(nil, @shared) ++ glossaries

    roots =
      Enum.zip(translations, glossary)
      |> Enum.with_index(1)
      |> Enum.chunk_every(128)
      |> Enum.flat_map(fn batch ->
        entries =
          for {{t, g}, rev} <- batch do
            items = [%{t | path: "translation"}] ++ if(g, do: [%{g | path: "glossary"}], else: [])
            manifest(rev, items, [include])
          end

        {:ok, _} = Store.put_batch(ns, entries)
        Enum.map(entries, &elem(&1, 0))
      end)

    # Seed metadata in bulk, then have the offline receipt verifier walk every graph.
    sql =
      "INSERT INTO snapshot_revisions(ns,branch,revision,manifest,author,created_at,operation) VALUES(?, 'main',?,?,'trial',?,?)"

    now = System.system_time(:second)

    :ok =
      Index.transaction(
        fn q ->
          for {hash, rev} <- Enum.with_index(roots, 1) do
            q.(sql, [ns, rev, {:blob, hash}, now - revs + rev, "rev-#{rev}"])
          end

          q.("INSERT INTO snapshot_objects SELECT ns,'main',hash FROM objects WHERE ns=?1", [ns])
          :ok
        end,
        [sql]
      )

    [[^revs]] = Index.query("SELECT count(DISTINCT manifest) FROM snapshot_revisions")
    %{files: length(files), revisions: revs, distinct_roots: revs, shared_files: @shared}
  end

  defp verify_unique(ns, revs, keep, plan) do
    first = revs - keep + 1
    # Reconstruct the expected union independently of the snapshot_objects table.
    live_ids =
      Enum.to_list(1..@shared) ++
        Enum.to_list((first + @shared)..(revs + @shared)) ++
        Enum.to_list((revs + max(first, @shared + 1))..(2 * revs))

    files = for id <- live_ids, do: Native.blake3_hash(:binary.copy(<<id::64>>, 32))
    roots = Index.query("SELECT revision,manifest FROM snapshot_revisions ORDER BY revision")
    true = Enum.map(roots, &hd/1) == Enum.to_list(first..revs)

    shared =
      files
      |> Enum.take(@shared)
      |> Enum.with_index(1)
      |> Enum.map(fn {hash, i} ->
        %{path: "file-#{i}", size: 256, blake3: Base.encode16(hash, case: :lower)}
      end)

    {child, _} = manifest("shared", shared, [])

    expected = MapSet.new([child | files] ++ Enum.map(roots, &List.last/1))

    actual =
      Index.query("SELECT hash FROM snapshot_objects WHERE ns=?1", [ns]) |> MapSet.new(&hd/1)

    true = expected == actual
    true = plan.retained_objects == MapSet.size(expected)
    true = plan.detached_objects == 3 * revs + 1 - MapSet.size(expected)

    for [_, root] <- [hd(roots), List.last(roots)] do
      {:ok, graph} = Kitsunebi.ManifestGraph.resolve(ns, root)
      true = Map.has_key?(graph, child)

      for {hash, size} <- graph do
        ^hash = Store.stream(ns, hash, 0, size - 1) |> Enum.join() |> Native.blake3_hash()
      end
    end

    :ok
  end

  defp repeated_history(ns, files, n, revs) do
    for {items, rev} <- [{files, 1}, {Enum.drop(files, div(n, 10)), 2}] do
      body =
        Jason.encode!(%{
          format: "kitsunebi-release/1",
          name: "bench",
          version: to_string(rev),
          files: items
        })

      {:ok, up} = Store.feed(Store.upload(ns, byte_size(body)), body)
      {:ok, %{hash: hash}} = Store.finish(up)
      root = Base.encode16(hash, case: :lower)

      {:created, _} =
        Snapshots.publish(ns, @branch, %{"resource" => "blake3:" <> root, "sub" => "trial"}, %{
          "operation" => "rev-#{rev}",
          "expected" => rev - 1,
          "manifest" => root
        })
    end

    # Repeated restores of revision 2 use the same object union.
    [] =
      Index.query(
        """
        WITH RECURSIVE seq(i) AS (SELECT 3 UNION ALL SELECT i+1 FROM seq WHERE i<?1)
        INSERT INTO snapshot_revisions(ns,branch,revision,manifest,author,created_at,operation,restored_from)
        SELECT ns,branch,i,manifest,author,created_at,'rev-'||i,2 FROM snapshot_revisions CROSS JOIN seq WHERE revision=2
        """,
        [revs]
      )

    [[^revs]] = Index.query("SELECT count(*) FROM snapshot_revisions")
    %{files: n, revisions: revs}
  end

  def rss do
    {out, 0} = System.cmd("ps", ["-o", "rss=", "-p", System.pid()])
    String.to_integer(String.trim(out)) * 1024
  end

  def sample(peak, count) do
    receive do
      :stop -> %{rss_peak: peak, samples: count}
    after
      10 -> sample(max(peak, rss()), count + 1)
    end
  end

  def compete(max_us, count) do
    receive do
      :stop -> %{probe_max_us: max_us, probe_count: count}
    after
      5 ->
        {us, []} = :timer.tc(fn -> Index.query("UPDATE writer_probe SET n=n+1") end)
        compete(max(us, max_us), count + 1)
    end
  end

  def measure(label, fun) do
    :erlang.garbage_collect()
    :erlang.garbage_collect(Process.whereis(Index))
    start = rss()
    WriteProbe.start()
    sampler = Task.async(fn -> sample(start, 0) end)
    probe = Task.async(fn -> compete(0, 0) end)
    {elapsed, result} = :timer.tc(fun)
    for task <- [sampler, probe], do: send(task.pid, :stop)
    metrics = Map.merge(Task.await(sampler), Task.await(probe))
    times = WriteProbe.finish()
    :ets.delete(WriteProbe)
    writer = Map.get(times, :writer, %{count: 0, total_us: 0})
    true = writer.count == if(label == "preview", do: 0, else: 1)

    IO.puts(
      "MEASURE " <>
        Jason.encode!(
          Map.merge(metrics, %{
            stage: label,
            elapsed_us: elapsed,
            writer_us: writer.total_us,
            rss_start: start
          })
        )
    )

    result
  end

  def fingerprint(ns) do
    for sql <- [
          "SELECT * FROM snapshot_revisions ORDER BY revision",
          "SELECT hash FROM snapshot_objects ORDER BY hash",
          "SELECT * FROM snapshot_removed",
          "SELECT * FROM snapshot_prunes",
          "SELECT * FROM publisher_quotas",
          "SELECT * FROM snapshot_pins",
          "SELECT hash,refs FROM objects WHERE ns=#{ns} ORDER BY hash"
        ] do
      Index.query(sql) |> :erlang.term_to_binary() |> Native.blake3_hash()
    end
  end

  def run(ns, issuer, key, mode, args) do
    %{"receipt" => receipt, "files" => n, "revisions" => revs, "keep" => keep} = args
    policy = %{"keep_last" => keep}
    {:ok, pid} = Bandit.start_link(plug: Kitsunebi.HTTP.Router, ip: {127, 0, 0, 1}, port: 0)
    {:ok, {_, port}} = ThousandIsland.listener_info(pid)
    Index.query("CREATE TABLE writer_probe(n INTEGER)")
    Index.query("INSERT INTO writer_probe VALUES(0)")

    {:ok, plan} =
      measure("preview", fn -> SnapshotPreview.run(ns, @branch, policy, :publisher) end)

    true = length(plan.candidates) == revs - keep
    now = System.system_time(:second)

    apply_plan =
      if args["scheduled"] do
        ScheduledPrune.request("http://127.0.0.1:#{port}", issuer, key, "trial", receipt)
      else
        token =
          Passport.sign(
            %{
              "iss" => issuer,
              "namespace" => "trial",
              "action" => "snapshot:prune",
              "branch" => @branch,
              "resource" => "prune:" <> plan.plan,
              "iat" => now,
              "exp" => now + 600
            },
            key
          )

        fn ->
          Req.post!("http://127.0.0.1:#{port}/v1/ns/trial/snapshots/main/prune",
            headers: [{"authorization", "Bearer " <> token}],
            json: %{plan: plan.plan, as_of: plan.as_of, backup: receipt, policy: policy},
            retry: false,
            redirect: false,
            receive_timeout: 180_000
          )
        end
      end

    if mode == "full" do
      original = fingerprint(ns)
      index = Process.whereis(Index)
      Index.query("CREATE TABLE pressure(bytes BLOB)")
      [[max_pages]] = Index.query("PRAGMA max_page_count")
      [[pages]] = Index.query("PRAGMA page_count")
      [[size]] = Index.query("PRAGMA page_size")
      # Allow the real writes, then exhaust pages at the last INSERT.
      margin = div(32 * 1024 * 1024, size)
      cap = pages + margin
      [[^cap]] = Index.query("PRAGMA max_page_count=#{cap}")

      Index.query(
        "CREATE TEMP TRIGGER exhaust BEFORE INSERT ON snapshot_prunes BEGIN INSERT INTO pressure VALUES(zeroblob(#{(cap + 1) * size})); END"
      )

      %{status: 507, body: %{"error" => "storage_full"}} = measure("full", apply_plan)
      ^index = Process.whereis(Index)
      ^original = fingerprint(ns)
      [["ok"]] = Index.query("PRAGMA integrity_check")
      Index.query("PRAGMA max_page_count=#{max_pages}")
      Index.query("DROP TRIGGER exhaust")
      Index.query("DROP TABLE pressure")
    end

    stage = if mode == "full", do: "retry", else: "prune"
    %{status: 200, body: %{"removed" => removed, "replay" => false}} = measure(stage, apply_plan)
    true = removed == revs - keep

    [[count]] = Index.query("SELECT count(*) FROM snapshot_objects")

    if args["unique"] do
      if mode == "full" do
        before = Quota.get(issuer).used_bytes
        true = Store.collect(0) == plan.detached_objects
        true = before - Quota.get(issuer).used_bytes == plan.quota_bytes_after_grace
        [[^count]] = Index.query("SELECT count(*) FROM objects")
      end

      :ok = verify_unique(ns, revs, keep, plan)
    else
      [[^revs]] = Index.query("SELECT revision FROM snapshot_revisions")
      true = count == n - div(n, 10) + 1
    end

    [[^removed]] = Index.query("SELECT count(*) FROM snapshot_removed")
    [["ok"]] = Index.query("PRAGMA integrity_check")
    %{removed: removed, objects: count}
  end
end

[phase, path] = System.argv()
args = Jason.decode!(IO.read(:stdio, :line))
marker = Path.join(path, ".prune-bench")

if phase == "seed" do
  File.mkdir!(path)
  File.write!(marker, args["trial"], [:exclusive])
end

true = File.read!(marker) == args["trial"]
{pub, key} = :crypto.generate_key(:eddsa, :ed25519, Base.decode64!(args["key"]))
issuer = Kitsunebi.Passport.issuer(pub)

result =
  if phase == "receipt" do
    if args["scheduled"],
      do: ScheduledPrune.receipt(path, issuer, "trial", args["job"]),
      else: Kitsunebi.Recovery.snapshot_receipt!(path, issuer, "trial", "main")
  else
    ns = PruneBench.start(path, issuer)
    if args["scheduled"], do: ScheduledPrune.configure(issuer, args["trial"])

    result =
      case phase do
        "seed" ->
          data = PruneBench.seed(ns, issuer, args["files"], args["revisions"], args["unique"])
          if args["scheduled"], do: ScheduledPrune.seed(ns, issuer, hd(args["keep"])), else: data

        mode when mode in ["full", "normal"] ->
          PruneBench.run(ns, issuer, key, mode, args)
      end

    :ok = Application.stop(:kitsunebi)
    result
  end

IO.puts("RESULT " <> Jason.encode!(result))

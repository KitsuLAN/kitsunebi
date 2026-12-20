# SPDX-License-Identifier: AGPL-3.0-or-later
# Invoked by prune_matrix.py. Run each measurement in a fresh VM.
unless Mix.env() == :test and
         not Enum.any?(System.get_env(), fn {k, _} -> String.starts_with?(k, "KITSUNEBI_") end),
       do: raise("isolated test only")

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
  @policy %{"keep_last" => 1}
  def start(dir, issuer) do
    Application.put_env(:kitsunebi, :data_dir, dir)
    Application.put_env(:kitsunebi, :shard_layout, :packed)
    Application.put_env(:kitsunebi, :trusted_issuers, [issuer])
    {:ok, _} = Application.ensure_all_started(:kitsunebi)
    Index.ns_key(issuer, "trial")
  end

  def seed(ns, issuer, n, revs) when n in 100..100_000 and revs in 3..50_000 do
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

  def run(ns, issuer, key, receipt, mode, n, revs) do
    {:ok, pid} = Bandit.start_link(plug: Kitsunebi.HTTP.Router, ip: {127, 0, 0, 1}, port: 0)
    {:ok, {_, port}} = ThousandIsland.listener_info(pid)
    Index.query("CREATE TABLE writer_probe(n INTEGER)")
    Index.query("INSERT INTO writer_probe VALUES(0)")

    {:ok, plan} =
      measure("preview", fn -> SnapshotPreview.run(ns, @branch, @policy, :publisher) end)

    true = length(plan.candidates) == revs - 1
    now = System.system_time(:second)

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

    apply_plan = fn ->
      Req.post!("http://127.0.0.1:#{port}/v1/ns/trial/snapshots/main/prune",
        headers: [{"authorization", "Bearer " <> token}],
        json: %{plan: plan.plan, as_of: plan.as_of, backup: receipt, policy: @policy},
        retry: false,
        redirect: false,
        receive_timeout: 180_000
      )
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
    true = removed == revs - 1
    [[^revs]] = Index.query("SELECT revision FROM snapshot_revisions")
    [[count]] = Index.query("SELECT count(*) FROM snapshot_objects")
    true = count == n - div(n, 10) + 1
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
    Kitsunebi.Recovery.snapshot_receipt!(path, issuer, "trial", "main")
  else
    ns = PruneBench.start(path, issuer)

    result =
      case phase do
        "seed" ->
          PruneBench.seed(ns, issuer, args["files"], args["revisions"])

        mode when mode in ["full", "normal"] ->
          PruneBench.run(ns, issuer, key, args["receipt"], mode, args["files"], args["revisions"])
      end

    :ok = Application.stop(:kitsunebi)
    result
  end

IO.puts("RESULT " <> Jason.encode!(result))

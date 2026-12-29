# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Updates.Queue do
  @moduledoc false
  alias Kitsunebi.Index
  alias Kitsunebi.Updates.Policy

  # Only the current signed transition per release is retained. The id is
  # never reused, so a delayed admin command cannot act on a newer release.
  def schema do
    [
      """
      CREATE TABLE IF NOT EXISTS update_jobs (
        id INTEGER PRIMARY KEY AUTOINCREMENT, ns INTEGER NOT NULL,
        a BLOB NOT NULL, b BLOB NOT NULL, kind TEXT NOT NULL, name TEXT, seq INTEGER,
        pos INTEGER NOT NULL DEFAULT 0, len INTEGER NOT NULL DEFAULT 0,
        state TEXT NOT NULL DEFAULT 'pending', planned INTEGER NOT NULL DEFAULT 0,
        completed INTEGER NOT NULL DEFAULT 0, failed INTEGER NOT NULL DEFAULT 0,
        UNIQUE(ns,name))
      """,
      "CREATE INDEX IF NOT EXISTS update_pending ON update_jobs(state,id)",
      """
      CREATE TABLE IF NOT EXISTS update_candidates (
        job INTEGER NOT NULL, a BLOB NOT NULL, b BLOB NOT NULL,
        priority INTEGER NOT NULL, failed INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY(job,a,b)) WITHOUT ROWID
      """,
      "CREATE INDEX IF NOT EXISTS update_order ON update_candidates(job,failed,priority DESC,b,a)",
      "CREATE TABLE IF NOT EXISTS update_metrics (result TEXT PRIMARY KEY, n INTEGER NOT NULL, ms INTEGER NOT NULL)"
    ]
  end

  defp blob(hash), do: {:blob, hash}

  def forget(q, ns, name) do
    Policy.clear(q, ns, name)
    drop_job(q, ns, name)
  end

  defp drop_job(q, ns, name) do
    q.(
      "DELETE FROM update_candidates WHERE job IN (SELECT id FROM update_jobs WHERE ns=? AND name=?)",
      [ns, name]
    )

    q.("DELETE FROM update_jobs WHERE ns=? AND name=?", [ns, name])

    :ok
  end

  def publication(q, ns, name, seq, old, new, automatic) do
    drop_job(q, ns, name)
    if is_nil(new) or is_nil(old), do: Policy.clear(q, ns, name)

    if is_binary(old) and is_binary(new) and old != new do
      Policy.remember(q, ns, name, seq, old, new)

      q.(
        "INSERT INTO update_jobs(ns,a,b,kind,name,seq,state) VALUES(?,?,?,'release',?,?,?)",
        [ns, blob(old), blob(new), name, seq, if(automatic, do: "pending", else: "available")]
      )
    end

    :ok
  end

  def add({ns, a, b, mode}, limit, active_id) do
    {kind, pos, len} =
      case mode do
        {:range, p, n} -> {"range", p, n}
        key -> {Atom.to_string(key), 0, 0}
      end

    args = [ns, blob(a), blob(b), kind, pos, len]

    Index.transaction(fn q ->
      [[waiting]] =
        q.("SELECT count(*) FROM update_jobs WHERE state='pending' AND name IS NULL AND id<>?", [
          active_id
        ])

      cond do
        q.(
          "SELECT 1 FROM update_jobs WHERE ns=? AND a=? AND b=? AND kind=? AND pos=? AND len=? AND state='pending' LIMIT 1",
          args
        ) != [] ->
          :duplicate

        waiting >= limit ->
          {:error, :busy}

        true ->
          q.("INSERT INTO update_jobs(ns,a,b,kind,pos,len) VALUES(?,?,?,?,?,?)", args)
          :ok
      end
    end)
  end

  def next do
    case Index.query(
           "SELECT id,ns,a,b,kind,pos,len,planned FROM update_jobs WHERE state='pending' ORDER BY id LIMIT 1"
         ) do
      [] ->
        nil

      [[id, ns, _, _, "release", _, _, 1]] ->
        case Index.query(
               "SELECT a,b FROM update_candidates WHERE job=? AND failed=0 ORDER BY priority DESC,b,a LIMIT 1",
               [id]
             ) do
          [[a, b]] ->
            {id, {ns, a, b, :auto_delta}}

          [] ->
            # The pointer may have changed between the two reads.
            :ok =
              Index.transaction(fn q ->
                settle(q, id)
                :ok
              end)

            next()
        end

      [[id, ns, a, b, kind, pos, len, 0]] ->
        mode =
          case kind do
            "range" -> {:range, pos, len}
            "map" -> :map
            "delta" -> :delta
            "release" -> :release
            "rolling" -> :rolling
            "bootstrap" -> :bootstrap
          end

        {id, {ns, a, b, mode}}
    end
  end

  def pending?(id),
    do: Index.query("SELECT 1 FROM update_jobs WHERE id=? AND state='pending'", [id]) != []

  def allowed?(q, id, ns, a, b) do
    live?(q, id) and
      q.("SELECT 1 FROM update_candidates WHERE job=? AND a=? AND b=? AND failed=0", [
        id,
        blob(a),
        blob(b)
      ]) != [] and
      q.("SELECT count(*) FROM objects WHERE ns=? AND hash IN (?,?) AND refs>0 AND on_node=1", [
        ns,
        blob(a),
        blob(b)
      ]) == [[2]]
  end

  def live?(q, id) do
    q.(
      "SELECT 1 FROM update_jobs j JOIN public_namespaces p ON p.ns=j.ns WHERE j.id=? AND j.state='pending' AND (j.name IS NULL OR EXISTS (SELECT 1 FROM releases r WHERE r.ns=j.ns AND r.name=j.name AND r.seq=j.seq AND r.manifest=j.b))",
      [id]
    ) != []
  end

  # The head stays unplanned until all pages are durable. A crash during
  # staging simply rebuilds the incomplete pages from the two pinned graphs.
  @insert "INSERT OR IGNORE INTO update_candidates(job,a,b,priority) VALUES(?,?,?,?)"
  # Compare a bounded sample of existing FastCDC metadata. Shared chunks
  # are a hint, never a proof or a reason to discard a candidate.
  @sample """
  WITH base AS (SELECT chunk FROM object_chunks WHERE ns=?1 AND object=?2 ORDER BY idx LIMIT 16),
       target AS (SELECT chunk FROM object_chunks WHERE ns=?1 AND object=?3 ORDER BY idx LIMIT 16)
  SELECT count(*),coalesce(sum(chunk IN (SELECT chunk FROM base)),0),
    CASE WHEN ?4>1 THEN min(32,1+coalesce((SELECT max(hits) FROM update_usage WHERE ns=?1 AND a=?2),0)) ELSE 1 END
    FROM target
  """
  defp priorities(ns, page) do
    bases = Policy.limit()

    Index.readonly_snapshot(
      fn read ->
        for %{source: {a, x}, target: {b, y}} <- page do
          [[n, shared, demand]] = read.(@sample, [ns, blob(a), blob(b), bases])
          {a, b, min(9_223_372_036_854_775_807, demand * div(min(x, y) * (1 + shared), 1 + n))}
        end
      end,
      [@sample]
    )
  end

  def stage(id, ns, entries) do
    Index.query("DELETE FROM update_candidates WHERE job=?", [id])

    entries
    |> Stream.filter(
      &match?(%{source: {_, _}, target: {_, size}, route: :full} when size > 84, &1)
    )
    |> Stream.chunk_every(256)
    |> Enum.reduce_while(:planned, fn page, _ ->
      candidates = priorities(ns, page)

      result =
        Index.transaction(
          fn q ->
            if live?(q, id) do
              for {a, b, priority} <- candidates do
                q.(@insert, [id, blob(a), blob(b), priority])
              end

              :ok
            else
              :unreferenced
            end
          end,
          [@insert]
        )

      if result == :ok, do: {:cont, :planned}, else: {:halt, result}
    end)
  end

  defp settle(q, id) do
    if q.("SELECT 1 FROM update_candidates WHERE job=? AND failed=0 LIMIT 1", [id]) == [] do
      q.(
        "UPDATE update_jobs SET state=CASE WHEN failed>0 THEN 'failed' ELSE 'done' END WHERE id=?",
        [id]
      )
    end
  end

  def finish(id, {_, a, b, mode}, result, ms) do
    failure = match?({:error, _}, result)

    Index.transaction(fn q ->
      metric(q, result, ms)

      case mode do
        :release ->
          if result == :planned do
            q.("UPDATE update_jobs SET planned=1 WHERE id=?", [id])
            settle(q, id)
          else
            q.("DELETE FROM update_candidates WHERE job=?", [id])

            q.("UPDATE update_jobs SET state=? WHERE id=?", [
              if(failure, do: "failed", else: "cancelled"),
              id
            ])
          end

        :auto_delta ->
          if failure do
            q.("UPDATE update_candidates SET failed=1 WHERE job=? AND a=? AND b=?", [
              id,
              blob(a),
              blob(b)
            ])

            q.("UPDATE update_jobs SET failed=failed+1 WHERE id=?", [id])
          else
            q.("DELETE FROM update_candidates WHERE job=? AND a=? AND b=?", [id, blob(a), blob(b)])

            q.("UPDATE update_jobs SET completed=completed+1 WHERE id=?", [id])
          end

          settle(q, id)

        _ ->
          q.("DELETE FROM update_jobs WHERE id=?", [id])
      end

      q.("DELETE FROM update_jobs WHERE id=? AND name IS NULL AND state!='pending'", [id])
      :ok
    end)
  end

  defp metric(q, result, ms) do
    key =
      case result do
        :ok ->
          "generated"

        :planned ->
          "planned"

        :not_useful ->
          "not_useful"

        :unreferenced ->
          "unreferenced"

        :cached ->
          "cached"

        {:error, r} when r in [:timeout, :cancelled, :budget, :plan, :generation, :worker] ->
          Atom.to_string(r)

        _ ->
          "errors"
      end

    q.(
      "INSERT INTO update_metrics VALUES(?,1,?) ON CONFLICT(result) DO UPDATE SET n=n+1,ms=ms+excluded.ms",
      [key, ms]
    )
  end

  def cancel({ns, a, b}) do
    Index.transaction(fn q ->
      args = [ns, blob(a), blob(b)]

      if q.(
           "SELECT 1 FROM update_jobs WHERE ns=? AND a=? AND b=? AND state='pending' LIMIT 1",
           args
         ) != [], do: metric(q, {:error, :cancelled}, 0)

      q.(
        "DELETE FROM update_candidates WHERE job IN (SELECT id FROM update_jobs WHERE ns=? AND a=? AND b=? AND state='pending')",
        args
      )

      q.("DELETE FROM update_jobs WHERE ns=? AND a=? AND b=? AND name IS NULL", args)

      q.(
        "UPDATE update_jobs SET state='cancelled' WHERE ns=? AND a=? AND b=? AND state='pending'",
        args
      )

      for [id] <-
            q.(
              "SELECT job FROM update_candidates JOIN update_jobs ON id=job WHERE ns=? AND update_candidates.a=? AND update_candidates.b=? AND update_candidates.failed=0",
              args
            ) do
        q.("DELETE FROM update_candidates WHERE job=? AND a=? AND b=?", [id, blob(a), blob(b)])
        settle(q, id)
      end

      :ok
    end)
  end

  def count do
    [[n]] =
      Index.query(
        "SELECT coalesce(sum(CASE WHEN planned=0 THEN 1 ELSE (SELECT count(*) FROM update_candidates WHERE job=j.id AND failed=0) END),0) FROM update_jobs j WHERE state='pending'"
      )

    n
  end

  def stats do
    [[used, patches, saved]] =
      Index.query("""
      SELECT coalesce(sum(u.size),0),count(*) FILTER(WHERE kind='knd1'),
        coalesce(sum(max(o.size-u.size,0)) FILTER(WHERE kind='knd1'),0)
      FROM update_artifacts u LEFT JOIN objects o ON o.ns=u.ns AND o.hash=u.b
      """)

    results =
      Map.new(Index.query("SELECT result,n,ms FROM update_metrics"), fn [k, n, ms] ->
        {k, %{count: n, elapsed_ms: ms}}
      end)

    %{
      usage: Policy.stats(),
      cache_bytes: used,
      patches: patches,
      potential_bytes: saved,
      results: results
    }
  end

  def releases(after_id) do
    rows =
      Index.query(
        """
        SELECT j.id,p.issuer,p.name,j.name,j.seq,j.a,j.b,j.state,j.completed,j.failed,
          (SELECT count(*) FROM update_candidates c WHERE c.job=j.id AND c.failed=0)
        FROM update_jobs j JOIN public_namespaces p ON p.ns=j.ns
        JOIN releases r ON r.ns=j.ns AND r.name=j.name AND r.seq=j.seq AND r.manifest=j.b
        WHERE j.name IS NOT NULL AND j.id>? ORDER BY j.id LIMIT 100
        """,
        [after_id]
      )

    for [id, issuer, ns, name, seq, a, b, state, completed, failed, remaining] <- rows do
      %{
        id: id,
        issuer: issuer,
        namespace: ns,
        name: name,
        seq: seq,
        from: Base.encode16(a, case: :lower),
        to: Base.encode16(b, case: :lower),
        state: state,
        remaining: remaining,
        completed: completed,
        failed: failed
      }
    end
  end

  def command(id, action) do
    Index.transaction(fn q ->
      case q.(
             """
             SELECT j.state FROM update_jobs j JOIN public_namespaces p ON p.ns=j.ns
             JOIN releases r ON r.ns=j.ns AND r.name=j.name AND r.seq=j.seq AND r.manifest=j.b WHERE j.id=?
             """,
             [id]
           ) do
        [] ->
          {:error, :stale}

        [["pending"]] when action == "cancel" ->
          metric(q, {:error, :cancelled}, 0)
          q.("DELETE FROM update_candidates WHERE job=?", [id])
          q.("UPDATE update_jobs SET state='cancelled' WHERE id=?", [id])
          :ok

        [["pending"]] ->
          {:error, :busy}

        [["failed"]] when action == "retry" ->
          q.("UPDATE update_candidates SET failed=0 WHERE job=?", [id])
          q.("UPDATE update_jobs SET state='pending',failed=0 WHERE id=?", [id])
          :ok

        [[_]] when action == "generate" ->
          q.("DELETE FROM update_candidates WHERE job=?", [id])

          q.("UPDATE update_jobs SET state='pending',planned=0,completed=0,failed=0 WHERE id=?", [
            id
          ])

          :ok

        _ ->
          {:error, :stale}
      end
    end)
  end
end

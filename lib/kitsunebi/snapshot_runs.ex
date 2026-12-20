# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.SnapshotRuns do
  @moduledoc "Журнал расчётов. После удаления отчёта граница обработанных окон остаётся."
  alias Kitsunebi.{Index, SnapshotRules}

  @keep 90 * 86400
  @page 50
  def schema do
    [
      """
      CREATE TABLE IF NOT EXISTS snapshot_activations (
        ns INTEGER NOT NULL, branch TEXT NOT NULL, etag TEXT NOT NULL, generation TEXT NOT NULL,
        actor TEXT NOT NULL, delegated INTEGER NOT NULL, epoch TEXT NOT NULL,
        PRIMARY KEY(ns,branch))
      """,
      """
      CREATE TABLE IF NOT EXISTS snapshot_run_receipts (
        id TEXT PRIMARY KEY NOT NULL, ns INTEGER NOT NULL, branch TEXT NOT NULL,
        plan TEXT NOT NULL, request TEXT NOT NULL, actor TEXT NOT NULL, removed INTEGER NOT NULL,
        committed INTEGER NOT NULL)
      """,
      """
      CREATE TABLE IF NOT EXISTS snapshot_windows (
        ns INTEGER NOT NULL, branch TEXT NOT NULL, last_window INTEGER NOT NULL,
        PRIMARY KEY(ns,branch)) WITHOUT ROWID
      """,
      """
      CREATE TABLE IF NOT EXISTS snapshot_runs (
        id TEXT PRIMARY KEY NOT NULL, ns INTEGER NOT NULL, branch TEXT NOT NULL,
        window INTEGER NOT NULL, deadline INTEGER NOT NULL, etag TEXT NOT NULL,
        version INTEGER NOT NULL, default_version INTEGER, status TEXT NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0, ready INTEGER NOT NULL,
        started INTEGER, finished INTEGER, duration_ms INTEGER, reason TEXT, summary TEXT,
        UNIQUE(ns,branch,window))
      """,
      "CREATE INDEX IF NOT EXISTS snapshot_runs_queue ON snapshot_runs(ready) WHERE finished IS NULL",
      "CREATE INDEX IF NOT EXISTS snapshot_runs_expiry ON snapshot_runs(finished)",
      "CREATE INDEX IF NOT EXISTS snapshot_runs_page ON snapshot_runs(ns,window,id)"
    ]
  end

  def enqueue(ns, rule, window, deadline) do
    write(fn q ->
      key = [ns, rule.branch]

      if SnapshotRules.read(q, ns, rule.branch).etag == rule.etag and
           q.(
             "SELECT 1 FROM snapshot_windows WHERE ns=?1 AND branch=?2 AND last_window>=?3",
             key ++ [window]
           ) == [] do
        q.("INSERT OR REPLACE INTO snapshot_windows VALUES(?1,?2,?3)", key ++ [window])
        id = Base.url_encode64(:crypto.strong_rand_bytes(16), padding: false)

        q.(
          """
          INSERT INTO snapshot_runs(id,ns,branch,window,deadline,etag,version,default_version,status,ready)
          VALUES(?1,?2,?3,?4,?5,?6,?7,?8,'queued',?4)
          """,
          [id, ns, rule.branch, window, deadline, rule.etag, rule.version, rule.default_version]
        )
      end

      :ok
    end)
  end

  def pending(now) do
    Index.readonly_snapshot(fn q ->
      q.(
        """
        SELECT r.id,r.ns,r.branch,r.etag,r.window,r.deadline,r.attempts,p.issuer
        FROM snapshot_runs r LEFT JOIN publisher_namespaces p ON p.ns=r.ns
        WHERE r.finished IS NULL AND (r.ready<=?1 OR r.deadline<=?1)
        ORDER BY row_number() OVER (PARTITION BY p.issuer ORDER BY r.window,r.ns,r.branch),p.issuer
        """,
        [now]
      )
      |> Enum.map(fn [id, ns, branch, etag, window, deadline, attempts, issuer] ->
        %{
          id: id,
          ns: ns,
          branch: branch,
          etag: etag,
          window: window,
          deadline: deadline,
          attempt: attempts + 1,
          issuer: issuer
        }
      end)
    end)
  end

  def claim(job, now) do
    write(fn q ->
      q.(
        """
        UPDATE snapshot_runs SET status='running',attempts=?2,started=?3,ready=?4,reason=NULL
        WHERE id=?1 AND finished IS NULL AND attempts=?2-1 AND ready<=?3
        """,
        [job.id, job.attempt, now, min(now + 300, job.deadline)]
      )

      q.("SELECT changes()", []) == [[1]]
    end)
  end

  def finish(job, now, duration, {status, reason, summary}) do
    write(fn q ->
      {status, reason, summary} =
        cond do
          now >= job.deadline or now < job.window ->
            {"skipped", "window_closed", nil}

          SnapshotRules.read(q, job.ns, job.branch).etag != job.etag ->
            {"skipped", "rule_changed", nil}

          true ->
            {status, reason, summary}
        end

      retry = status == "retry" and job.attempt < 3 and now + 15 < job.deadline
      state = if status == "retry" and not retry, do: "skipped", else: status

      q.(
        """
        UPDATE snapshot_runs SET status=?3,reason=?4,summary=?5,finished=?6,duration_ms=?7,ready=?8
        WHERE id=?1 AND attempts=?2 AND finished IS NULL
        """,
        [
          job.id,
          job.attempt,
          state,
          reason,
          summary && Jason.encode!(summary),
          if(retry, do: nil, else: now),
          duration,
          now + 15
        ]
      )

      :ok
    end)
  end

  def cleanup(now) do
    cutoff = now - @keep

    if Index.readonly_snapshot(fn q ->
         q.("SELECT 1 FROM snapshot_runs WHERE finished<?1 LIMIT 1", [cutoff])
       end) == [] do
      :ok
    else
      write(fn q ->
        q.(
          "DELETE FROM snapshot_runs WHERE rowid IN (SELECT rowid FROM snapshot_runs WHERE finished<?1 LIMIT 1000)",
          [cutoff]
        )

        :ok
      end)
    end
  end

  defp write(fun) do
    {us, result} = GenServer.call(Index, {:report_transaction, fun}, :infinity)

    if Process.whereis(Kitsunebi.SnapshotScheduler) == self() do
      :ets.update_counter(__MODULE__, :writer, [{2, 1}, {3, us}])
    end

    result
  end

  def writer_metrics do
    [{:writer, count, us}] = :ets.lookup(__MODULE__, :writer)
    %{transactions: count, busy_us: us}
  rescue
    ArgumentError -> nil
  end

  def list(ns, branch, cursor) do
    Index.readonly_snapshot(fn q ->
      with {:ok, window} <- cursor_window(q, ns, branch, cursor) do
        rows =
          q.(
            """
            SELECT id,branch,window,deadline,version,default_version,status,attempts,started,finished,duration_ms,reason,summary
            FROM snapshot_runs WHERE ns=?1 AND (?2='' OR branch=?2)
            AND (window,id)<(?3,?4) ORDER BY window DESC,id DESC LIMIT ?5
            """,
            [ns, branch, window, cursor, @page + 1]
          )

        {page, rest} = Enum.split(rows, @page)

        runs =
          for [id, name, start, deadline, v, d, status, n, b, e, ms, reason, summary] <- page do
            %{
              id: id,
              branch: name,
              window: start,
              deadline: deadline,
              version: v,
              default_version: d,
              status: status,
              attempts: n,
              started: b,
              finished: e,
              duration_ms: ms,
              reason: reason,
              summary: summary && Jason.decode!(summary)
            }
          end

        {:ok, %{runs: runs, next: if(rest != [], do: List.last(runs).id)}}
      end
    end)
  end

  defp cursor_window(_, _, _, ""), do: {:ok, 253_402_300_800}

  defp cursor_window(q, ns, branch, id) when is_binary(id) and byte_size(id) == 22 do
    case q.("SELECT window FROM snapshot_runs WHERE ns=?1 AND (?2='' OR branch=?2) AND id=?3", [
           ns,
           branch,
           id
         ]) do
      [[window]] -> {:ok, window}
      _ -> {:error, :bad_request}
    end
  end

  defp cursor_window(_, _, _, _), do: {:error, :bad_request}

  def metrics(now) do
    Index.readonly_snapshot(fn q ->
      rows =
        q.(
          """
          SELECT status,coalesce(reason,''),count(*),sum(attempts),sum(coalesce(duration_ms,0)),max(coalesce(duration_ms,0))
          FROM snapshot_runs WHERE finished IS NULL OR finished>=?1 GROUP BY status,reason
          """,
          [now - 86400]
        )

      for [status, reason, count, attempts, sum, max_ms] <- rows do
        %{
          status: status,
          reason: reason,
          count: count,
          attempts: attempts,
          duration_ms: sum,
          max_ms: max_ms
        }
      end
    end)
  end
end

# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.SnapshotScheduler do
  @moduledoc "Периодические отчёты без полномочий на применение плана."
  use GenServer
  require Logger
  alias Kitsunebi.{Index, Passport, SnapshotRules, SnapshotRuns, Store}

  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, name: __MODULE__)

  @impl true
  def init(_) do
    :ets.new(SnapshotRuns, [:named_table, :protected])
    :ets.insert(SnapshotRuns, {:writer, 0, 0})
    send(self(), :tick)
    {:ok, nil}
  end

  @impl true
  def handle_info(:tick, state) do
    try do
      tick()
    rescue
      _ -> Logger.error("snapshot_scheduler: storage_error")
    end

    Process.send_after(self(), :tick, 15_000)
    {:noreply, state}
  end

  # Конец окна может оказаться на следующих сутках или в следующей неделе.
  def window(schedule, now) do
    {start, interval} = period(schedule, now)
    deadline = start + schedule["window_minutes"] * 60
    if now < deadline and now < start + interval, do: {start, deadline}
  end

  def next_window(%{paused: false, effective: %{"schedule" => schedule}}, now) do
    {start, interval} = period(schedule, now)
    start + interval
  end

  def next_window(_, _), do: nil

  defp period(%{"period" => period, "at_utc" => time} = schedule, now) do
    date = DateTime.from_unix!(now) |> DateTime.to_date()

    days =
      if period == "weekly",
        do: Integer.mod(Date.day_of_week(date) - schedule["weekday"], 7),
        else: 0

    interval = if period == "weekly", do: 604_800, else: 86400

    at =
      DateTime.new!(Date.add(date, -days), Time.from_iso8601!(time <> ":00"))
      |> DateTime.to_unix()

    start = if at > now, do: at - interval, else: at
    {start, interval}
  end

  def tick(clock \\ fn -> System.system_time(:second) end) do
    :global.trans(
      {__MODULE__, self()},
      fn ->
        now = clock.()
        record(SnapshotRuns.cleanup(now))

        for {ns, rule, start, deadline} <- due(now) do
          record(SnapshotRuns.enqueue(ns, rule, start, deadline))
        end

        for job <- SnapshotRuns.pending(clock.()) do
          run(job, clock)
        end

        :ok
      end,
      [node()],
      0
    )
  end

  defp due(now) do
    Index.readonly_snapshot(fn q ->
      for [ns, scope, json, changed] <-
            q.("SELECT ns,branch,config,updated_at FROM snapshot_policies WHERE paused=0", []),
          %{"mode" => "report", "schedule" => schedule} <- [Jason.decode!(json)],
          {start, deadline} <- [window(schedule, now)],
          changed < start,
          [name] <- branches(q, ns, scope, start),
          rule = SnapshotRules.read(q, ns, name),
          not rule.paused,
          rule.source == if(scope == "", do: "default", else: "branch") do
        {ns, rule, start, deadline}
      end
    end)
  end

  # Поиск следующего имени через PK (ns,branch,revision) не обходит
  # десятки тысяч ревизий при каждом тике открытого окна.
  defp branches(q, ns, "", start) do
    q.(
      """
      WITH RECURSIVE names(branch) AS (
        SELECT min(branch) FROM snapshot_revisions WHERE ns=?1
        UNION ALL
        SELECT (SELECT min(r.branch) FROM snapshot_revisions r WHERE r.ns=?1 AND r.branch>names.branch)
        FROM names WHERE branch IS NOT NULL
      )
      SELECT n.branch FROM names n
      LEFT JOIN snapshot_windows w ON w.ns=?1 AND w.branch=n.branch
      LEFT JOIN snapshot_policies b ON b.ns=?1 AND b.branch=n.branch
      WHERE n.branch IS NOT NULL AND coalesce(w.last_window,0)<?2
        AND coalesce(b.updated_at,0)<?2
      """,
      [ns, start]
    )
  end

  defp branches(q, ns, scope, start) do
    q.(
      """
      SELECT branch FROM snapshot_revisions WHERE ns=?1 AND branch=?2
        AND NOT EXISTS(SELECT 1 FROM snapshot_windows WHERE ns=?1 AND branch=?2 AND last_window>=?3)
        LIMIT 1
      """,
      [ns, scope, start]
    )
  end

  defp run(job, clock) do
    now = clock.()

    case SnapshotRuns.claim(job, now) do
      true ->
        start = System.monotonic_time(:millisecond)
        result = calculate(job, now)
        duration = System.monotonic_time(:millisecond) - start
        record(SnapshotRuns.finish(job, clock.(), duration, result))

      false ->
        :ok

      error ->
        record(error)
    end
  end

  defp calculate(job, now) do
    rule = SnapshotRules.get(job.ns, job.branch)

    cond do
      now >= job.deadline or now < job.window ->
        {"skipped", "window_closed", nil}

      job.attempt > 3 ->
        {"skipped", "attempt_limit", nil}

      job.issuer not in Passport.trusted_issuers() ->
        {"skipped", "untrusted", nil}

      rule.paused or rule.etag != job.etag ->
        {"skipped", "rule_changed", nil}

      Store.backup_hold?(now) ->
        {"retry", "backup_hold", nil}

      true ->
        case SnapshotRules.summary(job.ns, job.branch, rule, false, now) do
          {:ok, row} ->
            status = if row.candidates == 0, do: "no_changes", else: row.status
            {status, nil, Map.drop(row, [:branch, :etag, :status])}

          {:error, :busy} ->
            {"retry", "busy", nil}

          {:error, :history_changed} ->
            {"skipped", "history_changed", nil}

          {:error, code}
          when code in [:preview_limit, :missing_object, :manifest_limit, :storage_error] ->
            {"failed", Atom.to_string(code), nil}

          _ ->
            {"failed", "calculation_error", nil}
        end
    end
  rescue
    _ -> {"failed", "storage_error", nil}
  end

  defp record(:ok), do: :ok
  defp record(_), do: Logger.error("snapshot_scheduler: journal_error")
end

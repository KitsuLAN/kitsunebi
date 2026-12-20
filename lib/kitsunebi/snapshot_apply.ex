# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.SnapshotApply do
  @moduledoc """
  Применение точного плана после подтверждения из восстановленного архива.
  Активация относится к версии правила. Квитанция переживает журнал.
  """
  alias Kitsunebi.{
    Index,
    Passport,
    SnapshotPreview,
    SnapshotRetention,
    SnapshotRules,
    SnapshotTrial
  }

  defp host do
    case Application.get_env(:kitsunebi, :retention_apply) do
      {epoch, n, p}
      when is_binary(epoch) and byte_size(epoch) >= 32 and n in 1..50_000 and p in 1..100 ->
        {:ok, {digest(epoch), n, p}}

      _ ->
        {:error, :retention_disabled}
    end
  end

  def enable(
        ns,
        scope,
        actor,
        tag,
        %{"run" => id, "include_future" => future, "delegate" => delegate} = body
      )
      when map_size(body) == 3 and is_binary(id) and is_boolean(delegate) and is_boolean(future) do
    Index.transaction(fn q ->
      rule = SnapshotRules.read(q, ns, scope)

      with {:ok, {epoch, _, _}} <- host(),
           true <- Passport.administrator?(actor) || {:error, :passport_forbidden},
           true <- rule.etag == tag || {:error, :precondition_failed},
           true <- if(scope == "", do: future, else: not future) || {:error, :bad_request},
           true <- eligible?(rule) || {:error, :rule_changed},
           [[branch, etag]] <-
             q.(
               "SELECT branch,etag FROM snapshot_runs WHERE ns=?1 AND id=?2 AND status IN ('reported','no_changes')",
               [ns, id]
             ),
           source = SnapshotRules.read(q, ns, branch),
           true <- branch == scope or (scope == "" and source.source == "default"),
           true <- source.etag == etag and not source.paused do
        q.(
          """
          INSERT OR REPLACE INTO snapshot_activations(ns,branch,etag,generation,actor,delegated,epoch)
          VALUES(?1,?2,?3,?4,?5,?6,?7)
          """,
          [
            ns,
            scope,
            tag,
            Base.encode16(:crypto.strong_rand_bytes(32)),
            actor,
            if(delegate, do: 1, else: 0),
            epoch
          ]
        )

        {:ok, %{enabled: true, delegate: delegate, include_future: future}}
      else
        {:error, _} = error -> error
        _ -> {:error, :report_required}
      end
    end)
  end

  def enable(_, _, _, _, _), do: {:error, :bad_request}

  defp eligible?(rule) do
    r = rule.rule

    not rule.paused and r["mode"] == "report" and is_map(r["guard"]) and is_map(r["schedule"]) and
      Enum.any?(r["policy"], fn {_, n} -> n > 0 end)
  end

  defp activation(q, ns, rule) do
    scope = if rule.source == "default", do: "", else: rule.branch
    source = if scope == rule.branch, do: rule, else: SnapshotRules.read(q, ns, scope)

    with {:ok, {epoch, n, p}} <- host(),
         true <- eligible?(source) and not rule.paused,
         [[actor, delegate, gen]] <-
           q.(
             """
             SELECT actor,delegated,generation FROM snapshot_activations
             WHERE ns=?1 AND branch=?2 AND etag=?3 AND epoch=?4
             """,
             [ns, scope, source.etag, epoch]
           ),
         true <- Passport.administrator?(actor) do
      {:ok, %{generation: gen, delegate: delegate == 1, max_remove: n, max_percent: p}}
    else
      _ -> {:error, :retention_disabled}
    end
  end

  def settings(ns, rule) do
    case Index.readonly_snapshot(&activation(&1, ns, rule)) do
      {:ok, active} -> %{enabled: true, delegate: active.delegate}
      _ -> %{enabled: false, delegate: false}
    end
  end

  def plan(ns, branch, id, receipt, authorize) when is_map(receipt) do
    with {:ok, fields, rule} <- SnapshotTrial.verify(ns, branch, id, receipt),
         {:ok, _} <- Index.readonly_snapshot(&activation(&1, ns, rule)) do
      at = System.system_time(:second)
      prepare = fn rows -> SnapshotTrial.protect(rows, fields, rule.effective["policy"]) end

      finish = fn q, report, _ ->
        with {:ok, plan, _} <- check(q, ns, branch, fields, report, authorize) do
          {:ok, plan}
        end
      end

      SnapshotPreview.trial(ns, branch, at, prepare, finish)
    end
  end

  def plan(_, _, _, _, _), do: {:error, :bad_request}

  defp check(q, ns, branch, fields, report, authorize) do
    with {:ok, rule} <- SnapshotTrial.context(q, ns, branch, fields),
         {:ok, active} <- activation(q, ns, rule),
         totals = SnapshotRules.totals(rule, report),
         true <- totals.candidates > 0 || {:error, :no_changes},
         true <-
           (totals.status == "reported" and totals.candidates <= active.max_remove and
              totals.candidates * 100 <= totals.revisions * active.max_percent) ||
             {:error, :review_required},
         :ok <- live(fields, report.as_of, authorize) do
      plan = "apply-" <> digest({:scheduled_v1, ns, branch, fields, active, report.plan})

      {:ok,
       Map.merge(totals, %{
         plan: plan,
         as_of: report.as_of,
         expires_at: fields["expires_at"],
         run: fields["run"]
       }), active}
    end
  end

  defp live(fields, at, authorize) do
    now = System.system_time(:second)

    with :ok <- SnapshotTrial.fresh(fields, now),
         true <-
           (fields["checked_at"] <= at and at <= now and now - at < 900) ||
             {:error, :backup_expired},
         true <- authorize.() || {:error, :passport_forbidden},
         do: :ok
  end

  def execute(
        ns,
        branch,
        id,
        %{"receipt" => receipt, "plan" => "apply-" <> _ = plan, "as_of" => at} = body,
        actor,
        authorize
      )
      when map_size(body) == 3 and is_map(receipt) and is_integer(at) and byte_size(plan) == 70 do
    request = digest({actor, body})

    with true <- authorize.() || {:error, :passport_forbidden},
         [] <-
           Index.query(
             "SELECT request,removed FROM snapshot_run_receipts WHERE id=?1 AND ns=?2 AND branch=?3",
             [id, ns, branch]
           ),
         {:ok, fields, rule} <- SnapshotTrial.verify(ns, branch, id, receipt),
         :ok <- live(fields, at, authorize),
         {:ok, active} <- Index.readonly_snapshot(&activation(&1, ns, rule)),
         true <- allowed?(actor, active) || {:error, :passport_forbidden} do
      prepare = fn rows -> SnapshotTrial.protect(rows, fields, rule.effective["policy"]) end

      commit = fn q, report, objects ->
        with {:ok, actual, current} <- check(q, ns, branch, fields, report, authorize),
             true <- allowed?(actor, current) || {:error, :passport_forbidden},
             true <- actual.plan == plan || {:error, :history_changed} do
          count = SnapshotRetention.remove(q, ns, branch, plan, report.candidates, objects)
          now = System.system_time(:second)

          q.(
            "INSERT INTO snapshot_run_receipts VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
            [id, ns, branch, plan, request, elem(actor, 1), count, now]
          )

          q.(
            "UPDATE snapshot_runs SET status='applied',finished=?2,summary=?3 WHERE id=?1",
            [id, now, Jason.encode!(Map.put(SnapshotRules.totals(rule, report), :removed, count))]
          )

          [[1]] = q.("SELECT changes()", [])

          case live(fields, at, authorize) do
            :ok -> :ok
            {:error, reason} -> throw({:rollback, reason})
          end

          if activation(q, ns, rule) != {:ok, current},
            do: throw({:rollback, :retention_disabled})

          {:ok, %{run: id, removed: count, replay: false}}
        end
      end

      SnapshotPreview.scheduled(ns, branch, at, prepare, commit)
    else
      [[^request, n]] ->
        if replay_allowed?(ns, branch, actor),
          do: {:ok, %{run: id, removed: n, replay: true}},
          else: {:error, :passport_forbidden}

      [[_, _]] ->
        {:error, :already_applied}

      error ->
        error
    end
  end

  def execute(_, _, _, _, _, _), do: {:error, :bad_request}

  defp replay_allowed?(_, _, {:admin, _}), do: true

  defp replay_allowed?(ns, branch, {:publisher, _}) do
    Index.readonly_snapshot(fn q ->
      match?({:ok, %{delegate: true}}, activation(q, ns, SnapshotRules.read(q, ns, branch)))
    end)
  end

  defp allowed?({:admin, _}, _), do: true
  defp allowed?({:publisher, _}, active), do: active.delegate

  defp digest(term),
    do:
      :crypto.hash(:sha256, :erlang.term_to_binary(term, [:deterministic]))
      |> Base.encode16(case: :lower)
end

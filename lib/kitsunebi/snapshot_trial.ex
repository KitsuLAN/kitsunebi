# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.SnapshotTrial do
  @moduledoc """
  Пробный расчёт по проверенной части истории. Подтверждение относится
  к конкретному заданию из архива. Результат не даёт права на удаление.
  """
  alias Kitsunebi.{Index, Native, NodeKey, SnapshotPreview, SnapshotRules, Store}

  @ttl 900
  @doc false
  def receipt(secret, ns, branch, history, id, etag, archive, created, checked, window, deadline) do
    fields = %{
      "run" => id,
      "etag" => etag,
      "archive" => archive,
      "created_at" => created,
      "checked_at" => checked,
      "expires_at" => min(deadline, checked + @ttl),
      "window" => window,
      "deadline" => deadline,
      "head" => hd(hd(history)),
      "count" => length(history),
      "digest" => digest(history)
    }

    Map.put(fields, "mac", NodeKey.trial_mac(secret, ns, branch, fields))
  end

  def run(ns, branch, id, receipt, authorize) when is_map(receipt) do
    now = System.system_time(:second)

    with {:ok, fields, rule} <- verify(ns, branch, id, receipt) do
      prepare = fn history ->
        with :ok <- fresh(fields, System.system_time(:second)),
             do: protect(history, fields, rule.effective["policy"])
      end

      finish = fn q, report, state ->
        with {:ok, ^rule} <- context(q, ns, branch, fields),
             :ok <- fresh(fields, System.system_time(:second)) do
          {:ok, summary(rule, fields, report, state, ns)}
        end
      end

      with {:ok, result} <- SnapshotPreview.trial(ns, branch, now, prepare, finish),
           true <- authorize.() || {:error, :passport_forbidden},
           :ok <- fresh(fields, System.system_time(:second)) do
        {:ok, result}
      end
    end
  end

  def run(_, _, _, _, _), do: {:error, :bad_request}

  def verify(ns, branch, id, receipt) do
    {mac, fields} = Map.pop(receipt, "mac")
    now = System.system_time(:second)

    with true <-
           (fields["run"] == id and NodeKey.valid_trial?(ns, branch, fields, mac)) ||
             {:error, :backup_invalid},
         :ok <- fresh(fields, now),
         {:ok, rule} <- Index.readonly_snapshot(&context(&1, ns, branch, fields)) do
      {:ok, fields, rule}
    end
  end

  def fresh(fields, now) do
    cond do
      fields["created_at"] < fields["window"] or fields["created_at"] > fields["checked_at"] or
        fields["checked_at"] > now or now >= fields["expires_at"] or now >= fields["deadline"] ->
        {:error, :backup_expired}

      Store.backup_hold?(now) ->
        {:error, :busy}

      true ->
        :ok
    end
  end

  def context(q, ns, branch, fields) do
    rule = SnapshotRules.read(q, ns, branch)

    case q.(
           """
           SELECT window,deadline,etag,status FROM snapshot_runs
           WHERE ns=?1 AND branch=?2 AND id=?3
           """,
           [ns, branch, fields["run"]]
         ) do
      [[window, deadline, etag, status]] ->
        cond do
          window != fields["window"] or deadline != fields["deadline"] or etag != fields["etag"] ->
            {:error, :backup_invalid}

          rule.paused or rule.etag != etag or rule.effective["mode"] != "report" ->
            {:error, :rule_changed}

          status not in ["reported", "review_required", "no_changes"] ->
            {:error, :report_required}

          true ->
            {:ok, rule}
        end

      [] ->
        {:error, :backup_invalid}
    end
  end

  def protect(history, fields, policy) do
    boundary = fields["head"]
    {newer, archived} = Enum.split_while(history, fn [rev | _] -> rev > boundary end)

    if match?([[^boundary | _] | _], archived) and length(archived) == fields["count"] and
         digest(archived) == fields["digest"] do
      {:ok, Map.put(policy, "protected", Enum.map(newer, &hd/1))}
    else
      {:error, :backup_stale}
    end
  end

  defp summary(rule, fields, report, state, ns) do
    totals = SnapshotRules.totals(rule, report)

    status =
      cond do
        totals.candidates == 0 -> "no_changes"
        is_nil(rule.effective["guard"]) -> "review_required"
        true -> totals.status
      end

    extra = Enum.count(report.kept, &(&1.reasons == ["protected"]))

    # Отдельная область идентификаторов. Ручной plan и список ревизий
    # остаются внутри узла даже для администратора.
    fingerprint = digest({:trial_v1, ns, fields, rule, state, report})

    Map.merge(totals, %{
      status: status,
      trial_id: "trial-" <> fingerprint,
      run: fields["run"],
      as_of: report.as_of,
      expires_at: fields["expires_at"],
      archive_head: fields["head"],
      archived: fields["count"],
      newer: totals.revisions - fields["count"],
      kept_by_archive_boundary: extra,
      detached_objects: report.detached_objects,
      retained_objects: report.retained_objects,
      removed: 0
    })
  end

  defp digest(term) do
    term
    |> :erlang.term_to_binary([:deterministic])
    |> Native.blake3_hash()
    |> Base.url_encode64(padding: false)
  end
end

# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.SnapshotRetention do
  @moduledoc "Постоянные закрепления и ручное применение проверенного плана."
  alias Kitsunebi.{Index, NodeKey, SnapshotPreview}
  @ttl 900

  def pin(ns, branch, claims, %{"revision" => n, "pinned" => flag} = body)
      when map_size(body) == 2 and is_integer(n) and n in 1..9_223_372_036_854_775_807 and
             is_boolean(flag) do
    resource = if flag, do: "pin:#{n}", else: "unpin:#{n}"

    if claims["resource"] == resource do
      Index.transaction(fn q ->
        args = [ns, branch, n]

        if q.("SELECT 1 FROM snapshot_revisions WHERE ns=?1 AND branch=?2 AND revision=?3", args) ==
             [] do
          {:error, :not_found}
        else
          sql =
            if flag,
              do: "INSERT OR IGNORE INTO snapshot_pins VALUES (?1,?2,?3)",
              else: "DELETE FROM snapshot_pins WHERE ns=?1 AND branch=?2 AND revision=?3"

          q.(sql, args)

          if q.("SELECT changes()", []) == [[1]] do
            q.(
              "INSERT INTO snapshot_pin_versions VALUES (?1,?2,1) ON CONFLICT(ns,branch) DO UPDATE SET version=version+1",
              [ns, branch]
            )
          end

          {:ok, %{revision: n, pinned: flag}}
        end
      end)
    else
      {:error, :forbidden}
    end
  end

  def pin(_, _, _, _), do: {:error, :bad_request}

  def plan_id(ns, state, policy, report) do
    {:snapshot_prune_v1, ns, state, policy, report}
    |> :erlang.term_to_binary([:deterministic])
    |> Kitsunebi.Native.blake3_hash()
    |> Base.encode16(case: :lower)
  end

  def prune(
        ns,
        branch,
        claims,
        %{"plan" => plan, "as_of" => at, "policy" => policy, "backup" => backup} = body
      )
      when map_size(body) == 4 and is_integer(at) and is_map(policy) and byte_size(plan) == 64 and
             byte_size(backup) == 64 do
    cond do
      claims["resource"] != "prune:" <> plan ->
        {:error, :forbidden}

      not fresh?(at, claims["exp"]) ->
        {:error, :history_changed}

      true ->
        case Index.query(
               "SELECT removed FROM snapshot_prunes WHERE ns=?1 AND branch=?2 AND plan=?3",
               [ns, branch, plan]
             ) do
          [[n]] ->
            {:ok, %{plan: plan, removed: n, replay: true}}

          [] ->
            SnapshotPreview.calculate(
              ns,
              branch,
              policy,
              :publisher,
              at,
              {plan, backup, at, claims["exp"]}
            )
        end
    end
  end

  def prune(_, _, _, _), do: {:error, :bad_request}

  defp fresh?(at, exp) do
    now = System.system_time(:second)
    now < exp and now >= at and now - at <= @ttl
  end

  # prepare проверяет всю историю и объединение в этой же транзакции.
  # Для каждого оставленного адреса уже сверены размер и on_node.
  def commit(ns, branch, history, {id, backup, at, exp}, prepare, checks) do
    verified = NodeKey.snapshot_verified?(ns, branch, history, backup)

    Index.transaction(
      fn q ->
        with {:ok, report, detached} <- prepare.(q),
             true <- report.plan == id and fresh?(at, exp),
             true <- verified || {:error, :backup_required} do
          removed = remove(q, ns, branch, id, report.candidates, detached)
          {:ok, %{plan: id, removed: removed, replay: false}}
        else
          false -> {:error, :history_changed}
          error -> error
        end
      end,
      checks
    )
  end

  @doc false
  def remove(q, ns, branch, id, [_ | _] = candidates, detached) do
    remove_revisions(q, ns, branch, candidates)

    for group <- Enum.chunk_every(detached, 256) do
      sql =
        "DELETE FROM snapshot_objects WHERE ns=? AND branch=? AND hash IN (" <>
          params(group) <> ")"

      q.(sql, [ns, branch | Enum.map(group, &{:blob, &1})])
      check_changes(q, length(group))
    end

    removed = length(candidates)
    q.("INSERT INTO snapshot_prunes VALUES (?1,?2,?3,?4)", [ns, branch, id, removed])
    removed
  end

  defp remove_revisions(q, ns, branch, revs) do
    # Для непрерывного диапазона достаточно двух запросов независимо от размера.
    hi = hd(revs)
    lo = List.last(revs)

    if hi - lo + 1 == length(revs) do
      remove_batch(q, "revision BETWEEN ? AND ?", [ns, branch, lo, hi], length(revs))
    else
      for group <- Enum.chunk_every(revs, 256) do
        remove_batch(
          q,
          "revision IN (" <> params(group) <> ")",
          [ns, branch | group],
          length(group)
        )
      end
    end
  end

  defp remove_batch(q, condition, args, n) do
    where = " WHERE ns=? AND branch=? AND " <> condition

    q.(
      "INSERT INTO snapshot_removed SELECT ns,branch,operation FROM snapshot_revisions" <> where,
      args
    )

    check_changes(q, n)
    q.("DELETE FROM snapshot_revisions" <> where, args)
    check_changes(q, n)
  end

  defp params(group), do: Enum.map_join(group, ",", fn _ -> "?" end)

  defp check_changes(q, n) do
    [[^n]] = q.("SELECT changes()", [])
  end
end

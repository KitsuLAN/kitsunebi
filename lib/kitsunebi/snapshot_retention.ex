# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.SnapshotRetention do
  @moduledoc "Постоянные закрепления и ручное применение проверенного плана."
  alias Kitsunebi.{Index, NodeKey, SnapshotObjects, SnapshotPreview}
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

  # Тяжёлый обход манифестов уже завершён. Повторная проверка индекса
  # и замена объединения ветви выполняются под одной блокировкой записи.
  def commit(ns, branch, history, objects, {id, backup, at, exp}, prepare) do
    held = SnapshotObjects.plan(objects)

    verified = NodeKey.snapshot_verified?(ns, branch, history, backup)

    Index.transaction(
      fn q ->
        with {:ok, report} <- prepare.(q),
             true <- report.plan == id and fresh?(at, exp),
             true <- verified || {:error, :backup_required},
             true <- SnapshotObjects.present?(q, ns, held) do
          Enum.each(Enum.chunk_every(report.candidates, 256), fn batch ->
            args = [ns, branch | batch]

            where =
              " WHERE ns=? AND branch=? AND revision IN (" <>
                Enum.map_join(batch, ",", fn _ -> "?" end) <> ")"

            q.(
              "INSERT INTO snapshot_removed SELECT ns,branch,operation FROM snapshot_revisions" <>
                where,
              args
            )

            q.("DELETE FROM snapshot_revisions" <> where, args)
            [[n]] = q.("SELECT changes()", [])
            if n != length(batch), do: raise("incomplete snapshot prune")
          end)

          q.("DELETE FROM snapshot_objects WHERE ns=?1 AND branch=?2", [ns, branch])
          SnapshotObjects.hold(q, ns, branch, held)
          removed = length(report.candidates)
          q.("INSERT INTO snapshot_prunes VALUES (?1,?2,?3,?4)", [ns, branch, id, removed])
          {:ok, %{plan: id, removed: removed, replay: false}}
        else
          false -> {:error, :history_changed}
          error -> error
        end
      end,
      SnapshotObjects.prepared(held)
    )
  end
end

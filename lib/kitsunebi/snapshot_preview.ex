# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.SnapshotPreview do
  @moduledoc """
  Расчёт без записи. Из объединения объектов ветви вычитаем достижимые
  от оставленных корней. Чужие ссылки на чанки видит только расчёт узла.
  """
  alias Kitsunebi.{
    Index,
    ManifestGraph,
    Native,
    ReadPool,
    Shards,
    SnapshotObjects,
    SnapshotPolicy,
    SnapshotRetention
  }

  @max_manifest_bytes 512 * 1024 * 1024
  @max_revisions 50_000
  @max_objects 1_000_000
  @max_chunks 2_000_000
  @history """
  SELECT revision,created_at,manifest,author,operation,restored_from FROM snapshot_revisions
  WHERE ns=?1 AND branch=?2 ORDER BY revision DESC LIMIT #{@max_revisions + 1}
  """

  def history_sql, do: @history

  defp state(q, ns, branch) do
    rows = q.(@history, [ns, branch])

    {pins, generation} = pin_state(q, ns, branch)
    {rows, pins, generation}
  end

  defp pin_state(q, ns, branch) do
    pins =
      q.("SELECT revision FROM snapshot_pins WHERE ns=?1 AND branch=?2 ORDER BY revision", [
        ns,
        branch
      ])
      |> List.flatten()

    generation =
      q.("SELECT version FROM snapshot_pin_versions WHERE ns=?1 AND branch=?2", [ns, branch])

    {pins, generation}
  end

  def run(ns, branch, policy, scope, now \\ System.system_time(:second))
      when scope in [:publisher, :admin] do
    calculate(ns, branch, policy, scope, now, nil)
  end

  def calculate(ns, branch, policy, scope, now, approval) do
    locked(fn -> preview(ns, branch, policy, scope, now, approval) end)
  end

  # Пробный расчёт никогда не передаёт разрешение на запись.
  # При дописывании один раз пересобираем защиту на новом снимке.
  def trial(ns, branch, now, prepare, finish) do
    locked(fn ->
      initial = initial_state(ns, branch)

      attempt = fn {{history, _, _} = state, _} = snapshot ->
        with :ok <- limit(history, @max_revisions),
             {:ok, policy} <- prepare.(history),
             {:ok, report} <- evaluate(ns, branch, policy, :publisher, now, nil, snapshot) do
          Index.readonly_snapshot(fn q ->
            if unchanged?(q, ns, branch, state),
              do: finish.(q, report, state),
              else: {:error, :history_changed}
          end)
        end
      end

      case attempt.(initial) do
        {:error, reason} = error when reason in [:history_changed, :missing_object] ->
          current = initial_state(ns, branch)
          if appended?(initial, current), do: attempt.(current), else: error

        result ->
          result
      end
    end)
  end

  # Подтверждённый план не пересчитывается молча при новой публикации.
  def scheduled(ns, branch, at, prepare, commit) do
    locked(fn ->
      {{history, _, _}, _} = initial = initial_state(ns, branch)

      with :ok <- limit(history, @max_revisions),
           {:ok, policy} <- prepare.(history) do
        evaluate(ns, branch, policy, :publisher, at, {:scheduled, commit}, initial)
      end
    end)
  end

  defp appended?({{before, pins, generation}, _}, {{current, pins, generation}, _}) do
    added = length(current) - length(before)
    added > 0 and Enum.drop(current, added) == before
  end

  defp appended?(_, _), do: false

  defp locked(fun) do
    lock = {__MODULE__, self()}

    if :global.set_lock(lock, [node()], 0) do
      try do
        fun.()
      rescue
        _ -> {:error, :storage_error}
      after
        :global.del_lock(lock, [node()])
      end
    else
      {:error, :busy}
    end
  end

  defp preview(ns, branch, policy, scope, now, approval) do
    evaluate(ns, branch, policy, scope, now, approval, initial_state(ns, branch))
  end

  defp initial_state(ns, branch) do
    Index.readonly_snapshot(fn q ->
      initial = state(q, ns, branch)

      [[held]] =
        q.("SELECT count(*) FROM snapshot_objects WHERE ns=?1 AND branch=?2", [ns, branch])

      {initial, held}
    end)
  end

  defp evaluate(ns, branch, policy, scope, now, approval, {{history, pins, _} = initial, held}) do
    rows = Enum.map(history, &Enum.take(&1, 3))

    with :ok <- limit(rows, @max_revisions),
         {:ok, items} <- SnapshotPolicy.plan(rows, policy, now) do
      pinned = MapSet.new(pins)

      items =
        Enum.map(items, fn item ->
          if MapSet.member?(pinned, item.revision),
            do: %{item | reasons: ["pinned" | item.reasons]},
            else: item
        end)

      {drop, keep} = Enum.split_with(items, &(&1.reasons == []))

      report = %{
        pinned: pins,
        branch: branch,
        as_of: now,
        head: List.first(rows, [0]) |> hd(),
        candidates: Enum.map(drop, & &1.revision),
        kept: keep
      }

      if drop == [] do
        if approval,
          do: {:error, :history_changed},
          else: {:ok, finish(report, %{empty() | retained_objects: held}, scope)}
      else
        roots =
          for {item, [_, _, root]} <- Enum.zip(items, rows),
              item.reasons != [],
              uniq: true,
              do: root

        # Чтение S3 и разбор графов проходят вне транзакции подсчёта.
        with :ok <- limit(held, @max_objects),
             {:ok, objects} <- resolve(ns, roots),
             {:ok, detached} <- difference(ns, branch, objects) do
          held_plan = SnapshotObjects.plan(objects)
          retained = map_size(objects)
          checks = SnapshotObjects.checks(held_plan)

          prepare = fn q ->
            with true <- unchanged?(q, ns, branch, initial) || {:error, :history_changed},
                 true <- SnapshotObjects.present?(q, ns, held_plan) || {:error, :missing_object},
                 {:ok, result} <- count(q, ns, branch, retained, detached, now, scope, report) do
              logical = Map.drop(result, [:unique_chunks, :unique_chunk_bytes])
              plan = SnapshotRetention.plan_id(ns, initial, policy, logical)
              {:ok, Map.put(result, :plan, plan), detached}
            end
          end

          case approval do
            nil ->
              with {:ok, result, _} <- Index.readonly_snapshot(prepare, checks), do: {:ok, result}

            {:scheduled, commit} ->
              Index.transaction(
                fn q ->
                  with {:ok, result, objects} <- prepare.(q), do: commit.(q, result, objects)
                end,
                checks
              )

            manual ->
              SnapshotRetention.commit(ns, branch, history, manual, prepare, checks)
          end
        end
      end
    end
  end

  defp limit(rows, n) when is_list(rows) and length(rows) <= n, do: :ok
  defp limit(count, n) when is_integer(count) and count <= n, do: :ok
  defp limit(_, _), do: {:error, :preview_limit}

  defp resolve(ns, roots) do
    ManifestGraph.resolve_roots(roots, &load(ns, &1, &2), %{
      visits: 100_000,
      bytes: @max_manifest_bytes,
      objects: @max_objects
    })
  end

  # Обычный Store.stream помечает повреждения в БД. Здесь даже при ошибке
  # не меняем данные и не прогреваем кеш S3.
  defp load(ns, hash, max_bytes) do
    parts =
      ReadPool.read(fn q ->
        q.(
          """
          SELECT c.hash,c.shard,c.offset,c.size FROM objects o
          JOIN object_chunks m ON m.ns=o.ns AND m.object=o.hash
          JOIN chunks c ON c.hash=m.chunk
          WHERE o.ns=?1 AND o.hash=?2 AND o.on_node=1 AND o.size BETWEEN 1 AND ?3
          ORDER BY m.idx
          """,
          [ns, {:blob, hash}, max_bytes]
        )
      end)

    cond do
      parts == [] ->
        {:error, :missing_object}

      Enum.sum(Enum.map(parts, &List.last/1)) > max_bytes ->
        {:error, :manifest_limit}

      true ->
        bytes =
          for [[_, id, _, _] | _] = group <- Shards.runs(parts) do
            offsets = for [_, _, offset, n] <- group, do: {offset, n}
            {:ok, data} = Shards.read_run(id, offsets, cache: false)
            data
          end

        body = IO.iodata_to_binary(bytes)
        if Native.blake3_hash(body) == hash, do: {:ok, body}, else: {:error, :storage_error}
    end
  end

  defp empty,
    do: %{
      retained_objects: 0,
      detached_objects: 0,
      blocked_objects: 0,
      grace_objects: 0,
      grace_bytes: 0,
      quota_objects: 0,
      quota_bytes: 0,
      chunks: %{}
    }

  # Ревизии в ветви неизменяемы. Публикация всегда увеличивает вершину,
  # очистка сохраняет вершину и уменьшает число строк. Закрепления имеют
  # собственное поколение, включая снятие и повторную установку.
  defp unchanged?(q, ns, branch, {rows, pins, version}) do
    [[head, count]] =
      q.("SELECT max(revision),count(*) FROM snapshot_revisions WHERE ns=?1 AND branch=?2", [
        ns,
        branch
      ])

    head == hd(hd(rows)) and count == length(rows) and pin_state(q, ns, branch) == {pins, version}
  end

  # Подготовка списка без блокировки писателя. snapshot_objects меняется
  # только вместе с ревизиями. В транзакции сверяем оба множества повторно.
  defp difference(ns, branch, keep) do
    rows =
      Index.readonly_snapshot(fn q ->
        q.(
          "SELECT hash FROM snapshot_objects WHERE ns=?1 AND branch=?2 LIMIT #{@max_objects + 1}",
          [ns, branch]
        )
      end)

    with :ok <- limit(rows, @max_objects) do
      removed = for [hash] <- rows, not Map.has_key?(keep, hash), do: hash

      if length(rows) == map_size(keep) + length(removed),
        do: {:ok, removed},
        else: {:error, :missing_object}
    end
  end

  defp count(q, ns, branch, retained, removed, now, scope, report) do
    grace = Application.get_env(:kitsunebi, :collect_grace, 86400)
    stats = %{empty() | retained_objects: retained, detached_objects: length(removed)}

    # В том числе для общих объектов удаляем адрес только из этой ветви.
    {stats, eligible} =
      removed
      |> Enum.chunk_every(256)
      |> Enum.reduce({stats, []}, fn group, acc ->
        params = Enum.map_join(group, ",", fn _ -> "?" end)

        rows =
          q.(
            """
            SELECT s.hash,o.size,o.refs,o.pins,o.hold_until,coalesce(o.released_at,o.created_at),
                   EXISTS(SELECT 1 FROM snapshot_objects b WHERE b.hash=s.hash AND b.ns=s.ns AND b.branch<>s.branch)
            FROM snapshot_objects s CROSS JOIN objects o
            WHERE s.ns=?1 AND s.branch=?2 AND s.hash IN (#{params})
            AND o.ns=s.ns AND o.hash=s.hash AND o.on_node=1
            """,
            [ns, branch | Enum.map(group, &{:blob, &1})]
          )

        if length(rows) != length(group), do: raise("missing snapshot object")

        Enum.reduce(rows, acc, fn [hash, size, refs, pins, until, at, other], {acc, eligible} ->
          if other == 1 or refs > 0 or pins > 0 or (is_integer(until) and until > now) do
            {%{acc | blocked_objects: acc.blocked_objects + 1}, eligible}
          else
            acc =
              if at > now - grace do
                %{acc | grace_objects: acc.grace_objects + 1, grace_bytes: acc.grace_bytes + size}
              else
                %{acc | quota_objects: acc.quota_objects + 1, quota_bytes: acc.quota_bytes + size}
              end

            {acc, if(scope == :admin, do: [hash | eligible], else: eligible)}
          end
        end)
      end)

    if scope == :publisher do
      {:ok, finish(report, stats, scope)}
    else
      with {:ok, chunks} <- physical(q, ns, eligible),
           do: {:ok, finish(report, %{stats | chunks: chunks}, scope)}
    end
  end

  defp finish(report, stats, scope) do
    {chunks, summary} = Map.pop!(stats, :chunks)

    result =
      Map.merge(report, summary)
      |> Map.put(:quota_bytes_after_grace, stats.quota_bytes + stats.grace_bytes)

    if scope == :admin do
      sizes = for {_, {0, n}} <- chunks, do: n
      Map.merge(result, %{unique_chunks: length(sizes), unique_chunk_bytes: Enum.sum(sizes)})
    else
      result
    end
  end

  # Воспроизводим уменьшение chunks.refs для всех вхождений, включая
  # повтор одного чанка в файле. Дерево пропадает с последним объектом.
  defp physical(q, ns, hashes) do
    hashes
    |> Enum.chunk_every(256)
    |> Enum.reduce_while({:ok, %{}}, fn group, {:ok, acc} ->
      values = Enum.map_join(group, ",", fn _ -> "(?)" end)

      rows =
        q.(
          """
          WITH wanted(hash) AS (VALUES #{values}), removed(chunk) AS (
            SELECT m.chunk FROM wanted w CROSS JOIN object_chunks m WHERE m.ns=? AND m.object=w.hash
            UNION ALL
            SELECT t.chunk FROM wanted w CROSS JOIN outboard_chunks t WHERE t.hash=w.hash
            AND NOT EXISTS(SELECT 1 FROM objects o WHERE o.hash=w.hash AND o.ns<>?)
          )
          SELECT r.chunk,c.size,c.refs,count(*) FROM removed r LEFT JOIN chunks c ON c.hash=r.chunk
          GROUP BY r.chunk LIMIT #{@max_chunks + 1}
          """,
          Enum.map(group, &{:blob, &1}) ++ [ns, ns]
        )

      chunks =
        Enum.reduce(rows, acc, fn [h, n, refs, count], map ->
          {left, ^n} = Map.get(map, h, {refs, n})
          if left < count, do: raise("invalid chunk refs")
          Map.put(map, h, {left - count, n})
        end)

      if map_size(chunks) > @max_chunks,
        do: {:halt, {:error, :preview_limit}},
        else: {:cont, {:ok, chunks}}
    end)
  end
end

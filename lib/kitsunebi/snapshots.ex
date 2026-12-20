# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Snapshots do
  @moduledoc """
  Приватная история на одном ведущем узле. Ключ ветви — неймспейс подписанта
  и имя. Номера ревизий не переиспользуются. Объекты удерживаются отдельно от cas:ref
  один раз на ветвь, пока существует вся история.
  """
  alias Kitsunebi.{Index, ManifestGraph, SnapshotEvents, SnapshotObjects}

  @max 9_223_372_036_854_775_807
  @fields "branch, revision, manifest, author, created_at, restored_from"

  def valid?(name) when is_binary(name),
    do: Regex.match?(~r/\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z/, name)

  def valid?(_), do: false

  def contains?(ns, branch, hash, q \\ &Index.query/2)

  def contains?(ns, "*", hash, q),
    do:
      q.("SELECT 1 FROM snapshot_objects WHERE ns=?1 AND hash=?2 LIMIT 1", [
        ns,
        {:blob, hash}
      ]) != []

  def contains?(ns, branch, hash, q),
    do:
      q.("SELECT 1 FROM snapshot_objects WHERE ns=?1 AND branch=?2 AND hash=?3", [
        ns,
        branch,
        {:blob, hash}
      ]) != []

  def branches(ns, scope, cursor) do
    rows =
      Index.query(
        """
          SELECT branch, MAX(revision) FROM snapshot_revisions
          WHERE ns=?1 AND (?2='*' OR branch=?2) AND branch>?3
          GROUP BY branch ORDER BY branch LIMIT 101
        """,
        [ns, scope, cursor]
      )

    page(rows, fn [branch, rev] -> %{branch: branch, revision: rev} end, :branch)
  end

  def history(ns, branch, before) do
    rows =
      Index.query(
        """
          SELECT #{@fields} FROM snapshot_revisions WHERE ns=?1 AND branch=?2
          AND (?3=0 OR revision<?3) ORDER BY revision DESC LIMIT 101
        """,
        [ns, branch, before]
      )

    page(rows, &record/1, :revision)
  end

  defp page(rows, encode, field) do
    {items, more} = Enum.split(rows, 100)
    items = Enum.map(items, encode)
    %{items: items, next: if(more != [], do: Map.fetch!(List.last(items), field))}
  end

  def get(ns, branch, revision) do
    case Index.query(
           """
             SELECT #{@fields} FROM snapshot_revisions WHERE ns=?1 AND branch=?2
             AND (?3=0 OR revision=?3) ORDER BY revision DESC LIMIT 1
           """,
           [ns, branch, revision]
         ) do
      [row] -> {:ok, record(row)}
      [] -> {:error, :not_found}
    end
  end

  @doc "События после подтверждённой ревизии. При разрыве истории клиент заново получает снимок."
  def events(ns, branch, cursor) do
    case get(ns, branch, 0) do
      {:error, :not_found} when cursor in [nil, 0] ->
        []

      {:error, :not_found} ->
        [{:reset, %{branch: branch, revision: 0, manifest: nil}}]

      {:ok, head} when is_nil(cursor) ->
        [{:snapshot, head}]

      {:ok, %{revision: ^cursor}} ->
        []

      {:ok, head} when head.revision < cursor or head.revision - cursor > 100 ->
        [{:reset, head}]

      {:ok, head} ->
        rows =
          Index.query(
            """
              SELECT #{@fields} FROM snapshot_revisions WHERE ns=?1 AND branch=?2
              AND revision>?3 AND revision<=?4 AND (?3=0 OR EXISTS (SELECT 1 FROM snapshot_revisions WHERE ns=?1 AND branch=?2 AND revision=?3)) ORDER BY revision
            """,
            [ns, branch, cursor, head.revision]
          )

        if length(rows) == head.revision - cursor,
          do: Enum.map(rows, &{:snapshot, record(&1)}),
          else: [{:reset, head}]
    end
  end

  defp record([branch, rev, root, author, at, source]) do
    %{
      branch: branch,
      revision: rev,
      manifest: Base.encode16(root, case: :lower),
      author: author,
      created_at: at,
      restored_from: source
    }
  end

  def publish(ns, branch, claims, %{"operation" => op, "expected" => expected} = request)
      when map_size(request) == 3 and is_integer(expected) and expected >= 0 and expected < @max do
    with true <- valid?(op),
         {:ok, target, resource} <- target(request),
         true <- claims["resource"] == resource || {:error, :forbidden} do
      proposal = %{
        ns: ns,
        branch: branch,
        author: claims["sub"],
        op: op,
        expected: expected,
        target: target
      }

      # Без чтения шардов на повторе или уже известном конфликте.
      with :ready <- Index.transaction(&check(&1, proposal)),
           {:ok, root, objects} <- prepare(proposal) do
        plan = SnapshotObjects.plan(objects)

        Index.transaction(
          fn q ->
            with :ready <- check(q, proposal),
                 true <- SnapshotObjects.present?(q, ns, plan) || {:error, :missing_object} do
              commit(q, proposal, root, plan)
            end
          end,
          SnapshotObjects.prepared(plan)
        )
        |> notify(ns, branch)
      end
    else
      false -> {:error, :bad_request}
      error -> error
    end
  end

  def publish(_, _, _, _), do: {:error, :bad_request}

  # Только после COMMIT. При повторе запроса ревизия уже существует.
  defp notify({:created, _} = result, ns, branch) do
    SnapshotEvents.wake({ns, branch})
    result
  end

  defp notify(result, _, _), do: result

  defp target(%{"manifest" => hex}) when is_binary(hex) and byte_size(hex) == 64 do
    case Base.decode16(hex, case: :lower) do
      {:ok, root} -> {:ok, root, "blake3:" <> hex}
      _ -> {:error, :bad_request}
    end
  end

  defp target(%{"restore" => n}) when is_integer(n) and n > 0 and n <= @max,
    do: {:ok, n, "revision:#{n}"}

  defp target(_), do: {:error, :bad_request}

  defp check(q, p) do
    case q.(
           "SELECT #{@fields} FROM snapshot_revisions WHERE ns=?1 AND branch=?2 AND operation=?3",
           [p.ns, p.branch, p.op]
         ) do
      [[_, rev, root, author, _, source] = row] ->
        if rev == p.expected + 1 and author == p.author and (source || root) == p.target,
          do: {:replay, record(row)},
          else: {:error, :operation_reused}

      [] ->
        [[current]] =
          q.(
            "SELECT COALESCE(MAX(revision),0) FROM snapshot_revisions WHERE ns=?1 AND branch=?2",
            [p.ns, p.branch]
          )

        cond do
          q.("SELECT 1 FROM snapshot_removed WHERE ns=?1 AND branch=?2 AND operation=?3", [
            p.ns,
            p.branch,
            p.op
          ]) != [] ->
            {:error, :operation_removed}

          current != p.expected ->
            {:conflict, current}

          q.("SELECT 1 FROM public_namespaces WHERE ns=?1", [p.ns]) != [] ->
            {:error, :public_namespace}

          is_integer(p.target) and
              q.("SELECT 1 FROM snapshot_revisions WHERE ns=?1 AND branch=?2 AND revision=?3", [
                p.ns,
                p.branch,
                p.target
              ]) == [] ->
            {:error, :not_found}

          true ->
            :ready
        end
    end
  end

  # Откат внутри той же ветви. Проверяем доступность, в том числе во время ремонта.
  defp prepare(%{target: rev} = p) when is_integer(rev) do
    case Index.query(
           "SELECT manifest FROM snapshot_revisions WHERE ns=?1 AND branch=?2 AND revision=?3",
           [p.ns, p.branch, rev]
         ) do
      [[root]] -> prepare(%{p | target: root})
      [] -> {:error, :not_found}
    end
  end

  defp prepare(p) do
    with {:ok, objects} <- ManifestGraph.resolve(p.ns, p.target), do: {:ok, p.target, objects}
  end

  defp commit(q, p, root, plan) do
    rev = p.expected + 1
    now = System.system_time(:second)
    source = if is_integer(p.target), do: p.target

    SnapshotObjects.hold(q, p.ns, p.branch, plan)

    q.(
      """
        INSERT INTO snapshot_revisions (ns,branch,revision,manifest,author,created_at,operation,restored_from)
        VALUES (?1,?2,?3,?4,?5,?6,?7,?8)
      """,
      [p.ns, p.branch, rev, {:blob, root}, p.author, now, p.op, source]
    )

    {:created, record([p.branch, rev, root, p.author, now, source])}
  end
end

# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.UpdatePlan do
  @moduledoc "Compare two pinned release graphs. Paths are keys, never filesystem names."
  alias Kitsunebi.{Index, ManifestGraph, Store, Updates}

  def compare(ns, a, b, bodies \\ %{}) do
    with {:ok, old} <- files(ns, a, %{}),
         {:ok, new} <- files(ns, b, bodies) do
      have = MapSet.new(Map.values(old))
      targets = Enum.group_by(new, fn {_, obj} -> obj end, fn {path, _} -> Map.get(old, path) end)
      costs = patch_costs(ns, targets)

      entries =
        for {{hash, size} = obj, sources} <- targets do
          if MapSet.member?(have, obj) do
            %{target: obj, source: nil, route: :reuse, bytes: 0}
          else
            {bytes, source} =
              sources
              |> Enum.reject(&is_nil/1)
              |> Enum.map(fn {a, _} = source -> {Map.get(costs, {a, hash}, size), source} end)
              |> Enum.min(fn -> {size, nil} end)

            %{
              target: obj,
              source: source,
              route: if(bytes < size, do: :delta, else: :full),
              bytes: bytes
            }
          end
        end
        |> Enum.sort_by(& &1.target)

      {:ok,
       %{
         from: a,
         to: b,
         paths: map_size(new),
         unique: length(entries),
         full_bytes: Enum.sum_by(entries, &elem(&1.target, 1)),
         data_bytes: Enum.sum_by(entries, & &1.bytes),
         entries: entries
       }}
    end
  end

  # Batch exact pairs to avoid a SQL round trip for every file.
  defp patch_costs(ns, targets) do
    pairs = for {{b, _}, sources} <- targets, {a, _} <- sources, a != b, do: {a, b}
    now = System.system_time(:second)

    pairs
    |> Enum.uniq()
    |> Enum.chunk_every(256)
    |> Enum.reduce(%{}, fn page, acc ->
      rows = Enum.map_join(page, ",", fn _ -> "(?,?)" end)
      args = Enum.flat_map(page, fn {a, b} -> [{:blob, a}, {:blob, b}] end)

      Index.query(
        """
        WITH wanted(a,b) AS (VALUES #{rows})
        SELECT u.a,u.b,u.size FROM wanted w
        JOIN update_artifacts u ON u.ns=? AND u.a=w.a AND u.b=w.b AND u.kind='knd1'
        JOIN objects o ON o.ns=? AND o.hash=u.hash AND o.on_node=1
        WHERE u.expires>?
        """,
        args ++ [ns, Updates.storage(ns), now]
      )
      |> Enum.reduce(acc, fn [a, b, size], m -> Map.put(m, {a, b}, size) end)
    end)
  end

  defp files(ns, root, bodies) do
    load = fn hash, limit ->
      case Map.fetch(bodies, hash) do
        {:ok, data} ->
          {:ok, data}

        :error ->
          with {:ok, %{size: n, on_node: true}} when n in 1..limit//1 <- Store.stat(ns, hash) do
            {:ok, Store.stream(ns, hash, 0, n - 1) |> Enum.join()}
          end
      end
    end

    with {:ok, _, manifests} <- ManifestGraph.plan(root, load) do
      Enum.reduce_while(manifests, {:ok, %{}}, fn {_, raw}, {:ok, acc} ->
        result =
          Enum.reduce_while(Jason.decode!(raw)["files"], {:ok, acc}, fn f, {:ok, paths} ->
            path = f["path"]
            obj = {Base.decode16!(f["blake3"], case: :mixed), f["size"]}

            cond do
              Map.get(paths, path, obj) != obj ->
                {:halt, {:error, :conflicting_path}}

              map_size(paths) >= 200_000 and not Map.has_key?(paths, path) ->
                {:halt, {:error, :manifest_limit}}

              true ->
                {:cont, {:ok, Map.put(paths, path, obj)}}
            end
          end)

        case result do
          {:ok, _} -> {:cont, result}
          error -> {:halt, error}
        end
      end)
    end
  rescue
    _ -> {:error, :bad_manifest}
  end
end

# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.ManifestGraph do
  @moduledoc "Проверка составного манифеста v1. Результат — адреса и ожидаемые размеры всех объектов."
  alias Kitsunebi.{Native, Store}
  @max_manifest 32 * 1024 * 1024
  @budget 64 * 1024 * 1024

  def resolve(ns, root, fetch \\ fn _, _ -> :ok end) do
    load = fn hash, limit ->
      with :ok <- fetch.(hash, limit),
           {:ok, %{size: size, on_node: true}} when size > 0 and size <= limit <-
             Store.stat(ns, hash) do
        read(ns, hash, size)
      end
    end

    resolve_with(root, load)
  end

  def resolve_with(root, load) do
    with {:ok, objects, _} <- visit(load, [root], %{}, %{}, @budget, false), do: {:ok, objects}
  end

  # Сначала проверяем граф в памяти. Слишком большой релиз не расходует
  # квоту зеркала даже на корневой манифест.
  def plan(root, load), do: visit(load, [root], %{}, %{}, @budget, true)

  defp visit(_, [], seen, objects, _, _), do: {:ok, objects, seen}

  defp visit(load, [hash | rest], seen, objects, budget, keep) do
    cond do
      Map.has_key?(seen, hash) ->
        visit(load, rest, seen, objects, budget, keep)

      map_size(seen) >= 257 or budget <= 0 ->
        {:error, :manifest_limit}

      true ->
        limit = min(@max_manifest, budget)

        with {:ok, body} when is_binary(body) and byte_size(body) in 1..limit//1 <-
               load.(hash, limit),
             size = byte_size(body),
             {:ok, files, children} <- Native.manifest_graph(hash, body),
             {:ok, all} <- merge([{hash, size} | files], objects),
             true <- map_size(all) - map_size(seen) - 1 <= 200_000 do
          visit(
            load,
            children ++ rest,
            Map.put(seen, hash, if(keep, do: body)),
            all,
            budget - size,
            keep
          )
        else
          {:error, _} = error -> error
          :not_found -> {:error, :missing_object}
          {:ok, %{on_node: false}} -> {:error, :missing_object}
          false -> {:error, :manifest_limit}
          _ -> {:error, :bad_manifest}
        end
    end
  end

  defp read(ns, hash, size) do
    {:ok, Store.stream(ns, hash, 0, size - 1) |> Enum.join()}
  rescue
    RuntimeError -> {:error, :storage_error}
  end

  # Под блокировкой индекса: за время обхода мог пройти сборщик.
  def present?(q, ns, objects) do
    Enum.all?(objects, fn {hash, size} ->
      q.("SELECT size FROM objects WHERE ns=?1 AND hash=?2 AND on_node=1", [ns, {:blob, hash}]) ==
        [[size]]
    end)
  end

  defp merge(entries, objects) do
    Enum.reduce_while(entries, {:ok, objects}, fn {hash, size}, {:ok, acc} ->
      if Map.get(acc, hash, size) == size do
        {:cont, {:ok, Map.put(acc, hash, size)}}
      else
        {:halt, {:error, :bad_manifest}}
      end
    end)
  end
end

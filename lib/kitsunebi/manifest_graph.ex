# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.ManifestGraph do
  @moduledoc "Проверка составного манифеста v1. Результат — адреса и ожидаемые размеры всех объектов."
  alias Kitsunebi.{ManifestCache, Native, Store}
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
    with {:ok, objects, _, _} <- visit(load, [root], %{}, %{}, @budget, false, nil),
         do: {:ok, objects}
  end

  # Сначала проверяем граф в памяти. Слишком большой релиз не расходует
  # квоту зеркала даже на корневой манифест.
  def plan(root, load) do
    with {:ok, objects, seen, _} <- visit(load, [root], %{}, %{}, @budget, true, nil),
         do: {:ok, objects, seen}
  end

  @doc "Объединение графов одной ветви. Каждый вызов начинает с пустого кеша."
  def resolve_roots(roots, load, limits \\ :unlimited) do
    {visits, bytes, objects} =
      case limits do
        :unlimited -> {nil, nil, nil}
        %{visits: v, bytes: b, objects: o} -> {v, b, o}
      end

    state = %{cache: %ManifestCache{}, visits: visits, bytes: bytes}

    Enum.reduce_while(roots, {:ok, %{}, state}, fn root, {:ok, acc, state} ->
      with {:ok, graph, _, next} <- visit(load, [root], %{}, %{}, @budget, false, state),
           {:ok, all} <- merge(graph, acc) do
        if is_integer(objects) and map_size(all) > objects,
          do: {:halt, {:error, :preview_limit}},
          else: {:cont, {:ok, all, next}}
      else
        error -> {:halt, error}
      end
    end)
    |> case do
      {:ok, all, _} -> {:ok, all}
      error -> error
    end
  end

  defp visit(_, [], seen, objects, _, _, state), do: {:ok, objects, seen, state}

  defp visit(load, [hash | rest], seen, objects, budget, keep, state) do
    cond do
      Map.has_key?(seen, hash) ->
        visit(load, rest, seen, objects, budget, keep, state)

      map_size(seen) >= 257 or budget <= 0 ->
        {:error, :manifest_limit}

      true ->
        limit = min(@max_manifest, budget)

        with {:ok, {size, files, children}, body, next} <-
               entry(load, hash, limit, state, map_size(seen) > 0),
             {:ok, all} <- merge([{hash, size} | files], objects),
             true <- map_size(all) - map_size(seen) - 1 <= 200_000 do
          visit(
            load,
            children ++ rest,
            Map.put(seen, hash, if(keep, do: body)),
            all,
            budget - size,
            keep,
            next
          )
        else
          false -> {:error, :manifest_limit}
          error -> error
        end
    end
  end

  # Корни уже уникальны. Кешируем только зависимости и всегда заново
  # учитываем их размер, вложения и файлы в лимитах текущего корня.
  defp entry(_, _, _, %{visits: 0}, _), do: {:error, :preview_limit}

  defp entry(load, hash, limit, state, child) do
    case state && ManifestCache.get(state.cache, hash) do
      nil ->
        with {:ok, body} when is_binary(body) and byte_size(body) in 1..limit//1 <-
               load.(hash, limit),
             size = byte_size(body),
             {:ok, next} <- charge(state, size),
             {:ok, files, children} <- Native.manifest_graph(hash, body) do
          value = {size, files, children}

          next =
            if child and not is_nil(next),
              do: %{next | cache: ManifestCache.put(next.cache, hash, value)},
              else: next

          {:ok, value, body, next}
        else
          {:error, _} = error -> error
          :not_found -> {:error, :missing_object}
          {:ok, %{on_node: false}} -> {:error, :missing_object}
          _ -> {:error, :bad_manifest}
        end

      {size, _, _} = value when size <= limit ->
        with {:ok, next} <- charge(state, size), do: {:ok, value, nil, next}

      _ ->
        {:error, :manifest_limit}
    end
  end

  defp charge(nil, _), do: {:ok, nil}
  defp charge(%{visits: nil, bytes: nil} = state, _), do: {:ok, state}
  defp charge(state, size) when state.bytes < size, do: {:error, :preview_limit}

  defp charge(state, size),
    do: {:ok, %{state | visits: state.visits - 1, bytes: state.bytes - size}}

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

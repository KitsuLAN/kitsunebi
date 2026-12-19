# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.SnapshotEvents do
  @moduledoc "Пробуждение подписчиков ведущего узла. История остаётся в SQLite."

  def subscribe(key, fun) do
    ref = make_ref()
    pending = :atomics.new(1, [])
    {:ok, _} = Registry.register(__MODULE__, key, {ref, pending})

    try do
      fun.({ref, pending})
    after
      Registry.unregister(__MODULE__, key)
    end
  end

  # Медленному читателю достаточно одного сигнала независимо от числа публикаций.
  def wake(key) do
    Registry.dispatch(__MODULE__, key, fn subscribers ->
      for {pid, {ref, pending}} <- subscribers do
        if :atomics.compare_exchange(pending, 1, 0, 1) == :ok, do: send(pid, {__MODULE__, ref})
      end
    end)
  end

  def wait({ref, pending}, timeout) do
    receive do
      {__MODULE__, ^ref} ->
        :atomics.put(pending, 1, 0)
        :changed
    after
      timeout -> :timeout
    end
  end
end

# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.SnapshotObjects do
  @moduledoc false

  # 513 параметров на проверку и 258 на удержание. CROSS JOIN оставляет
  # маленькую таблицу wanted внешней, objects ищется по ключу (ns, hash).
  @batch 256

  defp sql(n) do
    pairs = Enum.join(List.duplicate("(?,?)", n), ",")

    # ?1 и ?2 общие для всех строк. Каждый отдельный ? — следующий хеш.
    rows = Enum.join(List.duplicate("(?1,?2,?)", n), ",")

    {"""
     WITH wanted(hash, bytes) AS (VALUES #{pairs})
     SELECT count(*) FROM wanted CROSS JOIN objects o
     WHERE o.ns=? AND o.hash=wanted.hash AND o.size=wanted.bytes AND o.on_node=1
     """,
     """
     INSERT INTO snapshot_objects (ns,branch,hash) VALUES #{rows}
     ON CONFLICT(ns,branch,hash) DO NOTHING
     """}
  end

  # Порядок первичного ключа. Сортировка и построение SQL выполняются
  # до входа в процесс индекса. Неполная группа требует отдельного SQL.
  def plan(objects) do
    groups = objects |> Enum.sort() |> Enum.chunk_every(@batch)
    full = if map_size(objects) >= @batch, do: sql(@batch)
    tail = rem(map_size(objects), @batch)
    last = if tail > 0, do: sql(tail)
    %{groups: groups, full: full, last: last}
  end

  def prepared(%{full: nil}), do: []
  def prepared(%{full: {check, insert}}), do: [check, insert]

  def checks(%{full: nil}), do: []
  def checks(%{full: {check, _}}), do: [check]

  defp statements(plan, group) when length(group) == @batch, do: plan.full
  defp statements(plan, _), do: plan.last

  # Размер в манифесте — u64, в SQLite — знаковое целое.
  def present?(q, ns, plan) do
    Enum.all?(plan.groups, fn group ->
      {check, _} = statements(plan, group)

      if Enum.all?(group, fn {_, size} -> size in 0..9_223_372_036_854_775_807 end) do
        params = Enum.flat_map(group, fn {hash, size} -> [{:blob, hash}, size] end)
        q.(check, params ++ [ns]) == [[length(group)]]
      else
        false
      end
    end)
  end

  # Вызывается только после проверки всех групп в той же транзакции.
  def hold(q, ns, branch, plan) do
    Enum.each(plan.groups, fn group ->
      {_, insert} = statements(plan, group)
      hashes = Enum.map(group, fn {hash, _} -> {:blob, hash} end)
      q.(insert, [ns, branch | hashes])
    end)
  end
end

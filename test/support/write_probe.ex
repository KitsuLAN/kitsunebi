# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.WriteProbe do
  @moduledoc false
  def start, do: :ets.new(__MODULE__, [:named_table, :public, :duplicate_bag])

  def time(label, fun) do
    if :ets.whereis(__MODULE__) == :undefined do
      fun.()
    else
      {us, result} = :timer.tc(fun)
      :ets.insert(__MODULE__, {label, us})
      result
    end
  end

  def finish do
    data = :ets.tab2list(__MODULE__)
    # The benchmark VM exits after the report. Leave the table alive for in-flight calls.

    data
    |> Enum.group_by(&elem(&1, 0), &elem(&1, 1))
    |> Map.new(fn {key, times} ->
      n = length(times)

      {key,
       %{
         count: n,
         total_us: Enum.sum(times),
         max_us: Enum.max(times),
         p99_us: Enum.at(Enum.sort(times), ceil(n * 0.99) - 1),
         slow_us: Enum.sum(Enum.filter(times, &(&1 >= 50_000)))
       }}
    end)
  end
end

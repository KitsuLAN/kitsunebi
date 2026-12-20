# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.SnapshotPolicy do
  @moduledoc "Выбор ревизий для предварительного расчёта. Время и календарные интервалы в UTC."
  @counts ~w(keep_last keep_days daily weekly monthly)
  @periods ~w(daily weekly monthly)
  @max 9_223_372_036_854_775_807

  # Строки в порядке убывания номера ревизии. В каждом периоде
  # оставляем последнюю по номеру, даже если часы сервера отставали.
  def plan(rows, policy, now) when is_map(policy) do
    protected = Map.get(policy, "protected", [])
    counts = Map.delete(policy, "protected")

    with true <-
           Enum.all?(counts, fn {k, v} -> k in @counts and is_integer(v) and v in 0..1_000_000 end),
         true <- is_list(protected) and Enum.all?(protected, &(is_integer(&1) and &1 in 1..@max)),
         pins = MapSet.new(protected),
         true <- MapSet.subset?(pins, MapSet.new(rows, &hd/1)) do
      current = periods(now)
      keep_all = not Enum.any?(counts, fn {_, n} -> n > 0 end)

      {items, _} =
        Enum.with_index(rows)
        |> Enum.map_reduce(MapSet.new(), fn {[rev, at, _], index}, seen ->
          periods = periods(at)

          buckets =
            for k <- @periods,
                (current[k] - periods[k]) in 0..(Map.get(counts, k, 0) - 1)//1,
                do: {k, periods[k]}

          selected = for {k, _} = key <- buckets, not MapSet.member?(seen, key), do: k

          rules = [
            {"all", keep_all},
            {"head", index == 0},
            {"protected", MapSet.member?(pins, rev)},
            {"keep_last", index < Map.get(counts, "keep_last", 0)},
            {"keep_days",
             Map.get(counts, "keep_days", 0) > 0 and at >= now - counts["keep_days"] * 86400},
            {"future", at > now}
          ]

          reasons = for({k, true} <- rules, do: k) ++ selected

          {%{revision: rev, created_at: at, reasons: reasons},
           Enum.reduce(buckets, seen, &MapSet.put(&2, &1))}
        end)

      {:ok, items}
    else
      _ -> {:error, :bad_request}
    end
  end

  def plan(_, _, _), do: {:error, :bad_request}

  defp periods(at) do
    date = DateTime.from_unix!(at) |> DateTime.to_date()
    day = Date.to_gregorian_days(date)

    %{
      "daily" => day,
      "weekly" => div(day - Date.day_of_week(date) + 1, 7),
      "monthly" => date.year * 12 + date.month
    }
  end
end

# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.VerifiedReference do
  @moduledoc false
  # Pre-97 body layout, for byte equivalence and loopback comparison only.
  def interleave(steps, pairs, data) do
    Stream.transform(
      data,
      fn -> {steps, <<>>} end,
      fn bytes, {steps, buffer} -> cut(steps, buffer <> bytes, pairs, []) end,
      fn {steps, buffer} -> {parents(steps, pairs), {[], buffer}} end,
      fn _ -> :ok end
    )
  end

  defp cut([{:parent, at} | steps], buffer, pairs, out),
    do: cut(steps, buffer, pairs, [Map.fetch!(pairs, at) | out])

  defp cut([{:leaf, _start, len} | steps], buffer, pairs, out) when byte_size(buffer) >= len do
    <<leaf::binary-size(^len), rest::binary>> = buffer
    cut(steps, rest, pairs, [leaf | out])
  end

  defp cut(steps, buffer, _pairs, out), do: {Enum.reverse(out), {steps, buffer}}

  # Данные кончились: остались только пары (у пустого диапазона — все). Группа без данных — ответ
  # обрывается, клиент спросит остаток снова.
  defp parents(steps, pairs) do
    steps
    |> Enum.take_while(&match?({:parent, _}, &1))
    |> Enum.map(fn {:parent, at} -> Map.fetch!(pairs, at) end)
  end
end

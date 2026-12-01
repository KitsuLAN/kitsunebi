# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Verified do
  @moduledoc """
  Проверяемая отдача (Р301): диапазон файла с доказательством — размер файла (u64, младший байт
  первым, как у iroh-blobs), затем пары узлов дерева BLAKE3 и целые группы данных по 16 КиБ в
  порядке кодирования `bao-tree`. Клиент проверяет ответ одним корнем —
  адресом файла (`Kitsunebi.Native.tree_decode/5` — то же на стороне узла).

  Запрос округляется до целых групп, за раз — не больше 64 МиБ данных: следующий кусок клиент
  спрашивает сам. План (что и откуда) считает NIF, байты читает `Kitsunebi.Store`: пары — из дерева,
  группы — из кусков файла.
  """

  alias Kitsunebi.{Native, Store}

  @max_span 64 * 1024 * 1024
  @pair 64
  @group 16 * 1024
  # Пары ближе друг к другу, чем на столько байтов, читаются одним куском дерева.
  @gap 4096

  @doc "Сколько данных отдаётся за один запрос."
  def max_span, do: @max_span

  @doc """
  Ответ на запрос байтов `first..last` (включительно) файла `hash` размера `size` в неймспейсе
  `ns_key`: `{:ok, %{first, last, length, body}}` — границы округлённого диапазона (включительно),
  длина ответа и поток его байтов; `{:error, :no_tree}` — у файла больше одной группы, а дерева нет.
  """
  def encode(ns_key, hash, size, first, last) do
    last = min(last, first + @max_span - 1)
    {from, to, steps} = Native.tree_plan(size, first, last + 1)
    parents = for {:parent, at} <- steps, do: at

    with {:ok, pairs} <- pairs(hash, parents) do
      data = if to > from, do: Store.stream(ns_key, hash, from, to - 1), else: []
      body = Stream.concat([<<size::little-64>>], interleave(steps, pairs, data))

      length =
        Enum.reduce(steps, 8, fn
          {:parent, _}, sum -> sum + @pair
          {:leaf, _, len}, sum -> sum + len
        end)

      {:ok, %{first: from, last: to - 1, length: length, body: body}}
    end
  end

  @doc """
  Доказательство размера файла `hash` (Р303): последний фрагмент и пары пути до корня — размер
  проверяется одним адресом. Строится из проверяемого ответа на последнюю группу. `{:ok, байты}`;
  у пустого файла доказательство пустое.
  """
  def size_proof(_ns_key, _hash, 0), do: {:ok, <<>>}

  def size_proof(ns_key, hash, size) do
    tail = div(size - 1, @group) * @group

    with {:ok, reply} <- encode(ns_key, hash, size, tail, size - 1) do
      Native.size_proof(hash, size, reply.body |> Enum.to_list() |> IO.iodata_to_binary())
    end
  end

  # Группы диапазона идут подряд, поэтому данные читаются одним потоком: кусок хранилища — один раз
  # (с его сверкой), а не на каждую группу заново. Пары дерева встают между группами по плану.
  defp interleave(steps, pairs, data) do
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

  defp pairs(_hash, []), do: {:ok, %{}}

  defp pairs(hash, offsets) do
    case Store.outboard(hash) do
      {:ok, size} when size > 0 ->
        {:ok,
         offsets
         |> Enum.sort()
         |> runs()
         |> Enum.flat_map(fn {a, b} -> slice(hash, a, b) end)
         |> Map.new()}

      _ ->
        {:error, :no_tree}
    end
  end

  # Смещения пар → отрезки `{первое, последнее}`, которые читаются разом.
  defp runs([first | rest]) do
    {runs, current} =
      Enum.reduce(rest, {[], {first, first}}, fn at, {runs, {a, b}} ->
        if at - (b + @pair) <= @gap, do: {runs, {a, at}}, else: {[{a, b} | runs], {at, at}}
      end)

    Enum.reverse([current | runs])
  end

  defp slice(hash, a, b) do
    bytes = hash |> Store.outboard_stream(a, b + @pair - 1) |> Enum.join()
    for at <- a..b//@pair, do: {at, binary_part(bytes, at - a, @pair)}
  end
end

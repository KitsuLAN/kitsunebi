# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.HTTP.Pack do
  @moduledoc false
  alias Kitsunebi.{Store, Native, Index}

  @max_index 128 * 1024 * 1024
  @page 65536

  # Call only after authorizing the container. Never resolve a name on disk.
  def fetch(ns, hash, size, parts) do
    with true <- valid?(parts),
         true <- size >= 12,
         source = {ns, hash, size},
         {<<"KNF1", n::32, first::32>>, cache} when n in 1..1_000_000 <- bytes(source, 0, 12, %{}),
         true <- first == 12 + 4 * n and first <= size,
         {<<last::32>>, cache} <- bytes(source, 8 + 4 * n, 4, cache),
         true <- last >= first + 47 * n and last <= min(size, @max_index) do
      search(source, Enum.join(parts, "/"), 0, n, {first, last}, cache)
    else
      _ -> :not_found
    end
  rescue
    RuntimeError -> :unavailable
  catch
    :unavailable -> :unavailable
  end

  @doc false
  def valid?(parts) do
    length(parts) in 1..64 and byte_size(Enum.join(parts, "/")) <= 4096 and
      Enum.all?(parts, fn part ->
        part not in ["", ".", ".."] and String.valid?(part) and
          not String.contains?(part, ["/", "\\", ":"]) and not Regex.match?(~r/\p{Cc}/u, part)
      end)
  end

  defp search(_, _, lo, hi, _, _) when lo >= hi, do: :not_found

  defp search({_, _, size} = source, name, lo, hi, {first, last} = bounds, cache) do
    mid = div(lo + hi, 2)
    {<<a::32, b::32>>, cache} = bytes(source, 8 + 4 * mid, 8, cache)

    with true <- a >= first and b <= last and (b - a) in 47..4142,
         {<<len::16, path::binary-size(len), off::64, sz::32, digest::binary-size(32)>>, cache} <-
           bytes(source, a, b - a, cache),
         true <- sz <= 65536 and off >= last and off + sz <= size do
      cond do
        name < path ->
          search(source, name, lo, mid, bounds, cache)

        name > path ->
          search(source, name, mid + 1, hi, bounds, cache)

        true ->
          {data, _} = bytes(source, off, sz, cache)
          if Native.blake3_hash(data) == digest, do: {:ok, data, digest}, else: :unavailable
      end
    else
      _ -> :not_found
    end
  end

  # Per-request pages only. Binary search takes at most 20 comparisons.
  defp bytes(_source, _pos, 0, cache), do: {"", cache}

  defp bytes({ns, hash, total} = source, pos, len, cache) do
    base = div(pos, @page) * @page

    block =
      Map.get_lazy(cache, base, fn ->
        last = min(base + @page, total) - 1
        scope = Store.cache_scope(ns, base, last, total)
        data = Store.stream(ns, hash, base, last, &Index.query/2, scope) |> Enum.join()
        if byte_size(data) != last - base + 1, do: throw(:unavailable)
        data
      end)

    count = min(len, byte_size(block) - (pos - base))
    {tail, cache} = bytes(source, pos + count, len - count, Map.put(cache, base, block))
    {binary_part(block, pos - base, count) <> tail, cache}
  end
end

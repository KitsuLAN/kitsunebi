# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.UpdateAnalyzer.Tar do
  @moduledoc """
  Optional hints for uncompressed USTAR archives with regular files and directories.
  Only read headers. Member names are opaque keys, never paths to open.
  """
  @behaviour Kitsunebi.UpdateAnalyzer
  @zero <<0::4096>>

  @impl true
  def spans(a, b) do
    old = index(a)

    for {name, {dst, n}} <- index(b),
        {src, m} = Map.get(old, name, {dst, 0}),
        src != dst and min(n, m) > 0 do
      {src, dst, min(n, m)}
    end
    |> Enum.sort_by(&elem(&1, 1))
  rescue
    _ -> :skip
  end

  defp index(path) do
    File.open!(path, [:binary, :raw, :read], fn file ->
      walk(file, 0, %{}, 65_536)
    end)
  end

  defp walk(file, at, acc, left) do
    {:ok, block} = :file.pread(file, at, 512)

    case block do
      @zero ->
        {:ok, @zero} = :file.pread(file, at + 512, 512)
        acc

      <<name::binary-size(100), _::binary-size(24), size::binary-size(12), _::binary-size(12),
        sum::binary-size(8), kind, _::binary-size(100), "ustar", 0, "00", _::binary-size(80),
        prefix::binary-size(155), _::binary-size(12)>>
      when left > 0 and kind in [0, ?0, ?5] ->
        expected = octal(sum)

        ^expected =
          Enum.sum(:binary.bin_to_list(block)) - Enum.sum(:binary.bin_to_list(sum)) + 8 * 32

        n = octal(size)
        key = {field(prefix), field(name)}
        false = Map.has_key?(acc, key)
        true = kind != ?5 or n == 0
        walk(file, at + 512 + div(n + 511, 512) * 512, Map.put(acc, key, {at + 512, n}), left - 1)
    end
  end

  defp field(bytes), do: hd(:binary.split(bytes, <<0>>))

  defp octal(bytes) do
    n = bytes |> field() |> String.trim() |> String.to_integer(8)
    true = n >= 0
    n
  end
end

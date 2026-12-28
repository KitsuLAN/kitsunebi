# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.UpdateAnalyzer do
  @moduledoc """
  Trusted local format plugins. Return ordered physical byte matches or :skip.
  Modules receive private temporary paths. Never load code named by a manifest.
  """
  @callback spans(Path.t(), Path.t()) ::
              :skip | [{non_neg_integer(), non_neg_integer(), pos_integer()}]

  def prepare(dir, x, y, modules) do
    Enum.find_value(modules, "delta", fn mod ->
      case hints(mod, dir, x, y) do
        nil ->
          nil

        bytes ->
          File.write!(Path.join(dir, "spans"), bytes)
          "analyze"
      end
    end)
  end

  defp hints(mod, dir, x, y) do
    case mod.spans(Path.join(dir, "a"), Path.join(dir, "b")) do
      [_ | _] = rows ->
        {data, _} =
          rows
          |> Enum.take(65_537)
          |> Enum.with_index()
          |> Enum.map_reduce(0, fn {{src, dst, n}, i}, last ->
            true =
              i < 65_536 and is_integer(src) and is_integer(dst) and is_integer(n) and
                src >= 0 and dst >= last and n > 0 and src + n <= x and dst + n <= y

            {<<src::little-64, dst::little-64, n::little-64>>, dst + n}
          end)

        data

      _ ->
        nil
    end
  catch
    _, _ -> nil
  end
end

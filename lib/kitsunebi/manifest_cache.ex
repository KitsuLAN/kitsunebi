# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.ManifestCache do
  @moduledoc """
  Локальный для обхода FIFO разобранных зависимостей. В значении только
  размер исходного манифеста, пары {хеш, размер} и хеши вложений.
  """
  @capacity 256
  @max_links 65_536
  defstruct entries: %{}, order: :queue.new(), links: 0

  def get(cache, hash), do: Map.get(cache.entries, hash)

  def put(cache, hash, {_, files, children} = entry) do
    links = length(files) + length(children)

    if links > @max_links do
      cache
    else
      free = make_room(cache, links)
      %{entries: entries, order: order, links: used} = free

      %{
        free
        | entries: Map.put(entries, hash, entry),
          order: :queue.in({hash, links}, order),
          links: used + links
      }
    end
  end

  defp make_room(cache, links)
       when map_size(cache.entries) < @capacity and cache.links + links <= @max_links, do: cache

  defp make_room(cache, links) do
    {{:value, {hash, n}}, rest} = :queue.out(cache.order)

    make_room(
      %{cache | entries: Map.delete(cache.entries, hash), order: rest, links: cache.links - n},
      links
    )
  end
end

# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.ManifestCacheTest do
  use ExUnit.Case, async: true
  alias Kitsunebi.{ManifestCache, ManifestGraph, Native}

  defp manifest(version, children, files \\ []) do
    body =
      Jason.encode!(%{
        format: "kitsunebi-release/1",
        name: "test",
        version: to_string(version),
        files: files,
        includes: Enum.map(children, &Base.encode16(&1, case: :lower))
      })

    {Native.blake3_hash(body), body}
  end

  defp loader(entries) do
    docs = Map.new(entries)

    fn hash, _ ->
      send(self(), {:read, hash})

      case Map.fetch(docs, hash) do
        {:ok, body} -> {:ok, body}
        :error -> :not_found
      end
    end
  end

  test "a shared chain is read once per walk, and a new walk must read it afresh" do
    {leaf, _} = a = manifest("leaf", [])
    {middle, _} = b = manifest("middle", [leaf])
    docs = for i <- 1..1000, do: manifest(i, [middle])
    roots = Enum.map(docs, &elem(&1, 0))
    assert {:ok, objects} = ManifestGraph.resolve_roots(roots, loader([a, b | docs]))
    assert map_size(objects) == 1002
    assert_received {:read, ^middle}
    assert_received {:read, ^leaf}
    refute_received {:read, ^middle}
    refute_received {:read, ^leaf}
    assert {:error, :missing_object} = ManifestGraph.resolve_roots(roots, loader([b | docs]))
    assert_received {:read, ^middle}
    assert_received {:read, ^leaf}

    assert {:error, :bad_manifest} =
             ManifestGraph.resolve_roots(roots, loader([{leaf, "damaged"}, b | docs]))
  end

  test "cache hits still consume the visit, byte and union budgets" do
    {child, body} = a = manifest(1, [])
    {r1, m1} = b = manifest(2, [child])
    {r2, m2} = c = manifest(3, [child])
    load = loader([a, b, c])
    limits = %{visits: 4, bytes: byte_size(m1) + byte_size(m2) + 2 * byte_size(body), objects: 3}
    assert {:ok, _} = ManifestGraph.resolve_roots([r1, r2], load, limits)

    for key <- Map.keys(limits) do
      smaller = Map.update!(limits, key, &(&1 - 1))
      assert {:error, :preview_limit} = ManifestGraph.resolve_roots([r1, r2], load, smaller)
    end
  end

  test "a cached subtree cannot bypass a root's depth or file size checks" do
    file = %{path: "demo", size: 4, blake3: String.duplicate("a", 64)}
    {leaf, _} = a = manifest(1, [], [file])
    {r1, _} = b = manifest(2, [leaf])
    {r2, _} = c = manifest(3, [leaf], [%{file | size: 5, path: "other"}])
    assert {:error, :bad_manifest} = ManifestGraph.resolve_roots([r1, r2], loader([a, b, c]))

    {head, chain} =
      Enum.reduce(1..257, {leaf, []}, fn i, {child, docs} ->
        {hash, _} = doc = manifest("layer-#{i}", [child])
        {hash, [doc | docs]}
      end)

    assert {:error, :manifest_limit} =
             ManifestGraph.resolve_roots([r1, head], loader([a, b | chain]))
  end

  test "eviction reloads a dependency without changing the object union" do
    children = for i <- 1..257, do: manifest("child-#{i}", [])
    [{first, _}, {second, _} | _] = children
    parents = for {hash, _} <- children, do: manifest("root", [hash])
    # The first FIFO item has been evicted. Check a hit before reloading it.
    roots = parents ++ [manifest("again", [second]), manifest("again", [first])]

    assert {:ok, objects} =
             ManifestGraph.resolve_roots(Enum.map(roots, &elem(&1, 0)), loader(children ++ roots))

    assert map_size(objects) == 516
    assert_received {:read, ^first}
    assert_received {:read, ^first}
    refute_received {:read, ^first}
    assert_received {:read, ^second}
    refute_received {:read, ^second}
  end

  test "FIFO limits both the number of entries and the number of file and child links" do
    empty = {10, [], []}

    cache =
      Enum.reduce(1..257, %ManifestCache{}, fn i, acc -> ManifestCache.put(acc, i, empty) end)

    assert map_size(cache.entries) == 256
    assert ManifestCache.get(cache, 1) == nil
    assert ManifestCache.get(cache, 2) == empty
    half = List.duplicate(<<0::256>>, 32768)
    large = {1_000_000, List.duplicate({<<1::256>>, 4}, 32768), half}
    cache = ManifestCache.put(cache, :large, large)
    assert cache.links == 65536
    assert ManifestCache.put(cache, :oversize, put_elem(large, 2, [<<2::256>> | half])) == cache
    cache = ManifestCache.put(cache, :next, {100, [], [<<3::256>>]})
    assert cache.links == 1
    assert ManifestCache.get(cache, :large) == nil
    assert map_size(cache.entries) == 1
  end
end

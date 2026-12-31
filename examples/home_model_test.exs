# SPDX-License-Identifier: AGPL-3.0-or-later
# In-memory placement model only. No tracker, networking or production data.
defmodule Kitsunebi.HomeModelTest do
  use ExUnit.Case
  alias Kitsunebi.Native

  @target 4
  @quota 10 * (16_384 + 731)

  defp domain(id), do: div(id, 10)
  defp used(files), do: Enum.sum(for {_, bytes} <- files, do: byte_size(bytes))

  defp valid?(bytes, {root, size}) do
    byte_size(bytes) == size and Native.blake3_hash(bytes) == root
  end

  defp holders(nodes, key) do
    for {id, files} <- nodes, Map.has_key?(files, key), do: id
  end

  # Schedule the rarest surviving objects first. Never infer availability
  # from a lease, a probe, or an offline participant's inventory.
  defp repair(nodes, manifest) do
    queue = Enum.sort_by(manifest, fn key -> {length(holders(nodes, key)), key} end)

    Enum.reduce(queue, {nodes, 0}, fn key, {state, traffic} ->
      case holders(state, key) do
        [] -> {state, traffic}
        [id | _] -> place(state, key, state[id][key], traffic)
      end
    end)
  end

  defp place(nodes, key, bytes, traffic) do
    assert valid?(bytes, key)
    domains = MapSet.new(holders(nodes, key), &domain/1)

    candidates =
      for {id, files} <- nodes,
          not MapSet.member?(domains, domain(id)),
          used(files) + byte_size(bytes) <= @quota,
          do: {used(files), id}

    case {MapSet.size(domains), Enum.min(candidates, fn -> nil end)} do
      {@target, _} ->
        {nodes, traffic}

      {_, nil} ->
        {nodes, traffic}

      {_, {_, id}} ->
        place(put_in(nodes, [id, key], bytes), key, bytes, traffic + byte_size(bytes))
    end
  end

  # Single displacement for equal-size objects. Copy and check the displaced
  # object before dropping its old replica. No transaction or crash simulation.
  defp rebalance(nodes, manifest) do
    Enum.reduce(Enum.sort(manifest), {nodes, 0}, fn key, {state, traffic} ->
      fill(state, key, traffic)
    end)
  end

  defp fill(nodes, {_, size} = key, traffic) do
    ids = Enum.sort(holders(nodes, key))
    domains = MapSet.new(ids, &domain/1)
    all = Enum.sort(Map.keys(nodes))

    if ids == [] or MapSet.size(domains) >= @target do
      {nodes, traffic}
    else
      moves =
        for dest <- all,
            used(nodes[dest]) + size <= @quota,
            src <- all,
            not MapSet.member?(domains, domain(src)),
            {_, ^size} = other <- Map.keys(nodes[src]),
            not Enum.any?(holders(nodes, other), &(domain(&1) == domain(dest))),
            do: {dest, src, other}

      case Enum.min(moves, fn -> nil end) do
        nil ->
          {nodes, traffic}

        {dest, src, other} ->
          copied = put_in(nodes, [dest, other], nodes[src][other])
          assert valid?(copied[dest][other], other)
          assert used(copied[dest]) <= @quota
          freed = Map.update!(copied, src, &Map.delete(&1, other))
          next = put_in(freed, [src, key], nodes[hd(ids)][key])
          assert valid?(next[src][key], key)
          fill(next, key, traffic + 2 * size)
      end
    end
  end

  defp seed_cluster do
    nodes = Map.new(0..99, &{&1, %{}})

    Enum.reduce(1..200, {nodes, []}, fn i, {state, keys} ->
      body = :binary.copy(<<54, i>>, 8192) <> :binary.copy(<<i>>, 731)
      key = {Native.blake3_hash(body), byte_size(body)}
      {next, _} = place(state, key, body, 0)
      {next, [key | keys]}
    end)
  end

  defp scrub(nodes) do
    Map.new(nodes, fn {id, files} ->
      {id, Map.filter(files, fn {key, bytes} -> valid?(bytes, key) end)}
    end)
  end

  test "restore without origin after two site outages and one corrupt replica per object" do
    {nodes, manifest} = seed_cluster()
    online = Map.drop(nodes, Enum.to_list(0..19))

    damaged =
      Enum.reduce(manifest, online, fn key, state ->
        id = Enum.min(holders(state, key))
        # A check of the first 16 KiB would still pass.
        update_in(state, [id, key], fn <<prefix::binary-size(17_114), last>> ->
          <<prefix::binary, Bitwise.bxor(last, 1)>>
        end)
      end)

    clean = scrub(damaged)
    {tight, first} = repair(clean, manifest)
    deficit = Enum.sum(for key <- manifest, do: @target - length(holders(tight, key)))
    assert deficit > 0
    assert Enum.all?(manifest, fn key -> holders(tight, key) != [] end)
    assert {^tight, 0} = repair(tight, manifest)
    IO.inspect(deficit, label: "missing replicas at exact capacity")

    {balanced, extra} = rebalance(tight, manifest)
    assert extra == deficit * 2 * 17_115
    assert scrub(balanced) == balanced
    assert Enum.all?(balanced, fn {_, files} -> used(files) <= @quota end)

    for key <- manifest do
      assert MapSet.size(MapSet.new(holders(balanced, key), &domain/1)) == @target
    end

    IO.inspect(first + extra, label: "repair with displacement bytes")

    # A spare site joins empty. No origin data is supplied.
    spare = Map.new(100..109, &{&1, %{}})
    {restored, second} = repair(Map.merge(tight, spare), manifest)
    assert second == deficit * 17_115
    traffic = first + second
    assert traffic == 360 * 17_115
    assert Enum.all?(restored, fn {_, files} -> used(files) <= @quota end)
    assert scrub(restored) == restored

    for key <- manifest do
      assert length(holders(nodes, key)) == @target
      assert length(holders(damaged, key)) == length(holders(clean, key)) + 1
      assert MapSet.size(MapSet.new(holders(restored, key), &domain/1)) == @target
    end

    assert {^restored, 0} = repair(restored, manifest)
    IO.inspect(traffic, label: "repair with spare site bytes")
  end

  test "lost last copy and insufficient space remain visible deficits" do
    key = {Native.blake3_hash("x"), 1}
    full = :binary.copy("a", @quota)
    nodes = %{0 => %{key => "x"}, 1 => %{}, 10 => %{{Native.blake3_hash(full), @quota} => full}}
    assert {^nodes, 0} = repair(nodes, [key])
    lost = Map.delete(nodes, 0)
    assert {^lost, 0} = repair(lost, [key])
    assert holders(lost, key) == []
  end
end

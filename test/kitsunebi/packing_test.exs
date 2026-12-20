# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.PackingTest do
  use ExUnit.Case, async: false
  alias Kitsunebi.{Index, Native, Shards, Store}

  defp restart(layout) do
    :ok = Supervisor.terminate_child(Kitsunebi.Supervisor, Shards)
    Application.put_env(:kitsunebi, :shard_layout, layout)
    {:ok, _} = Supervisor.restart_child(Kitsunebi.Supervisor, Shards)
    :ok
  end

  setup do
    original = Application.get_env(:kitsunebi, :shard_layout, :aligned)
    on_exit(fn -> restart(original) end)
    restart(:packed)
  end

  test "only unsynced small chunks share a block and no chunk straddles its boundary" do
    append = fn size ->
      {_, offset} = Shards.append(:binary.copy(<<42>>, size))
      rem(offset, 4096)
    end

    assert Enum.map([256, 3840, 257, 3840, 1, 4097, 100, 2], append) ==
             [0, 256, 0, 0, 3840, 0, 0, 100]

    :ok = Shards.sync()
    assert append.(32) == 0
    :ok = Shards.sync()
  end

  test "packed and aligned batches survive restart, rollback and relocation" do
    ns = Index.ns_key("packing", "#{System.unique_integer([:positive])}")

    batch = fn ->
      entries =
        for _ <- 1..16 do
          data = :crypto.strong_rand_bytes(256)
          {Native.blake3_hash(data), data}
        end

      {:ok, _} = Store.put_batch(ns, entries)
      entries
    end

    offsets = fn entries ->
      for {hash, _} <- entries do
        [[offset]] = Index.query("SELECT offset FROM chunks WHERE hash=?1", [{:blob, hash}])
        rem(offset, 4096)
      end
    end

    Shards.append(:binary.copy(<<0>>, Application.fetch_env!(:kitsunebi, :shard_max_bytes)))
    packed = batch.()
    assert offsets.(packed) == Enum.map(0..15, &(&1 * 256))
    # Seal the shard containing the batch with unreferenced bytes.
    for _ <- 1..5, do: Shards.append(:binary.copy(<<0>>, 262_144))
    :ok = Shards.sync()
    restart(:aligned)
    aligned = batch.()
    assert offsets.(aligned) == List.duplicate(0, 16)

    check = fn ->
      for {hash, bytes} <- packed ++ aligned do
        assert Enum.join(Store.stream(ns, hash, 17, 200)) == binary_part(bytes, 17, 184)
      end
    end

    check.()
    restart(:packed)
    {hash, _} = hd(packed)
    [[old]] = Index.query("SELECT shard FROM chunks WHERE hash=?1", [{:blob, hash}])
    assert old in Store.compact(0.5, 0)
    refute File.exists?(Shards.path(old))
    restart(:aligned)
    check.()
  end
end

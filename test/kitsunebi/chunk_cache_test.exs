# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.ChunkCacheTest do
  use ExUnit.Case, async: false
  alias Kitsunebi.{ChunkCache, Native, Store}

  defp fetch(ns, data, load) do
    ChunkCache.fetch(ns, Native.blake3_hash(data), byte_size(data), load)
  end

  defp wait_for(n, tries \\ 100) do
    if ChunkCache.stats().waiting != n do
      assert tries > 0
      Process.sleep(5)
      wait_for(n, tries - 1)
    end
  end

  defp hold(parent) do
    send(parent, {:reading, self()})

    receive do
      {:return, data} -> data
    after
      3000 -> raise "stalled test"
    end
  end

  test "one verified read wakes all waiters and reserves space before IO" do
    ChunkCacheFixture.start!(4)
    parent = self()
    owner = Task.async(fn -> fetch(1, "data", fn -> hold(parent) end) end)
    assert_receive {:reading, pid}

    tasks =
      for _ <- 1..16, do: Task.async(fn -> fetch(1, "data", fn -> flunk("duplicate") end) end)

    wait_for(16)
    assert %{pending: 1, bytes: 4, loads: 1, joins: 16} = ChunkCache.stats()
    assert fetch(1, "more", fn -> "more" end) == "more"
    send(pid, {:return, "data"})
    assert Task.await_many([owner | tasks]) == List.duplicate("data", 17)
    assert %{pending: 0, waiting: 0, entries: 1, bytes: 4, bypasses: 1} = ChunkCache.stats()
  end

  test "owner death retries without stranding a reservation" do
    ChunkCacheFixture.start!(4)
    parent = self()
    pid = spawn(fn -> fetch(1, "data", fn -> hold(parent) end) end)
    assert_receive {:reading, ^pid}
    waiter = Task.async(fn -> fetch(1, "data", fn -> "data" end) end)
    wait_for(1)
    Process.exit(pid, :kill)
    assert Task.await(waiter) == "data"
    assert %{pending: 0, waiting: 0, loads: 2, bytes: 4} = ChunkCache.stats()
  end

  test "IO errors wake waiters and a subsequent request can refill" do
    ChunkCacheFixture.start!(4)
    parent = self()

    task =
      Task.async(fn ->
        assert_raise RuntimeError, "io", fn ->
          fetch(1, "data", fn ->
            hold(parent)
            raise "io"
          end)
        end
      end)

    assert_receive {:reading, pid}

    waiter =
      Task.async(fn ->
        assert_raise RuntimeError, ~r/общий/, fn ->
          fetch(1, "data", fn -> flunk("duplicate") end)
        end
      end)

    wait_for(1)
    send(pid, {:return, nil})
    Task.await_many([task, waiter])
    assert %{bytes: 0, pending: 0, waiting: 0, entries: 0} = ChunkCache.stats()
    assert fetch(1, "data", fn -> "data" end) == "data"
  end

  test "FIFO bound, namespace isolation and oversize bypass" do
    ChunkCacheFixture.start!(8)
    for ns <- [1, 2], do: assert(fetch(ns, "data", fn -> "data" end) == "data")
    assert fetch(1, "data", fn -> flunk("miss") end) == "data"
    assert fetch(1, "next", fn -> "next" end) == "next"
    assert fetch(2, "data", fn -> flunk("wrong eviction") end) == "data"
    assert fetch(2, "oversized", fn -> "oversized" end) == "oversized"
    assert %{loads: 3, evictions: 1, entries: 2, bytes: 8, bypasses: 1} = ChunkCache.stats()
    assert Store.cache_scope(1, 0, 262_143, 262_145) == 1
    assert is_nil(Store.cache_scope(1, 0, 262_143, 262_144))
    assert is_nil(Store.cache_scope(1, 0, 262_144, 262_146))
  end
end

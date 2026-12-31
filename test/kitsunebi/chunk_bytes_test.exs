# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.ChunkBytesTest do
  use ExUnit.Case, async: false
  alias Kitsunebi.{Index, Store}

  @tag :tmp_dir
  test "writer mirrors SUM through conflicts, rollback, reopen, resize and delete", %{
    tmp_dir: dir
  } do
    path = Path.join(dir, "index.sqlite3")
    query = fn pid, sql -> GenServer.call(pid, {:query, sql, []}) end

    check = fn pid, expected ->
      assert [[^expected]] = query.(pid, "SELECT total FROM temp.kn_chunk_bytes")
      assert [[^expected]] = query.(pid, "SELECT COALESCE(SUM(size),0) FROM chunks")

      assert [[0]] =
               query.(pid, "SELECT COUNT(*) FROM main.sqlite_master WHERE name LIKE 'kn_chunk_%'")
    end

    {:ok, pid} = GenServer.start_link(Index, path: path)
    check.(pid, 0)
    query.(pid, "INSERT INTO chunks(hash,shard,offset,size) VALUES(x'AB',1,0,42)")

    query.(
      pid,
      "INSERT INTO chunks(hash,shard,offset,size) VALUES(x'AB',2,1,42) ON CONFLICT(hash) DO UPDATE SET shard=2"
    )

    check.(pid, 42)

    assert {:error, :stop} =
             GenServer.call(
               pid,
               {:transaction,
                fn q ->
                  q.("DELETE FROM chunks", [])
                  q.("INSERT INTO chunks(hash,shard,offset,size) VALUES(x'CD',1,0,99)", [])
                  throw({:rollback, :stop})
                end, []}
             )

    check.(pid, 42)
    GenServer.stop(pid)
    {:ok, pid} = GenServer.start_link(Index, path: path)
    check.(pid, 42)
    query.(pid, "UPDATE chunks SET size=55")
    check.(pid, 55)
    query.(pid, "DELETE FROM chunks")
    check.(pid, 0)
    GenServer.stop(pid)
  end

  test "two namespaces and repeated uploads charge a shared chunk only once" do
    data = :crypto.strong_rand_bytes(256)
    entry = {Kitsunebi.Native.blake3_hash(data), data}
    before = Store.live_bytes()

    for ns <- [1, 2, 1] do
      assert {:ok, [_]} = Store.put_batch(Index.ns_key("bench", "bytes-#{ns}"), [entry])
      assert Store.live_bytes() == before + 256
    end

    assert [[Store.live_bytes()]] == Index.query("SELECT COALESCE(SUM(size),0) FROM chunks")
  end
end

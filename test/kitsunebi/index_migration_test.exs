# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.IndexMigrationTest do
  use ExUnit.Case, async: true
  alias Exqlite.Sqlite3
  alias Kitsunebi.Index
  alias Kitsunebi.Index.Migration

  @moduletag :tmp_dir

  setup %{tmp_dir: dir} do
    path = Path.join(dir, "index.sqlite3")
    {:ok, db} = Sqlite3.open(path)

    :ok =
      Sqlite3.execute(db, """
      CREATE TABLE object_chunks(ns INTEGER,object BLOB,idx INTEGER,chunk BLOB,start INTEGER,PRIMARY KEY(ns,object,idx));
      CREATE INDEX object_chunks_by_start ON object_chunks(ns,object,start);
      CREATE TABLE outboards(hash BLOB PRIMARY KEY,size INTEGER);
      CREATE TABLE snapshot_objects(ns INTEGER,branch TEXT,hash BLOB,PRIMARY KEY(ns,branch,hash));
      CREATE INDEX snapshot_objects_by_hash ON snapshot_objects(hash,ns);
      INSERT INTO object_chunks VALUES(1,x'01',1,x'02',127);
      INSERT INTO outboards VALUES(x'01',0);
      INSERT INTO snapshot_objects VALUES(1,'main',x'01'),(1,'dev',x'01'),(2,'main',x'01');
      PRAGMA user_version=14;
      """)

    :ok = Sqlite3.close(db)
    %{path: path}
  end

  defp query(path, sql) do
    {:ok, db} = Sqlite3.open(path)

    try do
      {:ok, stmt} = Sqlite3.prepare(db, sql)

      try do
        {:ok, rows} = Sqlite3.fetch_all(db, stmt)
        rows
      after
        Sqlite3.release(db, stmt)
      end
    after
      Sqlite3.close(db)
    end
  end

  defp start(path) do
    {:ok, db} = Index.init(path: path)
    :ok = Sqlite3.close(db)
  end

  test "migration is atomic and retryable after each table", %{path: path} do
    for table <- ~w(object_chunks outboards snapshot_objects) do
      Process.put({Migration, :rebuilt}, fn name -> if name == table, do: raise("stop") end)
      assert_raise RuntimeError, "stop", fn -> start(path) end
      assert [[14]] == query(path, "PRAGMA user_version")
      assert [[0]] == query(path, "SELECT sum(wr) FROM pragma_table_list")
      assert [["ok"]] == query(path, "PRAGMA integrity_check")
    end

    Process.delete({Migration, :rebuilt})
    start(path)
    Process.put({Migration, :rebuilt}, fn _ -> flunk("unexpected rebuild") end)
    start(path)
    assert [[15]] == query(path, "PRAGMA user_version")

    assert [
             ["object_chunks"],
             ["outboards"],
             ["publisher_replication"],
             ["snapshot_objects"],
             ["snapshot_pin_versions"],
             ["snapshot_pins"],
             ["snapshot_policies"],
             ["snapshot_prunes"],
             ["snapshot_removed"],
             ["snapshot_windows"],
             ["swarm_aliases"],
             ["swarm_epochs"],
             ["swarm_keys"],
             ["swarm_passes"],
             ["swarm_state"],
             ["update_artifacts"],
             ["update_candidates"]
           ] ==
             query(path, "SELECT name FROM pragma_table_list WHERE wr=1 ORDER BY name")

    assert [[127]] == query(path, "SELECT start FROM object_chunks")
    assert [[0]] == query(path, "SELECT size FROM outboards")
    assert [[3]] == query(path, "SELECT count(*) FROM snapshot_objects")

    assert [] ==
             query(path, "SELECT name FROM sqlite_schema WHERE name='snapshot_objects_by_hash'")

    assert [[0]] == query(path, "SELECT wr FROM pragma_table_list WHERE name='objects'")
  end

  test "existing schema 15 adds empty retention settings and preserves them on restart", %{
    path: path
  } do
    start(path)
    query(path, "DROP TABLE snapshot_policies")
    start(path)
    assert [[0]] == query(path, "SELECT count(*) FROM snapshot_policies")

    query(
      path,
      ~s|INSERT INTO snapshot_policies VALUES (1,'main',2,'{"mode":"off"}',1,'admin',123)|
    )

    start(path)

    assert [[2, 1]] ==
             query(
               path,
               "SELECT version,paused FROM snapshot_policies WHERE ns=1 AND branch='main'"
             )

    assert [[15]] == query(path, "PRAGMA user_version")
    assert [[3]] == query(path, "SELECT count(*) FROM snapshot_objects")
  end

  test "schema 14 before snapshots preserves existing chunks and trees", %{path: path} do
    query(path, "DROP TABLE snapshot_objects")

    for _ <- 1..2 do
      start(path)
      assert [[15]] == query(path, "PRAGMA user_version")
      assert [[127]] == query(path, "SELECT start FROM object_chunks")
      assert [[0]] == query(path, "SELECT size FROM outboards")
      assert [[0]] == query(path, "SELECT count(*) FROM snapshot_objects")
      assert [[0]] == query(path, "SELECT count(*) FROM snapshot_revisions")
    end
  end

  test "missing snapshot references with a revisions table still fail closed", %{path: path} do
    query(path, "DROP TABLE snapshot_objects")
    query(path, "CREATE TABLE snapshot_revisions(ns INTEGER)")
    assert_raise RuntimeError, ~r/14/, fn -> start(path) end
    assert [[14]] == query(path, "PRAGMA user_version")
    assert [] == query(path, "SELECT name FROM sqlite_schema WHERE name='snapshot_objects'")
  end

  test "future schema stays intact", %{path: path} do
    query(path, "PRAGMA user_version=16")
    assert_raise RuntimeError, ~r/16/, fn -> start(path) end
    assert [[16]] == query(path, "PRAGMA user_version")
    assert [[0]] == query(path, "SELECT sum(wr) FROM pragma_table_list")
  end

  test "missing table cannot silently erase holds", %{path: path} do
    query(path, "DROP TABLE outboards")
    assert_raise RuntimeError, ~r/outboards/, fn -> start(path) end
    assert [[14]] == query(path, "PRAGMA user_version")
  end

  test "unknown columns are never silently dropped", %{path: path} do
    query(path, "ALTER TABLE snapshot_objects ADD COLUMN custom INTEGER DEFAULT 42")
    assert_raise RuntimeError, ~r/snapshot_objects/, fn -> start(path) end
    assert [[42]] == query(path, "SELECT DISTINCT custom FROM snapshot_objects")
    assert [[14]] == query(path, "PRAGMA user_version")
  end

  test "public namespaces on schema 15 are counted once on upgrade and restart", %{path: path} do
    start(path)
    query(path, "DROP TABLE publisher_namespaces")
    query(path, "DROP TABLE publisher_quotas")
    for action <- ~w(insert delete update), do: query(path, "DROP TRIGGER quota_#{action}")
    query(path, "INSERT INTO public_namespaces VALUES (7,'issuer','a',0),(8,'issuer','b',0)")

    query(path, """
      INSERT INTO objects(ns,hash,size,mime,created_at,on_node) VALUES
        (7,x'01',100,'test',0,1),(8,x'01',100,'test',0,1),
        (8,x'02',300,'test',0,0),(9,x'03',400,'test',0,1)
    """)

    for _ <- 1..2 do
      start(path)

      assert [["issuer", 200, 2]] ==
               query(path, "SELECT issuer,used_bytes,files FROM publisher_quotas")

      assert [[15]] == query(path, "PRAGMA user_version")
    end
  end

  test "replication rules are additive on schema 15 and survive restart", %{path: path} do
    start(path)
    query(path, "DROP TABLE publisher_replication")
    start(path)
    query(path, "INSERT INTO publisher_replication VALUES ('issuer','verified',4)")
    start(path)
    assert [["issuer", "verified", 4]] == query(path, "SELECT * FROM publisher_replication")
    assert [[15]] == query(path, "PRAGMA user_version")
  end
end

# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.ArchiveTest do
  use ExUnit.Case, async: false
  alias Exqlite.Sqlite3
  alias Kitsunebi.{Archive, FakeS3, Shards}

  @moduletag :tmp_dir
  setup %{tmp_dir: source} do
    dest = Path.join(source, "staging")
    File.mkdir!(dest)
    File.mkdir!(Path.join(source, "shards"))
    {:ok, db} = Sqlite3.open(Path.join(dest, "index.sqlite3"))

    :ok =
      Sqlite3.execute(db, """
      CREATE TABLE shards(id INTEGER, length INTEGER, sealed INTEGER, retired_at INTEGER);
      INSERT INTO shards VALUES (1,3,0,NULL),(2,4194305,1,NULL),(3,2,1,1);
      """)

    :ok = Sqlite3.close(db)
    File.write!(Shards.path(source, 1), "abcNEW")
    old = Application.fetch_env(:kitsunebi, :s3)
    {server, config} = FakeS3.start()
    Process.unlink(server)
    Application.put_env(:kitsunebi, :s3, config)

    on_exit(fn ->
      case old do
        :error -> Application.delete_env(:kitsunebi, :s3)
        {:ok, value} -> Application.put_env(:kitsunebi, :s3, value)
      end

      if Process.alive?(server), do: GenServer.stop(server)
    end)

    %{source: source, dest: dest}
  end

  test "committed prefix and sealed S3 ranges, no retired shards", %{source: source, dest: dest} do
    body = :binary.copy("a", 4_194_304) <> "z"
    FakeS3.put("node/shards/00000002", body)
    Archive.stage!(source, dest)
    assert FakeS3.count("GET") == 2
    assert File.read!(Shards.path(dest, 1)) == "abc"
    assert File.read!(Shards.path(dest, 2)) == body
    refute File.exists?(Shards.path(dest, 3))
  end

  test "missing sealed object fails staging", %{source: source, dest: dest} do
    assert_raise MatchError, fn -> Archive.stage!(source, dest) end
  end

  test "unavailable S3 fails closed", %{source: source, dest: dest} do
    FakeS3.fail_next(10)
    assert_raise MatchError, fn -> Archive.stage!(source, dest) end
  end

  test "missing active file cannot use S3", %{source: source, dest: dest} do
    File.rm!(Shards.path(source, 1))
    FakeS3.put("node/shards/00000001", "abc")
    assert_raise RuntimeError, "invalid source shard", fn -> Archive.stage!(source, dest) end
    assert FakeS3.count("GET") == 0
  end
end

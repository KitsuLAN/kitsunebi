# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.StoreTest do
  use ExUnit.Case, async: false

  alias Kitsunebi.{Index, Native, Shards, Store}

  # Каждый тест — свой неймспейс: хранилище общее на прогон.
  defp ns, do: Index.ns_key("kitsulan:test", "test:#{System.unique_integer([:positive])}")

  defp put(ns, data, part \\ 100_000, max \\ 1_000_000_000) do
    up = Store.upload(ns, max)

    data
    |> chunks(part)
    |> Enum.reduce_while({:ok, up}, fn piece, {:ok, up} ->
      case Store.feed(up, piece) do
        {:ok, up} -> {:cont, {:ok, up}}
        error -> {:halt, error}
      end
    end)
    |> case do
      {:ok, up} -> Store.finish(up)
      error -> error
    end
  end

  defp chunks(<<>>, _), do: []
  defp chunks(data, n) when byte_size(data) <= n, do: [data]

  defp chunks(data, n),
    do: [binary_part(data, 0, n) | chunks(binary_part(data, n, byte_size(data) - n), n)]

  defp read(ns, hash, first, last), do: ns |> Store.stream(hash, first, last) |> Enum.join()

  test "stores a file larger than a chunk and reads it back whole and by ranges" do
    ns = ns()
    data = :crypto.strong_rand_bytes(3_000_000)
    {:ok, %{hash: hash, size: size, mime: mime}} = put(ns, data)

    assert hash == Native.blake3_hash(data)
    assert size == 3_000_000
    assert mime == "application/octet-stream"
    assert read(ns, hash, 0, size - 1) == data
    assert read(ns, hash, 70_000, 70_009) == binary_part(data, 70_000, 10)
    assert read(ns, hash, 2_999_990, 2_999_999) == binary_part(data, 2_999_990, 10)
  end

  test "a range is read by the starts of manifest chunks, across their borders" do
    ns = ns()
    data = :crypto.strong_rand_bytes(2_000_000)
    {:ok, %{hash: hash}} = put(ns, data)

    rows =
      Index.query(
        """
        SELECT m.start, c.size FROM object_chunks m JOIN chunks c ON c.hash = m.chunk
        WHERE m.ns = ?1 AND m.object = ?2 ORDER BY m.idx
        """,
        [ns, {:blob, hash}]
      )

    assert length(rows) > 2
    # Начало куска — сумма размеров кусков перед ним.
    assert Enum.map(rows, &hd/1) ==
             Enum.scan([0 | Enum.map(Enum.drop(rows, -1), &List.last/1)], &+/2)

    for [start, _size] <- tl(rows),
        {first, last} <- [{start - 1, start}, {start, start}, {start - 5, start + 70_000}] do
      last = min(last, byte_size(data) - 1)
      assert read(ns, hash, first, last) == binary_part(data, first, last - first + 1)
    end
  end

  # Свой каталог на тест (ExUnit очищает его перед запуском): номер `unique_integer` повторяется между
  # запусками, и файл прошлого прогона в общем /tmp ронял тест.
  @tag :tmp_dir
  test "an index of version 9 gets the starts of manifest chunks when the node starts (Р305)",
       %{tmp_dir: dir} do
    path = Path.join(dir, "index.db")

    {:ok, conn} = Exqlite.Sqlite3.open(path)

    for sql <- [
          """
          CREATE TABLE object_chunks (ns INTEGER NOT NULL, object BLOB NOT NULL, idx INTEGER NOT NULL,
            chunk BLOB NOT NULL, PRIMARY KEY (ns, object, idx))
          """,
          """
          CREATE TABLE chunks (hash BLOB NOT NULL PRIMARY KEY, shard INTEGER NOT NULL,
            offset INTEGER NOT NULL, size INTEGER NOT NULL, refs INTEGER NOT NULL DEFAULT 0)
          """,
          "INSERT INTO chunks VALUES (x'01', 1, 0, 100, 1), (x'02', 1, 100, 250, 2), (x'03', 1, 350, 7, 1)",
          "INSERT INTO object_chunks VALUES (1, x'aa', 0, x'01'), (1, x'aa', 1, x'02'), (1, x'aa', 2, x'03'), (2, x'bb', 0, x'02')",
          "PRAGMA user_version = 9"
        ],
        do: :ok = Exqlite.Sqlite3.execute(conn, sql)

    :ok = Exqlite.Sqlite3.close(conn)

    {:ok, conn} = Index.init(path: path)

    {:ok, statement} =
      Exqlite.Sqlite3.prepare(conn, "SELECT ns, idx, start FROM object_chunks ORDER BY ns, idx")

    assert {:ok, [[1, 0, 0], [1, 1, 100], [1, 2, 350], [2, 0, 0]]} =
             Exqlite.Sqlite3.fetch_all(conn, statement)

    :ok = Exqlite.Sqlite3.release(conn, statement)
    :ok = Exqlite.Sqlite3.close(conn)
  end

  test "the file address does not depend on how the bytes arrived" do
    ns = ns()
    data = :crypto.strong_rand_bytes(700_000)

    {:ok, %{hash: a}} = put(ns, data, 4096)
    {:ok, %{hash: b}} = put(ns, data, 333_333)
    {:ok, %{hash: c}} = put(ns(), data, 700_000)
    assert a == b and b == c
  end

  defp chunks_of(ns, hash) do
    for [chunk] <-
          Index.query("SELECT chunk FROM object_chunks WHERE ns = ?1 AND object = ?2", [
            ns,
            {:blob, hash}
          ]),
        do: chunk
  end

  defp stored?(chunk),
    do: Index.query("SELECT 1 FROM chunks WHERE hash = ?1", [{:blob, chunk}]) != []

  test "chunks are shared by all namespaces, files are not" do
    {ns1, ns2} = {ns(), ns()}
    common = :crypto.strong_rand_bytes(1_000_000)
    {:ok, %{hash: hash}} = put(ns1, common)
    [[before]] = Index.query("SELECT COUNT(*) FROM chunks")
    {:ok, _} = put(ns1, common <> "tail")
    [[same_ns]] = Index.query("SELECT COUNT(*) FROM chunks")
    {:ok, %{hash: ^hash}} = put(ns2, common)
    [[other_ns]] = Index.query("SELECT COUNT(*) FROM chunks")

    assert same_ns - before <= 2
    assert other_ns == same_ns

    # Файл — у каждого неймспейса свой: ссылки, сборщик и доступ — по отдельности.
    assert {:ok, %{refs: 1}} = Store.ref(ns2, hash)
    assert {:ok, %{refs: 0}} = Store.stat(ns1, hash)
    Store.collect(-1)
    assert :not_found = Store.stat(ns1, hash)
    assert read(ns2, hash, 0, 999_999) == common
    assert Enum.all?(chunks_of(ns2, hash), &stored?/1)

    {:ok, _} = Store.unref(ns2, hash)
    shared = chunks_of(ns2, hash)
    Store.collect(-1)
    refute Enum.any?(shared, &stored?/1)
  end

  test "an upload over the limit is cut off" do
    assert {:error, :too_large} = put(ns(), :crypto.strong_rand_bytes(300_000), 50_000, 200_000)
  end

  test "chunks start on 4 KiB boundaries" do
    ns = ns()
    {:ok, %{hash: hash}} = put(ns, :crypto.strong_rand_bytes(500_000))

    offsets =
      Index.query(
        "SELECT c.offset FROM object_chunks m JOIN chunks c ON c.hash = m.chunk WHERE m.ns = ?1 AND m.object = ?2",
        [ns, {:blob, hash}]
      )

    assert offsets != []
    assert Enum.all?(offsets, fn [offset] -> rem(offset, 4096) == 0 end)
  end

  test "detects the type from the bytes, never as HTML" do
    ns = ns()

    {:ok, %{mime: png}} =
      put(ns, <<0x89, "PNG", 0x0D, 0x0A, 0x1A, 0x0A>> <> :crypto.strong_rand_bytes(100))

    {:ok, %{mime: html}} = put(ns, "<html><script>alert(1)</script></html>")
    {:ok, %{mime: text}} = put(ns, "просто текст")
    assert png == "image/png"
    assert html == "application/octet-stream"
    assert text == "text/plain; charset=utf-8"
  end

  test "references keep a file; the collector takes it once the last one is gone" do
    ns = ns()
    {:ok, %{hash: kept}} = put(ns, :crypto.strong_rand_bytes(200_000))
    {:ok, %{hash: gone}} = put(ns, :crypto.strong_rand_bytes(200_000))
    {:ok, %{refs: 1}} = Store.ref(ns, kept)
    {:ok, %{refs: 2}} = Store.ref(ns, kept)
    {:ok, %{refs: 1}} = Store.unref(ns, kept)

    Store.collect(-1)
    assert {:ok, _} = Store.stat(ns, kept)
    assert :not_found = Store.stat(ns, gone)

    assert Index.query("SELECT 1 FROM object_chunks WHERE ns = ?1 AND object = ?2", [
             ns,
             {:blob, gone}
           ]) == []

    {:ok, %{refs: 0}} = Store.unref(ns, kept)
    chunks = chunks_of(ns, kept)
    Store.collect(-1)
    assert :not_found = Store.stat(ns, kept)
    refute Enum.any?(chunks, &stored?/1)
  end

  test "a chunk shared by two files outlives the first of them" do
    ns = ns()
    common = :crypto.strong_rand_bytes(600_000)
    {:ok, %{hash: a}} = put(ns, common)
    {:ok, %{hash: b}} = put(ns, common <> :crypto.strong_rand_bytes(300_000))
    {:ok, _} = Store.ref(ns, b)
    Store.collect(-1)
    assert :not_found = Store.stat(ns, a)
    assert read(ns, b, 0, 599_999) == common
  end

  test "compaction moves live chunks out of mostly dead shards" do
    ns = ns()

    # Шард в тестах — 1 МБ: несколько файлов закроют пару шардов.
    files = for _ <- 1..6, do: elem(put(ns, :crypto.strong_rand_bytes(400_000)), 1)
    [keep | drop] = files
    {:ok, _} = Store.ref(ns, keep.hash)
    Store.collect(-1)

    planned =
      Kitsunebi.ReadPool.read(fn q -> Store.stream(ns, keep.hash, 0, keep.size - 1, q) end)

    original = read(ns, keep.hash, 0, keep.size - 1)

    # Пока идёт бэкап (метка в каталоге данных), старые шарды остаются: копия найдёт их куски.
    hold = Path.join(Application.fetch_env!(:kitsunebi, :data_dir), ".backup-hold")
    File.write!(hold, "")
    moved = Store.compact(0.9, 0)
    assert moved != []
    for shard <- moved, do: assert(File.exists?(Shards.path(shard)))

    # Метка старше суток не действует: бэкап, оставивший её, давно кончился. Старые шарды удаляются
    # в следующий проход (здесь — сразу: `retire_after` 0).
    File.touch!(hold, System.os_time(:second) - 2 * 86_400)

    # Удержание для снимков бэкапа (Р346) — только в S3: на диске restic хранит старые шарды сам.
    keep_since = Path.join(Application.fetch_env!(:kitsunebi, :data_dir), ".backup-keep-since")
    File.write!(keep_since, "#{System.os_time(:second) - 60}")
    assert Store.backup_keep_since() == nil
    Store.compact(0.9, 0)
    File.rm!(hold)
    File.rm!(keep_since)
    assert Enum.join(planned) == original
    assert read(ns, keep.hash, 0, keep.size - 1) == original
    for shard <- moved, do: refute(File.exists?(Shards.path(shard)))
    assert length(drop) == 5
  end
end

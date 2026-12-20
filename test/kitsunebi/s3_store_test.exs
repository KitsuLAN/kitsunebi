# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.S3StoreTest do
  @moduledoc """
  Р345: хранение в S3 — шарды уходят объектами до подтверждения загрузки, чтение — частями объекта
  и из кеша, сбой S3 — повтор, а не выдержал — загрузка не подтверждена; сжатие удаляет объекты;
  перенос с диска. Каждый тест после себя возвращает шарды на диск: остальные тесты — без S3.
  """
  use ExUnit.Case, async: false

  alias Kitsunebi.{FakeS3, Index, Shards, Store}
  alias Kitsunebi.Shards.Cache

  defp ns, do: Index.ns_key("kitsulan:test", "s3:#{System.unique_integer([:positive])}")

  # Случайные байты: повтор куска с другими тестами (дедупликация) связал бы их шарды.
  defp random(size), do: :crypto.strong_rand_bytes(size)

  defp put(ns, data) do
    up = Store.upload(ns, 1_000_000_000)
    {:ok, up} = Store.feed(up, data)
    Store.finish(up)
  end

  defp read(ns, hash, first, last), do: ns |> Store.stream(hash, first, last) |> Enum.join()

  defp restart_shards do
    :ok = Supervisor.terminate_child(Kitsunebi.Supervisor, Shards)
    {:ok, _} = Supervisor.restart_child(Kitsunebi.Supervisor, Shards)
  end

  defp shard_objects,
    do: FakeS3.objects() |> Map.keys() |> Enum.filter(&String.starts_with?(&1, "node/shards/"))

  # Тест в режиме S3 и возврат: объекты шардов — снова файлами, узел — снова на диске.
  defp with_s3(fun) do
    {server, config} = FakeS3.start()
    Application.put_env(:kitsunebi, :s3, config)
    Application.put_env(:kitsunebi, :s3_retry_ms, [20])

    # Повторы самого Req — прочь: отказы S3 видны отдаче шарда сразу.
    Application.put_env(:kitsunebi, :s3_request_retries, 0)
    restart_shards()

    try do
      fun.()
    after
      :ok = Shards.sync()

      for {"node/shards/" <> id, data} <- FakeS3.objects() do
        File.write!(Shards.path(String.to_integer(id)), data)
      end

      Application.delete_env(:kitsunebi, :s3)
      Application.delete_env(:kitsunebi, :s3_retry_ms)
      Application.delete_env(:kitsunebi, :s3_request_retries)
      restart_shards()
      Supervisor.stop(server)
    end
  end

  test "cold S3 outage records a failed retention report and preserves both revisions" do
    alias Kitsunebi.{SnapshotRules, SnapshotRuns, SnapshotScheduler, Snapshots}
    issuer = Kitsunebi.Passport.issuer(:crypto.strong_rand_bytes(32))
    old = Application.get_env(:kitsunebi, :trusted_issuers)
    Application.put_env(:kitsunebi, :trusted_issuers, [issuer])
    ns = Kitsunebi.Quota.bind(issuer, "test")

    on_exit(fn ->
      Application.put_env(:kitsunebi, :trusted_issuers, old || [])
      Index.query("DELETE FROM snapshot_policies WHERE ns=?1", [ns])
    end)

    with_s3(fn ->
      for i <- 0..1 do
        body =
          Jason.encode!(%{
            format: "kitsunebi-release/1",
            name: "scheduled",
            version: "#{System.unique_integer([:positive])}",
            files: [],
            includes: []
          })

        {:ok, %{hash: hash}} = put(ns, body)
        hex = Base.encode16(hash, case: :lower)

        assert {:created, _} =
                 Snapshots.publish(
                   ns,
                   "main",
                   %{"sub" => "test", "resource" => "blake3:" <> hex},
                   %{"operation" => "op#{i}", "expected" => i, "manifest" => hex}
                 )
      end

      now = (div(System.system_time(:second), 86400) + 1) * 86400

      config = %{
        "mode" => "report",
        "policy" => %{"keep_last" => 1},
        "schedule" => %{"period" => "daily", "at_utc" => "00:00", "window_minutes" => 60}
      }

      assert {:ok, _} = SnapshotRules.change(ns, "", "admin", :create, config)
      restart_shards()
      gets = FakeS3.count("GET")
      FakeS3.fail_next(5)

      try do
        SnapshotScheduler.tick(fn -> now end)

        assert {:ok, %{runs: [%{status: "failed", reason: "storage_error", summary: nil}]}} =
                 SnapshotRuns.list(ns, "", "")

        assert FakeS3.count("GET") > gets
        assert [[2]] == Index.query("SELECT count(*) FROM snapshot_revisions WHERE ns=?1", [ns])
      after
        FakeS3.fail_next(0)
      end
    end)
  end

  test "загрузка подтверждена — байты уже в S3; чтение — частью объекта, повтор — из кеша" do
    with_s3(fn ->
      ns = ns()
      data = random(300_000)
      {:ok, %{hash: hash}} = put(ns, data)

      # Шард — объект S3, его файла на диске нет, в индексе он закрыт и с длиной.
      [key | _] = shard_objects()
      id = key |> String.trim_leading("node/shards/") |> String.to_integer()
      refute File.exists?(Shards.path(id))
      assert [[1, length]] = Index.query("SELECT sealed, length FROM shards WHERE id = ?1", [id])
      assert length > 0

      gets = FakeS3.count("GET")
      assert read(ns, hash, 0, 299_999) == data
      assert FakeS3.count("GET") > gets

      # Тот же диапазон снова — из кеша, без запросов.
      gets = FakeS3.count("GET")
      assert read(ns, hash, 1_000, 200_000) == binary_part(data, 1_000, 199_001)
      assert FakeS3.count("GET") == gets
      assert Cache.bytes() > 0
    end)
  end

  test "S3 не ответил — повтор; не выдержал пяти попыток — загрузка не подтверждена" do
    with_s3(fn ->
      ns = ns()
      FakeS3.fail_next(2)
      data = random(50_000)
      assert {:ok, %{hash: hash}} = put(ns, data)
      assert read(ns, hash, 0, 49_999) == data

      # Пять неудач подряд: ждущий получает отказ, отдача повторяется дальше и потом удаётся.
      # Шестая неудача — на проверку номера следующего шарда (HEAD, Р346): отдача шарда сама — пять раз.
      FakeS3.fail_next(6)
      assert {:error, :storage} = put(ns(), random(20_000))
      Process.sleep(200)
      assert :ok = Shards.sync()
    end)
  end

  test "пакет не виден до успешной синхронизации с S3, повтор сохраняет оба объекта" do
    with_s3(fn ->
      ns = ns()

      entries =
        for size <- [256, 4096] do
          data = random(size)
          {Kitsunebi.Native.blake3_hash(data), data}
        end

      FakeS3.fail_next(6)
      assert {:error, :storage} = Store.put_batch(ns, entries)
      for {hash, _} <- entries, do: assert(Store.stat(ns, hash) == :not_found)
      FakeS3.fail_next(0)
      assert :ok = Shards.sync()
      assert {:ok, [_, _]} = Store.put_batch(ns, entries)
      for {hash, data} <- entries, do: assert(read(ns, hash, 0, byte_size(data) - 1) == data)
    end)
  end

  test "большая загрузка — несколько шардов, загрузка ждёт все" do
    with_s3(fn ->
      ns = ns()

      # Шард в тестах — 1 МиБ: 3 МиБ лягут в несколько объектов.
      data = random(3 * 1024 * 1024)
      {:ok, %{hash: hash}} = put(ns, data)
      assert length(shard_objects()) >= 3
      assert read(ns, hash, 2_000_000, 2_100_000) == binary_part(data, 2_000_000, 100_001)
      assert Index.query("SELECT COUNT(*) FROM shards WHERE sealed = 0 AND length > 0") == [[0]]
    end)
  end

  test "чтение — сериями: один запрос на шард, а не на каждый кусок" do
    with_s3(fn ->
      ns = ns()
      data = random(3 * 1024 * 1024)
      {:ok, %{hash: hash}} = put(ns, data)

      [[chunks, shards]] =
        Index.query(
          "SELECT COUNT(*), COUNT(DISTINCT c.shard) FROM object_chunks oc JOIN chunks c ON c.hash = oc.chunk WHERE oc.ns = ?1 AND oc.object = ?2",
          [ns, {:blob, hash}]
        )

      gets = FakeS3.count("GET")
      assert read(ns, hash, 0, byte_size(data) - 1) == data
      assert FakeS3.count("GET") - gets == shards
      assert chunks > 3 * shards
    end)
  end

  test "сжатие: переехавшие куски — в новом объекте, старый объект удалён" do
    with_s3(fn ->
      ns = ns()
      keep = random(40_000)
      drop = random(600_000)

      # Оба файла — в одном шарде: куски второго дописаны до того, как первый подтверждён (хвост
      # первого ляжет после них).
      {:ok, a} = Store.feed(Store.upload(ns, 1_000_000_000), keep)
      {:ok, b} = Store.feed(Store.upload(ns, 1_000_000_000), drop)
      {:ok, %{hash: keep_hash}} = Store.finish(a)
      {:ok, %{hash: drop_hash}} = Store.finish(b)

      shards_of = fn hash ->
        Index.query(
          "SELECT DISTINCT c.shard FROM object_chunks oc JOIN chunks c ON c.hash = oc.chunk " <>
            "WHERE oc.ns = ?1 AND oc.object = ?2",
          [ns, {:blob, hash}]
        )
      end

      [[shard]] = shards_of.(keep_hash)
      assert [shard] in shards_of.(drop_hash)
      before = MapSet.new(shard_objects())

      # Куски второго файла «умирают»: их строки — прочь, как после сборки.
      Index.query(
        "DELETE FROM chunks WHERE hash IN (SELECT chunk FROM object_chunks WHERE ns = ?1 AND object = ?2) " <>
          "AND hash NOT IN (SELECT chunk FROM object_chunks WHERE ns = ?1 AND object = ?3)",
        [ns, {:blob, drop_hash}, {:blob, keep_hash}]
      )

      planned = Kitsunebi.ReadPool.read(fn q -> Store.stream(ns, keep_hash, 0, 39_999, q) end)
      assert shard in Store.compact(0.99, 0)
      [[moved_to]] = shards_of.(keep_hash)
      assert moved_to != shard
      refute ("node/" <> Kitsunebi.S3.shard_key(shard)) in shard_objects()
      assert ("node/" <> Kitsunebi.S3.shard_key(moved_to)) in shard_objects()
      refute ("node/" <> Kitsunebi.S3.shard_key(moved_to)) in before
      assert Enum.join(planned) == keep
      assert read(ns, keep_hash, 0, 39_999) == keep
    end)
  end

  test "удержание для бэкапа: объект держится, пока его может найти хранимый снимок (Р346)" do
    with_s3(fn ->
      ns = ns()
      keep = random(40_000)
      drop = random(600_000)
      {:ok, a} = Store.feed(Store.upload(ns, 1_000_000_000), keep)
      {:ok, b} = Store.feed(Store.upload(ns, 1_000_000_000), drop)
      {:ok, %{hash: keep_hash}} = Store.finish(a)
      {:ok, %{hash: drop_hash}} = Store.finish(b)

      [[shard]] =
        Index.query(
          "SELECT DISTINCT c.shard FROM object_chunks oc JOIN chunks c ON c.hash = oc.chunk " <>
            "WHERE oc.ns = ?1 AND oc.object = ?2",
          [ns, {:blob, keep_hash}]
        )

      Index.query(
        "DELETE FROM chunks WHERE hash IN (SELECT chunk FROM object_chunks WHERE ns = ?1 AND object = ?2) " <>
          "AND hash NOT IN (SELECT chunk FROM object_chunks WHERE ns = ?1 AND object = ?3)",
        [ns, {:blob, drop_hash}, {:blob, keep_hash}]
      )

      # Самый старый хранимый снимок — минуту назад: шард, списанный сейчас, он ещё находит.
      file = Path.join(Application.fetch_env!(:kitsunebi, :data_dir), ".backup-keep-since")
      now = System.system_time(:second)
      File.write!(file, "#{now - 60}\n")

      try do
        assert Store.backup_keep_since() == now - 60
        assert shard in Store.compact(0.99, 0)
        assert ("node/" <> Kitsunebi.S3.shard_key(shard)) in shard_objects()
        assert [[_]] = Index.query("SELECT retired_at FROM shards WHERE id = ?1", [shard])
        assert Store.backup_kept_bytes() > 0

        # Снимки стали новее списания (с запасом): объект больше никому не нужен.
        File.write!(file, "#{now + 7_200}")
        Store.compact(0.99, 0)
        refute ("node/" <> Kitsunebi.S3.shard_key(shard)) in shard_objects()
        assert Index.query("SELECT id FROM shards WHERE id = ?1", [shard]) == []
        assert Store.backup_kept_bytes() == 0
        assert read(ns, keep_hash, 0, 39_999) == keep
      after
        File.rm(file)
      end
    end)
  end

  test "номер шарда, занятый объектом в корзине, не берётся: индекс восстановлен из старого снимка (Р346)" do
    with_s3(fn ->
      # Текущий шард пуст; в корзине уже лежит объект с его номером и со следующим — их записал узел
      # после снимка, из которого восстановлен индекс.
      [[active]] = Index.query("SELECT id FROM shards WHERE sealed = 0 ORDER BY id DESC LIMIT 1")
      foreign = :crypto.strong_rand_bytes(1_000)

      # И в кеше — кусок шарда со следующим свободным номером, от прежней ветки: новому шарду он чужой.
      cache =
        Path.join([Application.fetch_env!(:kitsunebi, :data_dir), "cache", "#{active + 2}-0-10"])

      File.mkdir_p!(Path.dirname(cache))
      File.write!(cache, "0123456789")

      for id <- [active, active + 1] do
        :ok = FakeS3.put("node/" <> Kitsunebi.S3.shard_key(id), foreign)
      end

      restart_shards()

      ns = ns()
      data = random(50_000)
      {:ok, %{hash: hash}} = put(ns, data)

      [[shard]] =
        Index.query(
          "SELECT MIN(c.shard) FROM object_chunks oc JOIN chunks c ON c.hash = oc.chunk " <>
            "WHERE oc.ns = ?1 AND oc.object = ?2",
          [ns, {:blob, hash}]
        )

      assert shard > active + 1
      refute File.exists?(cache)
      assert Index.query("SELECT id FROM shards WHERE id = ?1", [active]) == []
      assert FakeS3.objects()["node/" <> Kitsunebi.S3.shard_key(active)] == foreign
      assert FakeS3.objects()["node/" <> Kitsunebi.S3.shard_key(active + 1)] == foreign
      assert read(ns, hash, 0, 49_999) == data

      # Чужие объекты — не шарды узла: после теста их не возвращать на диск.
      FakeS3.delete("node/" <> Kitsunebi.S3.shard_key(active))
      FakeS3.delete("node/" <> Kitsunebi.S3.shard_key(active + 1))
    end)
  end

  # Начать круг проверки целостности с начала (место обхода — в публичной таблице процесса).
  defp scrub_from_start, do: :ets.insert(Kitsunebi.Scrub, {:cursor, {0, -1}})

  test "проверка целостности в S3: серией на шард, сам объект в корзине, кеш не трогает (Р347)" do
    with_s3(fn ->
      ns = ns()
      data = random(3 * 1024 * 1024)
      {:ok, %{hash: hash}} = put(ns, data)

      [[chunks, shards]] =
        Index.query(
          "SELECT COUNT(*), COUNT(DISTINCT c.shard) FROM object_chunks oc JOIN chunks c ON c.hash = oc.chunk " <>
            "WHERE oc.ns = ?1 AND oc.object = ?2",
          [ns, {:blob, hash}]
        )

      # Первый кусок прочитан — он в кеше, верный. В корзине его байт испорчен: проверка должна найти.
      assert read(ns, hash, 0, 1_000) == binary_part(data, 0, 1_001)

      [[chunk, shard, offset]] =
        Index.query(
          "SELECT c.hash, c.shard, c.offset FROM object_chunks oc JOIN chunks c ON c.hash = oc.chunk " <>
            "WHERE oc.ns = ?1 AND oc.object = ?2 AND oc.idx = 0",
          [ns, {:blob, hash}]
        )

      key = "node/" <> Kitsunebi.S3.shard_key(shard)
      object = FakeS3.objects()[key]
      <<head::binary-size(^offset + 10), byte, tail::binary>> = object
      :ok = FakeS3.put(key, <<head::binary, Bitwise.bxor(byte, 0xFF), tail::binary>>)
      cache = Cache.bytes()

      scrub_from_start()
      gets = FakeS3.count("GET")
      assert chunk in Kitsunebi.Scrub.run(1_000_000_000_000)

      # По запросу на объект в корзине: шарды файла и его дерева BLAKE3 (оно бывает в отдельном шарде).
      assert FakeS3.count("GET") - gets == length(shard_objects())
      assert chunks > 3 * shards
      assert Cache.bytes() == cache

      :ok = FakeS3.put(key, object)
      Index.query("DELETE FROM damaged")
    end)
  end

  test "проверка целостности: S3 не ответил — не порча, проход продолжается с того же места (Р347)" do
    with_s3(fn ->
      ns = ns()
      {:ok, %{hash: hash}} = put(ns, random(2 * 1024 * 1024))

      [[first]] =
        Index.query(
          "SELECT MIN(c.shard) FROM object_chunks oc JOIN chunks c ON c.hash = oc.chunk " <>
            "WHERE oc.ns = ?1 AND oc.object = ?2",
          [ns, {:blob, hash}]
        )

      # Куски этого файла; чужие испорченные куски других тестов на диске проверку не касаются.
      mine =
        "SELECT oc.chunk FROM object_chunks oc WHERE oc.ns = ?1 AND oc.object = ?2"
        |> Index.query([ns, {:blob, hash}])
        |> MapSet.new(fn [chunk] -> chunk end)

      damaged_mine = fn ->
        "SELECT chunk FROM damaged" |> Index.query() |> Enum.count(fn [c] -> c in mine end)
      end

      scrub_from_start()
      FakeS3.fail_next(1_000)
      found = Kitsunebi.Scrub.run(1_000_000_000_000)
      refute Enum.any?(found, &(&1 in mine))
      assert damaged_mine.() == 0
      assert [{:cursor, {shard, _}}] = :ets.lookup(Kitsunebi.Scrub, :cursor)
      assert shard < first

      # Хранилище вернулось — круг дочитывается с того же места и заканчивается.
      FakeS3.fail_next(0)
      gets = FakeS3.count("GET")
      found = Kitsunebi.Scrub.run(1_000_000_000_000)
      refute Enum.any?(found, &(&1 in mine))
      assert damaged_mine.() == 0
      assert FakeS3.count("GET") > gets
      assert [{:cursor, {0, -1}}] = :ets.lookup(Kitsunebi.Scrub, :cursor)
      Index.query("DELETE FROM damaged")
    end)
  end

  test "перенос с диска: старые шарды уходят в S3, файлы — прочь, чтение — из S3" do
    ns = ns()

    # Ещё на диске, и больше шарда (в тестах — 1 МиБ): первый шард закрыт на диске — его перенесёт
    # `migrate_to_s3/0`; незакрытый хвост уходит в S3 уже при запуске узла с S3.
    data = random(1_500_000)
    {:ok, %{hash: hash}} = put(ns, data)

    [[sealed]] =
      Index.query(
        "SELECT MIN(c.shard) FROM object_chunks oc JOIN chunks c ON c.hash = oc.chunk " <>
          "WHERE oc.ns = ?1 AND oc.object = ?2",
        [ns, {:blob, hash}]
      )

    assert File.exists?(Shards.path(sealed))

    with_s3(fn ->
      assert {:ok, count} = Shards.migrate_to_s3()
      assert count >= 1
      assert ("node/" <> Kitsunebi.S3.shard_key(sealed)) in shard_objects()

      for "node/shards/" <> id <- shard_objects(),
          do: refute(File.exists?(Shards.path(String.to_integer(id))))

      # Куски, записанные на диск, выровнены по 4 КиБ: промежутки не рвут серию — один запрос.
      # Начало файла может попасть в хвост шарда предыдущего теста.
      # Берём несколько последовательных чанков внутри одного шарда.
      [[first, stop]] =
        Index.query(
          """
          SELECT min(m.start), max(m.start+c.size) FROM object_chunks m
          JOIN chunks c ON c.hash=m.chunk
          WHERE m.ns=?1 AND m.object=?2 GROUP BY c.shard
          HAVING count(*)>=2 ORDER BY sum(c.size) DESC LIMIT 1
          """,
          [ns, {:blob, hash}]
        )

      gets = FakeS3.count("GET")
      assert read(ns, hash, first, stop - 1) == binary_part(data, first, stop - first)
      assert FakeS3.count("GET") - gets == 1
      assert read(ns, hash, 0, 1_499_999) == data
    end)
  end
end

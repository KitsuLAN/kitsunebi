# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Index do
  @moduledoc """
  Метаданные хранилища в SQLite: объекты (файлы) неймспейсов, их манифесты, куски и шарды.

  - `objects` — файл неймспейса: BLAKE3 всего содержимого, размер, тип, число ссылок ядра (Р205),
    когда загружен и когда снята последняя ссылка (для сборщика). У большого файла (Ш6г) — до
    какого срока держать копию (`hold_until`), сколько закрепов (`pins`) и есть ли копия на узле
    (`on_node`): отпущенный файл живёт торрентом, его манифест пуст. Порог здоровья роя — по правилу
    размещения ядра (`healthy_people`, Ш6е).
  - `object_chunks` — манифест: куски файла по порядку и с какого байта файла каждый (`start`): диапазон
    читается по индексу, не перебором всего манифеста.
  - `chunks` — кусок, один на весь узел (Р214): где лежит в шардах и сколько манифестов любых
    неймспейсов на него ссылается. Неймспейсы делят байты, но не файлы: файл и доступ к нему — по
    неймспейсу, загружают его всегда целиком.
  - `shards` — длина шарда, подтверждённая `fsync`: всё дальше неё после сбоя — мусор.
  - `torrents` и `torrent_infos` — хеши кусков торрента файла и его словари `info` по именам (Ш6б):
    по содержимому, не по неймспейсу; уходят вместе с последним объектом с таким содержимым.
  - `previews` — превью ссылок по адресу (Ш6в): карточка или «превью нет», со сроком.
  - `probes` — история проб для статистики. Активные подтверждения живут в ETS трекера.
  - `settings` — настройки узла, которые меняет администратор KitsuLAN (Р299, `Kitsunebi.Settings`):
    имя и значение в JSON.
  - `outboards` и `outboard_chunks` — дерево BLAKE3 файла для проверяемой раздачи (Р301): размер и
    куски, как у манифеста файла. По содержимому, не по неймспейсу; уходит вместе с последним
    объектом с таким содержимым.
  - `damaged` — куски, чьи байты на диске не сошлись с их BLAKE3 (Р301): при чтении или фоновой
    проверке (`Kitsunebi.Scrub`); когда нашли.
  - `tracked` — чужие торренты, чей рой узел сводит в неймспейсе (Р357 KitsuLAN): хеш анонса (v1 или
    усечённый до 20 байтов v2), общий рой гибрида, ссылки ядра (по сообщению — одна).
  - `public_namespaces` — публичные неймспейсы (Р307 KitsuLAN): их файлы читаются без паспорта, по
    адресу. Подписант и имя — чтобы показать и найти неймспейс по имени; с какого времени публичный.
  - `releases` — указатели релизов публичных неймспейсов (Р307, `Kitsunebi.Release`): название,
    номер, адрес манифеста (у отозванного — нет) и сам подписанный указатель, как его прислали.
  - `release_sources` — список источников публичного неймспейса (В3): номер и сам документ.
  - `mirror_files` — что держит релиз зеркала (`Kitsunebi.Mirror`): файлы последней взятой версии.

  Ключ неймспейса — от подписанта паспорта и имени (`ns_key/2`, Р300), в SQLite — знаковое 64-битное. Записи упорядочены одним
  процессом. Для планов скачивания есть отдельные читатели WAL (ReadPool).
  """

  use GenServer

  alias Exqlite.Sqlite3

  # Версия 1 — куски по неймспейсам. Версия 2 (Р214): куски общие; из копий одного куска остаётся
  # одна, остальные байты — мусор для компакции; ссылки пересчитываются по манифестам. Версия 3 —
  # торренты (Ш6б), 4 — превью ссылок (Ш6в): новые таблицы, старые не меняются. 5 — удержание
  # копий (Ш6г): у `objects` — срок, закрепы и есть ли копия. 6 — пробы раздающих (Ш6д). 7 — порог
  # здоровья роя у объекта (Ш6е). 8 — настройки узла (Р299): новая таблица. 9 — дерево BLAKE3
  # файла (Р301): новые таблицы. 10 — у куска манифеста его начало в файле (Р305): старые манифесты
  # дополняются при запуске. 11 — публичные неймспейсы (Р307): новая таблица и поиск объекта по
  # содержимому. 12 — указатели релизов (Р307): новая таблица. 13 — списки
  # источников (В3): новая таблица. 14 — файлы релизов зеркала (В3): новая таблица.
  # Версия 15 — три таблицы WITHOUT ROWID, единый ключ удержаний.
  alias Kitsunebi.Index.Migration
  @version Migration.version()

  @schema [
    """
    CREATE TABLE IF NOT EXISTS lan_replicas (
      hash BLOB PRIMARY KEY, size INTEGER NOT NULL, expires INTEGER NOT NULL)
    """,
    """
    CREATE TABLE IF NOT EXISTS objects (
      ns INTEGER NOT NULL, hash BLOB NOT NULL, size INTEGER NOT NULL, mime TEXT NOT NULL,
      refs INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, released_at INTEGER,
      meta TEXT, hold_until INTEGER, pins INTEGER NOT NULL DEFAULT 0,
      on_node INTEGER NOT NULL DEFAULT 1, healthy_people INTEGER, PRIMARY KEY (ns, hash))
    """,
    """
    CREATE TABLE IF NOT EXISTS chunks (
      hash BLOB NOT NULL PRIMARY KEY, shard INTEGER NOT NULL, offset INTEGER NOT NULL,
      size INTEGER NOT NULL, refs INTEGER NOT NULL DEFAULT 0)
    """,
    # Куски по месту (Р347): проверка целостности и сжатие идут по шарду и смещению.
    "CREATE INDEX IF NOT EXISTS chunks_by_location ON chunks (shard, offset)",
    "DROP INDEX IF EXISTS chunks_by_shard",
    """
    CREATE TABLE IF NOT EXISTS torrents (
      hash BLOB NOT NULL PRIMARY KEY, piece_length INTEGER NOT NULL, size INTEGER NOT NULL,
      v1 BLOB NOT NULL, v3 BLOB NOT NULL, layer BLOB NOT NULL, root BLOB NOT NULL)
    """,
    """
    CREATE TABLE IF NOT EXISTS torrent_infos (
      hash BLOB NOT NULL, name TEXT NOT NULL, info BLOB NOT NULL, v1 BLOB NOT NULL,
      v2 BLOB NOT NULL, v2_short BLOB NOT NULL, PRIMARY KEY (hash, name))
    """,
    "CREATE INDEX IF NOT EXISTS torrent_infos_v1 ON torrent_infos (v1)",
    "CREATE INDEX IF NOT EXISTS torrent_infos_v2 ON torrent_infos (v2_short)",
    """
    CREATE TABLE IF NOT EXISTS probes (
      hash BLOB NOT NULL, person TEXT NOT NULL, at INTEGER NOT NULL, ok INTEGER NOT NULL,
      PRIMARY KEY (hash, person))
    """,
    """
    CREATE TABLE IF NOT EXISTS previews (
      url TEXT NOT NULL PRIMARY KEY, result TEXT NOT NULL, expires_at INTEGER NOT NULL)
    """,
    "CREATE TABLE IF NOT EXISTS settings (name TEXT NOT NULL PRIMARY KEY, value TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS damaged (chunk BLOB NOT NULL PRIMARY KEY, found_at INTEGER NOT NULL)",
    # Чужие торренты в роях неймспейсов (Р357 KitsuLAN): хеш, по которому анонсируются (v1 или усечённый v2),
    # общий рой гибрида и ссылки ядра.
    """
    CREATE TABLE IF NOT EXISTS tracked (
      ns INTEGER NOT NULL, info_hash BLOB NOT NULL, swarm BLOB NOT NULL, refs INTEGER NOT NULL,
      created_at INTEGER NOT NULL, PRIMARY KEY (ns, info_hash))
    """,
    """
    CREATE TABLE IF NOT EXISTS outboard_chunks (
      hash BLOB NOT NULL, idx INTEGER NOT NULL, chunk BLOB NOT NULL, PRIMARY KEY (hash, idx))
    """,
    """
    CREATE TABLE IF NOT EXISTS shards (
      id INTEGER PRIMARY KEY, length INTEGER NOT NULL, sealed INTEGER NOT NULL DEFAULT 0,
      retired_at INTEGER)
    """,
    """
    CREATE TABLE IF NOT EXISTS public_namespaces (
      ns INTEGER NOT NULL PRIMARY KEY, issuer TEXT NOT NULL, name TEXT NOT NULL,
      since INTEGER NOT NULL)
    """,
    "CREATE INDEX IF NOT EXISTS objects_by_hash ON objects (hash)",
    "CREATE INDEX IF NOT EXISTS public_namespaces_by_name ON public_namespaces (name)",
    """
    CREATE TABLE IF NOT EXISTS releases (
      ns INTEGER NOT NULL, name TEXT NOT NULL, seq INTEGER NOT NULL, manifest BLOB,
      token TEXT NOT NULL, updated_at INTEGER NOT NULL, PRIMARY KEY (ns, name))
    """,
    """
    CREATE TABLE IF NOT EXISTS release_sources (
      ns INTEGER NOT NULL PRIMARY KEY, seq INTEGER NOT NULL, token TEXT NOT NULL,
      updated_at INTEGER NOT NULL)
    """,
    """
    CREATE TABLE IF NOT EXISTS snapshot_policies (
      ns INTEGER NOT NULL, branch TEXT NOT NULL, version INTEGER NOT NULL,
      config TEXT NOT NULL, paused INTEGER NOT NULL CHECK(paused IN (0,1)),
      updated_by TEXT NOT NULL, updated_at INTEGER NOT NULL,
      PRIMARY KEY(ns,branch)) WITHOUT ROWID
    """,
    """
    CREATE TABLE IF NOT EXISTS snapshot_pins (
      ns INTEGER NOT NULL, branch TEXT NOT NULL, revision INTEGER NOT NULL,
      PRIMARY KEY(ns,branch,revision)) WITHOUT ROWID
    """,
    """
    CREATE TABLE IF NOT EXISTS snapshot_pin_versions (
      ns INTEGER NOT NULL, branch TEXT NOT NULL, version INTEGER NOT NULL,
      PRIMARY KEY(ns,branch)) WITHOUT ROWID
    """,
    """
    CREATE TABLE IF NOT EXISTS snapshot_removed (
      ns INTEGER NOT NULL, branch TEXT NOT NULL, operation TEXT NOT NULL,
      PRIMARY KEY(ns,branch,operation)) WITHOUT ROWID
    """,
    """
    CREATE TABLE IF NOT EXISTS snapshot_prunes (
      ns INTEGER NOT NULL, branch TEXT NOT NULL, plan TEXT NOT NULL, removed INTEGER NOT NULL,
      PRIMARY KEY(ns,branch,plan)) WITHOUT ROWID
    """,
    """
    CREATE TABLE IF NOT EXISTS snapshot_revisions (
      ns INTEGER NOT NULL, branch TEXT NOT NULL, revision INTEGER NOT NULL,
      manifest BLOB NOT NULL, author TEXT NOT NULL, created_at INTEGER NOT NULL,
      operation TEXT NOT NULL, restored_from INTEGER,
      PRIMARY KEY (ns, branch, revision), UNIQUE (ns, branch, operation))
    """,
    """
    CREATE TABLE IF NOT EXISTS replica_floors (
      ns INTEGER NOT NULL, name TEXT NOT NULL, seq INTEGER NOT NULL, token TEXT NOT NULL,
      PRIMARY KEY (ns,name))
    """,
    """
    CREATE TABLE IF NOT EXISTS mirror_graphs (
      ns INTEGER NOT NULL, name TEXT NOT NULL, seq INTEGER NOT NULL, PRIMARY KEY (ns, name))
    """,
    """
    CREATE TABLE IF NOT EXISTS mirror_files (
      ns INTEGER NOT NULL, name TEXT NOT NULL, hash BLOB NOT NULL, PRIMARY KEY (ns, name, hash))
    """
  ]

  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, name: __MODULE__)

  @doc """
  Ключ неймспейса для SQLite (Р300): первые 8 байтов BLAKE3 от подписанта паспорта и имени, со
  знаком. Неймспейс привязан к подписанту: у двух инстансов с одним именем — разные неймспейсы, и
  паспорт одного не открывает файлы другого. Хеш криптографический: граница между инстансами не
  зависит от того, подберут ли имя под чужой ключ. Подписант — `kitsulan:<hex>` без нулевого байта,
  разделитель однозначен.
  """
  def ns_key(issuer, name) when is_binary(issuer) and is_binary(name) do
    <<key::signed-64, _::binary>> = Kitsunebi.Native.blake3_hash(issuer <> <<0>> <> name)
    key
  end

  # Замеры отдельными соединениями доступны только в тестовой сборке.
  if Mix.env() == :test do
    defp dispatch(sql, params), do: Kitsunebi.ReaderProbe.query(sql, params)
  else
    defp dispatch(sql, params), do: GenServer.call(__MODULE__, {:query, sql, params}, :infinity)
  end

  @doc "Строки запроса: список списков значений."
  def query(sql, params \\ []), do: dispatch(sql, params)

  # The read-only WAL connections do not own the writer's temporary table.
  @doc false
  def live_bytes do
    [[bytes]] =
      GenServer.call(__MODULE__, {:query, "SELECT total FROM temp.kn_chunk_bytes", []}, :infinity)

    bytes
  end

  @doc """
  Функция получает запросы одной транзакции. SQL из prepared компилируется
  один раз на транзакцию. Все параметры задаются заново при каждом вызове.
  """
  def transaction(fun, prepared \\ []),
    do: GenServer.call(__MODULE__, {:transaction, fun, prepared}, :infinity)

  # Долгий аналитический запрос выполняется в процессе вызывающего,
  # не занимая соединения коротких чтений HTTP.
  def readonly_snapshot(fun, prepared \\ []) do
    path = Path.join(Application.fetch_env!(:kitsunebi, :data_dir), "index.sqlite3")
    {:ok, db} = reader(path)

    try do
      :ok = Sqlite3.execute(db, "BEGIN")
      with_prepared(db, prepared, %{}, fun)
    after
      Sqlite3.close(db)
    end
  end

  defp reader(path) do
    {:ok, conn} = Sqlite3.open(path, mode: :readonly)
    :ok = Sqlite3.execute(conn, "PRAGMA busy_timeout = 5000")
    :ok = Sqlite3.execute(conn, "PRAGMA query_only = ON")
    {:ok, conn}
  end

  @impl true
  def init({:reader, path}), do: reader(path)

  def init(opts) do
    path = Keyword.fetch!(opts, :path)
    File.mkdir_p!(Path.dirname(path))
    {:ok, conn} = Sqlite3.open(path)

    try do
      :ok = Sqlite3.execute(conn, "PRAGMA busy_timeout = 5000")
      :ok = Sqlite3.execute(conn, "PRAGMA foreign_keys = OFF")

      :ok =
        Migration.upgrade!(conn, path, fn ->
          :ok = upgrade(conn)

          Enum.each(
            @schema ++
              Kitsunebi.Updates.schema() ++
              Kitsunebi.SwarmGrant.schema() ++
              Kitsunebi.SnapshotRuns.schema() ++
              Kitsunebi.Quota.schema() ++ Kitsunebi.Replication.schema(),
            fn sql ->
              :ok = Sqlite3.execute(conn, sql)
            end
          )
        end)

      # Only the writer mutates chunks. TEMP objects belong to this connection,
      # roll back with the write, and are rebuilt from committed rows on restart.
      :ok =
        Sqlite3.execute(conn, """
        CREATE TEMP TABLE kn_chunk_bytes (total INTEGER NOT NULL);
        INSERT INTO kn_chunk_bytes SELECT COALESCE(SUM(size),0) FROM main.chunks;
        CREATE TEMP TRIGGER kn_chunk_insert AFTER INSERT ON main.chunks BEGIN
          UPDATE kn_chunk_bytes SET total = total + NEW.size;
        END;
        CREATE TEMP TRIGGER kn_chunk_delete AFTER DELETE ON main.chunks BEGIN
          UPDATE kn_chunk_bytes SET total = total - OLD.size;
        END;
        CREATE TEMP TRIGGER kn_chunk_resize AFTER UPDATE OF size ON main.chunks BEGIN
          UPDATE kn_chunk_bytes SET total = total - OLD.size + NEW.size;
        END;
        """)

      {:ok, conn}
    catch
      kind, reason ->
        Sqlite3.close(conn)
        :erlang.raise(kind, reason, __STACKTRACE__)
    end
  end

  defp upgrade(conn) do
    :ok = shared_chunks(conn)
    :ok = retention(conn)
    :ok = chunk_starts(conn)

    :ok =
      add_column(
        conn,
        7,
        "healthy_people",
        "ALTER TABLE objects ADD COLUMN healthy_people INTEGER"
      )
  end

  # Версия 10: начало каждого куска в файле — сумма размеров кусков перед ним.
  defp chunk_starts(conn) do
    with [[version]] when version < 10 <- run(conn, "PRAGMA user_version", []),
         [_ | _] <- run(conn, "SELECT 1 FROM pragma_table_info('object_chunks')", []),
         [] <-
           run(conn, "SELECT 1 FROM pragma_table_info('object_chunks') WHERE name = 'start'", []) do
      for statement <- [
            "ALTER TABLE object_chunks ADD COLUMN start INTEGER NOT NULL DEFAULT 0",
            """
            UPDATE object_chunks SET start = w.start
            FROM (SELECT m.ns, m.object, m.idx,
                    SUM(c.size) OVER (PARTITION BY m.ns, m.object ORDER BY m.idx) - c.size AS start
                  FROM object_chunks m JOIN chunks c ON c.hash = m.chunk) AS w
            WHERE object_chunks.ns = w.ns AND object_chunks.object = w.object
              AND object_chunks.idx = w.idx
            """
          ],
          do: :ok = Sqlite3.execute(conn, statement)

      :ok
    else
      _ -> :ok
    end
  end

  # Столбец у уже существующей таблицы `objects`, если версия старше `version`.
  defp add_column(conn, version, column, statement) do
    with [[current]] when current < version <- run(conn, "PRAGMA user_version", []),
         [_ | _] <- run(conn, "SELECT 1 FROM pragma_table_info('objects')", []),
         [] <-
           run(conn, "SELECT 1 FROM pragma_table_info('objects') WHERE name = ?1", [column]) do
      Sqlite3.execute(conn, statement)
    else
      _ -> :ok
    end
  end

  # Версия 5: столбцы удержания у уже существующей таблицы `objects`.
  defp retention(conn) do
    with [[version]] when version < 5 <- run(conn, "PRAGMA user_version", []),
         [_ | _] <- run(conn, "SELECT 1 FROM pragma_table_info('objects')", []),
         [] <- run(conn, "SELECT 1 FROM pragma_table_info('objects') WHERE name = 'on_node'", []) do
      for statement <- [
            "ALTER TABLE objects ADD COLUMN hold_until INTEGER",
            "ALTER TABLE objects ADD COLUMN pins INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE objects ADD COLUMN on_node INTEGER NOT NULL DEFAULT 1"
          ],
          do: :ok = Sqlite3.execute(conn, statement)

      :ok
    else
      _ -> :ok
    end
  end

  defp shared_chunks(conn) do
    with [[version]] when version < @version <- run(conn, "PRAGMA user_version", []),
         [_ | _] <- run(conn, "SELECT 1 FROM pragma_table_info('chunks') WHERE name = 'ns'", []) do
      for statement <- [
            """
            CREATE TABLE chunks_v2 (
              hash BLOB NOT NULL PRIMARY KEY, shard INTEGER NOT NULL, offset INTEGER NOT NULL,
              size INTEGER NOT NULL, refs INTEGER NOT NULL DEFAULT 0)
            """,
            "INSERT OR IGNORE INTO chunks_v2 (hash, shard, offset, size) SELECT hash, shard, offset, size FROM chunks",
            "UPDATE chunks_v2 SET refs = (SELECT COUNT(*) FROM object_chunks m WHERE m.chunk = chunks_v2.hash)",
            "DROP TABLE chunks",
            "ALTER TABLE chunks_v2 RENAME TO chunks"
          ],
          do: :ok = Sqlite3.execute(conn, statement)

      :ok
    else
      _ -> :ok
    end
  end

  if Mix.env() == :test do
    @impl true
    def handle_call({:measured, sql, params}, _from, conn) do
      started = System.monotonic_time(:microsecond)
      {elapsed, rows} = :timer.tc(fn -> run(conn, sql, params) end)
      {:reply, {started, elapsed, rows}, conn}
    end
  end

  @impl true
  def handle_call({:query, sql, params}, _from, conn),
    do: {:reply, timed(:query, fn -> run(conn, sql, params) end), conn}

  def handle_call({:snapshot, fun}, _from, conn) do
    :ok = Sqlite3.execute(conn, "BEGIN")

    try do
      result = with_prepared(conn, [], %{}, fun)
      :ok = Sqlite3.execute(conn, "COMMIT")
      {:reply, result, conn}
    rescue
      _ ->
        :ok = Sqlite3.execute(conn, "ROLLBACK")
        {:reply, :reader_unavailable, conn}
    end
  end

  # Замер внутри единственного писателя, от BEGIN до COMMIT или отката,
  # без ожидания в очереди и чтения графов.
  def handle_call({:report_transaction, fun}, _from, conn) do
    {us, {:reply, result, state}} = :timer.tc(fn -> transaction_reply(conn, fun, []) end)
    {:reply, {us, result}, state}
  end

  def handle_call({:transaction, fun, prepared}, _from, conn) do
    timed(:writer, fn -> transaction_reply(conn, fun, prepared) end)
  end

  defp transaction_reply(conn, fun, prepared) do
    try do
      :ok = Sqlite3.execute(conn, "BEGIN IMMEDIATE")
      result = timed(:sql, fn -> with_prepared(conn, prepared, %{}, fun) end)
      :ok = timed(:commit, fn -> Sqlite3.execute(conn, "COMMIT") end)
      {:reply, result, conn}
    rescue
      Kitsunebi.Quota.Exceeded ->
        :ok = Sqlite3.execute(conn, "ROLLBACK")
        {:reply, {:error, :quota}, conn}

      error ->
        Sqlite3.execute(conn, "ROLLBACK")
        {:reply, {:error, transaction_error(error)}, conn}
    catch
      {:rollback, reason} ->
        :ok = Sqlite3.execute(conn, "ROLLBACK")
        {:reply, {:error, reason}, conn}
    end
  end

  # Exqlite возвращает текст SQLite. Ошибка возможна и в step,
  # и при фиксации. SQLITE_FULL иногда сам откатывает транзакцию.
  defp transaction_error(%{__struct__: type, term: {:error, "database or disk is full"}})
       when type in [CaseClauseError, MatchError], do: :storage_full

  defp transaction_error(error), do: error

  @impl true
  def handle_cast({:observe_namespace, ns, issuer}, conn) do
    run(
      conn,
      "INSERT INTO publisher_namespaces(ns,issuer) VALUES (?1,?2) ON CONFLICT(ns) DO NOTHING",
      [ns, issuer]
    )

    {:noreply, conn}
  end

  @impl true
  def terminate(_reason, conn), do: Sqlite3.close(conn)

  defp with_prepared(conn, [], prepared, fun) do
    fun.(fn sql, params ->
      case Map.fetch(prepared, sql) do
        :error ->
          run(conn, sql, params)

        {:ok, statement} ->
          :ok = Sqlite3.reset(statement)
          :ok = Sqlite3.bind(statement, params)
          collect(conn, statement, [])
      end
    end)
  end

  defp with_prepared(conn, [sql | rest], prepared, fun) do
    {:ok, statement} = Sqlite3.prepare(conn, sql)

    try do
      with_prepared(conn, rest, Map.put(prepared, sql, statement), fun)
    after
      Sqlite3.release(conn, statement)
    end
  end

  defp run(conn, sql, params) do
    {:ok, statement} = Sqlite3.prepare(conn, sql)

    try do
      :ok = Sqlite3.bind(statement, params)
      collect(conn, statement, [])
    after
      Sqlite3.release(conn, statement)
    end
  end

  defp collect(conn, statement, rows) do
    case Sqlite3.step(conn, statement) do
      {:row, row} -> collect(conn, statement, [row | rows])
      :done -> Enum.reverse(rows)
    end
  end

  if Mix.env() == :test do
    defp timed(label, fun), do: Kitsunebi.WriteProbe.time(label, fun)
  else
    defp timed(_label, fun), do: fun.()
  end
end

# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Index do
  @moduledoc """
  Метаданные хранилища в SQLite: объекты (файлы) неймспейсов, их манифесты, куски и шарды.

  - `objects` — файл неймспейса: BLAKE3 всего содержимого, размер, тип, число ссылок ядра (Р205),
    когда загружен и когда снята последняя ссылка (для сборщика).
  - `object_chunks` — манифест: куски файла по порядку.
  - `chunks` — кусок неймспейса (дедупликация только внутри неймспейса): где лежит в шардах и
    сколько манифестов на него ссылается.
  - `shards` — длина шарда, подтверждённая `fsync`: всё дальше неё после сбоя — мусор.

  Ключ неймспейса — rapidhash v3 имени (Р17), в SQLite — знаковое 64-битное. Доступ к индексу —
  через один процесс: записи упорядочены, транзакции короткие.
  """

  use GenServer

  alias Exqlite.Sqlite3

  @schema [
    """
    CREATE TABLE IF NOT EXISTS objects (
      ns INTEGER NOT NULL, hash BLOB NOT NULL, size INTEGER NOT NULL, mime TEXT NOT NULL,
      refs INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, released_at INTEGER,
      meta TEXT, PRIMARY KEY (ns, hash))
    """,
    """
    CREATE TABLE IF NOT EXISTS object_chunks (
      ns INTEGER NOT NULL, object BLOB NOT NULL, idx INTEGER NOT NULL, chunk BLOB NOT NULL,
      PRIMARY KEY (ns, object, idx))
    """,
    """
    CREATE TABLE IF NOT EXISTS chunks (
      ns INTEGER NOT NULL, hash BLOB NOT NULL, shard INTEGER NOT NULL, offset INTEGER NOT NULL,
      size INTEGER NOT NULL, refs INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (ns, hash))
    """,
    "CREATE INDEX IF NOT EXISTS chunks_by_shard ON chunks (shard)",
    """
    CREATE TABLE IF NOT EXISTS shards (
      id INTEGER PRIMARY KEY, length INTEGER NOT NULL, sealed INTEGER NOT NULL DEFAULT 0,
      retired_at INTEGER)
    """
  ]

  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, name: __MODULE__)

  @doc "Ключ неймспейса для SQLite: rapidhash v3 без знака → со знаком."
  def ns_key(name) do
    <<signed::signed-64>> = <<Kitsunebi.Native.namespace_key(name)::unsigned-64>>
    signed
  end

  @doc "Строки запроса: список списков значений."
  def query(sql, params \\ []), do: GenServer.call(__MODULE__, {:query, sql, params}, :infinity)

  @doc "Несколько запросов одной транзакцией; функция получает `query/2` этой транзакции."
  def transaction(fun), do: GenServer.call(__MODULE__, {:transaction, fun}, :infinity)

  @impl true
  def init(opts) do
    path = Keyword.fetch!(opts, :path)
    File.mkdir_p!(Path.dirname(path))
    {:ok, conn} = Sqlite3.open(path)
    :ok = Sqlite3.execute(conn, "PRAGMA journal_mode = WAL")
    :ok = Sqlite3.execute(conn, "PRAGMA synchronous = FULL")
    :ok = Sqlite3.execute(conn, "PRAGMA foreign_keys = OFF")
    for statement <- @schema, do: :ok = Sqlite3.execute(conn, statement)
    {:ok, conn}
  end

  @impl true
  def handle_call({:query, sql, params}, _from, conn), do: {:reply, run(conn, sql, params), conn}

  def handle_call({:transaction, fun}, _from, conn) do
    :ok = Sqlite3.execute(conn, "BEGIN IMMEDIATE")

    try do
      result = fun.(fn sql, params -> run(conn, sql, params) end)
      :ok = Sqlite3.execute(conn, "COMMIT")
      {:reply, result, conn}
    rescue
      error ->
        Sqlite3.execute(conn, "ROLLBACK")
        {:reply, {:error, error}, conn}
    end
  end

  @impl true
  def terminate(_reason, conn), do: Sqlite3.close(conn)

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
end

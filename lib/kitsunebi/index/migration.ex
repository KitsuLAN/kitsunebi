# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Index.Migration do
  @moduledoc """
  Схема 15. Узел обновляет индекс при запуске. Обратная миграция и
  освобождение свободных страниц выполняются при остановленном узле.
  """
  alias Exqlite.Sqlite3
  alias Kitsunebi.Native

  @version 15
  @tables [
    {"object_chunks", "ns,object,idx,chunk,start",
     "ns INTEGER NOT NULL, object BLOB NOT NULL, idx INTEGER NOT NULL, chunk BLOB NOT NULL, start INTEGER NOT NULL",
     "ns,object,idx"},
    {"outboards", "hash,size", "hash BLOB NOT NULL, size INTEGER NOT NULL", "hash"},
    {"snapshot_objects", "ns,branch,hash",
     "ns INTEGER NOT NULL, branch TEXT NOT NULL, hash BLOB NOT NULL", "hash,ns,branch"}
  ]

  def version, do: @version

  @doc "Вернуть три таблицы к схеме 14 без потери записей, внесённых после обновления."
  def rollback!, do: offline!(:rollback)

  @doc "Освободить место на диске после миграции. Не меняет версию."
  def compact!, do: offline!(:compact)

  defp offline!(action) do
    path = Path.join(Application.fetch_env!(:kitsunebi, :data_dir), "index.sqlite3")
    if Process.whereis(Kitsunebi.Index), do: raise("остановите Kitsunebi перед обслуживанием")
    {:ok, _} = Application.ensure_all_started(:exqlite)
    {:ok, db} = Sqlite3.open(path, mode: :readwrite)

    try do
      # До первого обращения к WAL. Обычный BEGIN EXCLUSIVE в WAL допускает читателей.
      exec!(db, "PRAGMA locking_mode=EXCLUSIVE")
      exec!(db, "PRAGMA synchronous=FULL")

      atomic!(db, fn ->
        source = scalar(db, "PRAGMA user_version")
        unless source in [14, 15], do: raise("для обслуживания нужна схема 14 или 15")
        validate!(db, source)

        if action == :rollback and source == 15 do
          space!(db, path)
          rebuild!(db, 14)
          validate!(db, 14)
          check!(db)
          exec!(db, "PRAGMA user_version=14")
        end
      end)

      if action == :compact do
        space!(db, path)
        exec!(db, "VACUUM")
      end

      check!(db)
      :ok
    after
      Sqlite3.close(db)
    end
  end

  @doc false
  def upgrade!(db, path, legacy) do
    supported!(db)
    exec!(db, "PRAGMA journal_mode=WAL")
    exec!(db, "PRAGMA synchronous=FULL")

    atomic!(db, fn ->
      source = supported!(db)

      if source < @version and
           scalar(db, "SELECT count(*) FROM sqlite_schema WHERE type='table'") > 0,
         do: space!(db, path)

      if source == 14 do
        # До К6 схема 14 ещё не содержала снимков. Наличие таблицы
        # ревизий при утрате ссылок означает повреждение базы.
        if not exists?(db, "snapshot_revisions") and not exists?(db, "snapshot_objects") do
          exec!(db, """
          CREATE TABLE snapshot_objects (
            ns INTEGER NOT NULL, branch TEXT NOT NULL, hash BLOB NOT NULL,
            PRIMARY KEY (ns,branch,hash))
          """)

          exec!(db, "CREATE INDEX snapshot_objects_by_hash ON snapshot_objects(hash,ns)")
        end

        validate!(db, 14)
      end

      legacy.()

      if source < @version do
        rebuild!(db, @version)
        check!(db)
      end

      validate!(db, @version)
      if source < @version, do: exec!(db, "PRAGMA user_version=#{@version}")
    end)
  end

  defp supported!(db) do
    v = scalar(db, "PRAGMA user_version")
    unless v in 0..@version, do: raise("неподдерживаемая версия индекса #{v}")
    v
  end

  defp atomic!(db, fun) do
    exec!(db, "BEGIN IMMEDIATE")

    try do
      fun.()
      exec!(db, "COMMIT")
    catch
      kind, reason ->
        Sqlite3.execute(db, "ROLLBACK")
        :erlang.raise(kind, reason, __STACKTRACE__)
    end
  end

  defp space!(db, path) do
    pages = scalar(db, "PRAGMA page_count") - scalar(db, "PRAGMA freelist_count")
    needed = 2 * pages * scalar(db, "PRAGMA page_size")

    case Native.disk_space(Path.dirname(path)) do
      {_, free} when free >= needed ->
        :ok

      {_, free} ->
        raise "недостаточно места для перестроения SQLite: свободно #{free}, оценка #{needed} байт"

      nil ->
        raise "не удалось определить свободное место для перестроения SQLite"
    end
  end

  defp key("snapshot_objects", _, 14), do: "ns,branch,hash"
  defp key(_, primary, _), do: primary

  defp rebuild!(db, target) do
    suffix = if target == 15, do: " WITHOUT ROWID", else: ""

    for {name, columns, fields, primary} <- @tables do
      pk = key(name, primary, target)
      definition = "(#{fields}, PRIMARY KEY (#{pk}))#{suffix}"

      if exists?(db, name) do
        # Явный список полей сохраняет start из старых баз после ALTER TABLE.
        if scalar(db, "SELECT count(*) FROM pragma_table_xinfo('#{name}')") !=
             length(String.split(columns, ",")) or
             scalar(
               db,
               "SELECT count(*) FROM sqlite_schema WHERE tbl_name='#{name}' AND (type='trigger' OR (type='index' AND sql IS NOT NULL AND name NOT IN ('object_chunks_by_start','snapshot_objects_by_hash')))"
             ) != 0,
           do: raise("нестандартная структура #{name}")

        tmp = "migration_" <> name
        exec!(db, "CREATE TABLE #{tmp} #{definition}")
        exec!(db, "INSERT INTO #{tmp} (#{columns}) SELECT #{columns} FROM #{name} ORDER BY #{pk}")

        unless scalar(db, "SELECT count(*) FROM #{tmp}") ==
                 scalar(db, "SELECT count(*) FROM #{name}"),
               do: raise("не все строки скопированы в #{name}")

        exec!(db, "DROP TABLE #{name}")
        exec!(db, "ALTER TABLE #{tmp} RENAME TO #{name}")

        rebuilt(name)
      else
        exec!(db, "CREATE TABLE #{name} #{definition}")
      end
    end

    exec!(db, "CREATE INDEX object_chunks_by_start ON object_chunks(ns,object,start)")

    if target == 14,
      do: exec!(db, "CREATE INDEX snapshot_objects_by_hash ON snapshot_objects(hash,ns)")

    :ok
  end

  if Mix.env() == :test do
    defp rebuilt(name) do
      if hook = Process.get({__MODULE__, :rebuilt}), do: hook.(name)
    end
  else
    defp rebuilt(_name), do: :ok
  end

  defp exists?(db, name),
    do:
      scalar(db, "SELECT count(*) FROM sqlite_schema WHERE type='table' AND name='#{name}'") == 1

  defp validate!(db, v) do
    unless index_columns(db, "object_chunks_by_start") == "ns,object,start" and
             index_columns(db, "snapshot_objects_by_hash") ==
               if(v == 14, do: "hash,ns", else: nil),
           do: raise("неверные индексы для схемы #{v}")

    for {name, _, _, primary} <- @tables do
      unless exists?(db, name), do: raise("отсутствует таблица #{name}")
      wr = scalar(db, "SELECT wr FROM pragma_table_list WHERE schema='main' AND name='#{name}'")

      pk =
        scalar(
          db,
          "SELECT group_concat(name,',') FROM (SELECT name FROM pragma_table_info('#{name}') WHERE pk>0 ORDER BY pk)"
        )

      unless wr == v - 14 and pk == key(name, primary, v),
        do: raise("неверная структура #{name} для схемы #{v}")
    end
  end

  defp index_columns(db, name) do
    scalar(
      db,
      "SELECT group_concat(name,',') FROM (SELECT name FROM pragma_index_info('#{name}') ORDER BY seqno)"
    )
  end

  defp check!(db) do
    unless scalar(db, "PRAGMA quick_check") == "ok", do: raise("проверка SQLite не пройдена")
  end

  defp exec!(db, sql) do
    case Sqlite3.execute(db, sql) do
      :ok -> :ok
      {:error, reason} -> raise "ошибка обслуживания SQLite: #{inspect(reason)}"
    end
  end

  defp scalar(db, sql) do
    {:ok, statement} = Sqlite3.prepare(db, sql)

    try do
      case Sqlite3.step(db, statement) do
        {:row, [value]} -> value
        :done -> raise "не найдена ожидаемая запись SQLite: #{sql}"
        other -> raise "ошибка проверки SQLite: #{inspect(other)}"
      end
    after
      Sqlite3.release(db, statement)
    end
  end
end

# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Quota do
  @moduledoc """
  Логические байты локальных копий. Расход и привязка пространства
  принадлежат SQLite. Имя приватного пространства не сохраняется.
  """
  alias Kitsunebi.Index

  defmodule Exceeded do
    defexception message: "publisher_quota_exceeded"
  end

  def schema do
    [
      """
      CREATE TABLE IF NOT EXISTS publisher_quotas (
        issuer TEXT PRIMARY KEY NOT NULL,
        max_bytes INTEGER CHECK(max_bytes IS NULL OR max_bytes >= 0),
        used_bytes INTEGER NOT NULL DEFAULT 0 CHECK(used_bytes >= 0),
        files INTEGER NOT NULL DEFAULT 0 CHECK(files >= 0))
      """,
      """
      CREATE TABLE IF NOT EXISTS publisher_namespaces (
        ns INTEGER PRIMARY KEY, issuer TEXT NOT NULL)
      """,
      """
      CREATE TRIGGER IF NOT EXISTS quota_bind AFTER INSERT ON publisher_namespaces
      BEGIN
        INSERT OR IGNORE INTO publisher_quotas(issuer) VALUES (NEW.issuer);
        UPDATE publisher_quotas SET (used_bytes,files) =
          (SELECT used_bytes + coalesce(sum(size),0),files + count(*)
             FROM objects WHERE ns=NEW.ns AND on_node=1)
          WHERE issuer=NEW.issuer;
      END
      """,
      counter("insert", "INSERT", "NEW.ns", "NEW.on_node", "NEW.size * NEW.on_node"),
      counter("delete", "DELETE", "OLD.ns", "-OLD.on_node", "-OLD.size * OLD.on_node"),
      counter(
        "update",
        "UPDATE OF on_node,size",
        "NEW.ns",
        "NEW.on_node - OLD.on_node",
        "NEW.size * NEW.on_node - OLD.size * OLD.on_node"
      ),
      """
      INSERT INTO publisher_namespaces(ns,issuer)
      SELECT ns,issuer FROM public_namespaces WHERE true ON CONFLICT(ns) DO NOTHING
      """
    ]
  end

  defp counter(name, event, ns, files, bytes) do
    """
    CREATE TRIGGER IF NOT EXISTS quota_#{name} AFTER #{event} ON objects
    BEGIN
      UPDATE publisher_quotas SET used_bytes=used_bytes+(#{bytes}),files=files+(#{files})
        WHERE issuer=(SELECT issuer FROM publisher_namespaces WHERE ns=#{ns});
    END
    """
  end

  # Вызывается после проверки паспорта либо для настроенного зеркала.
  def bind(issuer, name) do
    ns = Index.ns_key(issuer, name)

    case Index.query("SELECT issuer FROM publisher_namespaces WHERE ns=?1", [ns]) do
      [[^issuer]] ->
        ns

      [] ->
        :ok = Index.transaction(fn q -> register(q, issuer, ns) end)
        ns

      _ ->
        raise "namespace owner mismatch"
    end
  end

  # Чтение из WAL не должно ждать занятого писателя. Следующая запись
  # всё равно синхронно проверит привязку перед изменением данных.
  def observe(issuer, name, q) do
    ns = Index.ns_key(issuer, name)

    case q.("SELECT issuer FROM publisher_namespaces WHERE ns=?1", [ns]) do
      [[^issuer]] ->
        :ok

      [] ->
        if q.("SELECT 1 FROM objects WHERE ns=?1 LIMIT 1", [ns]) != [],
          do: GenServer.cast(Index, {:observe_namespace, ns, issuer})

      _ ->
        raise "namespace owner mismatch"
    end

    ns
  end

  def bind_existing(_issuer, []), do: :ok

  def bind_existing(issuer, names) do
    keys = Jason.encode!(Enum.map(names, &Index.ns_key(issuer, &1)))

    Index.transaction(fn q ->
      q.(
        """
        INSERT INTO publisher_namespaces(ns,issuer)
        SELECT value,?2 FROM json_each(?1) WHERE true ON CONFLICT(ns) DO NOTHING
        """,
        [keys, issuer]
      )

      :ok
    end)
  end

  defp register(q, issuer, ns) do
    q.("INSERT INTO publisher_namespaces(ns,issuer) VALUES (?1,?2) ON CONFLICT(ns) DO NOTHING", [
      ns,
      issuer
    ])

    [[^issuer]] = q.("SELECT issuer FROM publisher_namespaces WHERE ns=?1", [ns])
    :ok
  end

  def configure(issuer, max, names) do
    keys = Enum.map(names, &Index.ns_key(issuer, &1))

    Index.transaction(fn q ->
      q.(
        "INSERT INTO publisher_quotas(issuer,max_bytes) VALUES (?1,?2) ON CONFLICT(issuer) DO UPDATE SET max_bytes=excluded.max_bytes",
        [issuer, max]
      )

      Enum.each(keys, &register(q, issuer, &1))
      get(issuer, q)
    end)
  end

  def get(issuer, q \\ &Index.query/2) do
    case q.("SELECT max_bytes,used_bytes,files FROM publisher_quotas WHERE issuer=?1", [issuer]) do
      [[limit, bytes, files]] -> info(issuer, limit, bytes, files)
      [] -> info(issuer, nil, 0, 0)
    end
  end

  defp info(issuer, limit, bytes, files) do
    %{
      issuer: issuer,
      max_bytes: limit,
      used_bytes: bytes,
      files: files,
      remaining_bytes: if(limit, do: max(limit - bytes, 0))
    }
  end

  def report do
    Kitsunebi.ReadPool.read(fn q ->
      publishers =
        for [issuer, limit, bytes, files] <-
              q.(
                "SELECT issuer,max_bytes,used_bytes,files FROM publisher_quotas ORDER BY issuer",
                []
              ),
            do: info(issuer, limit, bytes, files)

      [[count, bytes]] =
        q.(
          "SELECT count(DISTINCT ns),coalesce(sum(size),0) FROM objects WHERE on_node=1 AND ns NOT IN (SELECT ns FROM publisher_namespaces)",
          []
        )

      %{publishers: publishers, unassigned_namespaces: count, unassigned_bytes: bytes}
    end)
  end

  @remaining_sql """
  SELECT max_bytes-used_bytes FROM publisher_namespaces
  JOIN publisher_quotas USING(issuer) WHERE ns=?1 AND max_bytes IS NOT NULL
  """
  def remaining_sql, do: @remaining_sql

  def remaining(ns, q \\ &Index.query/2) do
    case q.(@remaining_sql, [ns]) do
      [[bytes]] -> max(bytes, 0)
      [] -> :infinity
    end
  end

  # Предварительный отбор в порядке запроса. Решение повторно проверяется
  # в транзакции Store после записи шардов.
  def select_batch(_, []), do: {[], MapSet.new()}

  def select_batch(ns, entries) do
    case remaining(ns) do
      :infinity ->
        {entries, MapSet.new()}

      left ->
        hashes = for {hash, _} <- entries, do: {:blob, hash}
        params = Enum.map_join(hashes, ",", fn _ -> "?" end)

        existing =
          Index.query(
            "SELECT hash FROM objects WHERE ns=? AND on_node=1 AND hash IN (#{params})",
            [ns | hashes]
          )
          |> MapSet.new(fn [hash] -> hash end)

        {accepted, skipped, _} =
          Enum.reduce(entries, {[], MapSet.new(), left}, fn {hash, data} = entry,
                                                            {acc, skipped, left} ->
            size = if MapSet.member?(existing, hash), do: 0, else: byte_size(data)

            if size <= left,
              do: {[entry | acc], skipped, left - size},
              else: {acc, MapSet.put(skipped, hash), left}
          end)

        {Enum.reverse(accepted), skipped}
    end
  end

  def local?(ns, hash) do
    Index.query("SELECT 1 FROM objects WHERE ns=?1 AND hash=?2 AND on_node=1", [ns, {:blob, hash}]) !=
      []
  end

  def check!(q, ns, size) do
    if size > remaining(ns, q), do: raise(Exceeded)
  end
end

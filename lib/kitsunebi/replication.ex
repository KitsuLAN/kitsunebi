# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Replication do
  @moduledoc """
  Политика удержания по издателю. Копия снимается сразу со всех
  пространств одного хеша, поэтому ограничения объединяются до отпуска.
  """
  alias Kitsunebi.{Index, ReadPool}

  @default_seeders 2
  def default_seeders, do: @default_seeders

  def schema do
    [
      "CREATE INDEX IF NOT EXISTS missing_by_hash ON objects(hash,ns,size) WHERE on_node=0",
      "CREATE INDEX IF NOT EXISTS namespaces_by_issuer ON publisher_namespaces(issuer)",
      """
      CREATE TABLE IF NOT EXISTS publisher_replication (
        issuer TEXT PRIMARY KEY NOT NULL,
        mode TEXT NOT NULL CHECK(mode IN ('standard','verified','keep')),
        min_seeders INTEGER CHECK(min_seeders BETWEEN 1 AND 10)
      ) WITHOUT ROWID
      """
    ]
  end

  def configure(issuer, mode, minimum) do
    result =
      Index.transaction(fn q ->
        q.(
          """
          INSERT INTO publisher_replication(issuer,mode,min_seeders) VALUES (?1,?2,?3)
          ON CONFLICT(issuer) DO UPDATE SET mode=excluded.mode,min_seeders=excluded.min_seeders
          """,
          [issuer, mode, minimum]
        )

        :ok
      end)

    if result == :ok, do: Kitsunebi.Replenish.wake()
    result
  end

  def report(who) do
    ReadPool.read(fn q ->
      {sources, params} =
        case who do
          :all ->
            {"SELECT issuer FROM publisher_quotas UNION SELECT issuer FROM publisher_replication",
             []}

          key ->
            {"SELECT ?1 AS issuer", [key]}
        end

      publishers =
        for [key, mode, minimum, missing, bytes] <-
              q.(
                """
                WITH publishers AS (#{sources})
                SELECT p.issuer, coalesce(r.mode,'standard'), r.min_seeders,
                       count(o.hash), coalesce(sum(o.size),0)
                FROM publishers p
                LEFT JOIN publisher_replication r ON p.issuer=r.issuer
                LEFT JOIN publisher_namespaces n ON p.issuer=n.issuer
                LEFT JOIN objects o ON o.ns=n.ns AND o.on_node=0
                GROUP BY p.issuer ORDER BY p.issuer
                """,
                params
              ) do
          %{
            issuer: key,
            mode: mode,
            min_seeders: minimum,
            missing_files: missing,
            missing_bytes: bytes
          }
        end

      if who == :all, do: %{publishers: publishers}, else: hd(publishers)
    end)
  end

  # Перед отпуском проверяем те же условия под блокировкой записи.
  # Запрета в одном пространстве достаточно, чтобы сохранить общий файл.
  @owners """
  FROM objects o
  LEFT JOIN publisher_namespaces n ON n.ns=o.ns
  LEFT JOIN publisher_replication r ON r.issuer=n.issuer
  """
  @eligible """
  AND NOT EXISTS (SELECT 1 FROM snapshot_objects s WHERE s.hash=o.hash)
  GROUP BY o.hash
  HAVING MIN(o.on_node)=1 AND MAX(o.pins)=0 AND COUNT(o.hold_until)=COUNT(*)
    AND MAX(o.hold_until)<=?1 AND MAX(coalesce(r.mode,'standard')='keep')=0
  """
  @threshold """
  coalesce(nullif(max(coalesce(MAX(o.healthy_people),0),coalesce(MAX(r.min_seeders),0)),0),#{@default_seeders})
  """
  @policy """
  #{@threshold}, MAX(coalesce(r.mode,'standard')='verified')
  """

  def without_torrent(now) do
    for [ns, hash] <-
          Index.query(
            """
            SELECT MIN(o.ns),o.hash #{@owners}
            WHERE o.hash NOT IN (SELECT hash FROM torrents)
            #{@eligible}
            """,
            [now]
          ),
        do: {ns, hash}
  end

  def releasable(now) do
    for [hash, size, until, minimum, verified] <-
          Index.query(
            """
            SELECT o.hash,MAX(o.size),MAX(o.hold_until),#{@policy} #{@owners}
            WHERE o.hash IN (SELECT hash FROM torrents)
            #{@eligible}
            ORDER BY MAX(o.hold_until), MIN(o.created_at)
            """,
            [now]
          ) do
      %{hash: hash, size: size, until: until, healthy_people: minimum, verified: verified == 1}
    end
  end

  # Scrub заменяет повреждённые данные, включая снимки.
  def allowed?(_, _, :repair), do: true

  def allowed?(q, hash, {reason, now}) when reason in [:healthy, :pressure] do
    case q.(
           """
           SELECT #{@policy} #{@owners}
           WHERE o.hash=?2 AND EXISTS (SELECT 1 FROM torrents t WHERE t.hash=o.hash)
           #{@eligible}
           """,
           [now, {:blob, hash}]
         ) do
      [[minimum, verified]] ->
        (reason == :pressure and verified == 0) or
          Kitsunebi.Probe.healthy_people(hash, now, q) >= minimum

      [] ->
        false
    end
  end

  # Прямой вызов возможен и для файлов без срока.
  def allowed?(q, hash, :retention) do
    case q.(
           """
           SELECT #{@policy} #{@owners}
           WHERE o.hash=?1 AND NOT EXISTS (SELECT 1 FROM snapshot_objects s WHERE s.hash=o.hash)
           GROUP BY o.hash HAVING MAX(coalesce(r.mode,'standard')='keep')=0
           """,
           [{:blob, hash}]
         ) do
      [[minimum, verified]] ->
        verified == 0 or
          Kitsunebi.Probe.healthy_people(hash, System.system_time(:second), q) >= minimum

      [] ->
        false
    end
  end

  # Возвращаем в первую очередь в пространство, потребовавшее копию.
  def target(hash) do
    ReadPool.read(fn q ->
      case q.(
             """
             SELECT o.ns,o.size,r.mode FROM objects o
             JOIN publisher_namespaces n ON n.ns=o.ns
             JOIN publisher_replication r ON r.issuer=n.issuer
             JOIN publisher_quotas p ON p.issuer=n.issuer
             WHERE o.hash=?1 AND o.on_node=0 AND o.refs>0 AND r.mode IN ('keep','verified')
               AND (p.max_bytes IS NULL OR o.size<=p.max_bytes-p.used_bytes)
             ORDER BY r.mode='keep' DESC,o.ns LIMIT 1
             """,
             [{:blob, hash}]
           ) do
        [[ns, size, "keep"]] ->
          {ns, size, :keep}

        [[ns, size, "verified"]] ->
          [[needed]] = q.("SELECT #{@threshold} #{@owners} WHERE o.hash=?1", [{:blob, hash}])

          if Kitsunebi.Probe.healthy_people(hash, System.system_time(:second), q) < needed,
            do: {ns, size, :verified}

        [] ->
          nil
      end
    end)
  end
end

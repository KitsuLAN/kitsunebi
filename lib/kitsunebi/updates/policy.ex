# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Updates.Policy do
  @moduledoc false
  alias Kitsunebi.{Index, Store}

  def schema do
    [
      "CREATE TABLE IF NOT EXISTS update_bases(ns INTEGER,name TEXT,root BLOB,seq INTEGER,PRIMARY KEY(ns,name,root))",
      """
      CREATE TABLE IF NOT EXISTS update_usage(
        ns INTEGER,a BLOB,b BLOB,ms INTEGER NOT NULL,managed INTEGER NOT NULL,
        hits INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(ns,a,b))
      """,
      """
      CREATE TRIGGER IF NOT EXISTS update_usage_cleanup AFTER DELETE ON update_artifacts
      WHEN OLD.kind='knd1' BEGIN
        DELETE FROM update_usage WHERE ns=OLD.ns AND a=OLD.a AND b=OLD.b;
      END
      """
    ]
  end

  defp option(key, default),
    do: Keyword.get(Application.get_env(:kitsunebi, :updates, []), key, default)

  defp blob(hash), do: {:blob, hash}
  def limit, do: option(:bases, 1) |> max(1) |> min(8)
  def price, do: max(0, option(:bytes_per_ms, 0))
  def eviction?, do: option(:evict, false)

  def clear(q, ns, name), do: q.("DELETE FROM update_bases WHERE ns=? AND name=?", [ns, name])

  def remember(q, ns, name, seq, old, new) do
    q.("DELETE FROM update_bases WHERE ns=? AND name=? AND root=?", [ns, name, blob(new)])
    q.("INSERT OR REPLACE INTO update_bases VALUES(?,?,?,?)", [ns, name, blob(old), seq])

    q.(
      "DELETE FROM update_bases WHERE rowid IN (SELECT rowid FROM update_bases WHERE ns=? AND name=? ORDER BY seq DESC LIMIT -1 OFFSET ?)",
      [ns, name, limit()]
    )
  end

  def older(id) do
    Index.query(
      """
      SELECT h.root FROM update_jobs j JOIN update_bases h ON j.ns=h.ns AND j.name=h.name
      WHERE j.id=? AND h.root<>j.a AND h.root<>j.b ORDER BY h.seq DESC LIMIT ?
      """,
      [id, limit() - 1]
    )
  end

  # Account only for a complete response of the same, still catalogued artifact.
  def served(ns, a, b, hash) do
    Index.query(
      """
      INSERT INTO update_usage(ns,a,b,ms,managed,hits)
      SELECT ns,a,b,0,0,1 FROM update_artifacts WHERE ns=? AND a=? AND b=? AND kind='knd1' AND hash=?
      ON CONFLICT(ns,a,b) DO UPDATE SET hits=hits+1
      """,
      [ns, blob(a), blob(b), blob(hash)]
    )
  end

  def stats do
    [[hits, bytes, ms]] =
      Index.query("""
      SELECT coalesce(sum(d.hits),0),coalesce(sum(d.hits*max(o.size-u.size,0)),0),coalesce(sum(d.ms),0)
      FROM update_usage d JOIN update_artifacts u USING(ns,a,b)
      JOIN objects o ON o.ns=u.ns AND o.hash=u.b WHERE u.kind='knd1'
      """)

    %{downloads: hits, saved_payload_bytes: bytes, generation_ms: ms}
  end

  # Prior deliveries from this base are only a bounded forecast for a new target.
  def demand(ns, a) do
    [[hits]] =
      Index.query("SELECT coalesce(max(hits),0) FROM update_usage WHERE ns=? AND a=?", [
        ns,
        blob(a)
      ])

    min(32, hits + 1)
  end

  # Use an optimistic upper bound on payload savings before starting the worker.
  def uneconomic?(ns, a, b) do
    if price() > 0 do
      [[size, ms]] =
        Index.query(
          """
          SELECT size,coalesce((SELECT avg(ms) FROM update_usage WHERE ns=?1 AND ms>0),1)
          FROM objects WHERE ns=?1 AND hash=?2
          """,
          [ns, blob(b)]
        )

      size * demand(ns, a) <= ms * price()
    else
      false
    end
  end

  def record(q, ns, a, b, ms, managed) do
    q.(
      """
      INSERT INTO update_usage(ns,a,b,ms,managed) VALUES(?,?,?,?,?)
      ON CONFLICT(ns,a,b) DO UPDATE SET ms=excluded.ms,managed=excluded.managed
      """,
      [ns, blob(a), blob(b), ms, if(managed, do: 1, else: 0)]
    )
  end

  # Only managed patches in this namespace compete. Keep maps independently usable.
  # Failure rolls back both the catalogue changes and the Store reference changes.
  def make_room(q, internal, ns, a, b, needed, score) do
    rows =
      q.(
        """
        SELECT u.a,u.b,u.hash,u.size,
          ((o.size-u.size)*min(32,1+d.hits)-d.ms*?1)*1.0/u.size AS utility
        FROM update_usage d JOIN update_artifacts u USING(ns,a,b)
        JOIN objects o ON o.ns=u.ns AND o.hash=u.b
        WHERE u.ns=?2 AND d.managed=1 AND u.kind='knd1' AND (u.a<>?3 OR u.b<>?4)
        AND utility < ?5 ORDER BY utility,u.expires,u.a,u.b LIMIT 256
        """,
        [price(), ns, blob(a), blob(b), score]
      )

    remaining =
      Enum.reduce_while(rows, needed, fn [x, y, hash, size, _], n ->
        Store.unref_in(q, internal, hash)

        q.("DELETE FROM update_artifacts WHERE ns=? AND a=? AND b=? AND kind='knd1'", [
          ns,
          blob(x),
          blob(y)
        ])

        if size >= n, do: {:halt, 0}, else: {:cont, n - size}
      end)

    if remaining > 0, do: throw({:rollback, :budget})
  end
end

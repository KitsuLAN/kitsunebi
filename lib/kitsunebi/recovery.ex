# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Recovery do
  @moduledoc """
  Строгая проверка распакованной локальной копии до запуска узла.
  Для каждого локального объекта проверяет его собственную цепочку чанков.
  Работает на отдельном каталоге без писателей и без доступа к сети.
  """
  alias Exqlite.Sqlite3
  alias Kitsunebi.{Index, Native, Shards}

  @doc "Проверка всех ревизий ветви в отдельно восстановленной локальной копии."
  def snapshot_receipt!(dir, issuer, namespace, branch) do
    verified_branch!(dir, issuer, namespace, branch, fn _db, secret, ns, history ->
      Kitsunebi.NodeKey.snapshot_receipt(secret, ns, branch, history)
    end)
  end

  @doc "Подтверждение из изолированной копии для одного пробного запуска К6.4.3."
  def snapshot_trial_receipt!(dir, issuer, namespace, branch, id, archive, created_at) do
    check(
      is_binary(id) and byte_size(id) == 22 and is_integer(created_at) and
        is_binary(archive) and Regex.match?(~r/\A[a-zA-Z0-9._-]{1,128}\z/, archive),
      :archive
    )

    verified_branch!(dir, issuer, namespace, branch, fn db, secret, ns, history ->
      job =
        fold(
          db,
          "SELECT window,deadline,etag FROM snapshot_runs WHERE ns=?1 AND branch=?2 AND id=?3",
          [ns, branch, id],
          nil,
          fn row, _ -> row end
        )

      check(job != nil, :archive_run)
      [window, deadline, etag] = job
      now = System.system_time(:second)
      check(window <= created_at and created_at <= now and now < deadline, :archive_time)

      Kitsunebi.SnapshotTrial.receipt(
        secret,
        ns,
        branch,
        history,
        id,
        etag,
        archive,
        created_at,
        now,
        window,
        deadline
      )
    end)
  end

  defp verified_branch!(dir, issuer, namespace, branch, issue) do
    {:ok, _} = Application.ensure_all_started(:exqlite)
    path = Path.join(dir, "index.sqlite3")
    live = Path.join(Application.fetch_env!(:kitsunebi, :data_dir), "index.sqlite3")

    if File.exists?(live) do
      fields = [:major_device, :minor_device, :inode]
      check(Map.take(File.stat!(path), fields) != Map.take(File.stat!(live), fields), :live_index)
    end

    ns = Index.ns_key(issuer, namespace)

    database(dir, "index.sqlite3", fn db ->
      :ok = Sqlite3.execute(db, "BEGIN")

      history =
        fold(db, Kitsunebi.SnapshotPreview.history_sql(), [ns, branch], [], fn row, acc ->
          [row | acc]
        end)
        |> Enum.reverse()

      check(length(history) in 1..50_000, :history)

      loader = fn hash, max ->
        bytes =
          fold(
            db,
            """
            SELECT c.hash,c.shard,c.offset,c.size,s.length
            FROM object_chunks m JOIN chunks c ON c.hash=m.chunk
            JOIN shards s ON s.id=c.shard AND s.retired_at IS NULL
            WHERE m.ns=?1 AND m.object=?2 ORDER BY m.idx
            """,
            [ns, {:blob, hash}],
            {[], 0},
            fn location, {acc, n} ->
              part = chunk(dir, location)
              check(n + byte_size(part) <= max, :manifest_limit)
              {[part | acc], n + byte_size(part)}
            end
          )
          |> elem(0)
          |> Enum.reverse()
          |> IO.iodata_to_binary()

        check(Native.blake3_hash(bytes) == hash, :manifest_digest)
        {:ok, bytes}
      end

      roots = for [_, _, root | _] <- history, uniq: true, do: root

      {:ok, objects} = Kitsunebi.ManifestGraph.resolve_roots(roots, loader)

      count =
        fold(
          db,
          """
          SELECT b.hash,o.size,t.size FROM snapshot_objects b
          LEFT JOIN objects o ON o.ns=b.ns AND o.hash=b.hash AND o.on_node=1
          LEFT JOIN outboards t ON t.hash=b.hash
          WHERE b.ns=?1 AND b.branch=?2
          """,
          [ns, branch],
          0,
          fn [hash, size, proof], n ->
            check(is_integer(size) and Map.get(objects, hash) == size, :snapshot_object)
            verify_object(db, dir, ns, hash, size, proof)
            n + 1
          end
        )

      check(count == map_size(objects), :snapshot_union)

      issue.(db, File.read!(Path.join(dir, "node_key")), ns, history)
    end)
  end

  def verify!(dir), do: verify!(dir, dir)

  def verify!(dir, traffic_dir) do
    if Process.whereis(Index), do: raise("stop Kitsunebi before verifying")
    {:ok, _} = Application.ensure_all_started(:exqlite)

    check(
      match?({:ok, %{type: :regular, size: 32}}, File.lstat(Path.join(dir, "node_key"))),
      :node_key
    )

    rates =
      database(traffic_dir, "traffic.sqlite3", fn db ->
        check(
          scalar(db, "SELECT EXISTS(SELECT 1 FROM traffic WHERE incoming<0 OR outgoing<0)") == 0,
          :traffic
        )

        check(
          scalar(
            db,
            "SELECT EXISTS(SELECT 1 FROM bandwidth WHERE weight NOT BETWEEN 1 AND 100 OR incoming NOT BETWEEN 1024 AND 1000000000000 OR outgoing NOT BETWEEN 1024 AND 1000000000000)"
          ) == 0,
          :bandwidth
        )

        scalar(db, "SELECT count(*) FROM bandwidth")
      end)

    database(dir, "index.sqlite3", fn db ->
      check(scalar(db, "PRAGMA user_version") == Index.Migration.version(), :schema)

      check(
        scalar(db, """
        SELECT EXISTS(SELECT 1 FROM objects o LEFT JOIN publisher_namespaces n USING(ns)
          WHERE n.issuer IS NULL OR o.on_node NOT IN (0,1))
        """) == 0,
        :unbound_namespace
      )

      check(
        scalar(db, """
        SELECT EXISTS(SELECT 1 FROM publisher_namespaces n LEFT JOIN publisher_quotas q USING(issuer)
          WHERE q.issuer IS NULL)
        """) == 0,
        :missing_quota
      )

      check(
        scalar(db, """
        WITH usage AS (SELECT n.issuer,sum(o.size) bytes,count(*) files
          FROM publisher_namespaces n JOIN objects o USING(ns) WHERE o.on_node=1 GROUP BY n.issuer)
        SELECT EXISTS(SELECT 1 FROM publisher_quotas q LEFT JOIN usage u USING(issuer)
          WHERE q.used_bytes!=coalesce(u.bytes,0) OR q.files!=coalesce(u.files,0))
        """) == 0,
        :quota_mismatch
      )

      each(
        db,
        "SELECT p.ns,p.issuer,p.name,n.issuer FROM public_namespaces p LEFT JOIN publisher_namespaces n USING(ns)",
        fn [ns, key, name, owner] ->
          check(key == owner and Index.ns_key(key, name) == ns, :public_owner)
        end
      )

      each(db, "SELECT id,length FROM shards WHERE retired_at IS NULL AND length>0", fn [id, len] ->
        case File.lstat(Shards.path(dir, id)) do
          {:ok, %{type: :regular, size: size}} when size >= len -> :ok
          _ -> raise "missing or short shard #{id}"
        end
      end)

      each(
        db,
        "SELECT o.ns,o.hash,o.size,t.size FROM objects o LEFT JOIN outboards t USING(hash) WHERE o.on_node=1",
        fn [ns, hash, size, proof_size] ->
          verify_object(db, dir, ns, hash, size, proof_size)
        end
      )

      %{
        local_files: scalar(db, "SELECT count(*) FROM objects WHERE on_node=1"),
        remote_files: scalar(db, "SELECT count(*) FROM objects WHERE on_node=0"),
        publishers: scalar(db, "SELECT count(*) FROM publisher_quotas"),
        replication_rules: scalar(db, "SELECT count(*) FROM publisher_replication"),
        bandwidth_rules: rates
      }
    end)
  end

  # Повторяем построение дерева потоком, как при загрузке. Сравниваем
  # хеши последовательностей пар, чтобы не держать всё дерево в памяти.
  defp verify_object(db, dir, ns, hash, size, proof_size) do
    tree = Native.tree_new()
    expected = Native.blake3_new()

    {_, bytes} =
      fold(
        db,
        """
        SELECT m.idx,m.start,c.hash,c.shard,c.offset,c.size,s.length
        FROM object_chunks m LEFT JOIN chunks c ON c.hash=m.chunk
        LEFT JOIN shards s ON s.id=c.shard AND s.retired_at IS NULL
        WHERE m.ns=?1 AND m.object=?2 ORDER BY m.idx
        """,
        [ns, {:blob, hash}],
        {0, 0},
        fn [i, pos | location], {idx, start} ->
          check(i == idx and pos == start, :chunk_map)
          data = chunk(dir, location)
          :ok = Native.blake3_update(expected, Native.tree_update(tree, data))
          {idx + 1, start + byte_size(data)}
        end
      )

    {actual, tail} = Native.tree_finish(tree)
    check(bytes == size and actual == hash, :object_digest)
    :ok = Native.blake3_update(expected, tail)
    proof = Native.blake3_new()

    {_, proof_bytes} =
      fold(
        db,
        """
        SELECT m.idx,c.hash,c.shard,c.offset,c.size,s.length
        FROM outboard_chunks m LEFT JOIN chunks c ON c.hash=m.chunk
        LEFT JOIN shards s ON s.id=c.shard AND s.retired_at IS NULL
        WHERE m.hash=?1 ORDER BY m.idx
        """,
        [{:blob, hash}],
        {0, 0},
        fn [i | location], {idx, total} ->
          check(i == idx, :proof_map)
          data = chunk(dir, location)
          :ok = Native.blake3_update(proof, data)
          {idx + 1, total + byte_size(data)}
        end
      )

    check(
      proof_bytes == proof_size and
        Native.blake3_finalize(expected) == Native.blake3_finalize(proof),
      :proof_digest
    )
  end

  defp chunk(dir, [h, id, off, n, len]) do
    check(is_integer(len) and off >= 0 and n > 0 and off + n <= len, :chunk_map)

    data =
      File.open!(Shards.path(dir, id), [:read, :raw, :binary], fn io ->
        case :file.pread(io, off, n) do
          {:ok, data} when byte_size(data) == n -> data
          _ -> raise "short read in shard #{id}"
        end
      end)

    check(Native.blake3_hash(data) == h, :chunk_digest)
    data
  end

  defp database(dir, name, fun) do
    case Sqlite3.open(Path.join(dir, name), mode: :readonly) do
      {:ok, db} ->
        try do
          check(scalar(db, "PRAGMA integrity_check") == "ok", name)
          fun.(db)
        after
          Sqlite3.close(db)
        end

      _ ->
        raise "cannot open #{name}"
    end
  end

  defp check(true, _), do: :ok
  defp check(false, reason), do: raise("restore check failed: #{reason}")
  defp scalar(db, sql), do: fold(db, sql, [], nil, fn [v], _ -> v end)
  defp each(db, sql, fun), do: fold(db, sql, [], nil, fn row, _ -> fun.(row) end)

  defp fold(db, sql, args, acc, fun) do
    {:ok, stmt} = Sqlite3.prepare(db, sql)

    try do
      :ok = Sqlite3.bind(stmt, args)
      step(db, stmt, acc, fun)
    after
      Sqlite3.release(db, stmt)
    end
  end

  defp step(db, stmt, acc, fun) do
    case Sqlite3.step(db, stmt) do
      {:row, row} -> step(db, stmt, fun.(row, acc), fun)
      :done -> acc
      _ -> raise "restore check failed reading SQLite"
    end
  end
end

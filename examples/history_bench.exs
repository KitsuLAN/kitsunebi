# SPDX-License-Identifier: AGPL-3.0-or-later
unless Mix.env() == :test and
         not Enum.any?(System.get_env(), fn {k, _} -> String.starts_with?(k, "KITSUNEBI_") end),
       do: raise("isolated MIX_ENV=test required")

defmodule HistoryBench do
  alias Kitsunebi.{Native, Store, Index, Snapshots}
  @ns 9025
  def run(n, changes, steps, mode, group)
      when n in 100..100_000 and changes in 0..n//1 and steps in 1..10_000 and
             mode in ["spread", "local", "reuse"] do
    true =
      group == 0 or
        (group in 1..n//1 and rem(n, group) == 0 and div(n, group) <= 256 and mode != "reuse")

    true = mode != "reuse" or changes == 0
    dir = Application.fetch_env!(:kitsunebi, :data_dir)
    false = File.exists?(dir)
    Application.put_env(:kitsunebi, :shard_layout, :packed)
    Application.put_env(:kitsunebi, :shard_max_bytes, 128 * 1024 * 1024)
    Mix.Task.run("app.start")
    [[15]] = Index.query("PRAGMA user_version")
    files = upload(%{}, 0..(n - 1), 0)

    Enum.reduce(0..steps, {files, nil, 0, MapSet.new()}, fn step, {files, prev, total, parts} ->
      ids =
        for i <- 0..(changes - 1)//1 do
          shift = if mode == "local", do: i, else: div(i * n, changes)
          rem((step - 1) * if(mode == "local", do: changes, else: 1) + shift, n)
        end

      files = if step == 0, do: files, else: upload(files, ids, step)

      {root, parts, total} =
        cond do
          mode == "reuse" and step > 0 ->
            {prev, parts, total}

          group == 0 ->
            {manifest(Enum.map(0..(n - 1), &Map.fetch!(files, &1)), [], step + 1) |> put(), parts,
             total}

          true ->
            {children, {parts, total}} =
              Enum.map_reduce(Enum.chunk_every(0..(n - 1), group), {parts, total}, fn range,
                                                                                      {known,
                                                                                       bytes} ->
                data = manifest(Enum.map(range, &Map.fetch!(files, &1)), [], 1)
                hash = Native.blake3_hash(data)
                hex = Base.encode16(hash, case: :lower)

                if MapSet.member?(known, hash) do
                  {hex, {known, bytes}}
                else
                  {^hash, len} = put(data)
                  {hex, {MapSet.put(known, hash), bytes + len}}
                end
              end)

            {put(manifest([], children, step + 1)), parts, total}
        end

      {hash, size} = root
      hex = Base.encode16(hash, case: :lower)

      {:created, _} =
        Snapshots.publish(@ns, "main", %{"sub" => "bench", "resource" => "blake3:" <> hex}, %{
          "operation" => "op-#{step}",
          "expected" => step,
          "manifest" => hex
        })

      total = total + if(root == prev, do: 0, else: size)

      if step in [0, 10, 100, 500, 1000, steps] do
        objects =
          MapSet.size(parts) + n + step * changes + if(mode == "reuse", do: 1, else: step + 1)

        measure(
          %{
            group: group,
            files: n,
            changed: changes,
            mode: mode,
            updates: step,
            manifest_bytes: total,
            objects: objects
          },
          dir
        )
      end

      {files, root, total, parts}
    end)

    [["ok"]] = Index.query("PRAGMA integrity_check")

    for [hash, size] <-
          Index.query(
            "SELECT DISTINCT r.manifest,o.size FROM snapshot_revisions r JOIN objects o ON r.ns=o.ns AND r.manifest=o.hash WHERE r.revision IN (1,?1,?2)",
            [1 + div(steps, 2), 1 + steps]
          ) do
      ^hash = Store.stream(@ns, hash, 0, size - 1) |> Enum.join() |> Native.blake3_hash()
    end

    :ok = Application.stop(:kitsunebi)
    IO.puts("verified")
  end

  defp manifest(files, includes, version) do
    Jason.encode!(%{
      format: "kitsunebi-release/1",
      name: "bench",
      version: to_string(version),
      includes: includes,
      files: files
    })
  end

  defp put(data) do
    {:ok, up} = Store.feed(Store.upload(@ns, byte_size(data)), data)
    {:ok, %{hash: hash}} = Store.finish(up)
    {hash, byte_size(data)}
  end

  defp upload(files, ids, step) do
    ids
    |> Enum.chunk_every(128)
    |> Enum.reduce(files, fn batch, acc ->
      entries =
        for id <- batch do
          bytes = :binary.copy(<<id::64, step::64>>, 16)
          {Native.blake3_hash(bytes), bytes}
        end

      {:ok, results} = Store.put_batch(@ns, entries)

      Enum.zip([batch, entries, results])
      |> Enum.reduce(acc, fn {id, {hash, _}, %{hash: hash}}, map ->
        Map.put(map, id, %{
          path: "src/#{id + 1}.bin",
          size: 256,
          blake3: Base.encode16(hash, case: :lower)
        })
      end)
    end)
  end

  defp measure(meta, dir) do
    objects = meta.objects
    revisions = meta.updates + 1

    [[^objects, ^objects, ^revisions]] =
      Index.query(
        "SELECT (SELECT count(*) FROM objects),(SELECT count(*) FROM snapshot_objects),(SELECT count(*) FROM snapshot_revisions)"
      )

    [[unique]] = Index.query("SELECT sum(size) FROM chunks")
    [[shards]] = Index.query("SELECT sum(length) FROM shards")
    [[0, 0, 0]] = Index.query("PRAGMA wal_checkpoint(TRUNCATE)")

    {out, 0} =
      System.cmd("python3", [
        "-c",
        """
        import json, pathlib, sqlite3, sys
        p=pathlib.Path(sys.argv[1])/'index.sqlite3'
        db=sqlite3.connect(p.as_uri()+'?mode=ro',uri=True)
        stats=dict(db.execute('select name,sum(pgsize) from dbstat group by name'))
        free=db.execute('pragma freelist_count').fetchone()[0]*db.execute('pragma page_size').fetchone()[0]
        assert sum(stats.values())+free==p.stat().st_size
        print(json.dumps(dict(sqlite=p.stat().st_size,free=free,pages_bytes={k:v for k,v in stats.items() if v>4096})))
        """,
        dir
      ])

    IO.puts(
      Jason.encode!(
        Map.merge(Jason.decode!(out), Map.merge(meta, %{unique: unique, shards: shards}))
      )
    )
  end
end

[n, c, s, mode | rest] = System.argv()

group =
  case rest do
    [] -> 0
    [value] -> String.to_integer(value)
  end

HistoryBench.run(String.to_integer(n), String.to_integer(c), String.to_integer(s), mode, group)

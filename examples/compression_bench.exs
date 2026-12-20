# SPDX-License-Identifier: AGPL-3.0-or-later
# Experimental scratch index only. Never open the server's index or accept user data.
unless Mix.env() == :test and
         not Enum.any?(System.get_env(), fn {k, _} -> String.starts_with?(k, "KITSUNEBI_") end),
       do: raise("use MIX_ENV=test without KITSUNEBI_* overrides")

defmodule CompressionBench do
  alias Kitsunebi.{Index, Native, Shards}

  def run do
    :rand.seed(:exsss, {8, 2, 2})

    padded =
      case System.argv() do
        [] -> true
        ["compact"] -> false
        _ -> raise "usage: compression_bench.exs [compact]"
      end

    IO.puts(Jason.encode!(%{padded: padded, otp: System.otp_release()}))
    # Separate frames even for adjacent small objects.
    tiny =
      for i <- 1..50_000 do
        line =
          Jason.encode!(%{
            id: i,
            path: "projects/source/module_#{i}.ex",
            digest: Base.encode16(Native.blake3_hash(<<i::64>>)),
            version: 1,
            permissions: ["read", "publish"],
            active: true
          })

        if padded, do: String.pad_trailing(line, 256), else: line
      end

    random = for _ <- 1..50_000, do: :rand.bytes(256)

    text =
      for i <- 1..100_000,
          into: "",
          do:
            Jason.encode!(%{
              path: "src/#{i}.bin",
              size: 256,
              blake3: Base.encode16(Native.blake3_hash(<<i::64>>))
            }) <> "\n"

    corpus = [
      tiny_json: tiny,
      tiny_random: random,
      json: cut(text),
      gzip: cut(:zlib.gzip(text)),
      random: cut(:rand.bytes(byte_size(text)))
    ]

    keyed =
      for {kind, parts} <- corpus, do: {kind, Enum.map(parts, &{Native.blake3_hash(&1), &1})}

    modes = if padded, do: [:raw, :large, :all], else: [:all, :large, :raw]

    for mode <- modes do
      dir =
        Path.join(
          System.tmp_dir!(),
          "kitsunebi-codec-" <> Base.encode16(:crypto.strong_rand_bytes(12))
        )

      :ok = File.mkdir(dir)
      Application.put_env(:kitsunebi, :data_dir, dir)
      Application.put_env(:kitsunebi, :shard_layout, :packed)
      Application.put_env(:kitsunebi, :shard_max_bytes, 128 * 1024 * 1024)
      bench(dir, mode, keyed)
      File.rm_rf!(dir)
    end
  end

  defp cut(data) do
    {parts, ""} =
      Enum.map_reduce(Native.fastcdc_cut(data, true), data, fn n, bytes ->
        <<part::binary-size(^n), rest::binary>> = bytes
        {part, rest}
      end)

    parts
  end

  defp encode(raw, mode) when mode == :raw or (mode == :large and byte_size(raw) < 1024), do: raw

  defp encode(raw, _) do
    frame = :zstd.compress(raw, %{compressionLevel: 1}) |> IO.iodata_to_binary()

    if byte_size(raw) - byte_size(frame) >= max(32, div(byte_size(raw) + 7, 8)),
      do: frame,
      else: raw
  end

  # Inputs come exclusively from this generator. No production decoder.
  defp decode(stored, n, hash) do
    raw =
      if byte_size(stored) == n do
        stored
      else
        {:ok, %{frameContentSize: ^n}} = :zstd.get_frame_header(stored)
        :zstd.decompress(stored, %{windowLogMax: 18}) |> IO.iodata_to_binary()
      end

    ^n = byte_size(raw)
    ^hash = Native.blake3_hash(raw)
    raw
  end

  defp open(dir) do
    {:ok, _} = Index.start_link(path: Path.join(dir, "scratch.sqlite3"))
    {:ok, _} = Shards.start_link([])
  end

  defp close do
    GenServer.stop(Shards)
    GenServer.stop(Index)
  end

  defp timed(fun) do
    {cpu, _} = :erlang.statistics(:runtime)
    {us, value} = :timer.tc(fun)
    {stop, _} = :erlang.statistics(:runtime)
    {%{us: us, runtime_ms: stop - cpu}, value}
  end

  defp bench(dir, mode, corpus) do
    open(dir)
    extra = if mode == :raw, do: "", else: ", stored INTEGER NOT NULL"

    Index.query(
      "CREATE TABLE probe(hash BLOB PRIMARY KEY,shard INTEGER,offset INTEGER,size INTEGER,refs INTEGER" <>
        extra <> ")"
    )

    Index.query("CREATE INDEX probe_by_location ON probe(shard,offset)")

    for {kind, parts} <- corpus do
      {encode, records} =
        timed(fn ->
          for {h, raw} <- parts, do: {h, byte_size(raw), encode(raw, mode)}
        end)

      {write, :ok} = timed(fn -> write(records, mode) end)
      logical = Enum.sum(for {_, n, _} <- records, do: n)
      stored = Enum.sum(for {_, _, b} <- records, do: byte_size(b))
      compressed = Enum.count(records, fn {_, n, b} -> n != byte_size(b) end)

      {decode, :ok} =
        timed(fn -> Enum.each(records, fn {hash, n, b} -> decode(b, n, hash) end) end)

      IO.puts(
        Jason.encode!(%{
          mode: mode,
          kind: kind,
          chunks: length(parts),
          compressed: compressed,
          logical: logical,
          stored: stored,
          encode: encode,
          write: write,
          decode_hash: decode
        })
      )
    end

    [[0, 0, 0]] = Index.query("PRAGMA wal_checkpoint(TRUNCATE)")
    [[span]] = Index.query("SELECT sum(length) FROM shards")
    [[id, len]] = Index.query("SELECT id,length FROM shards WHERE sealed=0")

    {stat, 0} =
      System.cmd("python3", [
        "-c",
        """
        from pathlib import Path
        import sys,json
        root = Path(sys.argv[1])
        print(json.dumps(dict(shards=sum(f.stat().st_blocks*512 for f in (root/'shards').glob('*.shard')),
          db=(root/'scratch.sqlite3').stat().st_blocks*512)))
        """,
        dir
      ])

    {^id, _} = Shards.append("uncommitted")
    true = File.stat!(Shards.path(id)).size > len
    close()
    open(dir)
    ^len = File.stat!(Shards.path(id)).size
    {read, records} = timed(fn -> recover(mode, corpus) end)
    # Force a new generation. Publish all new positions in one transaction
    # only after sync. Check for remaining references before unlinking.
    rewrite(records, mode, mode)
    _ = recover(mode, corpus)

    if mode != :raw do
      rewrite(records, mode, :raw)
      Index.query("ALTER TABLE probe DROP COLUMN stored")
      _ = recover(:raw, corpus)
    end

    [["ok"]] = Index.query("PRAGMA integrity_check")

    IO.puts(
      Jason.encode!(%{
        mode: mode,
        span: span,
        allocated: Jason.decode!(stat),
        read: read,
        checked: length(records),
        recovery: true,
        repack: true,
        raw_read: true
      })
    )

    close()
  end

  defp write(records, mode) do
    sql =
      if mode == :raw,
        do: "INSERT INTO probe VALUES(?,?,?,?,1)",
        else: "INSERT INTO probe VALUES(?,?,?,?,1,?)"

    records
    |> Enum.chunk_every(128)
    |> Enum.each(fn group ->
      params =
        for {hash, n, bytes} <- group do
          {id, offset} = Shards.append(bytes)
          row = [{:blob, hash}, id, offset, n]
          if mode == :raw, do: row, else: row ++ [byte_size(bytes)]
        end

      :ok = Shards.sync()
      :ok = Index.transaction(fn q -> Enum.each(params, &q.(sql, &1)) end, [sql])
    end)
  end

  defp recover(mode, corpus) do
    size = if mode == :raw, do: "size", else: "stored"
    rows = Index.query("SELECT hash,shard,offset,size," <> size <> " FROM probe ORDER BY rowid")
    source = Enum.flat_map(corpus, &elem(&1, 1))
    true = length(rows) == length(source)

    Enum.zip_with(rows, source, fn [h, id, offset, n, len], {expected, raw} ->
      ^expected = h
      {:ok, bytes} = Shards.read(id, offset, len)
      ^raw = decode(bytes, n, h)
      {h, n, bytes}
    end)
  end

  defp rewrite(records, mode, target) do
    old = Index.query("SELECT DISTINCT shard FROM probe")
    GenServer.stop(Shards)
    Index.query("UPDATE shards SET sealed=1")
    {:ok, _} = Shards.start_link([])

    sql =
      if mode == :raw,
        do: "UPDATE probe SET shard=?2,offset=?3 WHERE hash=?1",
        else: "UPDATE probe SET shard=?2,offset=?3,stored=?4 WHERE hash=?1"

    params =
      for {h, n, bytes} <- records do
        data = if target == mode, do: bytes, else: decode(bytes, n, h)
        {id, offset} = Shards.append(data)
        row = [{:blob, h}, id, offset]
        if mode == :raw, do: row, else: row ++ [byte_size(data)]
      end

    :ok = Shards.sync()
    :ok = Index.transaction(fn q -> Enum.each(params, &q.(sql, &1)) end, [sql])

    for [id] <- old do
      [[0]] = Index.query("SELECT count(*) FROM probe WHERE shard=?1", [id])
      :ok = Shards.delete(id)
      Index.query("DELETE FROM shards WHERE id=?1", [id])
    end
  end
end

CompressionBench.run()

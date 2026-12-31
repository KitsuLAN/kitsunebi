# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Store do
  @moduledoc """
  Хранилище по содержимому (Р206, Р208). Файл режется FastCDC на куски, кусок с BLAKE3 ложится в
  шард один раз на весь узел (Р214: мем в десяти беседах — одна копия байтов), файл неймспейса —
  манифест кусков, его адрес — BLAKE3 всего содержимого. Файл загружают всегда целиком: по ответу
  узла нельзя узнать, есть ли у него чужой файл.

  Загрузка идёт потоком (`upload/2` → `feed/2` → `finish/1`): в памяти — только буфер чуть больше
  самого крупного куска. Порядок надёжности: куски → `fsync` шарда → одна транзакция индекса. Индекс
  никогда не указывает на несохранённые байты; байты без индекса после сбоя — мусор для компакции.

  Ссылки на файл ставит и снимает ядро (Р205). Файл без ссылок старше `grace` убирает сборщик
  (`collect/1`), вместе со своими кусками, если на них больше никто не ссылается; шарды, где живого
  меньше половины, переписываются (`compact/1`).

  Большой файл (Ш6г) держится до срока и по закрепам (`hold/3`); копию, которую узел отпускает
  (`release_copy/1`, решает `Kitsunebi.Retention`), он снимает: куски уходят, объект, ссылки и
  торрент остаются. Тот же файл, загруженный снова, возвращает копию.

  Дерево BLAKE3 файла (Р301, группы по 16 КиБ) строится тем же проходом, что и адрес
  (`Kitsunebi.Native.tree_*`), и хранится так же — кусками в шардах (`outboards`,
  `outboard_chunks`): по нему клиент проверяет любой диапазон из любого источника. Оно по
  содержимому и остаётся, пока есть хоть один объект с таким содержимым, — и без копии на узле:
  по нему же проверяются куски из роя.
  """

  alias Kitsunebi.{ChunkCache, Index, Mime, Native, Quota, Replication, Shards}

  require Logger

  # Буфер нарезки: два самых крупных куска (256 КиБ, Р208).
  @buffer 512 * 1024
  @sniff 512

  defmodule Upload do
    @moduledoc false
    defstruct [
      :ns,
      :max,
      :tree,
      :outboard,
      allow_append: true,
      buffer: <<>>,
      total: 0,
      head: <<>>,
      manifest: [],
      fresh: [],
      seen: MapSet.new()
    ]
  end

  @doc "Начать загрузку в неймспейс `ns` (ключ, см. `Index.ns_key/2`) не больше `max` байтов."
  def upload(ns, max),
    do: %Upload{ns: ns, max: max, tree: Native.tree_new(), outboard: %Upload{}}

  @doc "Очередные байты. Превышен предел — `{:error, :too_large}`: загрузка обрывается."
  def feed(%Upload{} = up, data) do
    total = up.total + byte_size(data)

    if total > up.max do
      {:error, :too_large}
    else
      # Если поток уже больше остатка, разрешены только известные чанки.
      # BLAKE3 всего объекта и наличие локальной копии проверяются в finish.
      up = if total >= @buffer, do: guard_append(up, total), else: up
      up = add_outboard(up, Native.tree_update(up.tree, data))

      head =
        if byte_size(up.head) < @sniff,
          do: binary_part(up.head <> data, 0, min(@sniff, byte_size(up.head) + byte_size(data))),
          else: up.head

      up = %{up | total: total, head: head, buffer: up.buffer <> data}
      {:ok, if(byte_size(up.buffer) >= @buffer, do: cut(up, false), else: up)}
    end
  rescue
    Quota.Exceeded -> {:error, :quota}
  end

  defp guard_append(up, total) do
    allowed = total <= Quota.remaining(up.ns)
    if not allowed and up.fresh != [], do: raise(Quota.Exceeded)
    %{up | allow_append: allowed, outboard: %{up.outboard | allow_append: allowed}}
  end

  @doc """
  Конец загрузки: `{:ok, %{hash, size, mime}}`. Такой файл в неймспейсе уже есть — возвращается он,
  свежие куски этой загрузки остаются мусором для компакции.
  """
  def finish(%Upload{} = up, opts \\ []) do
    {up, hash} = prepare(guard_append(up, up.total))

    # S3 (Р345): не отдались байты — загрузка не подтверждается.
    with :ok <- storage_sync() do
      case Keyword.get(opts, :expect) do
        expected when is_binary(expected) and expected != hash -> {:error, :mismatch}
        _ -> commit(up, hash)
      end
    end
  rescue
    Quota.Exceeded -> {:error, :quota}
  end

  # Complete every tree before syncing the shared shards. Only then may the
  # transaction expose references to these bytes.
  defp prepare(up) do
    {hash, pairs} = Native.tree_finish(up.tree)
    if not up.allow_append and not Quota.local?(up.ns, hash), do: raise(Quota.Exceeded)
    up = cut(up, true)
    up = add_outboard(up, pairs)
    {%{up | outboard: cut(up.outboard, true)}, hash}
  end

  @doc "Записать проверенные мелкие объекты с общей синхронизацией и транзакцией."
  def put_batch(_ns, []), do: {:ok, []}

  def put_batch(ns, entries) do
    prepared =
      Enum.map(entries, fn {hash, data} ->
        up =
          case feed(upload(ns, byte_size(data)), data) do
            {:ok, up} -> up
            {:error, :quota} -> raise Quota.Exceeded
          end

        {up, ^hash} = prepare(up)
        {up, hash}
      end)

    with :ok <- storage_sync() do
      transaction(prepared)
    end
  rescue
    Quota.Exceeded -> {:error, :quota}
  end

  # Пары дерева — своей нарезкой на куски, как байты файла.
  defp add_outboard(up, <<>>), do: up

  defp add_outboard(up, pairs) do
    ob = up.outboard
    ob = %{ob | total: ob.total + byte_size(pairs), buffer: ob.buffer <> pairs}
    %{up | outboard: if(byte_size(ob.buffer) >= @buffer, do: cut(ob, false), else: ob)}
  end

  # Шарды надёжны: на диске — `fsync`, в S3 — отданы (Р345). Хранилище не приняло — `{:error, :storage}`.
  defp storage_sync do
    case Shards.sync() do
      :ok ->
        :ok

      {:error, reason} ->
        Logger.error("хранилище не приняло байты: #{inspect(reason)}")
        {:error, :storage}
    end
  end

  defp commit(up, hash) do
    with {:ok, [info]} <- transaction([{up, hash}]), do: {:ok, info}
  end

  @find_object "SELECT size, mime, on_node FROM objects WHERE ns = ?1 AND hash = ?2"
  @add_object "INSERT INTO objects (ns, hash, size, mime, created_at) VALUES (?1, ?2, ?3, ?4, ?5)"
  @find_tree "SELECT 1 FROM outboards WHERE hash = ?1"
  @add_tree "INSERT INTO outboards (hash, size) VALUES (?1, ?2)"
  @put_chunk """
  INSERT INTO chunks (hash, shard, offset, size) VALUES (?1, ?2, ?3, ?4)
  ON CONFLICT (hash) DO UPDATE SET shard = excluded.shard, offset = excluded.offset
  WHERE chunks.hash IN (SELECT chunk FROM damaged)
  """
  @clear_damage "DELETE FROM damaged WHERE chunk = ?1"
  @add_part "INSERT INTO object_chunks (ns, object, idx, chunk, start) VALUES (?1, ?2, ?3, ?4, ?5)"
  @inc_ref "UPDATE chunks SET refs = refs + 1 WHERE hash = ?1"
  @batch_sql [
    @find_object,
    @add_object,
    @find_tree,
    @add_tree,
    @put_chunk,
    @clear_damage,
    @add_part,
    @inc_ref
  ]

  defp transaction(prepared) do
    now = System.system_time(:second)

    # Подготовка один раз на пакет. Одиночная загрузка выполняет только
    # те запросы, которые требуются для конкретного состояния объекта.
    statements =
      case prepared do
        [_, _ | _] -> [Quota.remaining_sql() | @batch_sql]
        _ -> []
      end

    Index.transaction(
      fn q ->
        {:ok, Enum.map(prepared, fn {up, hash} -> commit_one(q, up, hash, now) end)}
      end,
      statements
    )
  end

  defp commit_one(q, up, hash, now) do
    mime = Mime.sniff(up.head)
    manifest = Enum.reverse(up.manifest)
    insert_outboard(q, hash, up.outboard)

    case q.(@find_object, [
           up.ns,
           {:blob, hash}
         ]) do
      [[size, existing, 1]] ->
        # Такой файл есть; свежими в этой загрузке бывают только испорченные куски — на место.
        insert_chunks(q, up.fresh)
        %{hash: hash, size: size, mime: existing}

      [[size, existing, 0]] ->
        # В первую очередь возвращаем копию запросившему пространству.
        Quota.check!(q, up.ns, size)
        insert_chunks(q, up.fresh)

        for [ns] <-
              q.(
                "SELECT ns FROM objects WHERE hash = ?1 AND on_node = 0 ORDER BY ns=?2 DESC, ns",
                [{:blob, hash}, up.ns]
              ),
            ns == up.ns or size <= Quota.remaining(ns, q) do
          insert_manifest(q, ns, hash, manifest)

          q.("UPDATE objects SET on_node = 1 WHERE ns = ?1 AND hash = ?2", [ns, {:blob, hash}])
        end

        %{hash: hash, size: size, mime: existing}

      [] ->
        Quota.check!(q, up.ns, up.total)
        insert_chunks(q, up.fresh)

        q.(
          @add_object,
          [up.ns, {:blob, hash}, up.total, mime, now]
        )

        insert_manifest(q, up.ns, hash, manifest)
        %{hash: hash, size: up.total, mime: mime}
    end
  end

  # Дерево — по содержимому, одно на узел: уже есть — свежие куски этой загрузки остаются мусором.
  # Строка есть у каждого файла, у файла в одну группу — с размером 0: дерево ему не нужно.
  defp insert_outboard(q, hash, ob) do
    if q.(@find_tree, [{:blob, hash}]) == [] do
      insert_chunks(q, ob.fresh)
      q.(@add_tree, [{:blob, hash}, ob.total])

      ob.manifest
      |> Enum.reverse()
      |> Enum.with_index()
      |> Enum.each(fn {{chunk, _size}, idx} ->
        q.("INSERT INTO outboard_chunks (hash, idx, chunk) VALUES (?1, ?2, ?3)", [
          {:blob, hash},
          idx,
          {:blob, chunk}
        ])

        q.(@inc_ref, [{:blob, chunk}])
      end)
    end

    :ok
  end

  # Испорченный кусок, пришедший снова, встаёт на место свежих байтов (Р301): загрузка его чинит.
  defp insert_chunks(q, fresh) do
    for {chunk, shard, offset, size} <- fresh do
      q.(
        @put_chunk,
        [{:blob, chunk}, shard, offset, size]
      )

      q.(@clear_damage, [{:blob, chunk}])
    end
  end

  # Кусок манифеста — по порядку и с началом в файле (Р305): диапазон читается по индексу.
  defp insert_manifest(q, ns, hash, manifest) do
    manifest
    |> Enum.with_index()
    |> Enum.reduce(0, fn {{chunk, size}, idx}, start ->
      q.(
        @add_part,
        [ns, {:blob, hash}, idx, {:blob, chunk}, start]
      )

      q.(@inc_ref, [{:blob, chunk}])
      start + size
    end)

    :ok
  end

  @doc """
  Сведения о файле: `{:ok, %{size, mime, refs, meta, on_node, hold_until, pins}}` или
  `:not_found`. `on_node` — есть ли копия: без неё файл живёт только торрентом (Ш6г).
  """
  def stat(ns, hash, q \\ &Index.query/2) do
    case q.(
           "SELECT size, mime, refs, meta, on_node, hold_until, pins FROM objects WHERE ns = ?1 AND hash = ?2",
           [ns, {:blob, hash}]
         ) do
      [[size, mime, refs, meta, on_node, hold_until, pins]] ->
        {:ok,
         %{
           size: size,
           mime: mime,
           refs: refs,
           meta: decode_meta(meta),
           on_node: on_node == 1,
           hold_until: hold_until,
           pins: pins
         }}

      [] ->
        :not_found
    end
  end

  @doc """
  Сделать неймспейс публичным или снова закрытым (Р307 KitsuLAN): файлы публичного читаются без
  паспорта, по адресу (`public_ns/1`). Подписант и имя — чтобы показать неймспейс и найти его по имени.
  """
  def set_public(ns, issuer, name, true) do
    Index.transaction(fn q ->
      if q.("SELECT 1 FROM snapshot_revisions WHERE ns = ?1 LIMIT 1", [ns]) == [] do
        q.(
          "INSERT OR IGNORE INTO public_namespaces (ns,issuer,name,since) VALUES (?1,?2,?3,?4)",
          [ns, issuer, name, System.system_time(:second)]
        )

        :ok
      else
        {:error, :private_snapshots}
      end
    end)
  end

  def set_public(ns, _issuer, _name, false) do
    Index.query("DELETE FROM public_namespaces WHERE ns = ?1", [ns])
    :ok
  end

  @doc "Публичный ли неймспейс."
  def public?(ns), do: Index.query("SELECT 1 FROM public_namespaces WHERE ns = ?1", [ns]) != []

  @doc """
  Неймспейс, через который файл `hash` читается без паспорта (Р307): любой публичный неймспейс узла,
  где на файл стоит ссылка подписанта, — с копией на узле первым. Без ссылки файл не публичный: ещё не
  опубликован (только загружен) или уже снят — до сборщика его не отдают. `:not_found` — и когда файла
  нет, и когда он лежит только в закрытых: снаружи эти случаи не различить.
  """
  def public_ns(hash, q \\ &Index.query/2) do
    case q.(
           """
           SELECT o.ns FROM objects o JOIN public_namespaces p ON p.ns = o.ns
           WHERE o.hash = ?1 AND o.refs > 0 ORDER BY o.on_node DESC LIMIT 1
           """,
           [{:blob, hash}]
         ) do
      [[ns]] -> {:ok, ns}
      [] -> :not_found
    end
  end

  @doc """
  Байты файла с `first` по `last` включительно — ленивым потоком кусков. Каждый кусок читается
  целиком и сверяется со своим BLAKE3 (Р301); не сошёлся — кусок записывается в испорченные
  (`damaged/1`), и поток падает, как и когда кусок не прочитать: отдавать неверные байты хуже, чем
  оборвать ответ.
  """
  def stream(ns, hash, first, last, q \\ &Index.query/2) do
    stream(ns, hash, first, last, q, nil)
  end

  @doc false
  def cache_scope(ns, first, last, total) do
    if last - first < 256 * 1024 and last - first + 1 < total and ChunkCache.enabled?(), do: ns
  end

  @doc false
  def stream(ns, hash, first, last, q, scope) when is_nil(scope) or scope == ns do
    # Только куски диапазона, по индексу (Р305): от куска, в котором `first`, до куска с `last`.
    rows =
      q.(
        """
        SELECT c.hash, c.shard, c.offset, c.size, m.start FROM object_chunks m
        JOIN chunks c ON c.hash = m.chunk
        WHERE m.ns = ?1 AND m.object = ?2 AND m.start <= ?4
          AND m.start >= (SELECT coalesce(max(start), 0) FROM object_chunks
                          WHERE ns = ?1 AND object = ?2 AND start <= ?3)
        ORDER BY m.start
        """,
        [ns, {:blob, hash}, first, last]
      )

    span(rows, first, last, scope)
  end

  # Байты с `first` по `last` из кусков `[хеш, шард, смещение, размер, начало]` по порядку. Соседние
  # куски одного шарда читаются серией (`Shards.read_run/2`): из S3 — одним запросом на серию, а не
  # на каждый кусок (Р345).
  defp span(rows, first, last, scope \\ nil) do
    rows
    |> Stream.filter(fn [_, _, _, size, start] -> start + size > first and start <= last end)
    |> Shards.runs()
    |> Stream.flat_map(fn [[_, shard, _, _, _] | _] = run ->
      # Preserve batched S3 reads across adjacent chunks.
      if is_nil(scope) or (length(run) > 1 and Kitsunebi.S3.configured?()) do
        for {[chunk, _, _, size, start], data} <- Enum.zip(run, read_run!(shard, run)) do
          verify_chunk!(chunk, data)
          slice(data, size, start, first, last)
        end
      else
        for [chunk, _, _, size, start] = row <- run do
          data = ChunkCache.fetch(scope, chunk, size, fn -> hd(read_run!(shard, [row])) end)
          slice(data, size, start, first, last)
        end
      end
    end)
  end

  defp slice(data, size, start, first, last) do
    from = max(first - start, 0)
    to = min(last - start, size - 1)
    binary_part(data, from, to - from + 1)
  end

  defp read_run!(shard, run) do
    parts = for [_, _, offset, size, _] <- run, do: {offset, size}

    case read_span(shard, parts, run) do
      {:ok, datas} -> datas
      {:error, reason} -> raise "куски шарда #{shard}: #{inspect(reason)}"
    end
  end

  # Компакция могла перенести куски после COMMIT и до открытия файла или GET в S3.
  # Повторно ищем только уже разрешённые хеши. Проверка BLAKE3 остаётся общей.
  defp read_span(shard, parts, run) do
    case Shards.read_run(shard, parts) do
      {:error, reason} = missing when reason in [:enoent, :not_found] ->
        locations =
          Kitsunebi.ReadPool.read(fn q ->
            for [hash, _, _, size, _] <- run do
              q.("SELECT shard, offset FROM chunks WHERE hash = ?1 AND size = ?2", [
                {:blob, hash},
                size
              ])
            end
          end)

        with rows when is_list(rows) <- locations,
             true <- Enum.all?(rows, &match?([[_, _]], &1)) do
          data =
            for {[[id, offset]], {_, size}} <- Enum.zip(rows, parts) do
              {:ok, bytes} = Shards.read(id, offset, size)
              bytes
            end

          {:ok, data}
        else
          _ -> missing
        end

      result ->
        result
    end
  end

  @doc false
  def verify_chunk!(chunk, data) do
    if Native.blake3_hash(data) != chunk do
      damaged(chunk)
      raise "кусок #{Base.encode16(chunk, case: :lower)}: #{inspect(:damaged)}"
    end
  end

  @doc """
  Кусок `chunk` целиком, сверенный со своим BLAKE3: `{:ok, байты}`, `{:error, :damaged}` — байты не
  те (кусок записан в испорченные) или `{:error, причина}` — не прочитать.
  """
  def read_chunk(chunk, shard, offset, size) do
    with {:ok, data} <- Shards.read(shard, offset, size) do
      if Native.blake3_hash(data) == chunk do
        {:ok, data}
      else
        damaged(chunk)
        {:error, :damaged}
      end
    end
  end

  @doc "Записать кусок в испорченные (Р301): его байты на диске не сходятся с его BLAKE3."
  def damaged(chunk) do
    Logger.error(
      "кусок #{Base.encode16(chunk, case: :lower)} испорчен: байты не сходятся с BLAKE3"
    )

    Index.query("INSERT OR IGNORE INTO damaged (chunk, found_at) VALUES (?1, ?2)", [
      {:blob, chunk},
      System.system_time(:second)
    ])

    :ok
  end

  @doc """
  Ссылка ядра на чужой торрент в рое неймспейса (Р357 KitsuLAN): `info_hash` — хеш, по которому
  анонсируются (20 байтов: v1 или усечённый v2), `swarm` — общий рой гибрида. Ответ — ссылок теперь.
  """
  def track(ns, info_hash, swarm) do
    Index.query(
      """
      INSERT INTO tracked (ns, info_hash, swarm, refs, created_at) VALUES (?1, ?2, ?3, 1, ?4)
      ON CONFLICT (ns, info_hash) DO UPDATE SET refs = refs + 1
      """,
      [ns, {:blob, info_hash}, {:blob, swarm}, System.system_time(:second)]
    )

    Kitsunebi.SwarmGrant.remember(ns, "btih:" <> Base.encode16(swarm, case: :lower), swarm, [
      info_hash
    ])

    {:ok, tracked_refs(ns, info_hash)}
  end

  @doc "Снять ссылку ядра с чужого торрента (Р357); прежние пропуска сохраняют анонс. Ответ — ссылок теперь."
  def untrack(ns, info_hash) do
    Index.transaction(fn q ->
      q.("UPDATE tracked SET refs = refs - 1 WHERE ns = ?1 AND info_hash = ?2", [
        ns,
        {:blob, info_hash}
      ])

      q.("DELETE FROM tracked WHERE ns = ?1 AND info_hash = ?2 AND refs <= 0", [
        ns,
        {:blob, info_hash}
      ])
    end)

    {:ok, tracked_refs(ns, info_hash)}
  end

  @doc "Рой чужого торрента в неймспейсе по хешу анонса (Р357) или `nil` — узел его не сводит."
  def tracked_swarm(ns, info_hash) do
    case Index.query("SELECT swarm FROM tracked WHERE ns = ?1 AND info_hash = ?2 AND refs > 0", [
           ns,
           {:blob, info_hash}
         ]) do
      [[swarm]] -> swarm
      [] -> nil
    end
  end

  defp tracked_refs(ns, info_hash) do
    case Index.query("SELECT refs FROM tracked WHERE ns = ?1 AND info_hash = ?2", [
           ns,
           {:blob, info_hash}
         ]) do
      [[refs]] -> refs
      [] -> 0
    end
  end

  @doc """
  Кусок, отмеченный испорченным, снова прочитан и сошёлся со своим BLAKE3 (Р356 KitsuLAN): отметку снять —
  она осталась от сбоя чтения, а не от порчи байтов.
  """
  def healed(chunk) do
    Logger.info(
      "кусок #{Base.encode16(chunk, case: :lower)} снова сходится с BLAKE3: снят с испорченных"
    )

    Index.query("DELETE FROM damaged WHERE chunk = ?1", [{:blob, chunk}])
    :ok
  end

  @doc """
  Дерево BLAKE3 содержимого `hash` (Р301): `{:ok, размер}` — пар узлов на `размер / 64`; `{:ok, 0}`
  — у файла одна группа (до 16 КиБ включительно) и дерево не нужно; `:not_found` — дерева нет.
  """
  def outboard(hash) do
    case Index.query("SELECT size FROM outboards WHERE hash = ?1", [{:blob, hash}]) do
      [[size]] -> {:ok, size}
      [] -> :not_found
    end
  end

  @doc "Байты дерева содержимого `hash` с `first` по `last` включительно — потоком кусков."
  def outboard_stream(hash, first, last, scope \\ nil) do
    span(outboard_rows(hash), first, last, scope)
  end

  defp outboard_rows(hash) do
    Index.query(
      """
      SELECT c.hash, c.shard, c.offset, c.size FROM outboard_chunks m
      JOIN chunks c ON c.hash = m.chunk
      WHERE m.hash = ?1 ORDER BY m.idx
      """,
      [{:blob, hash}]
    )
    # Дерево в 256 раз меньше файла: начала кусков досчитываются по порядку.
    |> Enum.map_reduce(0, fn [chunk, shard, offset, size], start ->
      {[chunk, shard, offset, size, start], start + size}
    end)
    |> elem(0)
  end

  # Sorted byte offsets. A pair may straddle a chunk. Read each touched chunk once,
  # verify it through span/3 and copy only the selected bytes out of its binary.
  def outboard_pairs(hash, offsets, deadline) do
    {_, selected} =
      Enum.reduce_while(outboard_rows(hash), {offsets, []}, fn
        _, {[], _} = acc ->
          {:halt, acc}

        [_, _, _, size, start] = row, {[first | _] = todo, acc} ->
          stop = start + size

          cond do
            System.monotonic_time(:millisecond) >= deadline ->
              {:halt, {todo, acc}}

            first >= stop ->
              {:cont, {todo, acc}}

            true ->
              {here, rest} = Enum.split_while(todo, &(&1 < stop))

              next = List.last(here)
              rest = if next + 64 > stop, do: [next | rest], else: rest
              {:cont, {rest, [{row, here} | acc]}}
          end
      end)

    # Keep adjacent requests together in Shards.runs/1 instead of opening
    # a shard separately for every chunk of a widely spread selection.
    {rows, selections} = Enum.unzip(Enum.reverse(selected))

    rows
    |> span(0, List.last(offsets) + 63)
    |> Stream.zip(Enum.zip(rows, selections))
    |> Stream.take_while(fn _ -> System.monotonic_time(:millisecond) < deadline end)
    |> Enum.map(fn {data, {[_, _, _, size, start], here}} ->
      for at <- here do
        a = max(start, at)
        :binary.copy(binary_part(data, a - start, min(at + 64, start + size) - a))
      end
    end)
  end

  @doc """
  Ядро сослалось на файл (сообщение отправлено). Ссылка — и на его производные файлы, той же
  транзакцией: сведения о файле меж ними не поменяются (`merge_meta/3`). Возвращает сведения о
  файле.
  """
  def ref(ns, hash) do
    Index.transaction(fn q -> ref_in(q, ns, hash) end)
    stat(ns, hash)
  end

  @doc false
  def ref_in(q, ns, hash) do
    for target <- [hash | derived(q, ns, hash)] do
      q.("UPDATE objects SET refs = refs + 1, released_at = NULL WHERE ns = ?1 AND hash = ?2", [
        ns,
        {:blob, target}
      ])
    end

    :ok
  end

  @doc """
  Ядро сняло ссылку (сообщение удалено) — с файла и его производных. Последняя снята — файл ждёт
  сборщика.
  """
  def unref(ns, hash) do
    Index.transaction(fn q -> unref_in(q, ns, hash) end)
    stat(ns, hash)
  end

  @doc false
  def unref_in(q, ns, hash) do
    now = System.system_time(:second)

    for target <- [hash | derived(q, ns, hash)] do
      q.(
        """
        UPDATE objects SET refs = MAX(refs - 1, 0),
          released_at = CASE WHEN refs <= 1 THEN ?3 ELSE released_at END
        WHERE ns = ?1 AND hash = ?2
        """,
        [ns, {:blob, target}, now]
      )
    end

    :ok
  end

  @doc """
  Удержание копии на узле (Ш6г, Р227, Р229): `{:until, unix}` — держать не меньше чем до срока (срок
  только растёт), `{:pin, true}` и `{:pin, false}` — закреп и его снятие. Сведения о файле или
  `:not_found`.
  """
  def hold(ns, hash, {:until, until}) when is_integer(until) do
    Index.query(
      "UPDATE objects SET hold_until = MAX(COALESCE(hold_until, 0), ?3) WHERE ns = ?1 AND hash = ?2",
      [ns, {:blob, hash}, until]
    )

    stat(ns, hash)
  end

  # Порог здоровья роя по правилу ядра (Ш6е): у содержимого берётся самый строгий из неймспейсов.
  def hold(ns, hash, {:healthy, people}) when is_integer(people) do
    Index.query(
      "UPDATE objects SET healthy_people = MAX(COALESCE(healthy_people, 0), ?3) WHERE ns = ?1 AND hash = ?2",
      [ns, {:blob, hash}, people]
    )

    stat(ns, hash)
  end

  def hold(ns, hash, {:pin, pin?}) when is_boolean(pin?) do
    change = if pin?, do: "pins + 1", else: "MAX(pins - 1, 0)"

    Index.query("UPDATE objects SET pins = #{change} WHERE ns = ?1 AND hash = ?2", [
      ns,
      {:blob, hash}
    ])

    stat(ns, hash)
  end

  @doc "Есть ли копия содержимого `hash` на узле (Ш6д): нет объекта — тоже «есть», отпускать нечего."
  def on_node?(hash) do
    case Index.query("SELECT MIN(on_node) FROM objects WHERE hash = ?1", [{:blob, hash}]) do
      [[0]] -> false
      _ -> true
    end
  end

  @doc "Держать копию содержимого `hash` во всех неймспейсах не меньше чем до `until` (Ш6д, Р243)."
  def hold_all(hash, until) do
    Index.query(
      "UPDATE objects SET hold_until = MAX(COALESCE(hold_until, 0), ?2) WHERE hash = ?1",
      [{:blob, hash}, until]
    )

    :ok
  end

  @doc """
  Отпустить копию содержимого `hash` во всех неймспейсах (Ш6г): манифесты и ссылки на куски
  снимаются, объекты остаются без копии (`on_node` 0) — со ссылками ядра, сроком и торрентом. Байты
  кусков, на которые больше никто не ссылается, — мусор для компакции.
  """
  def release_copy(hash, reason \\ :retention) do
    Kitsunebi.Tracker.retention_transaction(fn q ->
      unless Replication.allowed?(q, hash, reason) do
        :protected
      else
        for [ns] <- q.("SELECT ns FROM objects WHERE hash = ?1 AND on_node = 1", [{:blob, hash}]) do
          drop_manifest(q, ns, hash)
          q.("UPDATE objects SET on_node = 0 WHERE ns = ?1 AND hash = ?2", [ns, {:blob, hash}])
        end

        q.("DELETE FROM chunks WHERE refs <= 0", [])
        q.("DELETE FROM damaged WHERE chunk NOT IN (SELECT hash FROM chunks)", [])
        :ok
      end
    end)
  end

  @doc """
  Вернуть отпущенную копию содержимого `hash` из файла `path` (Ш6д: пир узла собрал его из роя).
  Содержимое сверяется по BLAKE3: не то — `{:error, :mismatch}`, в индекс ничего не попадает.
  `:ok` — манифесты вернулись в пространства, где позволяет квота; копия и так есть — тоже `:ok`.
  """
  def restore(hash, path, target \\ nil, pace \\ false) do
    case Index.query(
           """
           SELECT o.ns,o.size,(p.max_bytes IS NULL OR o.size<=p.max_bytes-p.used_bytes) AS fits FROM objects o
           LEFT JOIN publisher_namespaces n ON o.ns=n.ns
           LEFT JOIN publisher_quotas p ON n.issuer=p.issuer
           WHERE o.hash=?1 AND o.on_node=0 AND (?2 IS NULL OR o.ns=?2)
           ORDER BY fits DESC LIMIT 1
           """,
           [
             {:blob, hash},
             target
           ]
         ) do
      [] ->
        :ok

      [[_, _, 0]] ->
        {:error, :quota}

      [[ns, size, 1]] ->
        path
        |> File.stream!(1024 * 1024)
        |> Enum.reduce_while({:ok, upload(ns, size)}, fn data, {:ok, up} ->
          if pace do
            Kitsunebi.Resources.take("read_bps", byte_size(data))
            Kitsunebi.Resources.take("write_bps", byte_size(data))
          end

          case feed(up, data) do
            {:ok, up} -> {:cont, {:ok, up}}
            error -> {:halt, error}
          end
        end)
        |> case do
          {:ok, up} ->
            with {:ok, _} <- finish(up, expect: hash), do: :ok

          error ->
            error
        end
    end
  end

  @doc "Сколько байтов кусков лежит на узле — то, что останется после компакции."
  def live_bytes do
    [[bytes]] = Index.query("SELECT COALESCE(SUM(size), 0) FROM chunks")
    bytes
  end

  defdelegate releasable(now), to: Replication
  defdelegate without_torrent(now), to: Replication

  @doc false
  def discard_unheld(q, ns, hash) do
    params = [ns, {:blob, hash}]

    if q.(
         """
         SELECT 1 FROM objects WHERE ns=?1 AND hash=?2 AND refs=0 AND pins=0
           AND hold_until IS NULL AND NOT EXISTS
           (SELECT 1 FROM snapshot_objects WHERE ns=?1 AND hash=?2)
         """,
         params
       ) != [] do
      drop_manifest(q, ns, hash)
      q.("DELETE FROM objects WHERE ns=?1 AND hash=?2", params)
    end
  end

  # Манифест объекта — прочь, ссылки на куски — вниз.
  defp drop_manifest(q, ns, hash) do
    q.(
      """
      UPDATE chunks SET refs = refs - (
        SELECT COUNT(*) FROM object_chunks m WHERE m.ns = ?1 AND m.object = ?2 AND m.chunk = chunks.hash)
      WHERE hash IN (SELECT chunk FROM object_chunks WHERE ns = ?1 AND object = ?2)
      """,
      [ns, {:blob, hash}]
    )

    q.("DELETE FROM object_chunks WHERE ns = ?1 AND object = ?2", [ns, {:blob, hash}])
  end

  # Уменьшенная копия картинки живёт, пока жив оригинал: ссылки на неё — вместе с его ссылками.
  @doc """
  Файл `hash` из неймспейса `from` — в неймспейс `to` без чтения байтов: новый объект ссылается на те
  же куски (куски общие, Р214), вместе с уменьшенной копией картинки. `:ok`; в `to` уже есть — тоже
  `:ok`; в `from` нет — `:not_found`.
  """
  def copy(from, to, hash) do
    Index.transaction(fn q ->
      with :ok <- copy_object(q, from, to, hash) do
        for copy <- derived(q, to, hash), do: copy_object(q, from, to, copy)
        :ok
      end
    end)
  end

  @doc """
  Ссылка ядра на файл из другого неймспейса (пересылка, Р351 KitsuLAN): в `to` файла нет — сперва копия
  из `from` (`copy/3`), потом ссылка, как у `ref/2`. Сведения о файле в `to`; в `from` нет — `:not_found`;
  копию в `from` узел отпустил (Ш6г) — `:swarm_only`: копировать нечего, файл — только торрентом.
  """
  def copy_ref(from, to, hash) do
    case stat(to, hash) do
      {:ok, _} ->
        ref(to, hash)

      :not_found ->
        case stat(from, hash) do
          {:ok, %{on_node: true}} ->
            with :ok <- copy(from, to, hash), do: ref(to, hash)

          {:ok, %{on_node: false}} ->
            :swarm_only

          :not_found ->
            :not_found
        end
    end
  end

  defp copy_object(q, from, to, hash) do
    cond do
      q.("SELECT 1 FROM objects WHERE ns = ?1 AND hash = ?2", [to, {:blob, hash}]) != [] ->
        :ok

      true ->
        # Только с копией: у отпущенного объекта манифест пуст (Ш6г).
        case q.(
               "SELECT size, mime, meta FROM objects WHERE ns = ?1 AND hash = ?2 AND on_node = 1",
               [
                 from,
                 {:blob, hash}
               ]
             ) do
          [[size, mime, meta]] ->
            Quota.check!(q, to, size)

            q.(
              "INSERT INTO objects (ns, hash, size, mime, meta, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
              [to, {:blob, hash}, size, mime, meta, System.system_time(:second)]
            )

            for [idx, chunk, start] <-
                  q.(
                    "SELECT idx, chunk, start FROM object_chunks WHERE ns = ?1 AND object = ?2",
                    [from, {:blob, hash}]
                  ) do
              q.(
                "INSERT INTO object_chunks (ns, object, idx, chunk, start) VALUES (?1, ?2, ?3, ?4, ?5)",
                [to, {:blob, hash}, idx, {:blob, chunk}, start]
              )

              q.("UPDATE chunks SET refs = refs + 1 WHERE hash = ?1", [{:blob, chunk}])
            end

            :ok

          [] ->
            :not_found
        end
    end
  end

  defp derived(q, ns, hash) do
    case q.("SELECT meta FROM objects WHERE ns = ?1 AND hash = ?2", [ns, {:blob, hash}]) do
      [[meta]] -> meta |> decode_meta() |> derived()
      [] -> []
    end
  end

  # Производные файлы картинки: уменьшенные копии и неподвижные кадры анимации (Р292) всех ступеней.
  # Ступени маленькой картинки совпадают — файл один, и ссылка на него одна.
  defp derived(meta) do
    for key <- Kitsunebi.Images.derived_keys(),
        hex = meta[key],
        is_binary(hex),
        {:ok, copy} = Base.decode16(hex, case: :lower),
        uniq: true,
        do: copy
  end

  @doc "Уточнить тип файла по его содержимому (MP4 без видео — звук)."
  def put_mime(ns, hash, mime) do
    Index.query("UPDATE objects SET mime = ?3 WHERE ns = ?1 AND hash = ?2", [
      ns,
      {:blob, hash},
      mime
    ])

    :ok
  end

  @doc "Заменить сведения о файле (видео, чужой торрент); картинка дописывает свои `merge_meta/3`."
  def put_meta(ns, hash, meta) do
    Index.query("UPDATE objects SET meta = ?3 WHERE ns = ?1 AND hash = ?2", [
      ns,
      {:blob, hash},
      Jason.encode!(meta)
    ])

    :ok
  end

  @doc """
  Дописать сведения о файле: ключи `added` — поверх прежних. Производные файлы, которые появились в
  сведениях (`Kitsunebi.Images`), получают столько ссылок, сколько у файла, — той же транзакцией,
  что и `ref/2`: ссылки на копии и дальше идут вместе с оригиналом. `:ok`; файла нет — `:not_found`.
  """
  def merge_meta(ns, hash, added) do
    Index.transaction(fn q ->
      case q.("SELECT refs, meta FROM objects WHERE ns = ?1 AND hash = ?2", [ns, {:blob, hash}]) do
        [[refs, json]] ->
          meta = decode_meta(json)
          merged = Map.merge(meta, added)

          q.("UPDATE objects SET meta = ?3 WHERE ns = ?1 AND hash = ?2", [
            ns,
            {:blob, hash},
            Jason.encode!(merged)
          ])

          for copy <- derived(merged) -- derived(meta), refs > 0 do
            q.(
              "UPDATE objects SET refs = refs + ?3, released_at = NULL WHERE ns = ?1 AND hash = ?2",
              [ns, {:blob, copy}, refs]
            )
          end

          :ok

        [] ->
          :not_found
      end
    end)
  end

  @doc """
  Сборщик: файлы без ссылок, свободные дольше `grace` секунд (и загрузки, на которые так и не
  сослались), уходят вместе с кусками, на которые больше никто не ссылается. Байты кусков в
  шардах становятся мусором для `compact/1`.
  """
  def collect(grace) do
    cutoff = System.system_time(:second) - grace

    Index.transaction(fn q ->
      dead =
        q.(
          """
          SELECT ns, hash FROM objects o WHERE refs = 0 AND COALESCE(released_at, created_at) <= ?1
          AND pins=0 AND (hold_until IS NULL OR hold_until<=?2)
          AND NOT EXISTS (SELECT 1 FROM snapshot_objects s WHERE s.ns = o.ns AND s.hash = o.hash)
          """,
          [cutoff, System.system_time(:second)]
        )

      for [ns, hash] <- dead do
        drop_manifest(q, ns, hash)
        q.("DELETE FROM objects WHERE ns = ?1 AND hash = ?2", [ns, {:blob, hash}])
      end

      # Дерево — по содержимому: уходит с последним объектом, куски — вместе с ним.
      q.(
        """
        UPDATE chunks SET refs = refs - (
          SELECT COUNT(*) FROM outboard_chunks o
          WHERE o.chunk = chunks.hash AND o.hash NOT IN (SELECT hash FROM objects))
        WHERE hash IN (
          SELECT chunk FROM outboard_chunks WHERE hash NOT IN (SELECT hash FROM objects))
        """,
        []
      )

      q.("DELETE FROM outboard_chunks WHERE hash NOT IN (SELECT hash FROM objects)", [])
      q.("DELETE FROM outboards WHERE hash NOT IN (SELECT hash FROM objects)", [])
      q.("DELETE FROM chunks WHERE refs <= 0", [])
      q.("DELETE FROM damaged WHERE chunk NOT IN (SELECT hash FROM chunks)", [])

      # Торрент — по содержимому: живёт, пока файл с ним есть хоть в одном неймспейсе.
      q.("DELETE FROM torrents WHERE hash NOT IN (SELECT hash FROM objects)", [])
      q.("DELETE FROM torrent_infos WHERE hash NOT IN (SELECT hash FROM objects)", [])
      q.("DELETE FROM previews WHERE expires_at <= ?1", [System.system_time(:second)])

      q.("DELETE FROM swarm_keys WHERE expires<=?1", [System.system_time(:second)])

      # Пробы живут сутки; неделя — с запасом для журнала.
      q.("DELETE FROM probes WHERE at <= ?1 OR hash NOT IN (SELECT hash FROM objects)", [
        System.system_time(:second) - 7 * 86_400
      ])

      length(dead)
    end)
  end

  # Удержание для бэкапа в S3 (Р346): restic хранит индекс, но не шарды — объект списанного шарда живёт,
  # пока на него может сослаться хранимый снимок. Служба backup после `forget` пишет в
  # `.backup-keep-since` время самого старого хранимого снимка (момент перед копией индекса): шард,
  # списанный раньше, не нужен ни одному снимку. Запас — час: снимки, сделанные до Р346, помечены
  # временем начала restic, чуть позже копии индекса. Нет файла — бэкапа нет, держать незачем. На диске
  # restic хранит старые шарды сам — удержания нет.
  @backup_keep_margin 3_600

  @doc """
  Компакция: закрытые шарды, где живых байтов меньше `threshold` от длины, переписываются — живые
  куски переезжают в активный шард. Старый файл удаляется не сразу, а через `retire_after` секунд:
  его ещё могут дочитывать; пока идёт бэкап (метка `.backup-hold`, Ш6ж), — не удаляется вовсе. В S3
  объект держится ещё и для хранимых снимков бэкапа (`backup_keep_since/0`, Р346).
  """
  def compact(threshold \\ 0.5, retire_after \\ 600) do
    now = System.system_time(:second)

    candidates =
      Index.query("""
      SELECT s.id, s.length, COALESCE(SUM(c.size), 0) FROM shards s
      LEFT JOIN chunks c ON c.shard = s.id
      WHERE s.sealed = 1 AND s.retired_at IS NULL GROUP BY s.id
      """)

    moved =
      for [shard, length, live] <- candidates, length > 0, live < threshold * length do
        "SELECT hash, shard, offset, size, 0 FROM chunks WHERE shard = ?1 ORDER BY offset"
        |> Index.query([shard])
        |> Shards.runs()
        |> Enum.flat_map(fn run ->
          {:ok, datas} =
            Shards.read_run(shard, for([_, _, offset, size, _] <- run, do: {offset, size}))

          for {[hash | _], data} <- Enum.zip(run, datas) do
            # Переезд — тоже чтение: испорченный кусок записывается, байты переезжают как есть.
            if Native.blake3_hash(data) != hash, do: damaged(hash)
            {new_shard, new_offset} = Shards.append(data)
            {hash, new_shard, new_offset}
          end
        end)
        |> then(fn relocations ->
          :ok = Shards.sync()

          # Переехавшие куски уже в S3 (Р345) — старый шард можно списывать.

          Index.transaction(fn q ->
            for {hash, new_shard, new_offset} <- relocations do
              q.("UPDATE chunks SET shard = ?2, offset = ?3 WHERE hash = ?1", [
                {:blob, hash},
                new_shard,
                new_offset
              ])
            end

            # Время списания — момент записи (Р346), а не начало сжатия: переезд из S3 идёт минутами, а
            # снимок индекса, сделанный в это время, ещё ссылается на старый шард.
            q.("UPDATE shards SET retired_at = ?2 WHERE id = ?1", [
              shard,
              System.system_time(:second)
            ])
          end)

          shard
        end)
      end

    unless backup_hold?(now) do
      {keep_sql, keep_params} =
        case backup_keep_since() do
          nil -> {"", []}
          since -> {" AND retired_at < ?2", [since - @backup_keep_margin]}
        end

      for [shard] <-
            Index.query(
              "SELECT id FROM shards WHERE retired_at IS NOT NULL AND retired_at <= ?1" <>
                keep_sql,
              # Время списания — момент записи, позже `now` начала сжатия: срок — от текущего времени.
              [System.system_time(:second) - retire_after | keep_params]
            ) do
        # На диске — файл, в S3 — объект (Р345).
        # Если Reader открывает файлы, повторим удаление при следующей сборке.
        if Shards.delete(shard) == :ok do
          Index.query("DELETE FROM shards WHERE id = ?1", [shard])
        end
      end
    end

    moved
  end

  # Идёт бэкап (Ш6ж): метка `.backup-hold` в каталоге данных свежее суток — старые шарды не удаляются.
  # Копия начинается со снимка индекса и находит все его куски, сколько бы ни длилась. Забытая метка
  # перестаёт действовать сама.
  @backup_hold_ttl 86_400

  @doc "С какого времени (unix) списанные шарды держатся для бэкапа (Р346); `nil` — не держатся."
  @spec backup_keep_since() :: integer() | nil
  def backup_keep_since do
    path = Path.join(Application.fetch_env!(:kitsunebi, :data_dir), ".backup-keep-since")

    with true <- Kitsunebi.S3.configured?(),
         {:ok, raw} <- File.read(path),
         {since, ""} <- raw |> String.trim() |> Integer.parse() do
      since
    else
      _ -> nil
    end
  end

  @doc "Сколько байтов списанных шардов держится в S3 для бэкапа (Р346, статистика узла)."
  @spec backup_kept_bytes() :: non_neg_integer()
  def backup_kept_bytes do
    case backup_keep_since() do
      nil ->
        0

      since ->
        [[bytes]] =
          Index.query(
            "SELECT COALESCE(SUM(length), 0) FROM shards WHERE retired_at >= ?1",
            [since - @backup_keep_margin]
          )

        bytes
    end
  end

  @doc "Идёт ли бэкап: метка `.backup-hold` или `.archive-hold` свежее суток (и для статистики узла, Р299)."
  def backup_hold?(now \\ System.system_time(:second)) do
    Enum.any?([".backup-hold", ".archive-hold"], fn marker ->
      path = Path.join(Application.fetch_env!(:kitsunebi, :data_dir), marker)

      case File.stat(path, time: :posix) do
        {:ok, %{mtime: mtime}} -> now - mtime < @backup_hold_ttl
        {:error, _} -> false
      end
    end)
  end

  defp cut(up, last) do
    lengths = Native.fastcdc_cut(up.buffer, last)

    {up, used} =
      Enum.reduce(lengths, {up, 0}, fn len, {up, used} ->
        {store_chunk(up, binary_part(up.buffer, used, len)), used + len}
      end)

    %{up | buffer: binary_part(up.buffer, used, byte_size(up.buffer) - used)}
  end

  defp store_chunk(up, data) do
    hash = Native.blake3_hash(data)

    fresh? =
      not MapSet.member?(up.seen, hash) and
        Index.query(
          "SELECT 1 FROM chunks WHERE hash = ?1 AND hash NOT IN (SELECT chunk FROM damaged)",
          [{:blob, hash}]
        ) == []

    up = %{up | manifest: [{hash, byte_size(data)} | up.manifest]}

    if fresh? do
      unless up.allow_append, do: raise(Quota.Exceeded)
      {shard, offset} = Shards.append(data)

      %{
        up
        | fresh: [{hash, shard, offset, byte_size(data)} | up.fresh],
          seen: MapSet.put(up.seen, hash)
      }
    else
      up
    end
  end

  defp decode_meta(nil), do: %{}
  defp decode_meta(json), do: Jason.decode!(json)
end

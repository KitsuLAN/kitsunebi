# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Scrub do
  @moduledoc """
  Фоновая проверка диска (Р301): каждый кусок читается и сверяется со своим BLAKE3. Полный круг —
  примерно за неделю, порциями раз в 10 минут: за раз — недельная доля живых байтов, но не меньше
  64 МиБ. С S3 (Р345) — за 30 дней, не меньше 16 МиБ за раз. Порядок — по шарду и смещению, с места, где
  остановились (Р347): соседние куски читаются серией (`Kitsunebi.Shards.runs/1`) — на диске подряд, из
  S3 одним запросом части объекта до 4 МиБ. Из S3 — сам объект в корзине, мимо кеша.

  Хранилище S3 не ответило — это не порча: проход останавливается и в следующий раз продолжится с того
  же места. Объекта нет или он короче — порча, как и несошедшийся BLAKE3.

  Кусок не сошёлся или не читается — он в испорченных (`Kitsunebi.Store.damaged/1`). Починка:

  - тот же файл, загруженный снова, кладёт свежие байты куска на место (`Store`);
  - проверка снова прочла кусок верным — он снимается с испорченных (Р356 KitsuLAN): отметка осталась от
    сбоя чтения, а не от порчи (на fresh — чужая копия шарда в кеше, Р346);
  - у файла с испорченным куском есть торрент и раздающие — копия отпускается и собирается из роя
    заново (`Kitsunebi.Recall`): испорченную копию всё равно не отдать целиком;
  - иначе — только видно в статистике узла и в состоянии сервера KitsuLAN.

  Итог прохода и круга помнит ETS — для статистики узла.
  """

  use GenServer

  alias Kitsunebi.{Index, Native, Peer, Recall, Shards, Store, Torrent, Tracker}

  require Logger

  @every :timer.minutes(10)
  @round_s 7 * 86_400
  @min_budget 64 * 1024 * 1024
  # S3 (Р345): у хранилища свои контрольные суммы, а каждое чтение — запрос и трафик. Круг — за 30 дней,
  # порция — не меньше 16 МиБ.
  @s3_round_s 30 * 86_400
  @s3_min_budget 16 * 1024 * 1024
  @batch 256
  # Место обхода — `{шард, смещение}` последнего проверенного куска.
  @start {0, -1}
  @table __MODULE__

  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, name: __MODULE__)

  @doc """
  Проверка диска для статистики: `round_started_at`, `round_done_at` (последний законченный круг),
  `checked_bytes` (в нынешнем круге), `damaged_chunks` и `damaged_files` — сколько кусков испорчено
  и скольких файлов (строк неймспейсов) это касается.
  """
  def info do
    [[chunks]] = Index.query("SELECT COUNT(*) FROM damaged")

    [[files]] =
      Index.query("""
      SELECT COUNT(*) FROM (SELECT DISTINCT m.ns, m.object FROM object_chunks m
      JOIN damaged d ON d.chunk = m.chunk)
      """)

    %{
      round_started_at: lookup(:round_started_at),
      round_done_at: lookup(:round_done_at),
      checked_bytes: lookup(:checked_bytes) || 0,
      damaged_chunks: chunks,
      damaged_files: files
    }
  end

  @doc """
  Проверить `budget` байтов с места, где остановились; дошли до конца — круг закончен и начат
  новый. Ответ — испорченные куски этого прохода. Зовёт процесс проверки; тесты — напрямую.
  """
  def run(budget) do
    cursor = lookup(:cursor) || @start
    if cursor == @start, do: put(:round_started_at, System.system_time(:second))

    # Уже отмеченные испорченными: сошёлся такой снова — отметку снять. Обычно их нет — и запросов лишних нет.
    marked = MapSet.new(Index.query("SELECT chunk FROM damaged"), fn [chunk] -> chunk end)
    {cursor, checked, found} = step(cursor, budget, 0, [], marked)
    put(:checked_bytes, (lookup(:checked_bytes) || 0) + checked)

    if cursor == :done do
      put(:round_done_at, System.system_time(:second))
      put(:cursor, @start)
      put(:checked_bytes, 0)
    else
      put(:cursor, cursor)
    end

    Enum.each(found, &repair/1)
    found
  end

  defp step(cursor, budget, checked, found, _marked) when checked >= budget,
    do: {cursor, checked, found}

  defp step(cursor, budget, checked, found, marked) do
    case batch(cursor) do
      [] ->
        {:done, checked, found}

      rows ->
        rows
        |> Shards.runs()
        |> Enum.reduce_while({:cont, cursor, checked, found}, fn run,
                                                                 {_, cursor, checked, found} ->
          case check_run(run, marked) do
            {:ok, bytes, damaged} ->
              [_, shard, offset, _] = List.last(run)
              {:cont, {:cont, {shard, offset}, checked + bytes, damaged ++ found}}

            {:stop, reason} ->
              [[_, shard, _, _] | _] = run

              Logger.warning(
                "проверка диска: шард #{shard} не прочитать — #{inspect(reason)}; продолжу в следующий раз"
              )

              # Место — после последней прочитанной серии: эту прочитаем в следующий раз.
              {:halt, {:stop, cursor, checked, found}}
          end
        end)
        |> case do
          {:stop, cursor, checked, found} -> {cursor, checked, found}
          {:cont, cursor, checked, found} -> step(cursor, budget, checked, found, marked)
        end
    end
  end

  # Пачка кусков после места обхода — целыми шардами: граница пачки посреди шарда разрезала бы серию, и на
  # шард ушло бы лишнее чтение (в S3 — запрос).
  defp batch({shard, offset}) do
    rows =
      Index.query(
        """
        SELECT hash, shard, offset, size FROM chunks WHERE (shard, offset) > (?1, ?2)
        ORDER BY shard, offset LIMIT ?3
        """,
        [shard, offset, @batch]
      )

    case List.last(rows) do
      [_, last_shard, last_offset, _] when length(rows) == @batch ->
        rows ++
          Index.query(
            "SELECT hash, shard, offset, size FROM chunks WHERE shard = ?1 AND offset > ?2 ORDER BY offset",
            [last_shard, last_offset]
          )

      _ ->
        rows
    end
  end

  # Серия кусков одного шарда: `{:ok, байтов, испорченные}` или `{:stop, причина}` — хранилище не ответило.
  defp check_run([[_, shard, _, _] | _] = run, marked) do
    parts = for [_, _, offset, size] <- run, do: {offset, size}

    Kitsunebi.Resources.take("read_bps", Enum.sum_by(parts, &elem(&1, 1)))

    case Shards.read_run(shard, parts, cache: false) do
      {:ok, datas} ->
        verify(run, datas, marked)

      {:error, reason} ->
        if damage?(reason), do: check_each(run, marked), else: {:stop, reason}
    end
  end

  defp verify(run, datas, marked) do
    run
    |> Enum.zip(datas)
    |> Enum.reduce({:ok, 0, []}, fn {[hash, _, _, size], data}, {:ok, bytes, damaged} ->
      if Native.blake3_hash(data) == hash do
        if MapSet.member?(marked, hash), do: Store.healed(hash)
        {:ok, bytes + size, damaged}
      else
        Store.damaged(hash)
        {:ok, bytes + size, [hash | damaged]}
      end
    end)
  end

  # Серия не читается целиком — по куску: какой именно испорчен (на диске — короткий файл, в S3 — объект
  # короче или его нет).
  defp check_each(run, marked) do
    Enum.reduce_while(run, {:ok, 0, []}, fn [hash, shard, offset, size] = row,
                                            {:ok, bytes, damaged} ->
      Kitsunebi.Resources.take("read_bps", size)

      case Shards.read_run(shard, [{offset, size}], cache: false) do
        {:ok, [data]} ->
          {:ok, b, d} = verify([row], [data], marked)
          {:cont, {:ok, bytes + b, d ++ damaged}}

        {:error, reason} ->
          if damage?(reason) do
            Logger.error("проверка диска: кусок #{hex(hash)} не прочитать — #{inspect(reason)}")
            Store.damaged(hash)
            {:cont, {:ok, bytes + size, [hash | damaged]}}
          else
            {:halt, {:stop, reason}}
          end
      end
    end)
  end

  # Порча — ошибка диска (атом POSIX, короткое чтение) или объекта S3 (его нет, он короче). Остальное —
  # хранилище не ответило: ответ с ошибкой, обрыв, тайм-аут.
  defp damage?(reason) when is_atom(reason), do: true
  defp damage?({:short_read, _}), do: true
  defp damage?(_), do: false

  # Файлы с испорченным куском, у которых есть торрент и раздающие, — собрать из роя заново.
  defp repair(chunk) do
    for [hash] <-
          Index.query("SELECT DISTINCT object FROM object_chunks WHERE chunk = ?1", [
            {:blob, chunk}
          ]),
        swarms = Torrent.swarms(hash),
        swarms != [] and Peer.configured?(),
        Tracker.counts(swarms).seeders > 0 do
      Logger.warning("проверка диска: файл #{hex(hash)} собирается из роя заново")
      :ok = Store.release_copy(hash, :repair)
      Recall.serve(hash, :repair)
    end

    :ok
  end

  defp hex(hash), do: Base.encode16(hash, case: :lower)

  defp lookup(key) do
    case :ets.lookup(@table, key) do
      [{^key, value}] -> value
      [] -> nil
    end
  end

  defp put(key, value), do: :ets.insert(@table, {key, value})

  @impl true
  def init(_opts) do
    :ets.new(@table, [:named_table, :public, :set, read_concurrency: true])
    schedule()
    {:ok, nil}
  end

  @impl true
  def handle_info(:scrub, state) do
    run(budget())
    schedule()
    {:noreply, state}
  end

  defp budget do
    {round_s, min_budget} =
      if Kitsunebi.S3.configured?(),
        do: {@s3_round_s, @s3_min_budget},
        else: {@round_s, @min_budget}

    max(div(Store.live_bytes() * div(@every, 1000), round_s), min_budget)
  end

  defp schedule, do: Process.send_after(self(), :scrub, @every)
end

# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Scrub do
  @moduledoc """
  Фоновая проверка диска (Р301): каждый кусок читается и сверяется со своим BLAKE3. Полный круг —
  примерно за неделю, порциями раз в 10 минут: за раз — недельная доля живых байтов, но не меньше
  64 МиБ. С S3 (Р345) — за 30 дней, не меньше 16 МиБ за раз. Порядок — по хешу куска, с места, где
  остановились.

  Кусок не сошёлся или не читается — он в испорченных (`Kitsunebi.Store.damaged/1`). Починка:

  - тот же файл, загруженный снова, кладёт свежие байты куска на место (`Store`);
  - у файла с испорченным куском есть торрент и раздающие — копия отпускается и собирается из роя
    заново (`Kitsunebi.Recall`): испорченную копию всё равно не отдать целиком;
  - иначе — только видно в статистике узла и в состоянии сервера KitsuLAN.

  Итог прохода и круга помнит ETS — для статистики узла.
  """

  use GenServer

  alias Kitsunebi.{Index, Peer, Recall, Store, Torrent, Tracker}

  require Logger

  @every :timer.minutes(10)
  @round_s 7 * 86_400
  @min_budget 64 * 1024 * 1024
  # S3 (Р345): у хранилища свои контрольные суммы, а каждое чтение — запрос и трафик. Круг — за 30 дней,
  # порция — не меньше 16 МиБ.
  @s3_round_s 30 * 86_400
  @s3_min_budget 16 * 1024 * 1024
  @batch 256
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
    cursor = lookup(:cursor) || <<>>
    if cursor == <<>>, do: put(:round_started_at, System.system_time(:second))

    {cursor, checked, found} = step(cursor, budget, 0, [])
    put(:checked_bytes, (lookup(:checked_bytes) || 0) + checked)

    if cursor == :done do
      put(:round_done_at, System.system_time(:second))
      put(:cursor, <<>>)
      put(:checked_bytes, 0)
    else
      put(:cursor, cursor)
    end

    Enum.each(found, &repair/1)
    found
  end

  defp step(cursor, budget, checked, found) when checked >= budget, do: {cursor, checked, found}

  defp step(cursor, budget, checked, found) do
    case Index.query(
           "SELECT hash, shard, offset, size FROM chunks WHERE hash > ?1 ORDER BY hash LIMIT ?2",
           [{:blob, cursor}, @batch]
         ) do
      [] ->
        {:done, checked, found}

      rows ->
        {checked, found} =
          Enum.reduce(rows, {checked, found}, fn [hash, shard, offset, size], {checked, found} ->
            case Store.read_chunk(hash, shard, offset, size) do
              {:ok, _} ->
                {checked + size, found}

              {:error, :damaged} ->
                {checked + size, [hash | found]}

              {:error, reason} ->
                Logger.error(
                  "проверка диска: кусок #{hex(hash)} не прочитать — #{inspect(reason)}"
                )

                Store.damaged(hash)
                {checked + size, [hash | found]}
            end
          end)

        [last, _, _, _] = List.last(rows)
        step(last, budget, checked, found)
    end
  end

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
      :ok = Store.release_copy(hash)
      Recall.serve(hash)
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

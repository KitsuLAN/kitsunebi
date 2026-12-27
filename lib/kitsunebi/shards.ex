# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Shards do
  @moduledoc """
  Шарды — файлы, куда куски дописываются подряд (Р208): до 128 МБ, по умолчанию начало каждого
  куска выровнено по 4 КиБ. В режиме packed мелкие куски до синхронизации могут
  делить блок 4 КиБ. Границы и BLAKE3 каждого куска остаются в индексе.

  Запись идёт в один активный шард; длина, подтверждённая `fsync`, записывается в индекс. При
  запуске хвост активного шарда за этой длиной отрезается: после сбоя там мусор. Читают шарды все
  процессы сами (`pread`), писатель — один этот процесс.

  **S3** (Р345, `Kitsunebi.S3`): локальный диск — только приёмка. `sync/0` запечатывает активный шард
  и отдаёт его в S3 неизменяемым объектом; отвечает, когда в S3 уже все шарды, начатые до вызова, —
  загрузка подтверждается только с байтами в S3. Отдача идёт фоном: новые куски тем временем пишутся
  в следующий шард, большая загрузка не держит остальные. В индексе шард закрыт (`sealed`) и с длиной,
  только когда он в S3; локальный файл после этого удаляется. Не отдался — повтор с паузой; после
  пяти неудач ждущие получают ошибку, а отдача повторяется дальше. Выравнивания нет: кластеров у S3
  нет. Чтение — с диска, если файл ещё здесь, иначе из кеша кусков (`Kitsunebi.Shards.Cache`) или
  запросом части объекта.

  Перенос с диска в S3 — `migrate_to_s3/0` при настроенном S3: закрытые шарды уходят в S3, их файлы —
  прочь; пока файл здесь, читается он.
  """

  use GenServer

  require Logger

  alias Kitsunebi.{Index, S3}
  alias Kitsunebi.Shards.Cache

  @align 4096
  @default_max 128 * 1024 * 1024
  @retry_ms [1_000, 5_000, 15_000, 30_000]
  @give_up_after 5

  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, name: __MODULE__)

  @doc "Дописать кусок: `{shard, offset}`. Надёжно — только после `sync/0`."
  def append(data), do: GenServer.call(__MODULE__, {:append, data}, :infinity)

  @doc """
  Надёжно всё дописанное: на диске — `fsync` активного шарда и его длина в индексе; в S3 — шарды,
  начатые до вызова, уже там.
  """
  def sync, do: GenServer.call(__MODULE__, :sync, :infinity)

  @doc "Прочитать `size` байтов с `offset` шарда `shard`: с диска, а нет файла — из S3."
  def read(shard, offset, size) do
    with {:ok, [data]} <- read_run(shard, [{offset, size}]), do: {:ok, data}
  end

  @doc """
  Прочитать серию частей шарда `[{offset, size}]` по возрастанию смещения: с диска — каждую, из S3 —
  одним запросом части объекта от первой до последней (Р345; промежутки между ними читаются и
  отбрасываются), а что уже в кеше, — из кеша. `cache: false` — сам объект в корзине, мимо кеша и без
  записи в него (проверка целостности, Р347).
  """
  @spec read_run(pos_integer(), [{non_neg_integer(), pos_integer()}], keyword()) ::
          {:ok, [binary()]} | {:error, term()}
  def read_run(shard, parts, opts \\ []) do
    case local_read(shard, parts) do
      {:error, :enoent} ->
        cond do
          not S3.configured?() -> {:error, :enoent}
          Keyword.get(opts, :cache, true) -> Cache.fetch_run(shard, parts)
          true -> read_object(shard, parts)
        end

      result ->
        result
    end
  end

  if Mix.env() == :test do
    defp local_read(shard, parts) do
      if Process.get(:install_bench) do
        :ets.update_counter(:install_bench, :reads, [
          {2, 1},
          {3, Enum.sum(for {_, n} <- parts, do: n)}
        ])
      end

      Kitsunebi.ReaderProbe.time(:shard, fn -> read_local(shard, parts) end)
    end
  else
    defp local_read(shard, parts), do: read_local(shard, parts)
  end

  defp read_object(shard, [{from, _} | _] = parts) do
    {last, last_size} = List.last(parts)

    with {:ok, data} <- S3.get_range(S3.shard_key(shard), from, last + last_size - from) do
      {:ok, for({offset, size} <- parts, do: binary_part(data, offset - from, size))}
    end
  end

  @doc """
  Серии кусков для чтения разом (`read_run/3`): строки `[хеш, шард, смещение, размер | _]` по порядку
  → списки строк одного шарда, смещения растут, промежуток — не больше 64 КиБ (выравнивание шардов,
  записанных на диск), вся серия — не больше 4 МиБ. Ленивый поток.
  """
  @run_gap 65_536
  @run_max 4 * 1024 * 1024

  def runs(rows) do
    Stream.chunk_while(
      rows,
      nil,
      fn [_, shard, offset, size | _] = row, acc ->
        case acc do
          {^shard, from, till, run}
          when offset >= till and offset - till <= @run_gap and offset + size - from <= @run_max ->
            {:cont, {shard, from, offset + size, [row | run]}}

          nil ->
            {:cont, {shard, offset, offset + size, [row]}}

          {_, _, _, run} ->
            {:cont, Enum.reverse(run), {shard, offset, offset + size, [row]}}
        end
      end,
      fn
        nil -> {:cont, nil}
        {_, _, _, run} -> {:cont, Enum.reverse(run), nil}
      end
    )
  end

  defp read_local(shard, parts) do
    with {:ok, io} <- :file.open(path(shard), [:read, :raw, :binary]) do
      try do
        case :file.pread(io, parts) do
          {:ok, datas} ->
            if Enum.all?(Enum.zip(datas, parts), fn {data, {_, size}} ->
                 is_binary(data) and byte_size(data) == size
               end),
               do: {:ok, datas},
               else: {:error, :short_read}

          error ->
            error
        end
      after
        :file.close(io)
      end
    end
  end

  @doc "Удалить шард (сжатие, `Kitsunebi.Store.compact/2`): файл, объект S3 и его куски в кеше."
  @spec delete(pos_integer()) :: :ok | {:error, term()}
  def delete(shard) do
    if S3.configured?() do
      File.rm(path(shard))
      Cache.drop(shard)
      S3.delete(S3.shard_key(shard))
    else
      if Kitsunebi.Native.retire_local_shard(dir(), shard),
        do: :ok,
        else: {:error, :retire_deferred}
    end
  end

  @doc "Путь шарда."
  def path(shard), do: path(Application.fetch_env!(:kitsunebi, :data_dir), shard)

  def path(root, shard),
    do:
      Path.join(
        Path.join(root, "shards"),
        "#{String.pad_leading(Integer.to_string(shard), 8, "0")}.shard"
      )

  defp dir, do: Path.join(Application.fetch_env!(:kitsunebi, :data_dir), "shards")

  @doc """
  Перенос с диска в S3 (Р345): активный шард запечатывается и уходит в S3, закрытые шарды, чьи файлы
  ещё здесь, — тоже, их файлы удаляются. Ответ — сколько шардов перенесено. Узел работает дальше:
  пока файл здесь, читается он, потом — объект S3.
  """
  @spec migrate_to_s3() :: {:ok, non_neg_integer()} | {:error, term()}
  def migrate_to_s3 do
    if S3.configured?() do
      :ok = sync()

      Index.query("SELECT id FROM shards WHERE sealed = 1 ORDER BY id")
      |> Enum.reduce_while({:ok, 0}, fn [id], {:ok, count} ->
        file = path(id)

        case File.stat(file) do
          {:ok, %{size: size}} ->
            case S3.put_file(S3.shard_key(id), file, size) do
              :ok ->
                File.rm(file)
                {:cont, {:ok, count + 1}}

              error ->
                {:halt, error}
            end

          {:error, :enoent} ->
            {:cont, {:ok, count}}
        end
      end)
    else
      {:error, :s3_not_configured}
    end
  end

  # --- Процесс ---

  @impl true
  def init(opts) do
    File.mkdir_p!(dir())

    max =
      Keyword.get(
        opts,
        :max_bytes,
        Application.get_env(:kitsunebi, :shard_max_bytes, @default_max)
      )

    s3 = S3.configured?()
    if s3, do: settle_for_s3()

    {id, length} =
      case Index.query("SELECT id, length FROM shards WHERE sealed = 0 ORDER BY id DESC LIMIT 1") do
        [[id, length]] -> {id, length}
        [] -> new_shard()
      end

    {:ok, io} = :file.open(path(id), [:read, :write, :raw, :binary])

    # Хвост за подтверждённой длиной — недописанное перед сбоем.
    {:ok, _} = :file.position(io, length)
    :ok = :file.truncate(io)

    {:ok,
     %{
       id: id,
       io: io,
       length: length,
       synced: length,
       max: max,
       packed: not s3 and Application.get_env(:kitsunebi, :shard_layout, :aligned) == :packed,
       room: 0,
       s3: s3,
       pending: %{},
       waiters: []
     }}
  end

  # Перед работой с S3: незакрытые шарды с длиной — данные, подтверждённые на диске (узел только что
  # перешёл на S3), — в S3 сразу; пустые незакрытые, кроме последнего, — остатки прерванных отдач.
  defp settle_for_s3 do
    open = Index.query("SELECT id, length FROM shards WHERE sealed = 0 ORDER BY id")

    for [id, length] <- open, length > 0 do
      file = path(id)
      {:ok, %{size: size}} = File.stat(file)
      :ok = S3.put_file(S3.shard_key(id), file, size)
      Index.query("UPDATE shards SET sealed = 1 WHERE id = ?1", [id])
      File.rm(file)
    end

    # Номер пустого незакрытого шарда может быть уже занят объектом в корзине: индекс восстановлен из
    # снимка бэкапа, а узел после снимка успел записать шард с этим номером (Р346). Такой номер — прочь,
    # иначе новый шард перезаписал бы объект, а зеркало бэкапа оставило бы у себя прежний.
    empty = for [id, 0] <- open, do: id
    {taken, free} = Enum.split_with(empty, &S3.exists?(S3.shard_key(&1)))

    for id <- taken ++ Enum.drop(free, -1) do
      File.rm(path(id))
      Index.query("DELETE FROM shards WHERE id = ?1 AND sealed = 0 AND length = 0", [id])
    end
  end

  @impl true
  def handle_call({:append, data}, _from, state) do
    size = byte_size(data)

    offset =
      cond do
        state.s3 -> state.length
        size <= state.room -> state.length
        true -> align(state.length)
      end

    {state, offset} =
      if state.length > 0 and offset + size > state.max,
        do: {seal(state), 0},
        else: {state, offset}

    :ok = timed(:pwrite, fn -> :file.pwrite(state.io, offset, data) end)
    stop = offset + size

    # В блок с крупным куском ничего не дописываем. Мелкий блок закрывается
    # навсегда при sync, даже когда в нём остались свободные байты.
    room = if state.packed and size < @align, do: align(stop) - stop, else: 0
    {:reply, {state.id, offset}, %{state | length: stop, room: room}}
  end

  def handle_call(:sync, _from, %{s3: false} = state), do: {:reply, :ok, sync(state)}

  def handle_call(:sync, from, state) do
    state = if state.length > 0, do: seal(state), else: state

    case Map.keys(state.pending) do
      [] -> {:reply, :ok, state}
      ids -> {:noreply, %{state | waiters: [{from, MapSet.new(ids)} | state.waiters]}}
    end
  end

  # Отдача шарда в S3 закончилась.
  @impl true
  def handle_info({ref, result}, state) when is_reference(ref) do
    Process.demonitor(ref, [:flush])
    {:noreply, uploaded(state, ref, result)}
  end

  def handle_info({:DOWN, ref, :process, _pid, reason}, state),
    do: {:noreply, uploaded(state, ref, {:error, {:exit, reason}})}

  def handle_info({:retry_upload, id}, state) do
    case state.pending do
      %{^id => upload} -> {:noreply, put_in(state.pending[id], %{upload | ref: start_upload(id)})}
      _ -> {:noreply, state}
    end
  end

  @impl true
  def terminate(_reason, state), do: :file.close(state.io)

  defp sync(%{length: length, synced: length} = state), do: state

  defp sync(state) do
    :ok = timed(:sync, fn -> :file.sync(state.io) end)

    timed(:length, fn ->
      Index.query("UPDATE shards SET length = ?1 WHERE id = ?2", [state.length, state.id])
    end)

    %{state | synced: state.length, room: 0}
  end

  # Диск: шард закрывается на месте. S3: файл закрывается и уходит в S3 фоном; закрытым он станет,
  # когда там окажется.
  defp seal(%{s3: false} = state) do
    state = sync(state)
    :file.close(state.io)
    Index.query("UPDATE shards SET sealed = 1 WHERE id = ?1", [state.id])
    next(state)
  end

  defp seal(state) do
    :ok = :file.sync(state.io)
    :file.close(state.io)
    upload = %{length: state.length, attempt: 1, ref: start_upload(state.id)}
    next(%{state | pending: Map.put(state.pending, state.id, upload)})
  end

  defp next(state) do
    {id, 0} = new_shard()
    {:ok, io} = :file.open(path(id), [:read, :write, :raw, :binary])
    %{state | id: id, io: io, length: 0, synced: 0, room: 0}
  end

  defp start_upload(id) do
    file = path(id)

    Task.Supervisor.async_nolink(Kitsunebi.Shards.Tasks, fn ->
      with {:ok, %{size: size}} <- File.stat(file),
           do: S3.put_file(S3.shard_key(id), file, size)
    end).ref
  end

  defp uploaded(state, ref, result) do
    case Enum.find(state.pending, fn {_id, upload} -> upload.ref == ref end) do
      nil ->
        state

      {id, upload} ->
        case result do
          :ok ->
            Index.query("UPDATE shards SET length = ?1, sealed = 1 WHERE id = ?2", [
              upload.length,
              id
            ])

            File.rm(path(id))
            notify(%{state | pending: Map.delete(state.pending, id)})

          {:error, reason} ->
            Logger.warning(
              "S3: шард #{id} не отдан (попытка #{upload.attempt}) — #{inspect(reason)}"
            )

            schedule = Application.get_env(:kitsunebi, :s3_retry_ms, @retry_ms)
            delay = Enum.at(schedule, upload.attempt - 1, List.last(schedule))
            Process.send_after(self(), {:retry_upload, id}, delay)
            state = put_in(state.pending[id], %{upload | attempt: upload.attempt + 1, ref: nil})

            if upload.attempt >= @give_up_after,
              do: fail_waiters(state, id, reason),
              else: state
        end
    end
  end

  # Ждущим, чьи шарды все в S3, — ответ.
  defp notify(state) do
    {done, waiting} =
      Enum.split_with(state.waiters, fn {_from, ids} ->
        Enum.all?(ids, &(not Map.has_key?(state.pending, &1)))
      end)

    for {from, _ids} <- done, do: GenServer.reply(from, :ok)
    %{state | waiters: waiting}
  end

  defp fail_waiters(state, id, reason) do
    {failed, waiting} =
      Enum.split_with(state.waiters, fn {_from, ids} -> MapSet.member?(ids, id) end)

    for {from, _ids} <- failed, do: GenServer.reply(from, {:error, {:s3, reason}})
    %{state | waiters: waiting}
  end

  defp new_shard do
    next =
      case Index.query("SELECT COALESCE(MAX(id), 0) + 1 FROM shards") do
        [[id]] -> first_free(id)
      end

    Index.query("INSERT INTO shards (id, length) VALUES (?1, 0)", [next])

    # Каталог тоже синхронизируется: иначе новый файл может пропасть после сбоя.
    File.touch!(path(next))
    sync_dir()
    {next, 0}
  end

  # С S3 номер, уже занятый объектом в корзине (после восстановления индекса из снимка, Р346), не берётся:
  # шард неизменяем, у одного номера — одно содержимое и в корзине, и в зеркале бэкапа.
  defp first_free(id) do
    cond do
      not S3.configured?() ->
        id

      S3.exists?(S3.shard_key(id)) ->
        first_free(id + 1)

      true ->
        # Куски с этим номером в кеше — от шарда, которого больше нет (ветка после снимка, корзина из
        # зеркала): кеш ключуется номером, новый шард с ним — другое содержимое.
        Cache.drop(id)
        id
    end
  end

  defp sync_dir do
    case :file.open(dir(), [:read, :raw]) do
      {:ok, io} ->
        :file.sync(io)
        :file.close(io)

      _ ->
        :ok
    end
  end

  defp align(offset), do: div(offset + @align - 1, @align) * @align

  if Mix.env() == :test do
    defp timed(label, fun), do: Kitsunebi.WriteProbe.time(label, fun)
  else
    defp timed(_label, fun), do: fun.()
  end
end

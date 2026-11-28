# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Shards do
  @moduledoc """
  Шарды — файлы, куда куски дописываются подряд (Р208): до 128 МБ, начало каждого куска выровнено по
  4 КиБ (размер кластера), так что чтение куска не задевает чужие кластеры.

  Запись идёт в один активный шард; длина, подтверждённая `fsync`, записывается в индекс. При
  запуске хвост активного шарда за этой длиной отрезается: после сбоя там мусор. Читают шарды все
  процессы сами (`pread`), писатель — один этот процесс.
  """

  use GenServer

  alias Kitsunebi.Index

  @align 4096
  @default_max 128 * 1024 * 1024

  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, name: __MODULE__)

  @doc "Дописать кусок: `{shard, offset}`. Надёжно — только после `sync/0`."
  def append(data), do: GenServer.call(__MODULE__, {:append, data}, :infinity)

  @doc "`fsync` активного шарда и запись его длины в индекс."
  def sync, do: GenServer.call(__MODULE__, :sync, :infinity)

  @doc "Прочитать `size` байтов с `offset` шарда `shard`."
  def read(shard, offset, size) do
    with {:ok, io} <- :file.open(path(shard), [:read, :raw, :binary]) do
      try do
        case :file.pread(io, offset, size) do
          {:ok, data} when byte_size(data) == size -> {:ok, data}
          {:ok, _short} -> {:error, :short_read}
          :eof -> {:error, :short_read}
          error -> error
        end
      after
        :file.close(io)
      end
    end
  end

  @doc "Путь шарда."
  def path(shard),
    do: Path.join(dir(), "#{String.pad_leading(Integer.to_string(shard), 8, "0")}.shard")

  defp dir, do: Path.join(Application.fetch_env!(:kitsunebi, :data_dir), "shards")

  @impl true
  def init(opts) do
    File.mkdir_p!(dir())

    max =
      Keyword.get(
        opts,
        :max_bytes,
        Application.get_env(:kitsunebi, :shard_max_bytes, @default_max)
      )

    {id, length} =
      case Index.query("SELECT id, length FROM shards WHERE sealed = 0 ORDER BY id DESC LIMIT 1") do
        [[id, length]] -> {id, length}
        [] -> new_shard()
      end

    {:ok, io} = :file.open(path(id), [:read, :write, :raw, :binary])

    # Хвост за подтверждённой длиной — недописанное перед сбоем.
    {:ok, _} = :file.position(io, length)
    :ok = :file.truncate(io)
    {:ok, %{id: id, io: io, length: length, synced: length, max: max}}
  end

  @impl true
  def handle_call({:append, data}, _from, state) do
    state =
      if state.length + byte_size(data) > state.max and state.length > 0,
        do: seal(state),
        else: state

    offset = align(state.length)
    :ok = :file.pwrite(state.io, offset, data)
    {:reply, {state.id, offset}, %{state | length: offset + byte_size(data)}}
  end

  def handle_call(:sync, _from, state), do: {:reply, :ok, sync(state)}

  @impl true
  def terminate(_reason, state), do: :file.close(state.io)

  defp sync(%{length: length, synced: length} = state), do: state

  defp sync(state) do
    :ok = :file.sync(state.io)
    Index.query("UPDATE shards SET length = ?1 WHERE id = ?2", [state.length, state.id])
    %{state | synced: state.length}
  end

  defp seal(state) do
    state = sync(state)
    :file.close(state.io)
    Index.query("UPDATE shards SET sealed = 1 WHERE id = ?1", [state.id])
    {id, 0} = new_shard()
    {:ok, io} = :file.open(path(id), [:read, :write, :raw, :binary])
    %{state | id: id, io: io, length: 0, synced: 0}
  end

  defp new_shard do
    next =
      case Index.query("SELECT COALESCE(MAX(id), 0) + 1 FROM shards") do
        [[id]] -> id
      end

    Index.query("INSERT INTO shards (id, length) VALUES (?1, 0)", [next])

    # Каталог тоже синхронизируется: иначе новый файл может пропасть после сбоя.
    File.touch!(path(next))
    sync_dir()
    {next, 0}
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
end

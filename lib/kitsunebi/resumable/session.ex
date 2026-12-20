# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Resumable.Session do
  @moduledoc """
  Загрузка по частям — процесс со своим `Kitsunebi.Store.Upload` (протокол — `Kitsunebi.Resumable`):
  байты идут в шарды по мере прихода, смещение — сколько принято. Оборвалась связь — смещение
  остаётся, клиент дописывает с него.

  Адрес загрузки — случайные 128 бит: знать его — значит иметь право дописывать (draft-16 § 20.1).
  Паспорт загрузки проверяется при создании; загрузка живёт сутки с создания (`max-age`). Узел
  перезапустился — загрузок нет, клиент начинает заново (сервер, потерявший состояние, обязан её
  забыть, § 4.1).

  Дописывает один запрос за раз: новый `PATCH` обрывает прежний (§ 8, рекомендация).
  """

  use GenServer

  alias Kitsunebi.Store

  @lifetime_s 86_400

  defstruct [
    :id,
    :issuer,
    :ns_key,
    :max,
    :length,
    :upload,
    :writer,
    :result,
    :deadline,
    offset: 0
  ]

  @registry Kitsunebi.Resumable.Registry
  @supervisor Kitsunebi.Resumable.Supervisor

  @doc false
  def child_specs do
    [
      {Registry, keys: :unique, name: @registry},
      {DynamicSupervisor, name: @supervisor, strategy: :one_for_one}
    ]
  end

  @doc "Сколько загрузок по частям идёт — для статистики узла (Р299)."
  def count, do: DynamicSupervisor.count_children(@supervisor).active

  @doc """
  Новая загрузка в неймспейс с ключом `ns_key` (`Kitsunebi.Index.ns_key/2`) не больше `max` байтов; `length` — заявленный размер или
  `nil`. Ответ — адрес (id).
  """
  def create(ns_key, max, length, issuer) do
    id = :crypto.strong_rand_bytes(16) |> Base.url_encode64(padding: false)

    {:ok, _} =
      DynamicSupervisor.start_child(@supervisor, %{
        id: id,
        start:
          {GenServer, :start_link,
           [__MODULE__, {id, ns_key, max, length, issuer}, [name: via(id)]]},
        restart: :temporary
      })

    id
  end

  @doc "Состояние: `{:ok, %{ns_key, issuer, offset, length, complete, max, max_age}}` или `:not_found`."
  def info(id), do: call(id, :info)

  @doc """
  Начать дописывание с `offset` процессом `writer`: `:ok`, `{:conflict, смещение}`,
  `{:completed, результат}` (загрузка уже закончена) или `:not_found`.
  """
  def begin(id, offset, writer), do: call(id, {:begin, offset, writer})

  @doc "Дописать байты: `:ok` или `{:error, :too_large | :length_exceeded | :not_writer}`."
  def feed(id, writer, data), do: call(id, {:feed, writer, data})

  @doc "Закончить: `{:ok, результат}`; результат — то, что ответил бы обычный `PUT`."
  def finish(id, writer, complete_fun), do: call(id, {:finish, writer, complete_fun})

  @doc "Отменить загрузку."
  def cancel(id) do
    case Registry.lookup(@registry, id) do
      [{pid, _}] -> DynamicSupervisor.terminate_child(@supervisor, pid)
      [] -> :ok
    end

    :ok
  end

  defp call(id, message) do
    GenServer.call(via(id), message, :infinity)
  catch
    :exit, {:noproc, _} -> :not_found
    :exit, {:normal, _} -> :not_found
    :exit, {:shutdown, _} -> :not_found
  end

  defp via(id), do: {:via, Registry, {@registry, id}}

  # --- Процесс загрузки ---

  @impl true
  def init({id, ns_key, max, length, issuer}) do
    deadline = System.monotonic_time(:second) + @lifetime_s
    Process.send_after(self(), :expire, @lifetime_s * 1000)

    {:ok,
     %__MODULE__{
       id: id,
       issuer: issuer,
       ns_key: ns_key,
       max: max,
       length: length,
       upload: Store.upload(ns_key, max),
       deadline: deadline
     }}
  end

  @impl true
  def handle_call(:info, _from, state) do
    {:reply,
     {:ok,
      %{
        ns_key: state.ns_key,
        issuer: state.issuer,
        offset: state.offset,
        length: state.length,
        complete: state.result != nil,
        max: state.max,
        max_age: max(state.deadline - System.monotonic_time(:second), 0)
      }}, state}
  end

  def handle_call({:begin, _offset, _writer}, _from, %{result: result} = state)
      when result != nil,
      do: {:reply, {:completed, result}, state}

  def handle_call({:begin, offset, writer}, _from, state) do
    # Прежний писатель обрывается: его байты до обрыва уже учтены в смещении.
    if is_pid(state.writer) and state.writer != writer, do: Process.exit(state.writer, :kill)

    if offset == state.offset do
      {:reply, :ok, %{state | writer: writer}}
    else
      {:reply, {:conflict, state.offset}, %{state | writer: nil}}
    end
  end

  def handle_call({:feed, writer, data}, _from, %{writer: writer} = state) do
    offset = state.offset + byte_size(data)

    cond do
      state.length != nil and offset > state.length ->
        {:stop, :normal, {:error, :length_exceeded}, state}

      true ->
        case Store.feed(state.upload, data) do
          {:ok, upload} -> {:reply, :ok, %{state | upload: upload, offset: offset}}
          {:error, reason} -> {:stop, :normal, {:error, reason}, state}
        end
    end
  end

  def handle_call({:feed, _writer, _data}, _from, state),
    do: {:reply, {:error, :not_writer}, state}

  def handle_call({:finish, writer, complete_fun}, _from, %{writer: writer} = state) do
    cond do
      state.length != nil and state.offset != state.length ->
        {:reply, {:error, :inconsistent_length}, state}

      true ->
        case complete_fun.(state.upload) do
          {:ok, result} -> {:reply, {:ok, result}, %{state | result: result, writer: nil}}
          error -> {:stop, :normal, error, state}
        end
    end
  end

  def handle_call({:finish, _writer, _fun}, _from, state),
    do: {:reply, {:error, :not_writer}, state}

  @impl true
  def handle_info(:expire, state), do: {:stop, :normal, state}
end

# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.ChunkCache do
  @moduledoc """
  RAM для коротких чтений после проверки доступа. Владелец промаха читает
  шард в своём процессе. Координатор резервирует место до чтения, будит
  ожидающих и вытесняет готовые куски в порядке добавления.
  """
  use GenServer

  @entries 8192
  @pending 256
  @waiters 2048

  def children do
    case Application.get_env(:kitsunebi, :chunk_cache_bytes, 0) do
      0 -> []
      n when is_integer(n) and n > 0 -> [{__MODULE__, n}]
    end
  end

  def start_link(limit), do: GenServer.start_link(__MODULE__, limit, name: __MODULE__)
  def enabled?, do: :ets.whereis(__MODULE__) != :undefined
  def stats, do: GenServer.call(__MODULE__, :stats)

  @doc false
  def fetch(ns, hash, size, read) do
    key = {ns, hash, size}

    case :ets.lookup(__MODULE__, key) do
      [{_, data}] -> data
      [] -> miss(key, read)
    end
  end

  defp miss({ns, hash, size} = key, read) do
    case GenServer.call(__MODULE__, {:begin, key}, :infinity) do
      {:ok, data} ->
        data

      :retry ->
        fetch(ns, hash, size, read)

      :failed ->
        raise "не удалось прочитать общий кусок"

      :bypass ->
        checked(hash, size, read)

      {:load, server, ref} ->
        data =
          try do
            checked(hash, size, read)
          catch
            kind, reason ->
              GenServer.call(server, {:finish, ref, :failed}, :infinity)
              :erlang.raise(kind, reason, __STACKTRACE__)
          end

        # A sub-binary can retain an entire S3 response.
        data = if :binary.referenced_byte_size(data) > size, do: :binary.copy(data), else: data
        :ok = GenServer.call(server, {:finish, ref, {:ok, data}}, :infinity)
        data
    end
  end

  defp checked(hash, size, read) do
    data = read.()
    Kitsunebi.Store.verify_chunk!(hash, data)
    true = byte_size(data) == size
    data
  end

  @impl true
  def init(limit) do
    :ets.new(__MODULE__, [:named_table, :protected, read_concurrency: true])

    {:ok,
     %{
       limit: limit,
       bytes: 0,
       reserved: 0,
       fifo: :queue.new(),
       pending: %{},
       refs: %{},
       waiting: 0,
       loads: 0,
       joins: 0,
       evictions: 0,
       bypasses: 0
     }}
  end

  @impl true
  def handle_call(:stats, _, s) do
    stats = Map.drop(s, [:fifo, :pending, :refs])

    {:reply,
     Map.merge(stats, %{entries: :ets.info(__MODULE__, :size), pending: map_size(s.refs)}), s}
  end

  def handle_call({:begin, {_, _, size} = key}, {pid, _} = from, s) do
    cond do
      :ets.member(__MODULE__, key) ->
        {:reply, {:ok, :ets.lookup_element(__MODULE__, key, 2)}, s}

      Map.has_key?(s.pending, key) and s.waiting < @waiters ->
        pending = Map.update!(s.pending, key, &[from | &1])
        {:noreply, %{s | pending: pending, waiting: s.waiting + 1, joins: s.joins + 1}}

      size > s.limit or map_size(s.refs) >= @pending or Map.has_key?(s.pending, key) ->
        bypass(s)

      s.reserved + size > s.limit ->
        # Evicting completed entries cannot free space reserved by other readers.
        bypass(s)

      true ->
        s = make_room(s, size)

        ref = Process.monitor(pid)

        {:reply, {:load, self(), ref},
         %{
           s
           | bytes: s.bytes + size,
             reserved: s.reserved + size,
             loads: s.loads + 1,
             refs: Map.put(s.refs, ref, key),
             pending: Map.put(s.pending, key, [])
         }}
    end
  end

  def handle_call({:finish, ref, result}, _, s) do
    Process.demonitor(ref, [:flush])
    {:reply, :ok, complete(s, ref, result)}
  end

  @impl true
  def handle_info({:DOWN, ref, :process, _, _}, s), do: {:noreply, complete(s, ref, :retry)}

  defp complete(s, ref, result) do
    {{_, _, size} = key, refs} = Map.pop!(s.refs, ref)
    {waiters, pending} = Map.pop!(s.pending, key)

    s =
      case result do
        {:ok, data} ->
          :ets.insert(__MODULE__, {key, data})
          %{s | fifo: :queue.in(key, s.fifo)}

        _ ->
          %{s | bytes: s.bytes - size}
      end

    Enum.each(waiters, &GenServer.reply(&1, result))

    %{
      s
      | refs: refs,
        reserved: s.reserved - size,
        pending: pending,
        waiting: s.waiting - length(waiters)
    }
  end

  defp bypass(s), do: {:reply, :bypass, %{s | bypasses: s.bypasses + 1}}

  defp make_room(s, size) do
    if s.bytes + size > s.limit or :ets.info(__MODULE__, :size) + map_size(s.refs) >= @entries do
      case :queue.out(s.fifo) do
        {{:value, {_, _, n} = old}, fifo} ->
          :ets.delete(__MODULE__, old)
          make_room(%{s | fifo: fifo, bytes: s.bytes - n, evictions: s.evictions + 1}, size)

        {:empty, _} ->
          s
      end
    else
      s
    end
  end
end

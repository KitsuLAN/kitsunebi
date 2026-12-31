# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Replenish do
  @moduledoc """
  Фоновый возврат отпущенных копий. Очередь выводится из индекса, в памяти
  только позиция прохода. Обычная выдача не ждёт поиска раздающих.
  """
  use GenServer

  alias Kitsunebi.{
    Native,
    Peer,
    Probe,
    ReadPool,
    Recall,
    Replication,
    Retention,
    Store,
    Torrent,
    Tracker
  }

  @page 64
  @interval 30_000
  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, name: __MODULE__)

  def wake do
    if Peer.configured?(), do: GenServer.cast(__MODULE__, :wake)
    :ok
  end

  @impl true
  def init(_) do
    {:ok, schedule(<<>>, 5000)}
  end

  defp schedule(cursor, wait),
    do: %{cursor: cursor, timer: Process.send_after(self(), :scan, wait)}

  @impl true
  def handle_cast(:wake, s) do
    Process.cancel_timer(s.timer)
    {:noreply, schedule(<<>>, 0)}
  end

  def handle_cast(:next, s) do
    Process.cancel_timer(s.timer)
    {:noreply, schedule(s.cursor, 1000)}
  end

  @impl true
  def handle_info(:scan, s) do
    Process.cancel_timer(s.timer)

    if Peer.configured?() and not Recall.replenishing?() and not Kitsunebi.Resources.busy?() do
      {:noreply, scan(s.cursor)}
    else
      {:noreply, schedule(s.cursor, @interval)}
    end
  end

  defp scan(cursor) do
    case ReadPool.read(fn q ->
           q.(
             """
             SELECT DISTINCT o.hash FROM objects o
             JOIN publisher_namespaces n ON n.ns=o.ns
             JOIN publisher_replication r ON r.issuer=n.issuer
             WHERE o.on_node=0 AND o.hash>?1 AND o.refs>0 AND r.mode IN ('keep','verified')
             ORDER BY o.hash LIMIT ?2
             """,
             [{:blob, cursor}, @page]
           )
         end) do
      :reader_unavailable ->
        schedule(cursor, @interval)

      rows ->
        case Enum.find(rows, fn [hash] ->
               Recall.progress(hash) == nil and
                 Enum.any?(Tracker.peers(Torrent.swarms(hash)), &(&1.left == 0)) and
                 candidate?(hash)
             end) do
          [hash] ->
            GenServer.cast(Recall, {:replenish, hash})
            schedule(hash, @interval)

          nil when length(rows) == @page ->
            schedule(hd(List.last(rows)), 1000)

          nil ->
            schedule(<<>>, @interval)
        end
    end
  end

  # Истёкшие пробы обновляем вне процесса Recall и вне транзакции чтения.
  defp candidate?(hash) do
    case Replication.target(hash) do
      {_, _, :verified} ->
        Probe.run([hash])
        ready?(hash, :start)

      {_, size, :keep} ->
        space?(size, :start)

      _ ->
        false
    end
  end

  def ready?(hash, phase) do
    case Replication.target(hash) do
      {_, size, _} -> space?(size, phase)
      _ -> false
    end
  end

  def space?(size, phase) do
    budget = Retention.budget()
    data = Application.fetch_env!(:kitsunebi, :data_dir)
    staging = Application.get_env(:kitsunebi, :recall_dir, "/recall")
    # Staging and shards can share the same disk. Never evict another file.
    (budget == :infinity or Store.live_bytes() + size <= budget) and
      fits?(data, if(phase == :start, do: size * 2, else: size)) and
      (phase != :start or fits?(staging, size))
  end

  defp fits?(dir, size) do
    case Native.disk_space(dir) do
      {total, free} -> free >= size + Retention.reserve(total)
      nil -> false
    end
  end
end

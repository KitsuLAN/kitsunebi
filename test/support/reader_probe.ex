# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.ReaderProbe do
  @moduledoc false
  alias Kitsunebi.{HTTP.Router, Index}

  def init(opts), do: opts

  # Only the benchmark listener installs a probe. No client can select a database.
  def call(conn, opts) do
    [id] = Plug.Conn.get_req_header(conn, "x-sample")
    readers = Keyword.fetch!(opts, :readers)
    {worker, _} = Integer.parse(id)
    reader = Enum.at(readers, rem(worker, length(readers)))

    if Keyword.get(opts, :measure, true) do
      measure(conn, id, reader)
    else
      Process.put(__MODULE__, {:plain, reader})

      try do
        Router.call(conn, Router.init([]))
      after
        Process.delete(__MODULE__)
      end
    end
  end

  defp measure(conn, id, reader) do
    Process.put(__MODULE__, reader)
    Process.put(:metrics, %{queue: 0, sql: 0, reply: 0, shard: 0, send: 0, queries: 0})
    started = now_us()

    try do
      conn = Router.call(conn, Router.init([]))
      times = Map.put(Process.get(:metrics), :server, now_us() - started)
      :ets.insert(__MODULE__, {id, times})
      conn
    after
      Process.delete(:metrics)
      Process.delete(__MODULE__)
    end
  end

  def query(sql, params) do
    case Process.get(__MODULE__) do
      nil ->
        GenServer.call(Index, {:query, sql, params}, :infinity)

      {:plain, reader} ->
        GenServer.call(reader, {:query, sql, params}, :infinity)

      pid ->
        t = now_us()
        {start, elapsed, rows} = GenServer.call(pid, {:measured, sql, params}, :infinity)
        stop = now_us()
        add(:queue, start - t)
        add(:sql, elapsed)
        add(:reply, stop - start - elapsed)
        add(:queries, 1)
        rows
    end
  end

  def time(key, fun) do
    if Process.get(__MODULE__) && Process.get(:metrics) do
      {elapsed, result} = :timer.tc(fun)
      add(key, elapsed)
      result
    else
      fun.()
    end
  end

  defp now_us, do: System.monotonic_time(:microsecond)
  defp add(key, n), do: Process.put(:metrics, Map.update!(Process.get(:metrics), key, &(&1 + n)))
end

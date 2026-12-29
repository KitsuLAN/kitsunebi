# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Traffic do
  @moduledoc """
  Байты файлового HTTP API. Отдельная база доступна и автономному Reader.
  День UTC с эпохи Unix, -1 для общего итога. Пустой издатель означает
  публичную выдачу с несколькими владельцами.
  """
  use GenServer
  require Logger
  alias Exqlite.Sqlite3

  for file <- ~w(schema add public) do
    @external_resource Path.join([__DIR__, "traffic", file <> ".sql"])
  end

  @schema File.read!(Path.join(__DIR__, "traffic/schema.sql"))
  @add File.read!(Path.join(__DIR__, "traffic/add.sql"))
  @public File.read!(Path.join(__DIR__, "traffic/public.sql"))
  @days 90

  def start_link(dir), do: GenServer.start_link(__MODULE__, dir, name: __MODULE__)

  def public(hash, q \\ &Kitsunebi.Index.query/2) do
    case q.(@public, [{:blob, hash}]) do
      [[issuer]] -> issuer
      _ -> ""
    end
  end

  def attach(conn, issuer) when is_binary(issuer),
    do: Plug.Conn.assign(conn, :traffic_issuer, issuer)

  alias Kitsunebi.Bandwidth

  def read_body(%{assigns: %{traffic_issuer: key}} = conn, opts) do
    opts =
      if Bandwidth.limited?(key, "in") do
        size = min(16_384, Keyword.get(opts, :length, 16_384))
        Keyword.merge(opts, length: size, read_length: size)
      else
        opts
      end

    case Plug.Conn.read_body(conn, opts) do
      {status, data, _} = result when status in [:ok, :more] ->
        record(conn, byte_size(data), 0)

        case pace(key, byte_size(data)) do
          :ok -> result
          :unavailable -> {:error, :bandwidth_unavailable}
        end

      other ->
        other
    end
  end

  # The limiter itself cannot reserve a response while its database is locked.
  def unavailable(conn) do
    conn
    |> Plug.Conn.put_resp_header("connection", "close")
    |> Plug.Conn.put_resp_header("kitsunebi-error", "bandwidth_unavailable")
    |> Plug.Conn.send_resp(503, "")
  end

  defp pace(_, 0), do: :ok

  defp pace(key, size) do
    case Bandwidth.take(key, "in", size) do
      :unavailable -> :unavailable
      n -> pace(key, size - n)
    end
  end

  def chunk(%{assigns: %{traffic_issuer: key}} = conn, data) do
    size = IO.iodata_length(data)

    case Bandwidth.take(key, "out", size) do
      :unavailable ->
        {:error, :bandwidth_unavailable}

      ^size ->
        send_piece(conn, data, size)

      n ->
        <<piece::binary-size(^n), rest::binary>> = IO.iodata_to_binary(data)
        with {:ok, conn} <- send_piece(conn, piece, n), do: chunk(conn, rest)
    end
  end

  defp send_piece(conn, data, size) do
    with {:ok, conn} <- Plug.Conn.chunk(conn, data) do
      record(conn, 0, size)
      {:ok, conn}
    end
  end

  def respond(%{assigns: %{traffic_issuer: key}} = conn, status, data) do
    size = IO.iodata_length(data)

    if size > 0 and conn.method != "HEAD" and Bandwidth.limited?(key, "out") do
      conn =
        conn
        |> Plug.Conn.put_resp_header("content-length", Integer.to_string(size))
        |> Plug.Conn.send_chunked(status)

      case chunk(conn, data) do
        {:ok, sent} -> sent
        {:error, _} -> conn
      end
    else
      sent = Plug.Conn.send_resp(conn, status, data)
      if conn.method != "HEAD", do: record(conn, 0, size)
      sent
    end
  end

  def respond(conn, status, data), do: Plug.Conn.send_resp(conn, status, data)

  # Reserve a complete bounded WebSocket message before enqueueing it.
  def reserve_frame(issuer, size) do
    case Bandwidth.take(issuer, "out", size) do
      :unavailable -> :unavailable
      ^size -> :ok
      n -> reserve_frame(issuer, size - n)
    end
  end

  def record_frame(issuer, size), do: record(%{assigns: %{traffic_issuer: issuer}}, 0, size)

  defp record(_, 0, 0), do: :ok

  defp record(%{assigns: %{traffic_issuer: issuer}}, up, down) do
    GenServer.cast(__MODULE__, {issuer, today(), up, down})
  end

  def report(who) do
    GenServer.call(__MODULE__, {:report, who}, 10_000)
  catch
    :exit, _ -> :unavailable
  end

  defp today, do: div(System.system_time(:second), 86_400)

  @impl true
  def init(dir) do
    Process.flag(:trap_exit, true)
    File.mkdir_p!(dir)
    {:ok, db} = Sqlite3.open(Path.join(dir, "traffic.sqlite3"))
    :ok = Sqlite3.execute(db, @schema)
    Process.send_after(self(), :flush, 1000)
    {:ok, %{db: db, pending: %{}, pruned: nil, failed: false}}
  end

  @impl true
  def handle_cast({issuer, day, up, down}, s) do
    pending =
      Map.update(s.pending, {issuer, day}, {up, down}, fn {i, o} -> {i + up, o + down} end)

    {:noreply, %{s | pending: pending}}
  end

  @impl true
  def handle_info(:flush, s) do
    s = flush(s)
    Process.send_after(self(), :flush, 1000)
    {:noreply, s}
  end

  @impl true
  def terminate(_, s) do
    if flush(s).failed, do: Logger.error("часть счётчиков трафика потеряна при остановке")
    Sqlite3.close(s.db)
  end

  @impl true
  def handle_call({:report, who}, _, s) do
    s = flush(s)
    result = if s.failed, do: :unavailable, else: read(s.db, who)
    {:reply, result, s}
  end

  defp flush(s) do
    now = today()

    if s.pending == %{} and s.pruned == now do
      s
    else
      :ok = Sqlite3.execute(s.db, "BEGIN IMMEDIATE")

      for {{issuer, day}, {up, down}} <- s.pending,
          do: [] = query(s.db, @add, [issuer, day, up, down])

      if s.pruned != now,
        do: [] = query(s.db, "DELETE FROM traffic WHERE day>=0 AND day<?1", [now - @days + 1])

      :ok = Sqlite3.execute(s.db, "COMMIT")
      %{s | pending: %{}, pruned: now, failed: false}
    end
  rescue
    _ ->
      Sqlite3.execute(s.db, "ROLLBACK")

      unless s.failed,
        do: Logger.warning("не удалось сохранить счётчики трафика, повтор через секунду")

      %{s | failed: true}
  end

  defp read(db, who) do
    {filter, args} =
      case who do
        :all -> {"", []}
        issuer -> {" WHERE issuer=?1", [issuer]}
      end

    rows =
      query(
        db,
        "SELECT issuer,day,incoming,outgoing FROM traffic" <>
          filter <> " ORDER BY issuer,day DESC",
        args
      )

    groups = Enum.group_by(rows, &hd/1)

    if who == :all do
      shared = summary(Map.get(groups, "", []))

      pubs =
        for {issuer, list} <- Enum.sort(groups),
            issuer != "",
            do: Map.put(summary(list), :issuer, issuer)

      totals =
        rows
        |> Enum.reduce(%{}, fn [_, day, i, o], acc ->
          Map.update(acc, day, {i, o}, fn {a, b} -> {a + i, b + o} end)
        end)
        |> Enum.sort(:desc)
        |> Enum.map(fn {day, {i, o}} -> [nil, day, i, o] end)

      %{publishers: pubs, shared: shared, total: summary(totals)}
    else
      Map.put(summary(Map.get(groups, who, [])), :issuer, who)
    end
  rescue
    _ -> :unavailable
  end

  defp summary(rows) do
    {days, total} = Enum.split_with(rows, fn [_, d, _, _] -> d >= 0 end)

    daily =
      for [_, d, i, o] <- days,
          do: %{date: Date.add(~D[1970-01-01], d), incoming_bytes: i, outgoing_bytes: o}

    [_, _, i, o] = List.first(total, [nil, -1, 0, 0])
    %{incoming_bytes: i, outgoing_bytes: o, daily: daily}
  end

  defp query(db, sql, args) do
    {:ok, stmt} = Sqlite3.prepare(db, sql)

    try do
      :ok = Sqlite3.bind(stmt, args)
      {:ok, rows} = Sqlite3.fetch_all(db, stmt)
      rows
    after
      Sqlite3.release(db, stmt)
    end
  end
end

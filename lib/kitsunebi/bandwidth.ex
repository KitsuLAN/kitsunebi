# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Bandwidth do
  @moduledoc "Общая с Reader выдача байтов в окнах по 50 мс. Спит только процесс запроса."
  use GenServer
  alias Exqlite.Sqlite3
  @external_resource Path.join(__DIR__, "traffic/grant.sql")
  @grant File.read!(@external_resource)
  @default %{incoming_bytes_per_second: nil, outgoing_bytes_per_second: nil, weight: 1}

  def start_link(dir), do: GenServer.start_link(__MODULE__, dir, name: __MODULE__)
  def report(who), do: GenServer.call(__MODULE__, {:report, who})
  def set(key, rule), do: GenServer.call(__MODULE__, {:set, key, rule})

  def limited?(issuer, dir) do
    rules = :persistent_term.get(__MODULE__)
    field = if dir == "in", do: :incoming_bytes_per_second, else: :outgoing_bytes_per_second
    Enum.any?(["*", issuer], fn key -> get_in(rules, [key, field]) != nil end)
  end

  def take(_, _, 0), do: 0

  def take(issuer, dir, bytes) do
    if limited?(issuer, dir) do
      case GenServer.call(__MODULE__, {:take, issuer, dir, bytes}) do
        0 ->
          Process.sleep(50 - rem(System.system_time(:millisecond), 50))
          take(issuer, dir, bytes)

        n ->
          n
      end
    else
      bytes
    end
  end

  @impl true
  def init(dir) do
    {:ok, db} = Sqlite3.open(Path.join(dir, "traffic.sqlite3"))
    :ok = Sqlite3.execute(db, "PRAGMA busy_timeout=2000; PRAGMA synchronous=NORMAL")
    {:ok, stmt} = Sqlite3.prepare(db, @grant)
    {:ok, q} = Sqlite3.prepare(db, "SELECT issuer,incoming,outgoing,weight,policy FROM bandwidth")
    {:ok, rows} = Sqlite3.fetch_all(db, q)
    :ok = Sqlite3.release(db, q)

    rules =
      Map.new(rows, fn [key, i, o, w, policy] ->
        rule = %{incoming_bytes_per_second: i, outgoing_bytes_per_second: o, weight: w}
        {key, if(key == "*", do: Map.put(rule, :policy, policy), else: rule)}
      end)

    :persistent_term.put(__MODULE__, rules)
    {:ok, %{db: db, stmt: stmt, rules: rules}}
  end

  @impl true
  def handle_call({:take, key, dir, size}, _, s) do
    result =
      with :ok <- Sqlite3.bind(s.stmt, [key, dir, nil, size]),
           {:ok, [[n]]} <- Sqlite3.fetch_all(s.db, s.stmt),
           do: n

    Sqlite3.reset(s.stmt)
    {:reply, if(is_integer(result), do: result, else: :unavailable), s}
  end

  def handle_call({:report, who}, _, s), do: {:reply, view(s.rules, who), s}

  def handle_call({:set, key, rule}, _, s) do
    {sql, args, rules} =
      if rule == @default do
        {"DELETE FROM bandwidth WHERE issuer=?", [key], Map.delete(s.rules, key)}
      else
        {"INSERT OR REPLACE INTO bandwidth(issuer,incoming,outgoing,weight,policy) VALUES (?,?,?,?,?)",
         [
           key,
           rule.incoming_bytes_per_second,
           rule.outgoing_bytes_per_second,
           rule.weight,
           Map.get(rule, :policy, "weighted")
         ], Map.put(s.rules, key, rule)}
      end

    {:ok, stmt} = Sqlite3.prepare(s.db, sql)
    :ok = Sqlite3.bind(stmt, args)
    result = Sqlite3.fetch_all(s.db, stmt)
    Sqlite3.release(s.db, stmt)

    if result == {:ok, []} do
      :persistent_term.put(__MODULE__, rules)
      {:reply, view(rules, :all), %{s | rules: rules}}
    else
      {:reply, :unavailable, s}
    end
  end

  defp view(rules, :all) do
    publishers = for {k, r} <- Enum.sort(rules), k not in ["*", ""], do: Map.put(r, :issuer, k)

    %{
      node: Map.delete(Map.get(rules, "*", Map.put(@default, :policy, "weighted")), :weight),
      shared: Map.get(rules, "", @default),
      publishers: publishers
    }
  end

  defp view(rules, key), do: Map.put(Map.get(rules, key, @default), :issuer, key)
end

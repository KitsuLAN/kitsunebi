# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Tracker do
  @moduledoc """
  Трекер узла (Ш6б, Р216): HTTP-анонс BEP 3 с ответом BEP 23 (IPv4) и BEP 7 (IPv6). Рой — по
  неймспейсу и торренту: пир с пропуском одного неймспейса не видит пиров другого, даже на том же
  файле. Торренты приватные, поэтому других способов найти пиров у клиентов нет.

  Пиры живут в ETS; кто не анонсировался два интервала, уходит при уборке. Узел сам в рое не
  участвует — он веб-сид (BEP 19).
  """

  use GenServer

  @table __MODULE__
  @sweep_ms 60_000
  @default_numwant 50
  @max_numwant 200

  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, name: __MODULE__)

  @doc "Интервал анонса, секунды."
  def interval, do: Application.get_env(:kitsunebi, :announce_interval, 1800)

  @typedoc """
  Анонс пира: адрес — откуда пришёл запрос, `left` — сколько ему осталось скачать, `person` — чей
  пропуск в рой (`sub`): раздающие считаются по людям, а не по клиентам (Ш6г).
  """
  @type announce :: %{
          peer_id: binary(),
          person: String.t(),
          ip: :inet.ip_address(),
          port: 1..65_535,
          left: non_neg_integer(),
          event: String.t() | nil,
          numwant: non_neg_integer() | nil
        }

  @doc "Отметить пира в рое `{неймспейс, рой}` и вернуть других пиров и счётчики."
  def announce(swarm, %{} = peer) do
    now = System.monotonic_time(:second)
    key = {swarm, peer.peer_id}

    if peer.event == "stopped" do
      :ets.delete(@table, key)
    else
      ttl = min(2 * interval(), Map.get(peer, :ttl, 2 * interval()))
      :ets.insert(@table, {key, peer.ip, peer.port, peer.left, now + ttl, peer.person})
    end

    peers =
      :ets.match_object(@table, {{swarm, :_}, :_, :_, :_, :_, :_})
      |> Enum.filter(fn {{_, id}, _, _, _, expires, _} ->
        id != peer.peer_id and expires > now
      end)

    {seeders, leechers} = Enum.split_with(peers, fn {_, _, _, left, _, _} -> left == 0 end)
    wanted = min(peer.numwant || @default_numwant, @max_numwant)

    %{
      peers:
        peers
        |> Enum.shuffle()
        |> Enum.take(wanted)
        |> Enum.map(fn {_, ip, port, _, _, _} -> {ip, port} end),
      complete: length(seeders),
      incomplete: length(leechers)
    }
  end

  @doc """
  Сколько людей раздают и качают в роях `swarms` во всех неймспейсах (Ш6г): `%{seeders, leechers}`.
  Считаются люди (`sub` пропуска), а не клиенты: два клиента одного человека — одна копия, а не
  здоровый рой. Раздаёт хоть одним клиентом — раздающий.
  """
  def counts(swarms, namespace \\ :_) do
    now = System.monotonic_time(:second)

    people =
      for swarm <- swarms,
          {_, _, _, left, expires, person} <-
            :ets.match_object(@table, {{{namespace, swarm}, :_}, :_, :_, :_, :_, :_}),
          expires > now,
          reduce: %{} do
        acc -> Map.update(acc, person, left, &min(&1, left))
      end

    seeders = Enum.count(people, fn {_, left} -> left == 0 end)
    %{seeders: seeders, leechers: map_size(people) - seeders}
  end

  @doc """
  Сводка по всем роям узла для статистики (Р299): `%{swarms, people, seeders}` — сколько роёв с живыми
  пирами, сколько в них людей и сколько из них раздают хоть один файл.
  """
  def summary do
    now = System.monotonic_time(:second)

    {swarms, people} =
      :ets.foldl(
        fn
          {{swarm, _peer_id}, _ip, _port, left, expires, person}, {swarms, people}
          when expires > now ->
            {MapSet.put(swarms, swarm), Map.update(people, person, left, &min(&1, left))}

          _, acc ->
            acc
        end,
        {MapSet.new(), %{}},
        @table
      )

    %{
      swarms: MapSet.size(swarms),
      people: map_size(people),
      seeders: Enum.count(people, fn {_, left} -> left == 0 end)
    }
  end

  @doc """
  Живые пиры роёв `swarms` во всех неймспейсах (Ш6д): `[%{swarm, ip, port, left, person}]` — кого
  звать в сбор копии и кого пробовать.
  """
  def peers(swarms) do
    now = System.monotonic_time(:second)

    for swarm <- swarms,
        {{_, _}, ip, port, left, expires, person} <-
          :ets.match_object(@table, {{{:_, swarm}, :_}, :_, :_, :_, :_, :_}),
        expires > now,
        do: %{swarm: swarm, ip: ip, port: port, left: left, person: person}
  end

  # Упорядочиваем публикацию адреса и отзыв. Проверяем поколение ещё раз
  # внутри процесса, чтобы запоздавший анонс не вернул отозванный адрес.
  def register(swarm, peer, c), do: GenServer.call(__MODULE__, {:register, swarm, peer, c})
  def revoke(ns, sub, epoch), do: GenServer.call(__MODULE__, {:revoke, ns, sub, epoch})

  @impl true
  def handle_call({:register, swarm, peer, c}, _, state) do
    result =
      with :ok <- Kitsunebi.SwarmGrant.active(c),
           do:
             {:ok,
              announce(
                swarm,
                Map.merge(peer, %{
                  person: {c["iss"], c["sub"]},
                  ttl:
                    if(c["permanent"],
                      do: 2 * interval(),
                      else: c["exp"] - System.system_time(:second)
                    )
                })
              )}

    {:reply, result, state}
  end

  def handle_call({:revoke, ns, sub, epoch}, _, state) do
    changed =
      Kitsunebi.Index.query(
        "INSERT INTO swarm_epochs(ns,sub,epoch) VALUES (?,?,?) ON CONFLICT(ns,sub) DO UPDATE SET epoch=excluded.epoch WHERE epoch < excluded.epoch RETURNING epoch",
        [ns, sub, epoch]
      )

    Kitsunebi.SwarmGrant.forget(ns, sub, epoch)
    if changed != [], do: :ets.match_delete(@table, {{{ns, :_}, :_}, :_, :_, :_, :_, {:_, sub}})
    {:reply, :ok, state}
  end

  @impl true
  def init(_opts) do
    :ets.new(@table, [
      :named_table,
      :public,
      :set,
      write_concurrency: true,
      read_concurrency: true
    ])

    Process.send_after(self(), :sweep, @sweep_ms)
    {:ok, nil}
  end

  @impl true
  def handle_info(:sweep, state) do
    now = System.monotonic_time(:second)
    :ets.select_delete(@table, [{{:_, :_, :_, :_, :"$1", :_}, [{:"=<", :"$1", now}], [true]}])
    Process.send_after(self(), :sweep, @sweep_ms)
    {:noreply, state}
  end
end

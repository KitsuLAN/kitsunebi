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
  @checks __MODULE__.Checks
  @totals __MODULE__.Totals
  @valid 86_400
  @sweep_ms 60_000
  @default_numwant 50
  @max_numwant 200

  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, name: __MODULE__)

  @doc "Интервал анонса, секунды."
  def interval, do: Application.get_env(:kitsunebi, :announce_interval, 1800)

  @typedoc """
  Анонс пира: адрес — откуда пришёл запрос, `left` — сколько ему осталось скачать, `person` — чей
  псевдоним на файл (`source`): раздающие считаются по людям, а не по клиентам (Ш6г).
  """
  @type announce :: %{
          peer_id: binary(),
          person: String.t() | {String.t(), String.t()},
          ip: :inet.ip_address(),
          port: 1..65_535,
          left: non_neg_integer(),
          event: String.t() | nil,
          numwant: non_neg_integer() | nil
        }

  @doc "Отметить пира в рое `{неймспейс, рой}` и вернуть других пиров и счётчики."
  def announce(swarm, peer), do: GenServer.call(__MODULE__, {:announce, swarm, peer})

  defp publish(swarm, peer) do
    now = System.monotonic_time(:second)
    key = {swarm, peer.peer_id}

    if peer.event == "stopped" do
      :ets.delete(@table, key)
    else
      ttl = min(2 * interval(), Map.get(peer, :ttl, 2 * interval()))
      epoch = Map.get(peer, :epoch, 0)

      # Только непрерывная раздача с прежнего адреса сохраняет результат пробы.
      session =
        case :ets.lookup(@table, key) do
          [{_, ip, port, 0, expires, person, ^epoch, ref}]
          when expires > now and ip == peer.ip and port == peer.port and person == peer.person and
                 peer.left == 0 and peer.event != "started" ->
            ref

          _ ->
            make_ref()
        end

      :ets.insert(
        @table,
        {key, peer.ip, peer.port, peer.left, now + ttl, peer.person, epoch, session}
      )
    end

    peers =
      :ets.match_object(@table, {{swarm, :_}, :_, :_, :_, :_, :_, :_, :_})
      |> Enum.filter(fn {{_, id}, _, _, _, expires, _, _, _} ->
        id != peer.peer_id and expires > now
      end)

    {seeders, leechers} = Enum.split_with(peers, fn {_, _, _, left, _, _, _, _} -> left == 0 end)
    wanted = min(peer.numwant || @default_numwant, @max_numwant)

    %{
      peers:
        peers
        |> Enum.shuffle()
        |> Enum.take(wanted)
        |> Enum.map(fn {_, ip, port, _, _, _, _, _} -> {ip, port} end),
      complete: length(seeders),
      incomplete: length(leechers)
    }
  end

  @doc """
  Сколько людей раздают и качают в роях `swarms` во всех неймспейсах (Ш6г): `%{seeders, leechers}`.
  Считаются источники (`source` пропуска), а не клиенты: два клиента одного человека — одна копия, а не
  здоровый рой. Раздаёт хоть одним клиентом — раздающий.
  """
  def counts(swarms, namespace \\ :_) do
    now = System.monotonic_time(:second)

    people =
      for swarm <- swarms,
          {_, _, _, left, expires, person, _, _} <-
            :ets.match_object(@table, {{{namespace, swarm}, :_}, :_, :_, :_, :_, :_, :_, :_}),
          expires > now,
          reduce: %{} do
        acc -> Map.update(acc, person, left, &min(&1, left))
      end

    seeders = Enum.count(people, fn {_, left} -> left == 0 end)
    %{seeders: seeders, leechers: map_size(people) - seeders}
  end

  @doc """
  Сводка по всем роям узла для статистики (Р299): `%{swarms, people, seeders}` — сколько роёв с живыми
  пирами, сколько в них пар участник–ресурс и сколько из них раздают.
  """
  def summary do
    now = System.monotonic_time(:second)

    {swarms, people} =
      :ets.foldl(
        fn
          {{swarm, _peer_id}, _ip, _port, left, expires, person, _, _}, {swarms, people}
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
        {key, ip, port, left, expires, person, _, session} <-
          :ets.match_object(@table, {{{:_, swarm}, :_}, :_, :_, :_, :_, :_, :_, :_}),
        expires > now,
        do: %{
          swarm: swarm,
          ip: ip,
          port: port,
          left: left,
          person: person,
          key: key,
          session: session
        }
  end

  # Индекс по хешу не требует обхода всех пиров при каждой проверке хранения.
  # После перезапуска обе таблицы пусты. Старые строки SQLite игнорируются.
  def checked(hash, now) do
    for {_, person, ok} <- checked_sources(hash, now), do: {person, ok}
  end

  def verified_swarms(hash) do
    for {swarm, person, true} <- checked_sources(hash, System.system_time(:second)),
        reduce: %{} do
      acc -> Map.update(acc, swarm, MapSet.new([person]), &MapSet.put(&1, person))
    end
  end

  defp checked_sources(hash, now) do
    mono = System.monotonic_time(:second)

    resource = "blake3:" <> Base.encode16(hash, case: :lower)

    for {_, {{_, swarm}, _} = key, session, at, ok} <- :ets.lookup(@checks, hash),
        at > now - @valid,
        {_, _, _, 0, expires, person, grant, ^session} <- :ets.lookup(@table, key),
        grant == 0 or match?({_, ^resource, _, _}, grant),
        expires > mono,
        do: {swarm, person, ok}
  rescue
    # При перезапуске владельца ETS подтверждений нет, даже если индекс доступен.
    ArgumentError -> []
  end

  def probe_totals(now) do
    :ets.foldl(
      fn
        {{at, ok}, count}, totals when at > now - @valid and at <= now ->
          Map.update(totals, ok, count, &(&1 + count))

        _, totals ->
          totals
      end,
      %{},
      @totals
    )
  end

  def checked_peer(hash, peer, ok, at),
    do: GenServer.call(__MODULE__, {:check, hash, peer.key, peer.session, ok, at})

  # Снятие манифеста и повторная проверка в SQLite упорядочены с изменениями
  # анонсов. Сетевые пробы остаются за пределами процесса и транзакции.
  def retention_transaction(fun), do: GenServer.call(__MODULE__, {:retention, fun}, :infinity)

  # Read-only discovery for a downloader with no listening port. Never
  # publish a placeholder address or include peers of another namespace.
  def seeds({ns, swarm}) do
    now = System.monotonic_time(:second)

    spec = [
      {{{{ns, swarm}, :_}, :"$1", :"$2", 0, :"$3", :_, :_, :_}, [{:>, :"$3", now}],
       [{{:"$1", :"$2"}}]}
    ]

    case :ets.select(@table, spec, 32) do
      :"$end_of_table" -> []
      {rows, _} -> Enum.uniq(rows)
    end
  end

  # Упорядочиваем публикацию адреса и отзыв. Проверяем поколение ещё раз
  # внутри процесса, чтобы запоздавший анонс не вернул отозванный адрес.
  def register(swarm, peer, c), do: GenServer.call(__MODULE__, {:register, swarm, peer, c})
  def change_access(ns, c), do: GenServer.call(__MODULE__, {:change_access, ns, c})
  def revoke(ns, sub, epoch), do: GenServer.call(__MODULE__, {:revoke, ns, sub, epoch})

  @impl true
  def handle_call({:retention, fun}, _, state),
    do: {:reply, Kitsunebi.Index.transaction(fun), state}

  def handle_call({:announce, swarm, peer}, _, state), do: {:reply, publish(swarm, peer), state}

  def handle_call({:check, hash, key, session, ok, at}, _, state) do
    now = System.monotonic_time(:second)

    case :ets.lookup(@table, key) do
      [{_, _, _, 0, expires, _, _, ^session}] when expires > now ->
        :ets.match_delete(@checks, {hash, key, :_, :_, :_})
        :ets.insert(@checks, {hash, key, session, at, ok})
        :ets.update_counter(@totals, {at, ok}, 1, {{at, ok}, 0})
        {:reply, :ok, state}

      _ ->
        {:reply, :stale, state}
    end
  end

  def handle_call({:register, swarm, peer, c}, _, state) do
    result =
      with :ok <- Kitsunebi.SwarmGrant.active(c),
           do:
             {:ok,
              publish(
                swarm,
                Map.merge(peer, %{
                  person: {c["iss"], Map.fetch!(c, "source")},
                  epoch: {c["epoch"], c["resource"], c["serial"], c["sub"]},
                  ttl:
                    if(c["permanent"],
                      do: 2 * interval(),
                      else: c["exp"] - System.system_time(:second)
                    )
                })
              )}

    {:reply, result, state}
  end

  def handle_call({:change_access, ns, c}, _, state) do
    Kitsunebi.SwarmGrant.change_access(ns, c)

    :ets.select_delete(@table, [
      {{{{ns, :_}, :_}, :_, :_, :_, :_, {c["iss"], :_}, {:"$1", c["resource"], :"$2", c["sub"]},
        :_},
       [
         {:orelse, {:<, :"$1", c["epoch"]},
          {:andalso, {:==, :"$1", c["epoch"]}, {:<, :"$2", c["serial"]}}}
       ], [true]}
    ])

    {:reply, :ok, state}
  end

  def handle_call({:revoke, ns, sub, epoch}, _, state) do
    changed =
      Kitsunebi.Index.query(
        "INSERT INTO swarm_epochs(ns,sub,epoch) VALUES (?,?,?) ON CONFLICT(ns,sub) DO UPDATE SET epoch=excluded.epoch WHERE epoch < excluded.epoch RETURNING epoch",
        [ns, sub, epoch]
      )

    Kitsunebi.SwarmGrant.forget(ns, sub, epoch)

    if changed != [] do
      :ets.select_delete(@table, [
        {{{{ns, :_}, :_}, :_, :_, :_, :_, :_, {:"$1", :_, :_, sub}, :_}, [{:<, :"$1", epoch}],
         [true]}
      ])
    end

    {:reply, :ok, state}
  end

  @impl true
  def init(_opts) do
    :ets.new(@totals, [:named_table, :protected, :set])
    :ets.new(@checks, [:named_table, :protected, :bag, read_concurrency: true])

    :ets.new(@table, [:named_table, :protected, :set, read_concurrency: true])

    Process.send_after(self(), :sweep, @sweep_ms)
    {:ok, nil}
  end

  @impl true
  def handle_info(:sweep, state) do
    now = System.monotonic_time(:second)
    cutoff = System.system_time(:second) - @valid
    :ets.select_delete(@totals, [{{{:"$1", :_}, :_}, [{:"=<", :"$1", cutoff}], [true]}])
    :ets.select_delete(@checks, [{{:_, :_, :_, :"$1", :_}, [{:"=<", :"$1", cutoff}], [true]}])

    :ets.select_delete(@table, [
      {{:_, :_, :_, :_, :"$1", :_, :_, :_}, [{:"=<", :"$1", now}], [true]}
    ])

    # Убираем peer_id завершённых сессий, даже если сутки ещё не истекли.
    :ets.foldl(
      fn {_, key, session, _, _} = check, acc ->
        case :ets.lookup(@table, key) do
          [{_, _, _, 0, _, _, _, ^session}] -> :ok
          _ -> :ets.delete_object(@checks, check)
        end

        acc
      end,
      :ok,
      @checks
    )

    Process.send_after(self(), :sweep, @sweep_ms)
    {:noreply, state}
  end
end

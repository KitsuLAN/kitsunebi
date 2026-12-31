# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Recall do
  @moduledoc """
  Возврат отпущенной копии из роя (Ш6д, Р233, Р243): файл, который узел отпустил (Ш6г), снова
  скачивается обычной ссылкой.

  - Просят файл без копии (`serve/1`) — пир узла (`Kitsunebi.Peer`) получает торрент без трекера и
    адреса раздающих из трекера узла. Сначала выбирается рой с проверенными источниками. При простое пробуем другие имена.
  - Пока идёт сбор, трекер подмешивает в ответы этого роя адрес пира узла (`active_swarm?/1`):
    раздающие за NAT подключаются к нему сами.
  - Раздающий на связи — файл идёт потоком по мере сборки (`stream/3`); нет — `:waiting`, сбор ждёт.
  - Собранное сверяется по BLAKE3 и ложится на место во всех неймспейсах (`Kitsunebi.Store.restore/2`);
    копия держится сутки с последнего скачивания (Р243), дальше — обычные правила удержания. Файл
    пира убирается, когда его больше никто не читает потоком.
  """

  use GenServer

  alias Kitsunebi.{Peer, Replication, Replenish, Store, Torrent, Tracker}

  require Logger

  @table __MODULE__
  @tick_ms 2_000
  # Раздающих пиру — раз в столько тиков: новые могли появиться в трекере.
  @peers_every 5
  @switch_after 30
  # Сбор без единого куска дольше суток — оставить: раздающих нет.
  @give_up 86_400
  @hold 86_400

  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, name: __MODULE__)

  @doc "Идёт ли сбор в рое `swarm`: трекер узла подмешивает в ответы адрес пира узла."
  def active_swarm?(swarm), do: :ets.member(@table, {:swarm, swarm})

  @doc "Сколько файлов собирается из роя сейчас — для статистики узла (Р299)."
  def jobs, do: :ets.select_count(@table, [{{{:job, :_}, :_}, [], [true]}])

  @doc "Ход сбора файла `hash`: `%{progress, peers}` или `nil`."
  def progress(hash) do
    case :ets.lookup(@table, {:job, hash}) do
      [{_, job}] -> %{progress: job.progress, peers: job.peers}
      [] -> nil
    end
  end

  @doc """
  Отдать файл `hash` без копии: начать сбор, если его нет. `{:stream, размер}` — раздающий на связи,
  пир отдаст поток; `:waiting` — раздающих нет, сбор ждёт их; `:unavailable` — пира узла нет или файл
  никто не скачивал торрентом, собирать не у кого.
  """
  def serve(hash, purpose \\ :client) do
    if Peer.configured?(),
      do: GenServer.call(__MODULE__, {:serve, hash, purpose}, 30_000),
      else: :unavailable
  end

  @doc """
  Поток собираемого файла с байта `offset` в `on_data` (см. `Kitsunebi.Peer.stream/3`). Пока поток
  идёт, файл пира не убирается.
  """
  def stream(hash, offset, on_data) do
    key = {:streams, hash}
    :ets.update_counter(@table, key, 1, {key, 0})

    try do
      Peer.stream(Base.encode16(hash, case: :lower), offset, on_data)
    after
      :ets.update_counter(@table, key, -1, {key, 0})
    end
  end

  @impl true
  def init(_opts) do
    :ets.new(@table, [:named_table, :public, :set, read_concurrency: true])

    cond do
      not Peer.configured?() ->
        Logger.warning(
          "пира узла нет (KITSUNEBI_PEER_URL): отпущенные копии не возвращаются, рой не проверяется"
        )

      Peer.address() == nil ->
        Logger.warning(
          "адрес пира узла не задан или не разрешается (KITSUNEBI_PEER_ADDRESS): раздающие за NAT " <>
            "не подключатся к нему — откройте порт пира (Р244)"
        )

      true ->
        :ok
    end

    {:ok, %{ticks: 0}}
  end

  @impl true
  def handle_call({:serve, hash, purpose}, _from, state) do
    job =
      case :ets.lookup(@table, {:job, hash}) do
        [{_, job}] ->
          promoted = if purpose == :client, do: %{job | maintenance: false}, else: job
          updated = refresh(promoted, false)
          :ets.insert(@table, {{:job, hash}, updated})
          {:ok, updated}

        [] ->
          start(hash, purpose != :client)
      end

    case job do
      {:ok, job} ->
        if state.ticks == 0, do: Process.send_after(self(), :tick, @tick_ms)

        {:reply, if(online?(job), do: {:stream, job.size}, else: :waiting),
         %{state | ticks: max(state.ticks, 1)}}

      :unavailable ->
        {:reply, :unavailable, state}
    end
  end

  def replenishing?, do: :ets.member(@table, :background)

  @impl true
  def handle_cast({:replenish, hash}, state) do
    with false <- replenishing?() or :ets.member(@table, {:job, hash}),
         false <- Kitsunebi.Resources.busy?(),
         true <- Peer.configured?() and Replenish.ready?(hash, :start),
         {:ok, _} <- start(hash, true) do
      :ets.insert(@table, {:background, hash})
      if state.ticks == 0, do: Process.send_after(self(), :tick, @tick_ms)
      {:noreply, %{state | ticks: max(state.ticks, 1)}}
    else
      _ ->
        # Курсор уже указывает за этот хеш. Отказ пира не задерживает всю очередь.
        unless replenishing?(), do: GenServer.cast(Replenish, :next)
        {:noreply, state}
    end
  end

  defp background?(hash), do: :ets.lookup(@table, :background) == [{:background, hash}]

  @impl true
  def handle_info(:tick, state) do
    jobs = for {{:job, _}, job} <- :ets.tab2list(@table), do: job
    push_peers? = rem(state.ticks, @peers_every) == 0
    Enum.each(jobs, &check(&1, push_peers?))

    if :ets.match(@table, {{:job, :_}, :_}) == [] do
      {:noreply, %{state | ticks: 0}}
    else
      Process.send_after(self(), :tick, @tick_ms)
      {:noreply, %{state | ticks: state.ticks + 1}}
    end
  end

  def handle_info({:forget_later, hash}, state) do
    if streams(hash) == 0 and :ets.lookup(@table, {:job, hash}) == [],
      do: Peer.forget(hex(hash)),
      else: Process.send_after(self(), {:forget_later, hash}, 30_000)

    {:noreply, state}
  end

  def handle_info({ref, result}, state) when is_reference(ref) do
    Process.demonitor(ref, [:flush])
    restored(ref, result)
    {:noreply, state}
  end

  def handle_info({:DOWN, ref, :process, _, _}, state) do
    restored(ref, {:error, :restore_failed})
    {:noreply, state}
  end

  defp restored(ref, result) do
    case :ets.lookup(@table, :restore_task) do
      [{_, ^ref, job}] ->
        :ets.delete(@table, :restore_task)
        complete(job, result)

      _ ->
        :ok
    end
  end

  # --- Сбор ---

  defp start(hash, maintenance) do
    case attempt(hash, ranked(hash), MapSet.new(), maintenance) do
      {:ok, job} ->
        :ets.insert(@table, [{{:job, hash}, job}, {{:swarm, job.swarm}, hash}])
        {:ok, job}

      {:unavailable, _} ->
        :unavailable
    end
  end

  # Если пир отверг метаданные имени, пробуем следующее. Ограничиваем число
  # последовательных HTTP-запросов, чтобы не задерживать другие задания.
  defp attempt(hash, options, tried, maintenance),
    do: try_names(hash, Enum.take(options, 3), tried, maintenance)

  defp try_names(_, [], tried, _), do: {:unavailable, tried}

  defp try_names(hash, [{name, swarm, peers, _score} | rest], tried, maintenance) do
    tried = MapSet.put(tried, swarm)
    rates = limits(maintenance)

    with {:ok, torrent} <- Torrent.bare(hash, name),
         {:ok, status} <- Peer.recall(hex(hash), torrent, peers, swarm, rates),
         true <- status["swarm"] in [nil, hex(swarm)] do
      {:ok,
       %{
         hash: hash,
         maintenance: maintenance,
         rates: rates,
         name: name,
         swarm: swarm,
         torrent: torrent,
         size: status["size"],
         progress: status["progress"],
         peers: status["peers"],
         seeds: status["seeds"],
         tried: tried,
         moved: now(),
         attempted: now(),
         best: status["progress"]
       }}
    else
      :not_found -> try_names(hash, rest, tried, maintenance)
      {:error, {:status, 400}} -> try_names(hash, rest, tried, maintenance)
      _ -> {:unavailable, tried}
    end
  end

  defp ranked(hash) do
    verified = Tracker.verified_swarms(hash)

    for {name, swarm} <- Torrent.named_swarms(hash) do
      peers = seeders(swarm)
      score = {MapSet.size(Map.get(verified, swarm, MapSet.new())), length(peers)}
      {name, swarm, peers, score}
    end
    |> Enum.sort_by(&elem(&1, 3), :desc)
  end

  # Переключаем только простаивающий сбор. Потоки сохраняют смещение. За проход
  # даём шанс каждому доступному имени, включая появившиеся после старта.
  defp switch(job) do
    choices =
      Enum.reject(ranked(job.hash), fn {_, swarm, peers, _} ->
        swarm == job.swarm or peers == []
      end)

    fresh = Enum.reject(choices, &MapSet.member?(job.tried, elem(&1, 1)))

    {options, tried} =
      if fresh == [], do: {choices, MapSet.new([job.swarm])}, else: {fresh, job.tried}

    case attempt(job.hash, options, tried, job.maintenance) do
      {:ok, next} ->
        :ets.delete(@table, {:swarm, job.swarm})
        :ets.insert(@table, {{:swarm, next.swarm}, job.hash})
        %{next | moved: job.moved, best: job.best}

      {:unavailable, seen} ->
        %{job | tried: seen, attempted: now()}
    end
  end

  defp seeders(swarm) do
    for %{left: 0, ip: ip, port: port} <- Tracker.peers([swarm]), do: {ip, port}
  end

  defp online?(job), do: job.seeds > 0 or seeders(job.swarm) != []

  defp limits(true), do: Kitsunebi.Resources.peer_rates()
  defp limits(false), do: {0, 0}

  defp refresh(job, push?) do
    rates = limits(job.maintenance)

    if push? or rates != job.rates do
      case Peer.recall(hex(job.hash), job.torrent, seeders(job.swarm), job.swarm, rates) do
        {:ok, _} -> %{job | rates: rates}
        _ -> job
      end
    else
      job
    end
  end

  defp check(%{restoring: _}, _), do: :ok

  defp check(job, push_peers?) do
    case Peer.status(hex(job.hash)) do
      {:ok, status} ->
        cond do
          status["swarm"] not in [nil, hex(job.swarm)] ->
            # Ответ смены мог потеряться. Никогда не читаем путь чужой попытки.
            forget(job)

          status["done"] ->
            slot = Map.get(status, "slot", hex(job.hash))

            if is_binary(slot) and Regex.match?(~r/\A[a-f0-9]{64}\z/, slot),
              do: finish(job, slot),
              else: drop(job)

          true ->
            advance(job, status, push_peers?)
        end

      :not_found ->
        # Пир перезапускался: следующий запрос начнёт сбор заново.
        forget(job)

      {:error, _} ->
        :ok
    end
  end

  defp advance(job, status, push_peers?) do
    progress = status["progress"]
    current = now()

    # Повторный набор тех же процентов не продлевает общую жизнь задания.
    job = %{
      job
      | progress: progress,
        peers: status["peers"],
        seeds: status["seeds"],
        moved: if(progress > job.best, do: current, else: job.moved),
        best: max(progress, job.best),
        attempted: if(progress > job.progress, do: current, else: job.attempted)
    }

    idle = current - job.attempted
    limit = if background?(job.hash) and streams(job.hash) == 0, do: 300, else: @give_up

    cond do
      current - job.moved > limit ->
        Logger.info("сбор из роя: #{hex(job.hash)} — истёк срок ожидания раздающих")
        drop(job)

      true ->
        replace =
          status["swarm"] != nil and
            (idle >= Application.get_env(:kitsunebi, :recall_switch_after, @switch_after) or
               (job.peers == 0 and seeders(job.swarm) == []))

        next = if replace, do: switch(job), else: job

        next = refresh(next, push_peers? and next.swarm == job.swarm)
        :ets.insert(@table, {{:job, job.hash}, next})
    end
  end

  # Собрано: копия — на место, держать сутки (Р243); файл пира — когда его дочитают.
  defp finish(job, slot) do
    path = Path.join([recall_dir(), slot, job.name])

    if job.maintenance and Kitsunebi.Resources.peer_rates() != {0, 0} do
      # Don't block interactive calls to Recall while waiting for disk credits.
      if not :ets.member(@table, :restore_task) do
        task =
          Task.Supervisor.async_nolink(Kitsunebi.Recall.Tasks, fn -> restore(job, path, true) end)

        :ets.insert(@table, [
          {:restore_task, task.ref, job},
          {{:job, job.hash}, Map.put(job, :restoring, true)}
        ])
      end
    else
      complete(job, restore(job, path, false))
    end
  end

  defp restore(job, path, pace) do
    if background?(job.hash) do
      with {ns, size, _} <- Replication.target(job.hash),
           true <- Replenish.space?(size, :finish) do
        Store.restore(job.hash, path, ns, pace)
      else
        _ -> :deferred
      end
    else
      Store.restore(job.hash, path, nil, pace)
    end
  end

  defp complete(job, result) do
    case result do
      :deferred ->
        drop(job)

      :ok ->
        Store.hold_all(job.hash, System.system_time(:second) + @hold)
        Logger.info("сбор из роя: копия #{hex(job.hash)} вернулась")
        drop(job)

      {:error, reason} ->
        Logger.warning("сбор из роя: #{hex(job.hash)} не вернулся — #{inspect(reason)}")
        drop(job)
    end
  end

  defp drop(job) do
    forget(job)

    if streams(job.hash) == 0,
      do: Peer.forget(hex(job.hash)),
      else: Process.send_after(self(), {:forget_later, job.hash}, 30_000)
  end

  defp forget(job) do
    if background?(job.hash) do
      :ets.delete(@table, :background)
      GenServer.cast(Replenish, :next)
    end

    :ets.delete(@table, {:job, job.hash})
    :ets.delete(@table, {:swarm, job.swarm})
  end

  defp streams(hash) do
    case :ets.lookup(@table, {:streams, hash}) do
      [{_, count}] -> count
      [] -> 0
    end
  end

  defp recall_dir, do: Application.get_env(:kitsunebi, :recall_dir, "/recall")
  defp hex(hash), do: Base.encode16(hash, case: :lower)
  defp now, do: System.monotonic_time(:second)
end

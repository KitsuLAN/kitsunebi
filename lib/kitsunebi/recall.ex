# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Recall do
  @moduledoc """
  Возврат отпущенной копии из роя (Ш6д, Р233, Р243): файл, который узел отпустил (Ш6г), снова
  скачивается обычной ссылкой.

  - Просят файл без копии (`serve/1`) — пир узла (`Kitsunebi.Peer`) получает торрент без трекера и
    адреса раздающих из трекера узла. Рой выбирается тот (имя файла в торренте), где раздающих больше.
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
  def serve(hash) do
    if Peer.configured?(),
      do: GenServer.call(__MODULE__, {:serve, hash}, 30_000),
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
  def handle_call({:serve, hash}, _from, state) do
    job =
      case :ets.lookup(@table, {:job, hash}) do
        [{_, job}] -> {:ok, job}
        [] -> start(hash)
      end

    case job do
      {:ok, job} ->
        if state.ticks == 0, do: Process.send_after(self(), :tick, @tick_ms)
        {:reply, if(online?(job), do: {:stream, job.size}, else: :waiting), %{state | ticks: 1}}

      :unavailable ->
        {:reply, :unavailable, state}
    end
  end

  def replenishing?, do: :ets.member(@table, :background)

  @impl true
  def handle_cast({:replenish, hash}, state) do
    with false <- replenishing?() or :ets.member(@table, {:job, hash}),
         true <- Peer.configured?() and Replenish.ready?(hash, :start),
         {:ok, _} <- start(hash) do
      :ets.insert(@table, {:background, hash})
      if state.ticks == 0, do: Process.send_after(self(), :tick, @tick_ms)
      {:noreply, %{state | ticks: 1}}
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

  # --- Сбор ---

  defp start(hash) do
    with [_ | _] = named <- Torrent.named_swarms(hash),
         {name, swarm} = busiest(named),
         {:ok, torrent} <- Torrent.bare(hash, name),
         {:ok, status} <- Peer.recall(hex(hash), torrent, seeders(swarm)) do
      job = %{
        hash: hash,
        name: name,
        swarm: swarm,
        torrent: torrent,
        size: status["size"],
        progress: status["progress"],
        peers: status["peers"],
        seeds: status["seeds"],
        started: now(),
        moved: now()
      }

      :ets.insert(@table, [{{:job, hash}, job}, {{:swarm, swarm}, hash}])
      {:ok, job}
    else
      _ -> :unavailable
    end
  end

  # Рой, где раздающих больше: у каждого имени файла — свой.
  defp busiest(named) do
    Enum.max_by(named, fn {_name, swarm} -> length(seeders(swarm)) end)
  end

  defp seeders(swarm) do
    for %{left: 0, ip: ip, port: port} <- Tracker.peers([swarm]), do: {ip, port}
  end

  defp online?(job), do: job.seeds > 0 or seeders(job.swarm) != []

  defp check(job, push_peers?) do
    case Peer.status(hex(job.hash)) do
      {:ok, %{"done" => true}} ->
        finish(job)

      {:ok, status} ->
        job =
          if status["progress"] > job.progress,
            do: %{job | moved: now()},
            else: job

        job = %{
          job
          | progress: status["progress"],
            peers: status["peers"],
            seeds: status["seeds"]
        }

        cond do
          now() - job.moved >
              if(background?(job.hash) and streams(job.hash) == 0, do: 300, else: @give_up) ->
            Logger.info("сбор из роя: #{hex(job.hash)} — истёк срок ожидания раздающих")
            drop(job)

          push_peers? ->
            Peer.recall(hex(job.hash), job.torrent, seeders(job.swarm))
            :ets.insert(@table, {{:job, job.hash}, job})

          true ->
            :ets.insert(@table, {{:job, job.hash}, job})
        end

      :not_found ->
        # Пир перезапускался: следующий запрос начнёт сбор заново.
        forget(job)

      {:error, _} ->
        :ok
    end
  end

  # Собрано: копия — на место, держать сутки (Р243); файл пира — когда его дочитают.
  defp finish(job) do
    path = Path.join([recall_dir(), hex(job.hash), job.name])

    result =
      if background?(job.hash) do
        with {ns, size, _} <- Replication.target(job.hash),
             true <- Replenish.space?(size, :finish) do
          Store.restore(job.hash, path, ns)
        else
          _ -> :deferred
        end
      else
        Store.restore(job.hash, path)
      end

    case result do
      :deferred ->
        drop(job)

      :ok ->
        Store.hold_all(job.hash, now() + @hold)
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
  defp now, do: System.system_time(:second)
end

# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Application do
  @moduledoc false

  use Application

  @impl true
  def start(_type, _args) do
    data_dir = Application.fetch_env!(:kitsunebi, :data_dir)

    # Секрет коротких ключей узла (Р366 KitsuLAN) — до приёма запросов.
    Kitsunebi.NodeKey.load!(data_dir)

    children =
      [
        {Kitsunebi.Index, path: Path.join(data_dir, "index.sqlite3")},
        Kitsunebi.Resources,
        # Хранилище S3 (Р345): отдача шардов фоном и кеш прочитанных кусков.
        {Task.Supervisor, name: Kitsunebi.Shards.Tasks},
        Kitsunebi.Shards.Cache,
        Kitsunebi.Shards,
        {Kitsunebi.ReadPool, Path.join(data_dir, "index.sqlite3")},
        {Task.Supervisor, name: Kitsunebi.Updates.Tasks},
        {Task.Supervisor, name: Kitsunebi.HTTP.WSS.Tasks, max_children: 32},
        Kitsunebi.Updates,
        Kitsunebi.Collector,
        # Доверенные прокси (край KitsuLAN, Ш7б): их имена перерешиваются.
        Kitsunebi.HTTP.ClientAddress.Proxies,
        Kitsunebi.Tracker,
        Kitsunebi.Probe.Scheduler,
        # Возврат отпущенных копий из роя через пира узла (Ш6д).
        Kitsunebi.Recall,
        {Task.Supervisor, name: Kitsunebi.Recall.Tasks},
        Kitsunebi.Replenish,
        # Фоновая проверка диска (Р301).
        Kitsunebi.Scrub,
        # Статистика узла для панели администратора KitsuLAN (Р299).
        Kitsunebi.Stats,
        # Зеркало публичного (Р307, В3): за кем следит — `Kitsunebi.Follow`.
        Kitsunebi.Mirror,
        {Kitsunebi.Traffic, Application.get_env(:kitsunebi, :traffic_dir, data_dir)},
        {Kitsunebi.Bandwidth, Application.get_env(:kitsunebi, :traffic_dir, data_dir)},
        Kitsunebi.HTTP.Mount,
        {Registry, keys: :unique, name: Kitsunebi.HTTP.Ranges},
        {Registry, keys: :duplicate, name: Kitsunebi.SnapshotEvents}
      ] ++
        Kitsunebi.ChunkCache.children() ++
        reports() ++ Kitsunebi.Resumable.child_specs() ++ http() ++ Kitsunebi.Lan.children()

    Supervisor.start_link(children, strategy: :rest_for_one, name: Kitsunebi.Supervisor)
  end

  defp reports do
    if Application.get_env(:kitsunebi, :snapshot_scheduler, true),
      do: [Kitsunebi.SnapshotScheduler],
      else: []
  end

  # Сервер HTTP; в тестах его нет — роутер зовут напрямую.
  @doc false
  def http do
    case Application.get_env(:kitsunebi, :port) do
      nil ->
        []

      port ->
        [
          {Bandit,
           plug: Kitsunebi.HTTP.Router,
           ip: Application.fetch_env!(:kitsunebi, :bind),
           port: port,
           thousand_island_options: [read_timeout: 60_000],
           http_1_options: [max_header_count: 50, max_request_line_length: 8_192]}
        ]
    end
  end
end

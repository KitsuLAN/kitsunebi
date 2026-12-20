# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Stats do
  @moduledoc """
  Статистика узла для панели администратора KitsuLAN (Р299). Всё уже лежит в индексе и в памяти узла:

  - `space` — место: байты кусков на узле (`used_bytes`), бюджет и его настройка, диск, шарды и мусор
    в них до компакции (`garbage_bytes` — байты шардов сверх живых кусков, со списанными шардами);
  - `files` — файлы с копией на узле: строки неймспейсов (`files`), разное содержимое (`contents`),
    их объём; картинки и видео отдельно;
  - `large` — большие файлы (Ш6г): закреплены, на сроке, после срока (ждут здорового роя или нужды в
    месте), отпущены в рой — у каждого число и байты;
  - `swarm` — рои, люди в них и раздающие (`Kitsunebi.Tracker`), пробы раздающих за сутки, пир узла
    (`off`, `available`, `unavailable`) и сборы из роя;
  - `maintenance` — последний проход сборщика и следующий, идёт ли бэкап;
  - `integrity` — проверка диска (Р301, `Kitsunebi.Scrub`): круги и испорченные куски и файлы;
  - `uploads` — загрузки по частям, `previews` — превью ссылок в кеше, `version` — сборка узла;
  - `config` — окружение узла, только для показа: внешний адрес, источники браузера, доверенные
    прокси, сколько подписантов, есть ли пир и его адрес для раздающих. Без секретов: токена пира нет.

  Счёт проходит по всей таблице файлов, а доступ к индексу у узла один, поэтому итог держится минуту:
  чаще статистику не считают. Новая настройка бюджета сбрасывает его (`forget/0`).
  """

  use GenServer

  alias Kitsunebi.{
    BuildInfo,
    Collector,
    Index,
    Native,
    Passport,
    Peer,
    Recall,
    Retention,
    Scrub,
    Settings,
    Store,
    Tracker
  }

  alias Kitsunebi.Resumable.Session

  @ttl_s 60
  @max_namespaces 1000

  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, name: __MODULE__)

  @doc "Статистика узла — не старше минуты."
  def get, do: GenServer.call(__MODULE__, :get, 30_000)

  @doc "Забыть посчитанное: следующий `get/0` посчитает заново."
  def forget, do: GenServer.cast(__MODULE__, :forget)

  @doc "Сколько неймспейсов можно спросить в `usage/1` за раз."
  def max_namespaces, do: @max_namespaces

  @doc """
  Файлы неймспейсов подписанта `issuer` по именам: `%{имя => %{files, bytes, node_bytes}}` — сколько
  файлов, их объём и сколько из него с копией на узле. Неймспейс без файлов — нули. Не кешируется:
  запрос узкий.
  """
  def usage(issuer, names) do
    keys = Map.new(names, &{Index.ns_key(issuer, &1), &1})

    found =
      for [ns, files, bytes, node_bytes] <-
            Index.query(
              """
              SELECT ns, COUNT(*), COALESCE(SUM(size), 0),
                COALESCE(SUM(CASE WHEN on_node = 1 THEN size ELSE 0 END), 0)
              FROM objects WHERE ns IN (SELECT value FROM json_each(?1)) GROUP BY ns
              """,
              [Jason.encode!(Map.keys(keys))]
            ),
          into: %{},
          do: {keys[ns], %{files: files, bytes: bytes, node_bytes: node_bytes}}

    :ok = Kitsunebi.Quota.bind_existing(issuer, Map.keys(found))
    Map.new(names, &{&1, Map.get(found, &1, %{files: 0, bytes: 0, node_bytes: 0})})
  end

  @doc "Настройки узла с тем, что из них вышло: бюджет в действии и диск."
  def settings do
    {total, _free} = disk()
    %{max_bytes: Settings.max_bytes(), budget_bytes: budget(), disk_total_bytes: total}
  end

  @impl true
  def init(_opts), do: {:ok, nil}

  @impl true
  def handle_call(:get, _from, state) do
    now = System.system_time(:second)

    case state do
      {at, stats} when now - at < @ttl_s ->
        {:reply, stats, state}

      _ ->
        stats = collect(now)
        {:reply, stats, {now, stats}}
    end
  end

  @impl true
  def handle_cast(:forget, _state), do: {:noreply, nil}

  defp collect(now) do
    %{
      computed_at: now,
      version: BuildInfo.info(),
      space: space(),
      files: files(),
      large: large(now),
      swarm: swarm(now),
      maintenance:
        Collector.info()
        |> Map.put(:backup_hold, Store.backup_hold?(now))
        |> Map.put(:backup_keep_since, Store.backup_keep_since()),
      snapshot_report_writer: Kitsunebi.SnapshotRuns.writer_metrics(),
      snapshot_reports: Kitsunebi.SnapshotRuns.metrics(now),
      integrity: Scrub.info(),
      config: config(),
      uploads: Session.count(),
      previews: one("SELECT COUNT(*) FROM previews WHERE expires_at > ?1", [now])
    }
  end

  defp space do
    used = Store.live_bytes()
    [[shards, shard_bytes]] = Index.query("SELECT COUNT(*), COALESCE(SUM(length), 0) FROM shards")
    {total, free} = disk()

    %{
      used_bytes: used,
      budget_bytes: budget(),
      max_bytes: Settings.max_bytes(),
      disk_total_bytes: total,
      disk_free_bytes: free,
      # Где куски (Р345): `disk` или `s3`; с S3 диск — только приёмка и кеш.
      backend: if(Kitsunebi.S3.configured?(), do: "s3", else: "disk"),
      cache_bytes: if(Kitsunebi.S3.configured?(), do: Kitsunebi.Shards.Cache.bytes(), else: 0),
      # Списанные шарды, которые S3 держит для хранимых снимков бэкапа (Р346).
      backup_kept_bytes: Store.backup_kept_bytes(),
      shards: shards,
      shard_bytes: shard_bytes,
      garbage_bytes: max(shard_bytes - used, 0)
    }
  end

  defp files do
    [[files, contents, bytes, images, image_bytes, videos, video_bytes]] =
      Index.query("""
      SELECT COUNT(*), COUNT(DISTINCT hash), COALESCE(SUM(size), 0),
        COALESCE(SUM(mime LIKE 'image/%'), 0),
        COALESCE(SUM(CASE WHEN mime LIKE 'image/%' THEN size ELSE 0 END), 0),
        COALESCE(SUM(mime LIKE 'video/%'), 0),
        COALESCE(SUM(CASE WHEN mime LIKE 'video/%' THEN size ELSE 0 END), 0)
      FROM objects WHERE on_node = 1
      """)

    %{
      files: files,
      contents: contents,
      bytes: bytes,
      images: %{files: images, bytes: image_bytes},
      videos: %{files: videos, bytes: video_bytes}
    }
  end

  # Большие файлы — строки неймспейсов со сроком, закрепом или без копии.
  defp large(now) do
    [row] =
      Index.query(
        """
        SELECT
          COALESCE(SUM(on_node = 1 AND pins > 0), 0),
          COALESCE(SUM(CASE WHEN on_node = 1 AND pins > 0 THEN size ELSE 0 END), 0),
          COALESCE(SUM(on_node = 1 AND pins = 0 AND hold_until > ?1), 0),
          COALESCE(SUM(CASE WHEN on_node = 1 AND pins = 0 AND hold_until > ?1 THEN size ELSE 0 END), 0),
          COALESCE(SUM(on_node = 1 AND pins = 0 AND hold_until <= ?1), 0),
          COALESCE(SUM(CASE WHEN on_node = 1 AND pins = 0 AND hold_until <= ?1 THEN size ELSE 0 END), 0),
          COALESCE(SUM(on_node = 0), 0),
          COALESCE(SUM(CASE WHEN on_node = 0 THEN size ELSE 0 END), 0)
        FROM objects WHERE hold_until IS NOT NULL OR pins > 0 OR on_node = 0
        """,
        [now]
      )

    [pinned, pinned_b, held, held_b, past, past_b, released, released_b] = row

    %{
      pinned: %{files: pinned, bytes: pinned_b},
      held: %{files: held, bytes: held_b},
      past_term: %{files: past, bytes: past_b},
      released: %{files: released, bytes: released_b}
    }
  end

  defp swarm(now) do
    probes =
      Index.query("SELECT ok, COUNT(*) FROM probes WHERE at > ?1 GROUP BY ok", [now - 86_400])
      |> Map.new(fn [ok, count] -> {ok == 1, count} end)

    peer =
      cond do
        not Peer.configured?() -> "off"
        Peer.alive?() -> "available"
        true -> "unavailable"
      end

    Map.merge(Tracker.summary(), %{
      probes_ok: Map.get(probes, true, 0),
      probes_failed: Map.get(probes, false, 0),
      peer: peer,
      recalls: Recall.jobs()
    })
  end

  defp config do
    %{
      public_url: Application.get_env(:kitsunebi, :public_url),
      cors_origins: Application.get_env(:kitsunebi, :cors_origins, []),
      trusted_proxies: Application.get_env(:kitsunebi, :trusted_proxies, []),
      trusted_issuers: length(Passport.trusted_issuers()),
      peer: Peer.configured?(),
      peer_address: Application.get_env(:kitsunebi, :peer_address)
    }
  end

  defp budget do
    case Retention.budget() do
      :infinity -> nil
      bytes -> bytes
    end
  end

  defp disk do
    Native.disk_space(Application.fetch_env!(:kitsunebi, :data_dir)) || {nil, nil}
  end

  defp one(sql, params) do
    [[value]] = Index.query(sql, params)
    value
  end
end

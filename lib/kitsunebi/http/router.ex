# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.HTTP.Router do
  @moduledoc """
  HTTP узла. Всё — по паспорту (`Kitsunebi.Passport`), неймспейс — именем в адресе:

  - `PUT /v1/ns/{неймспейс}/blob` — загрузка (`cas:upload`, предел `max_bytes`) → `201` и JSON
    `{blake3, size, mime, meta}`. С `Upload-Complete` — загрузка по частям (`Kitsunebi.Resumable`,
    «tus 2.0»): `HEAD`, `PATCH`, `DELETE /v1/uploads/{id}`.
  - `HEAD …/blob/{blake3}` с паспортом загрузки — есть ли такой файл в неймспейсе (`204` или `404`):
    клиент не грузит его второй раз (Р214).
  - `GET|HEAD /v1/ns/{неймспейс}/blob/{blake3}` — отдача (`cas:download`) с Range. Паспорт — в
    `?passport=`, заголовке `Kitsunebi-Passport` или `Authorization: Bearer`: `<img>` и `<video>`
    заголовков не шлют. Подсказка размера (Р210) — `?width=&height=`, рамка показа в пикселях
    устройства: если уменьшенная копия картинки её покрывает, отдаётся копия, иначе оригинал.
  - `POST …/blob/{blake3}/ref` и `…/unref` — ссылки ядра (`cas:ref`, `cas:unref`, Р205) → JSON
    `{size, mime, refs, meta}`. `POST …/blob/{blake3}/copy` — ссылка на файл из неймспейса `from`
    паспорта (`cas:copy`, пересылка Р351): копия на тех же кусках, ответ — как у `ref`.
  - `GET …/blob/{blake3}/torrent?passport=&name=` — `.torrent` файла (Ш6б) по пропуску в рой
    (`cas:swarm4`); в нём трекер и веб-сид с тем же пропуском.
  - `GET /v1/ns/{неймспейс}/swarm/{пропуск}/announce` — анонс трекера (BEP 3, 7, 23): рои файлов
    неймспейса и чужих торрентов, которые сводит ядро (Р357 KitsuLAN).
  - `POST /v1/ns/{неймспейс}/tracked/{хеш анонса}/ref` и `…/unref` — ссылки ядра на чужой торрент
    (`cas:track`, `btih:<hex>`, Р357): пока ссылки есть, трекер сводит людей в его рое; тело `ref` —
    `{"swarm": hex}`, общий рой гибрида v1+v2 (без него — сам хеш) → JSON `{refs}`.
  - `GET …/blob/{blake3}/tracked?passport=` — присланный `.torrent` с трекером неймспейса первым
    (пропуск в рой, Р357); приватный — `403` `private_torrent`, рой не сводится — `404` `not_tracked`.
  - `GET|HEAD /v1/ns/{неймспейс}/swarm/{пропуск}/blob/{blake3}` — веб-сид (BEP 19): пропуск в пути,
    а не в строке запроса — libtorrent (qBittorrent) не пускает к веб-сиду в локальной сети адреса со
    строкой запроса (защита от SSRF), а KitsuLAN часто живёт в LAN.
  - `POST /v1/ns/{неймспейс}/previews` — превью ссылки `{url}` для ядра (`cas:preview`, Ш6в): `200` и
    карточка или `204` — превью нет. При `gallery: true` карточка также содержит `images`
    (до 20 файлов в порядке страницы), `image` остаётся первым файлом или null.
  - `GET …/blob/{blake3}/outboard` — дерево BLAKE3 файла (Р301): пары узлов по 64 байта в порядке
    post-order, группы по 16 КиБ; файл до 16 КиБ — пустое тело. По дереву клиент проверяет диапазоны,
    полученные откуда угодно.
  - `GET …/blob/{blake3}/verified` с `Range` — размер (u64, младший байт первым) и диапазон с
    доказательством в формате `bao-tree`: округлён до целых групп, не больше 64 МиБ данных за раз,
    границы — в `Kitsunebi-Verified-Range`. Копии нет — узел собирает её из роя и отвечает `503` с
    `Retry-After`; собирать не у кого — `410`.
  - `GET …/blob/{blake3}/size-proof` — доказательство размера (Р303): последний фрагмент и пары пути
    до корня; размер проверяется одним адресом. Паспорт трёх маршрутов — как на скачивание.
  - `POST /v1/ns/{неймспейс}/key` — короткий ключ узла (Р366 KitsuLAN, `Kitsunebi.NodeKey`): паспорт на
    скачивание или пропуск в рой — в заголовке, ответ — JSON `{key, expires_at}`, срок — как у паспорта.
    Ключ (64 символа) идёт в адрес вместо паспорта: `?key=` везде, где принимается `?passport=`, и
    `/swarm/{ключ}/…`. Тяжёлая подпись паспорта проверяется раз — при обмене. В `.torrent` узел сам
    кладёт ключ. Ключ истёк — `401` и `Kitsunebi-Error: key_expired`: клиент меняет паспорт снова.
  - `GET /health` — жив ли узел, без подробностей.
  - `/v1/node/…` — статистика и настройки узла для ядра (Р299, `Kitsunebi.HTTP.Node`).

  Отдача безопасна для браузера (Р129): `nosniff`, `CSP: default-src 'none'; sandbox`, `no-referrer`;
  на месте показываются только «пассивные» типы, остальное — скачиванием. Кеш — только частный:
  вложения закрыты паспортом. Паспорт истёк — `401` и `Kitsunebi-Error: passport_expired`: клиент
  продлевает его у ядра и повторяет запрос.
  """

  use Plug.Router

  alias Kitsunebi.{
    Bencode,
    Images,
    Index,
    ReadPool,
    Ingest,
    Mime,
    NodeKey,
    SwarmGrant,
    Passport,
    Peer,
    Previews,
    Recall,
    Release,
    Retention,
    Store,
    Torrent,
    TorrentFile,
    Tracker,
    Traffic,
    Verified
  }

  # Интервал анонса роя, копию которого узел отпустил (Ш6д): раздающие приходят к пиру узла быстрее.
  @released_interval 600
  # Через сколько секунд спросить проверяемую отдачу снова, пока копия собирается из роя (Р304).
  @recall_retry 5
  # Собранную из роя или скачиваемую после срока копию держать сутки с последнего скачивания (Р243).
  @keep_after_download 86_400

  alias Kitsunebi.Quota
  alias Kitsunebi.HTTP.Address
  alias Kitsunebi.Resumable.HTTP, as: Resumable

  @read_length 1_000_000

  # Настоящий адрес клиента за краем KitsuLAN (Ш7б) — до трекера и всего, что смотрит на адрес.
  plug(Kitsunebi.HTTP.ClientAddress)
  plug(:cors)
  plug(:observe_resources)
  plug(:match)
  plug(:dispatch)

  defp observe_resources(conn, opts), do: Kitsunebi.Resources.call(conn, opts)

  # `Upload-Limit` в ответе OPTIONS — знак, что узел принимает загрузки по частям (draft-16 § 5.2).
  options _ do
    conn |> put_resp_header("upload-limit", "min-size=0") |> send_resp(204, "")
  end

  get "/health" do
    send_resp(conn, 200, "ok")
  end

  match "/v1/ns/:ns/mounts/:branch/*parts", via: [:get, :head] do
    conn =
      conn
      |> secure_headers()
      |> put_resp_header("cache-control", "private, no-store")
      |> fetch_query_params()

    with {:ok, claims} <- Passport.snapshot(header_passport(conn), "snapshot:read", ns, branch) do
      key = Index.ns_key(claims["iss"], ns)

      case Map.get(conn.query_params, "revision", "0") do
        rev when is_binary(rev) and byte_size(rev) <= 19 ->
          serve_mount(
            private_cache(conn, claims),
            Kitsunebi.HTTP.Mount.private(key, branch, rev, parts)
          )

        _ ->
          send_resp(conn, 400, "")
      end
    else
      {:error, why} -> deny(conn, why)
    end
  end

  match "/v1/public/mounts/:issuer/:ns/:name/*parts", via: [:get, :head] do
    conn
    |> secure_headers()
    |> put_resp_header("cache-control", "no-store")
    |> Traffic.attach(issuer)
    |> assign(:sensitive, true)
    |> serve_mount(Kitsunebi.HTTP.Mount.public(issuer, ns, name, parts))
  end

  put "/v1/ns/:ns/packs/:hex/unpack" do
    with {:ok, root} <- parse_hash(hex),
         {:ok, %{"max_bytes" => max} = claims} when is_integer(max) and max > 0 <-
           Passport.verify(header_passport(conn), "cas:upload", ns, nil) do
      Kitsunebi.HTTP.PackImport.handle(secure_headers(conn), root, claims)
    else
      :bad_hash -> send_resp(conn, 400, "")
      {:error, reason} -> deny(conn, reason)
      _ -> deny(conn, :forbidden)
    end
  end

  post "/v1/ns/:ns/batch/present" do
    conn = conn |> secure_headers() |> put_resp_header("cache-control", "private, no-store")

    with ["Bearer " <> token] <- get_req_header(conn, "authorization"),
         [upload] <- get_req_header(conn, "kitsunebi-passport"),
         {:ok, %{"action" => "cas:download", "iss" => issuer} = read} <-
           Passport.download_grant(token, ns),
         {:ok, %{"iss" => ^issuer, "max_bytes" => max}} when is_integer(max) and max > 0 <-
           Passport.verify(upload, "cas:upload", ns, nil) do
      Kitsunebi.HTTP.Batch.present(conn, read)
    else
      {:error, reason} -> deny(conn, reason)
      {:ok, _} -> deny(conn, :forbidden)
      _ -> deny(conn, :invalid)
    end
  end

  post "/v1/ns/:ns/batch/upload" do
    batch(conn, ns, :upload)
  end

  post "/v1/ns/:ns/batch/download" do
    batch(conn, ns, :download)
  end

  # Места нет и после отпуска копий (Ш6г) — `507`: загрузка не начинается.
  put "/v1/ns/:ns/blob" do
    with {:ok, claims} <- authorize(conn, "cas:upload", ns, nil),
         max when is_integer(max) and max > 0 <- claims["max_bytes"] || :no_limit,
         ns_key = Quota.bind(claims["iss"], ns) do
      conn = Traffic.attach(conn, claims["iss"])

      with :ok <- Retention.make_room(min(max, Quota.remaining(ns_key))) do
        case Resumable.create(conn, ns_key, max) do
          :plain -> upload(conn, ns_key, max)
          conn -> conn
        end
      else
        {:error, :no_space} -> error(conn, 507, "insufficient_storage")
      end
    else
      :no_limit -> error(conn, 403, "passport_forbidden")
      {:error, reason} -> deny(conn, reason)
    end
  end

  match "/v1/ns/:ns/blob/:hex/files/*parts", via: [:get, :head] do
    with {:ok, hash} <- parse_hash(hex),
         {:ok, claims} <- authorize(conn, "cas:download", ns, hash) do
      serve_entry(private_cache(conn, claims), Quota.bind(claims["iss"], ns), hash, parts)
    else
      :bad_hash -> send_resp(conn, 404, "")
      {:error, reason} -> deny(conn, reason)
    end
  end

  match "/v1/public/:hex/files/*parts", via: [:get, :head] do
    with {:ok, hash} <- parse_hash(hex),
         {:ok, ns} <- Store.public_ns(hash) do
      conn
      |> Traffic.attach(Traffic.public(hash))
      |> assign(:public, true)
      |> serve_entry(ns, hash, parts)
    else
      _ -> conn |> secure_headers() |> send_resp(404, "")
    end
  end

  get "/v1/ns/:ns/blob/:hex" do
    serve(conn, ns, hex)
  end

  head "/v1/ns/:ns/blob/:hex" do
    with {:ok, hash} <- parse_hash(hex),
         {:ok, claims} <- authorize(conn, "cas:upload", ns, nil) do
      # Без копии на узле (Ш6г) — «нет»: файл загрузят заново, копия вернётся.
      case ReadPool.read(fn q -> Store.stat(Quota.observe(claims["iss"], ns, q), hash, q) end) do
        {:ok, %{on_node: true}} -> send_resp(conn, 204, "")
        :reader_unavailable -> send_resp(conn, 503, "")
        _ -> send_resp(conn, 404, "")
      end
    else
      _ -> serve(conn, ns, hex)
    end
  end

  forward("/v1/uploads", to: Resumable)

  get "/v1/ns/:ns/blob/:hex/peers/:btih" do
    conn = conn |> secure_headers() |> put_resp_header("cache-control", "private, no-store")
    token = header_passport(conn)

    with {:ok, hash} <- parse_hash(hex),
         {:ok, <<info::binary-size(20)>>} <- Base.decode16(btih, case: :lower),
         true <- is_binary(token),
         {:ok, c} <- SwarmGrant.file(token, ns, hex, :file),
         key = Quota.bind(c["iss"], ns),
         true <- Store.public?(key),
         {:ok, %{refs: refs, size: size}} when refs > 0 <- Store.stat(key, hash),
         true <- {hash, info} in Torrent.by_info_hash(info),
         peers = Tracker.seeds({key, info}),
         {:ok, _} <- SwarmGrant.file(token, ns, hex, :file) do
      addresses = for {ip, port} <- peers, do: %{ip: to_string(:inet.ntoa(ip)), port: port}

      conn
      |> Traffic.attach(c["iss"])
      |> json(200, %{
        format: "kn-peers/1",
        root: hex,
        size: size,
        info_hash: btih,
        piece_length: Torrent.piece_length(size),
        peers: addresses
      })
    else
      {:error, reason} -> deny(conn, reason)
      _ -> error(conn, 404, "not_found")
    end
  end

  get "/v1/ns/:ns/blob/:hex/torrent" do
    torrent_file(conn, ns, hex)
  end

  get "/v1/ns/:ns/blob/:hex/tracked" do
    tracked_torrent(conn, ns, hex)
  end

  get "/v1/features/updates" do
    if Kitsunebi.Updates.enabled?(),
      do: conn |> secure_headers() |> send_resp(200, "KNU1"),
      else: send_resp(conn, 404, "")
  end

  get "/v1/public/:target/updates/:old" do
    updates(conn, :public, old, target, nil)
  end

  get "/v1/public/:target/updates/:old/:kind" do
    updates(conn, :public, old, target, {kind, nil})
  end

  get "/v1/public/:target/updates/:old/:kind/:digest/verified" do
    updates(conn, :public, old, target, {kind, digest})
  end

  get "/v1/ns/:ns/blob/:target/updates/:old" do
    updates(conn, ns, old, target, nil)
  end

  get "/v1/ns/:ns/blob/:target/updates/:old/:kind" do
    updates(conn, ns, old, target, {kind, nil})
  end

  get "/v1/ns/:ns/blob/:target/updates/:old/:kind/:digest/verified" do
    updates(conn, ns, old, target, {kind, digest})
  end

  get "/v1/features/pairs" do
    conn |> secure_headers() |> send_resp(200, "KNP1")
  end

  post "/v1/ns/:ns/blob/:hex/pairs" do
    tree(conn, ns, hex, :pairs)
  end

  post "/v1/public/:hex/pairs" do
    tree_public(conn, hex, :pairs)
  end

  get "/v1/public/ws" do
    Kitsunebi.HTTP.WSS.upgrade(conn)
  end

  get "/v1/features/ranges" do
    conn |> secure_headers() |> send_resp(200, "KNR1")
  end

  post "/v1/ns/:ns/blob/:hex/ranges" do
    tree(conn, ns, hex, :ranges)
  end

  post "/v1/public/:hex/ranges" do
    tree_public(conn, hex, :ranges)
  end

  get "/v1/ns/:ns/blob/:hex/outboard" do
    tree(conn, ns, hex, :outboard)
  end

  get "/v1/ns/:ns/blob/:hex/verified" do
    tree(conn, ns, hex, :verified)
  end

  get "/v1/ns/:ns/blob/:hex/size-proof" do
    tree(conn, ns, hex, :size_proof)
  end

  match "/v1/ns/:ns/retention/*path" do
    Kitsunebi.HTTP.SnapshotRules.publisher(conn, header_passport(conn), ns, path)
  end

  get "/v1/ns/:ns/snapshots" do
    snapshot(conn, ns, nil, :branches)
  end

  get "/v1/ns/:ns/snapshots/:branch" do
    snapshot(conn, ns, branch, :head)
  end

  get "/v1/ns/:ns/snapshots/:branch/history" do
    snapshot(conn, ns, branch, :history)
  end

  get "/v1/ns/:ns/snapshots/:branch/events" do
    snapshot(conn, ns, branch, :events)
  end

  get "/v1/ns/:ns/snapshots/:branch/:revision" do
    snapshot(conn, ns, branch, {:revision, revision})
  end

  post "/v1/ns/:ns/snapshots/:branch/pin" do
    Kitsunebi.HTTP.Snapshots.manage(conn, header_passport(conn), ns, branch, "snapshot:pin")
  end

  post "/v1/ns/:ns/snapshots/:branch/prune" do
    Kitsunebi.HTTP.Snapshots.manage(conn, header_passport(conn), ns, branch, "snapshot:prune")
  end

  post "/v1/ns/:ns/snapshots/:branch/preview" do
    Kitsunebi.HTTP.Snapshots.preview(conn, header_passport(conn), ns, branch, :publisher)
  end

  post "/v1/ns/:ns/snapshots/:branch" do
    snapshot(conn, ns, branch, :publish)
  end

  # Публичный неймспейс (Р307 KitsuLAN): его файлы читаются без паспорта. Ставит и снимает подписант.
  put "/v1/ns/:ns/public" do
    case authorize(conn, "ns:public", ns, nil) do
      {:ok, claims} ->
        with {:ok, body, conn} <- Plug.Conn.read_body(conn, length: 1024),
             {:ok, %{"public" => public?}} when is_boolean(public?) <- Jason.decode(body) do
          case Store.set_public(Quota.bind(claims["iss"], ns), claims["iss"], ns, public?) do
            :ok -> json(conn, 200, %{public: public?})
            {:error, :private_snapshots} -> error(conn, 409, "private_snapshots")
          end
        else
          _ -> error(conn, 400, "bad_request")
        end

      {:error, reason} ->
        deny(conn, reason)
    end
  end

  # Указатели релизов (Р307, `Kitsunebi.Release`): подписанный «последний манифест названия».
  # Присылает издатель или зеркало — указатель сам себя подтверждает; отдаётся всем как есть, подпись
  # проверяет получатель. Раньше путей `/v1/public/:hex`: «releases» — не адрес.
  put "/v1/public/releases" do
    with {:ok, token, conn} <- Plug.Conn.read_body(conn, length: 4096),
         {:ok, seq} <- Release.put(String.trim(token)) do
      json(conn, 200, %{seq: seq})
    else
      {:error, :invalid} -> error(conn, 400, "pointer_invalid")
      {:error, :not_public} -> error(conn, 409, "not_public")
      {:error, :no_manifest} -> error(conn, 409, "manifest_missing")
      {:error, :stale} -> error(conn, 409, "stale")
      _ -> error(conn, 400, "bad_request")
    end
  end

  # Списки источников неймспейса (В3): как указатели — принимает от кого угодно, отдаёт как есть.
  put "/v1/public/sources" do
    with {:ok, token, conn} <- Plug.Conn.read_body(conn, length: 4096),
         {:ok, seq} <- Release.put_sources(String.trim(token)) do
      json(conn, 200, %{seq: seq})
    else
      {:error, :invalid} -> error(conn, 400, "sources_invalid")
      {:error, :not_public} -> error(conn, 409, "not_public")
      {:error, :stale} -> error(conn, 409, "stale")
      _ -> error(conn, 400, "bad_request")
    end
  end

  get "/v1/public/sources/:namespace" do
    conn
    |> secure_headers()
    |> put_resp_header("cache-control", "public, max-age=30")
    |> json(200, %{sources: Release.sources(namespace)})
  end

  # Публичные неймспейсы узла (В3): что брать зеркалу; `?issuer=` — только этого подписанта.
  get "/v1/public/namespaces" do
    conn = fetch_query_params(conn)

    namespaces =
      for {issuer, name} <- Release.namespaces(conn.query_params["issuer"]),
          do: %{issuer: issuer, name: name}

    conn
    |> secure_headers()
    |> put_resp_header("cache-control", "public, max-age=30")
    |> json(200, %{namespaces: namespaces})
  end

  get "/v1/public/replicas/:issuer" do
    conn = conn |> secure_headers() |> put_resp_header("cache-control", "no-store")

    case Kitsunebi.ReleaseGroup.inventory(issuer) do
      nil -> send_resp(conn, 404, "")
      snapshot -> json(conn, 200, snapshot)
    end
  end

  get "/v1/public/releases/:namespace/:name" do
    case Release.find(namespace, name) do
      [] -> conn |> secure_headers() |> send_resp(404, "")
      tokens -> pointers(conn, tokens)
    end
  end

  # Закрытый неймспейс и неймспейс без релизов — одинаково пустой список.
  get "/v1/public/releases/:namespace" do
    pointers(conn, Release.list(namespace))
  end

  # Публичное чтение (Р307): файл публичного неймспейса — по адресу, без паспорта и без неймспейса в
  # пути: тот же путь годится любому зеркалу. Нет файла и файл не публичный — одинаковый пустой `404`.
  get "/v1/public/:hex" do
    serve_public(conn, hex)
  end

  head "/v1/public/:hex" do
    serve_public(conn, hex)
  end

  get "/v1/public/:hex/outboard" do
    tree_public(conn, hex, :outboard)
  end

  get "/v1/public/:hex/verified" do
    tree_public(conn, hex, :verified)
  end

  get "/v1/public/:hex/size-proof" do
    tree_public(conn, hex, :size_proof)
  end

  # Состояние роя (Ш6г, Р230): есть ли копия на узле, сколько раздают и качают.
  get "/v1/ns/:ns/blob/:hex/swarm" do
    name =
      case get_req_header(conn, "kitsunebi-torrent-name") do
        [encoded] -> URI.decode(encoded)
        _ -> nil
      end

    with true <- is_nil(name) or String.valid?(name),
         {:ok, hash} <- parse_hash(hex),
         {:ok, claims} <- SwarmGrant.status(credential(conn), ns, hash, hex),
         {:ok, info} <- Store.stat(Quota.bind(claims["iss"], ns), hash) do
      json(
        put_resp_header(conn, "cache-control", "private, no-store"),
        200,
        Retention.swarm_status(
          Index.ns_key(claims["iss"], ns),
          hash,
          info,
          name
        )
      )
    else
      false -> error(conn, 400, "bad_name")
      :bad_hash -> send_resp(conn, 404, "")
      :not_found -> error(conn, 404, "not_found")
      {:error, reason} -> deny(conn, reason)
    end
  end

  get "/announce/v1/ns/:ns/swarm/:pass/announce" do
    announce(conn, ns, pass)
  end

  get "/v1/ns/:ns/swarm/:pass/announce" do
    announce(conn, ns, pass)
  end

  get "/v1/ns/:ns/swarm/:pass/blob/:hex" do
    serve(conn, ns, hex, SwarmGrant.file(pass, ns, hex, :file))
  end

  head "/v1/ns/:ns/swarm/:pass/blob/:hex" do
    serve(conn, ns, hex, SwarmGrant.file(pass, ns, hex, :file))
  end

  # Короткий ключ узла (Р366 KitsuLAN): паспорт — только в заголовке, в адресе его и нужно избежать.
  post "/v1/ns/:ns/swarm/revoke" do
    case SwarmGrant.revoke(header_passport(conn), ns) do
      :verified -> json(conn, 200, %{revoked: true, verified: true})
      :ok -> json(conn, 200, %{revoked: true})
      {:error, reason} -> deny(conn, reason)
    end
  end

  post "/v1/ns/:ns/key" do
    with token when is_binary(token) <- header_passport(conn),
         {:ok, claims, key} <- SwarmGrant.exchange(token, ns) do
      conn
      |> put_resp_header("cache-control", "no-store")
      |> json(200, %{key: key, expires_at: Map.get(claims, "exp", 0)})
    else
      nil -> deny(conn, :invalid)
      {:error, :unsupported} -> error(conn, 400, "key_unsupported")
      {:error, reason} -> deny(conn, reason)
    end
  end

  post "/v1/ns/:ns/previews" do
    with {:ok, claims} <- authorize(conn, "cas:preview", ns, nil),
         {:ok, body, conn} <- Plug.Conn.read_body(conn, length: 16_384),
         {:ok, %{"url" => url} = request} when is_binary(url) <- Jason.decode(body) do
      case Previews.preview(Quota.bind(claims["iss"], ns), url, request["gallery"] == true) do
        {:ok, card} -> json(conn, 200, card)
        :none -> send_resp(conn, 204, "")
      end
    else
      {:error, reason} when reason in [:invalid, :expired, :forbidden] -> deny(conn, reason)
      _ -> error(conn, 400, "bad_request")
    end
  end

  post "/v1/ns/:ns/blob/:hex/ref" do
    reference(conn, ns, hex, "cas:ref", &Store.ref/2)
  end

  post "/v1/ns/:ns/blob/:hex/unref" do
    reference(conn, ns, hex, "cas:unref", &Store.unref/2)
  end

  # Ссылка ядра на файл из другого неймспейса того же подписанта (`cas:copy`, Р351 KitsuLAN: пересылка):
  # откуда — `from` паспорта, имя неймспейса. Байты не читаются — копия на тех же кусках. Ответ — как у
  # `ref`; в `from` файла нет — `404`, там только торрент (Ш6г) — `410` `swarm_only`.
  post "/v1/ns/:ns/blob/:hex/copy" do
    with {:ok, hash} <- parse_hash(hex),
         {:ok, claims} <- authorize(conn, "cas:copy", ns, hash),
         {:ok, from} <- copy_source(claims) do
      iss = claims["iss"]

      case Store.copy_ref(Quota.bind(iss, from), Quota.bind(iss, ns), hash) do
        {:ok, info} -> reference_json(conn, info)
        {:error, :quota} -> error(conn, 507, "publisher_quota_exceeded")
        :swarm_only -> error(conn, 410, "swarm_only")
        :not_found -> error(conn, 404, "not_found")
      end
    else
      :bad_hash -> error(conn, 404, "not_found")
      {:error, reason} -> deny(conn, reason)
    end
  end

  # Чужие торренты (Р357 KitsuLAN): ядро ссылается на рой неймспейса, пока живо сообщение с торрентом.
  post "/v1/ns/:ns/tracked/:hex/ref" do
    tracked(conn, ns, hex, :ref)
  end

  post "/v1/ns/:ns/tracked/:hex/unref" do
    tracked(conn, ns, hex, :unref)
  end

  # Удержание копии (Ш6г): тело `{"until": unix}` — срок, `{"pin": true | false}` — закреп; с ними
  # `"healthy"` — от скольких людей рой файла здоров, по правилу размещения ядра (Ш6е).
  post "/v1/ns/:ns/blob/:hex/hold" do
    with {:ok, body, conn} <- Plug.Conn.read_body(conn, length: 1024),
         {:ok, changes} <- hold_changes(Jason.decode(body)) do
      reference(conn, ns, hex, "cas:hold", fn ns, hash ->
        Enum.reduce(changes, nil, fn change, _ -> Store.hold(ns, hash, change) end)
      end)
    else
      _ -> error(conn, 400, "bad_request")
    end
  end

  forward("/v1/node", to: Kitsunebi.HTTP.Node)

  match _ do
    send_resp(conn, 404, "")
  end

  defp upload(conn, ns, max) do
    case read_into(conn, Store.upload(ns, max)) do
      {:ok, conn, up} ->
        case Ingest.finish(ns, up) do
          {:ok, result} -> json(conn, 201, Ingest.reply(result))
          {:error, :quota} -> error(conn, 507, "publisher_quota_exceeded")
          # S3 недоступен (Р345): загрузку можно повторить.
          {:error, :storage} -> error(conn, 503, "storage_unavailable")
          {:error, _} -> error(conn, 500, "store_failed")
        end

      {:error, conn, :quota} ->
        conn |> put_resp_header("connection", "close") |> error(507, "publisher_quota_exceeded")

      {:error, conn, :bandwidth_unavailable} ->
        Traffic.unavailable(conn)

      {:error, conn, :too_large} ->
        conn |> put_resp_header("connection", "close") |> error(413, "too_large")

      {:error, conn, _} ->
        error(conn, 400, "upload_failed")
    end
  end

  defp read_into(conn, up) do
    case Traffic.read_body(conn,
           length: @read_length,
           read_length: @read_length,
           read_timeout: 60_000
         ) do
      {:more, data, conn} ->
        case Store.feed(up, data) do
          {:ok, up} -> read_into(conn, up)
          {:error, reason} -> {:error, conn, reason}
        end

      {:ok, data, conn} ->
        case Store.feed(up, data) do
          {:ok, up} -> {:ok, conn, up}
          {:error, reason} -> {:error, conn, reason}
        end

      {:error, reason} ->
        {:error, conn, reason}
    end
  end

  defp serve(conn, ns, hex, authorized \\ :download) do
    case parse_hash(hex) do
      {:ok, hash} ->
        conn = fetch_query_params(conn)

        plan =
          ReadPool.read(fn q ->
            grant =
              if authorized == :download,
                do: authorize(conn, "cas:download", ns, hash, q),
                else: authorized

            with {:ok, claims} <- grant do
              plan_object(conn, Quota.observe(claims["iss"], ns, q), hash, hex, claims, q)
            end
          end)

        serve_plan(conn, hash, plan)

      :bad_hash ->
        send_resp(conn, 404, "")
    end
  end

  defp serve_public(conn, hex) do
    case parse_hash(hex) do
      {:ok, hash} ->
        conn = conn |> assign(:public, true) |> fetch_query_params()

        plan =
          ReadPool.read(fn q ->
            with {:ok, ns} <- Store.public_ns(hash, q) do
              plan_object(conn, ns, hash, hex, %{"iss" => Traffic.public(hash, q)}, q)
            end
          end)

        serve_plan(conn, hash, plan)

      :bad_hash ->
        conn |> secure_headers() |> send_resp(404, "")
    end
  end

  defp plan_object(conn, ns, hash, hex, claims, q) do
    case Store.stat(ns, hash, q) do
      {:ok, %{on_node: false} = info} ->
        {:swarm, claims, info}

      {:ok, info} ->
        {target, tag, file} =
          still_for(conn, ns, info, q) || preview_for(conn, ns, info, q) || {hash, hex, info}

        etag = ~s("#{tag}")

        selection =
          if etag in get_req_header(conn, "if-none-match"),
            do: :cached,
            else: range(get_req_header(conn, "range"), file.size)

        body =
          cond do
            conn.method == "HEAD" or file.size == 0 ->
              nil

            selection == :all ->
              Store.stream(ns, target, 0, file.size - 1, q)

            is_tuple(selection) ->
              {first, last} = selection

              Store.stream(
                ns,
                target,
                first,
                last,
                q,
                Store.cache_scope(ns, first, last, file.size)
              )

            true ->
              nil
          end

        {:file, claims, info, file, etag, selection, body}

      :not_found ->
        :not_found
    end
  end

  defp serve_plan(conn, _, :not_found), do: conn |> secure_headers() |> send_resp(404, "")
  defp serve_plan(conn, _, :reader_unavailable), do: send_resp(conn, 503, "")
  defp serve_plan(conn, _, {:error, reason}), do: deny(conn, reason)

  defp serve_plan(conn, hash, {:swarm, claims, info}),
    do: from_swarm(private_cache(conn, claims), hash, info)

  defp serve_plan(conn, hash, {:file, claims, original, file, etag, selection, body}) do
    keep_downloaded(hash, original)
    send_file_range(private_cache(conn, claims), file, etag, selection, body)
  end

  # Неподвижный первый кадр анимации (Р292) — по `?still=1`: клиент не хочет движения. Ступень — по
  # подсказке размера; ни одна не покрывает рамку или подсказки нет — самая большая. У неподвижной
  # картинки кадра нет — дальше решает подсказка размера.
  defp still_for(conn, ns, info, q) do
    conn = fetch_query_params(conn)

    with "1" <- conn.query_params["still"],
         [_ | _] = steps <- Images.steps(info.meta, "still") do
      hint = hint(conn)
      stored_step(q, ns, Enum.find(steps, &covers?(hint, &1)) || List.last(steps))
    else
      _ -> nil
    end
  end

  # Копия по подсказке размера: самая маленькая ступень, что покрывает рамку (Р367 KitsuLAN). Без
  # подсказки или крупнее всех ступеней — оригинал: просмотр и скачивание берут его.
  defp preview_for(conn, ns, info, q) do
    hint = conn |> fetch_query_params() |> hint()

    case Enum.find(Images.steps(info.meta, "preview"), &covers?(hint, &1)) do
      nil -> nil
      step -> stored_step(q, ns, step)
    end
  end

  defp hint(conn), do: {dimension(conn, "width"), dimension(conn, "height")}

  # Ступень покрывает подсказку по каждой заданной стороне; без подсказки — не покрывает.
  defp covers?({nil, nil}, _step), do: false

  defp covers?({w, h}, {_hex, width, height}),
    do: (w == nil or w <= width) and (h == nil or h <= height)

  defp stored_step(q, ns, {hex, _width, _height}) do
    with {:ok, hash} <- parse_hash(hex),
         {:ok, info} <- Store.stat(ns, hash, q) do
      {hash, hex, info}
    else
      _ -> nil
    end
  end

  defp dimension(conn, key) do
    case Integer.parse(conn.query_params[key] || "") do
      {n, ""} when n > 0 -> n
      _ -> nil
    end
  end

  # Большой файл скачивают после срока — держать ещё сутки (Р243): популярный файл не уходит и не
  # возвращается по кругу. Пишется не чаще раза в час.
  defp keep_downloaded(hash, %{hold_until: until}) when is_integer(until) do
    now = System.system_time(:second)

    if until < now + @keep_after_download - 3600,
      do: Store.hold_all(hash, now + @keep_after_download)
  end

  defp keep_downloaded(_hash, _info), do: :ok

  # Копии нет (Ш6д): раздающий на связи — поток из роя через пира узла, по мере сборки; раздающих
  # нет — `503` и `Retry-After`, сбор ждёт их; пира узла нет или собирать не у кого — `410`.
  defp from_swarm(conn, hash, info) do
    case Recall.serve(hash) do
      {:stream, _size} ->
        case range(get_req_header(conn, "range"), info.size) do
          :unsatisfiable ->
            conn |> put_resp_header("content-range", "bytes */#{info.size}") |> send_resp(416, "")

          range ->
            stream_from_swarm(conn, hash, info, range)
        end

      :waiting ->
        conn
        |> secure_headers()
        |> put_resp_header("retry-after", "#{@released_interval}")
        |> error(503, "waiting_for_seeders")

      :unavailable ->
        conn |> secure_headers() |> error(410, "swarm_only")
    end
  end

  defp stream_from_swarm(conn, hash, info, range) do
    {first, last, status} =
      case range do
        :all -> {0, info.size - 1, 200}
        {first, last} -> {first, last, 206}
      end

    conn =
      conn
      |> secure_headers()
      |> put_resp_header("accept-ranges", "bytes")
      |> put_resp_header("cache-control", "private, no-store")
      |> put_resp_content_type(info.mime, nil)
      |> put_resp_header(
        "content-disposition",
        if(Mime.inline?(info.mime), do: "inline", else: "attachment")
      )
      |> then(
        &if(status == 206,
          do: put_resp_header(&1, "content-range", "bytes #{first}-#{last}/#{info.size}"),
          else: &1
        )
      )

    if conn.method == "HEAD" do
      conn |> put_resp_header("content-length", "#{last - first + 1}") |> send_resp(status, "")
    else
      # Поток идёт в этом же процессе: остаток и соединение — в словаре процесса.
      Process.put(:kitsunebi_swarm, {send_chunked(conn, status), last - first + 1})

      Recall.stream(hash, first, fn data ->
        {conn, left} = Process.get(:kitsunebi_swarm)
        piece = binary_part(data, 0, min(left, byte_size(data)))

        case Traffic.chunk(conn, piece) do
          {:ok, conn} ->
            Process.put(:kitsunebi_swarm, {conn, left - byte_size(piece)})
            if left - byte_size(piece) > 0, do: :cont, else: :halt

          {:error, _} ->
            :halt
        end
      end)

      {conn, _left} = Process.delete(:kitsunebi_swarm)
      conn
    end
  end

  defp serve_entry(conn, ns, hash, parts) do
    with {:ok, %{on_node: true} = info} <- Store.stat(ns, hash),
         {:ok, data, digest} <- Kitsunebi.HTTP.Pack.fetch(ns, hash, info.size, parts) do
      keep_downloaded(hash, info)
      send_member(conn, data, digest)
    else
      :not_found ->
        conn |> secure_headers() |> send_resp(404, "")

      _ ->
        conn
        |> secure_headers()
        |> put_resp_header("cache-control", "no-store")
        |> send_resp(503, "")
    end
  end

  defp serve_mount(conn, {:ok, h, info, data, digest, revision}) do
    keep_downloaded(h, info)

    conn
    |> put_resp_header("kitsunebi-revision", Integer.to_string(revision))
    |> send_member(data, digest)
  end

  defp serve_mount(conn, :not_found), do: send_resp(conn, 404, "")
  defp serve_mount(conn, :unavailable), do: send_resp(conn, 503, "")

  defp send_member(conn, data, digest) do
    etag = ~s("#{Base.encode16(digest, case: :lower)}")
    member = %{size: byte_size(data), mime: Mime.sniff(data)}

    selection =
      if etag in get_req_header(conn, "if-none-match"),
        do: :cached,
        else: range(get_req_header(conn, "range"), member.size)

    body =
      case selection do
        {first, last} -> [binary_part(data, first, last - first + 1)]
        _ -> [data]
      end

    send_file_range(conn, member, etag, selection, body)
  end

  defp send_file_range(conn, info, etag, selection, body) do
    conn =
      conn
      |> secure_headers()
      |> put_resp_header("etag", etag)
      |> put_resp_header("accept-ranges", "bytes")
      |> put_resp_header("cache-control", cache_control(conn))
      |> put_resp_content_type(info.mime, nil)
      |> put_resp_header(
        "content-disposition",
        if(Mime.inline?(info.mime), do: "inline", else: "attachment")
      )

    case selection do
      :cached ->
        send_resp(conn, 304, "")

      :all ->
        stream_body(conn, 200, body, info.size)

      {first, last} ->
        conn
        |> put_resp_header("content-range", "bytes #{first}-#{last}/#{info.size}")
        |> stream_body(206, body, last - first + 1)

      :unsatisfiable ->
        conn |> put_resp_header("content-range", "bytes */#{info.size}") |> send_resp(416, "")
    end
  end

  defp stream_body(conn, status, _, 0),
    do: conn |> put_resp_header("content-length", "0") |> send_resp(status, "")

  defp stream_body(conn, status, body, size) do
    conn = put_resp_header(conn, "content-length", Integer.to_string(size))

    if conn.method == "HEAD" do
      send_resp(conn, status, "")
    else
      conn = send_chunked(conn, status)

      Enum.reduce_while(body, conn, fn data, conn ->
        case send_part(conn, data) do
          {:ok, conn} -> {:cont, conn}
          {:error, _closed} -> {:halt, conn}
        end
      end)
    end
  end

  if Mix.env() == :test do
    defp send_part(conn, data),
      do: Kitsunebi.ReaderProbe.time(:send, fn -> Traffic.chunk(conn, data) end)
  else
    defp send_part(conn, data), do: Traffic.chunk(conn, data)
  end

  # Один диапазон: `bytes=a-b`, `bytes=a-`, `bytes=-n`.
  defp range([], _size), do: :all

  defp range(["bytes=" <> spec], size) do
    case String.split(spec, "-", parts: 2) do
      ["", suffix] ->
        with {n, ""} when n > 0 and size > 0 <- Integer.parse(suffix),
             do: {max(size - n, 0), size - 1},
             else: (_ -> :unsatisfiable)

      [from, ""] ->
        with {a, ""} when a < size <- Integer.parse(from),
             do: {a, size - 1},
             else: (_ -> :unsatisfiable)

      [from, to] ->
        with {a, ""} <- Integer.parse(from),
             {b, ""} <- Integer.parse(to),
             true <- a <= b and a < size do
          {a, min(b, size - 1)}
        else
          _ -> :unsatisfiable
        end

      _ ->
        :unsatisfiable
    end
  end

  defp range(_, _size), do: :all

  defp reference(conn, ns, hex, action, fun) do
    with {:ok, hash} <- parse_hash(hex),
         {:ok, claims} <- authorize(conn, action, ns, hash) do
      case fun.(Quota.bind(claims["iss"], ns), hash) do
        {:ok, info} -> reference_json(conn, info)
        :not_found -> error(conn, 404, "not_found")
      end
    else
      :bad_hash -> error(conn, 404, "not_found")
      {:error, reason} -> deny(conn, reason)
    end
  end

  defp reference_json(conn, info) do
    json(conn, 200, %{
      size: info.size,
      mime: info.mime,
      refs: info.refs,
      meta: info.meta,
      on_node: info.on_node,
      hold_until: info.hold_until,
      pins: info.pins
    })
  end

  # Неймспейс-источник копии — в паспорте: без него паспорт не на это.
  defp copy_source(%{"from" => from}) when is_binary(from) and from != "", do: {:ok, from}
  defp copy_source(_claims), do: {:error, :forbidden}

  defp hold_changes({:ok, %{} = body}) do
    healthy =
      case body["healthy"] do
        people when is_integer(people) and people in 1..10 -> [{:healthy, people}]
        _ -> []
      end

    case body do
      %{"until" => until} when is_integer(until) -> {:ok, [{:until, until} | healthy]}
      %{"pin" => pin} when is_boolean(pin) -> {:ok, [{:pin, pin} | healthy]}
      _ -> :error
    end
  end

  defp hold_changes(_), do: :error

  defp batch(conn, ns, kind) do
    conn = conn |> secure_headers() |> put_resp_header("cache-control", "private, no-store")
    token = header_passport(conn)

    grant =
      case kind do
        :upload -> Passport.verify(token, "cas:upload", ns, nil)
        :download -> Passport.download_grant(token, ns)
      end

    case grant do
      {:ok, claims} -> Kitsunebi.HTTP.Batch.handle(conn, kind, claims)
      {:error, reason} -> deny(conn, reason)
    end
  end

  defp snapshot(conn, ns, branch, request) do
    conn = put_resp_header(conn, "cache-control", "private, no-store")
    action = if request == :publish, do: "snapshot:write", else: "snapshot:read"

    with {:ok, claims} <- Passport.snapshot(header_passport(conn), action, ns, branch) do
      Kitsunebi.HTTP.Snapshots.handle(conn, claims, ns, branch, request)
    else
      {:error, reason} -> deny(conn, reason)
    end
  end

  defp authorize(conn, action, ns, hash, q \\ &Index.query/2) do
    case credential(conn) do
      nil ->
        {:error, :invalid}

      token ->
        if action == "cas:download" and token == header_passport(conn) and not NodeKey.key?(token),
          do: Passport.download_header(token, ns, hash, q),
          else: check(token, action, ns, hash)
    end
  end

  # Ключ узла (`?key=`, Р366 KitsuLAN) или паспорт: в строке запроса, заголовке или `Bearer`.
  defp credential(conn) do
    conn = fetch_query_params(conn)
    conn.query_params["key"] || conn.query_params["passport"] || header_passport(conn)
  end

  defp header_passport(conn) do
    List.first(get_req_header(conn, "kitsunebi-passport")) ||
      case get_req_header(conn, "authorization") do
        ["Bearer " <> token] -> token
        _ -> nil
      end
  end

  defp check(token, action, ns, hash) do
    if NodeKey.key?(token),
      do: NodeKey.verify(token, action, ns, hash),
      else: Passport.verify(token, action, ns, hash)
  end

  # --- Проверяемая отдача (Р301) ---

  defp update_scope(conn, :public, _a, b),
    do: {:ok, :public, Traffic.attach(conn, Traffic.public(b))}

  defp update_scope(conn, ns, a, b) do
    with {:ok, claims} <- authorize(conn, "cas:download", ns, b),
         {:ok, other} <- authorize(conn, "cas:download", ns, a),
         true <- claims["iss"] == other["iss"] do
      {:ok, Quota.bind(claims["iss"], ns), private_cache(conn, claims)}
    else
      false -> {:error, :forbidden}
      error -> error
    end
  end

  defp updates(conn, scope, old, target, part) do
    conn = conn |> secure_headers() |> put_resp_header("cache-control", "private, no-store")

    variant =
      case part do
        {kind, _} when kind not in ["knm1", "knd1"] -> kind
        _ -> nil
      end

    with true <- Kitsunebi.Updates.enabled?(),
         {:ok, a} <- parse_hash(old),
         {:ok, b} <- parse_hash(target),
         {:ok, key, conn} <- update_scope(conn, scope, a, b),
         {:ok, ns, doc} <- Kitsunebi.Updates.lookup(key, a, b, variant) do
      case part do
        nil ->
          json(conn, 200, doc)

        {_, nil} when is_binary(variant) ->
          json(conn, 200, doc)

        {kind, digest} ->
          case doc.artifacts[kind] do
            %{blake3: ^digest} ->
              hash = Base.decode16!(digest, case: :lower)

              reply =
                tree_object(
                  assign(conn, :sensitive, true),
                  Kitsunebi.Updates.storage(ns),
                  hash,
                  :verified
                )

              if kind == "knd1" and conn.method == "GET" and get_req_header(conn, "range") == [] and
                   reply.status == 200 and !reply.assigns[:stream_closed] do
                Kitsunebi.Updates.Policy.served(ns, a, b, hash)
              end

              reply

            _ ->
              error(conn, 404, "not_found")
          end
      end
    else
      {:error, reason} -> deny(conn, reason)
      _ -> error(conn, 404, "not_found")
    end
  end

  defp tree(conn, ns, hex, kind) do
    with {:ok, hash} <- parse_hash(hex),
         {:ok, claims} <- authorize(conn, "cas:download", ns, hash) do
      tree_object(private_cache(conn, claims), Quota.bind(claims["iss"], ns), hash, kind)
    else
      :bad_hash -> send_resp(conn, 404, "")
      {:error, reason} -> deny(conn, reason)
    end
  end

  defp tree_namespace(%{private: %{kitsunebi_lan: true}}, hash) do
    case Kitsunebi.Lan.Relay.lookup(hash) do
      {:ok, ns} -> {:ok, ns, :sensitive}
      :not_found -> tree_namespace(nil, hash)
    end
  end

  defp tree_namespace(_, hash) do
    with {:ok, ns} <- Store.public_ns(hash), do: {:ok, ns, :public}
  end

  defp tree_public(conn, hex, kind) do
    with {:ok, hash} <- parse_hash(hex),
         {:ok, ns_key, visibility} <- tree_namespace(conn, hash) do
      conn
      |> Traffic.attach(Traffic.public(hash))
      |> assign(visibility, true)
      |> tree_object(ns_key, hash, kind)
    else
      _ -> conn |> secure_headers() |> send_resp(404, "")
    end
  end

  defp tree_object(conn, ns_key, hash, kind) do
    case Store.stat(ns_key, hash) do
      {:ok, info} ->
        conn
        |> secure_headers()
        |> put_resp_content_type("application/octet-stream", nil)
        |> put_resp_header("cache-control", cache_control(conn))
        |> put_resp_header("kitsunebi-blob-size", Integer.to_string(info.size))
        |> tree_reply(kind, ns_key, hash, info)

      :not_found ->
        error(conn, 404, "not_found")
    end
  end

  # Указатель меняется с новым релизом: кешам — ненадолго.
  defp pointers(conn, tokens) do
    conn
    |> secure_headers()
    |> put_resp_header("cache-control", "public, max-age=30")
    |> json(200, %{pointers: tokens})
  end

  # Файл по адресу не меняется: кешировать на год. Публичный (Р307) — всем кешам по пути, остальное —
  # только браузеру того, кто скачал.
  defp private_cache(conn, claims) do
    conn = Traffic.attach(conn, claims["iss"])

    if claims["action"] in ["snapshot:read", "cas:swarm4"],
      do: assign(conn, :sensitive, true),
      else: conn
  end

  defp cache_control(%{assigns: %{sensitive: true}}), do: "private, no-store"
  defp cache_control(%{assigns: %{public: true}}), do: "public, max-age=31536000, immutable"
  defp cache_control(_conn), do: "private, max-age=31536000, immutable"

  # Дерево есть и без копии на узле: по нему проверяются куски из роя.
  defp tree_reply(conn, :pairs, _ns_key, hash, _info) do
    Kitsunebi.HTTP.Ranges.with_slot(conn, fn c -> Kitsunebi.HTTP.Pairs.handle(c, hash) end)
  end

  defp tree_reply(conn, :outboard, _ns_key, hash, _info) do
    case Store.outboard(hash) do
      {:ok, 0} -> send_resp(conn, 200, "")
      {:ok, size} -> stream_chunks(conn, 200, size, Store.outboard_stream(hash, 0, size - 1))
      :not_found -> error(conn, 404, "tree_missing")
    end
  end

  # Копии нет (Ш6г): проверяемая отдача запускает сбор из роя, как обычное скачивание (Р304), и
  # просит зайти позже — пока копия не вернётся. Собирать не у кого — `410`.
  defp tree_reply(conn, kind, _ns_key, hash, %{on_node: false})
       when kind in [:verified, :size_proof, :ranges] do
    case Recall.serve(hash) do
      :unavailable ->
        error(conn, 410, "swarm_only")

      progress ->
        code = if progress == :waiting, do: "waiting_for_seeders", else: "recalling"

        conn
        |> put_resp_header("retry-after", "#{@recall_retry}")
        |> error(503, code)
    end
  end

  defp tree_reply(conn, :ranges, ns_key, hash, info) do
    Kitsunebi.HTTP.Ranges.handle(conn, ns_key, hash, info.size)
  end

  defp tree_reply(conn, :size_proof, ns_key, hash, info) do
    case Verified.size_proof(ns_key, hash, info.size) do
      {:ok, proof} -> Traffic.respond(conn, 200, proof)
      {:error, :no_tree} -> error(conn, 404, "tree_missing")
      {:error, _reason} -> error(conn, 500, "size_proof_failed")
    end
  end

  defp tree_reply(conn, :verified, _ns_key, _hash, %{size: 0}),
    do: Traffic.respond(conn, 200, <<0::little-64>>)

  defp tree_reply(conn, :verified, ns_key, hash, info) do
    case range(get_req_header(conn, "range"), info.size) do
      :unsatisfiable ->
        conn |> put_resp_header("content-range", "bytes */#{info.size}") |> send_resp(416, "")

      :all ->
        verified(conn, ns_key, hash, info, 0, info.size - 1)

      {first, last} ->
        verified(conn, ns_key, hash, info, first, last)
    end
  end

  defp verified(conn, ns_key, hash, info, first, last) do
    case Verified.encode(ns_key, hash, info.size, first, last) do
      {:ok, reply} ->
        conn
        |> put_resp_header(
          "kitsunebi-verified-range",
          "bytes #{reply.first}-#{reply.last}/#{info.size}"
        )
        |> stream_chunks(200, reply.length, reply.body)

      {:error, :no_tree} ->
        error(conn, 404, "tree_missing")
    end
  end

  defp stream_chunks(conn, status, length, body) do
    conn =
      conn
      |> put_resp_header("content-length", Integer.to_string(length))
      |> send_chunked(status)

    Enum.reduce_while(body, conn, fn data, conn ->
      case Traffic.chunk(conn, data) do
        {:ok, conn} -> {:cont, conn}
        {:error, _closed} -> {:halt, assign(conn, :stream_closed, true)}
      end
    end)
  end

  # --- Торренты (Ш6б) ---

  defp torrent_file(conn, ns, hex) do
    conn = fetch_query_params(conn)

    with {:ok, hash} <- parse_hash(hex),
         {:ok, claims} <- SwarmGrant.file(credential(conn), ns, hex, :file),
         ns_key = Quota.bind(claims["iss"], ns),
         {:ok, info} <- Store.stat(ns_key, hash),
         name = Torrent.clean_name(conn.query_params["name"] || hex),
         {:ok, torrent} <-
           Torrent.file(
             {ns, ns_key},
             hash,
             name,
             SwarmGrant.key(credential(conn), claims),
             Address.base_url(conn),
             info.on_node
           ),
         {:ok, hashes} <- Torrent.info(ns_key, hash, name),
         :ok <- SwarmGrant.remember(ns_key, claims["resource"], hashes.v1, [hashes.v1, hashes.v2]) do
      conn
      |> secure_headers()
      |> put_resp_header("cache-control", "private, no-store")
      |> put_resp_content_type("application/x-bittorrent", nil)
      |> put_resp_header(
        "content-disposition",
        "attachment; filename*=UTF-8''" <> URI.encode(name <> ".torrent", &URI.char_unreserved?/1)
      )
      |> Traffic.attach(claims["iss"])
      |> Traffic.respond(200, torrent)
    else
      :bad_hash -> send_resp(conn, 404, "")
      :not_found -> error(conn, 404, "not_found")
      {:error, reason} -> deny(conn, reason)
    end
  end

  # Чужой `.torrent` (Р357): те же байты словаря `info` — хеш и рой те же, трекер неймспейса — первым.
  # Приватный не отдаётся: такой торрент ходит только через свой трекер (BEP 27).
  defp tracked_torrent(conn, ns, hex) do
    conn = fetch_query_params(conn)

    with {:ok, hash} <- parse_hash(hex),
         {:ok, claims} <- SwarmGrant.file(credential(conn), ns, hex, :tracked),
         ns_key = Quota.bind(claims["iss"], ns),
         {:ok, info} <- Store.stat(ns_key, hash),
         {:ok, meta} <- foreign_torrent(info),
         :ok <- tracked?(ns_key, meta),
         :ok <-
           if(claims["resource"] == "btih:" <> String.slice(meta["v1"] || meta["v2"], 0, 40),
             do: :ok,
             else: {:error, :forbidden}
           ),
         {:ok, data} <- torrent_bytes(ns_key, hash, info),
         announce =
           Address.announce(Address.base_url(conn), ns, SwarmGrant.key(credential(conn), claims)),
         {:ok, torrent} <- TorrentFile.with_tracker(data, announce) do
      hashes = for key <- ["v1", "v2"], hex = meta[key], do: Base.decode16!(hex, case: :mixed)
      SwarmGrant.remember(ns_key, claims["resource"], binary_part(hd(hashes), 0, 20), hashes)
      name = Torrent.clean_name(meta["name"])

      conn
      |> secure_headers()
      |> put_resp_header("cache-control", "private, no-store")
      |> put_resp_content_type(TorrentFile.mime(), nil)
      |> put_resp_header(
        "content-disposition",
        "attachment; filename*=UTF-8''" <> URI.encode(name <> ".torrent", &URI.char_unreserved?/1)
      )
      |> Traffic.attach(claims["iss"])
      |> Traffic.respond(200, torrent)
    else
      :bad_hash -> send_resp(conn, 404, "")
      :not_found -> error(conn, 404, "not_found")
      :not_torrent -> error(conn, 404, "not_torrent")
      :private -> error(conn, 403, "private_torrent")
      :not_tracked -> error(conn, 404, "not_tracked")
      :swarm_only -> error(conn, 410, "swarm_only")
      :error -> error(conn, 404, "not_torrent")
      {:error, reason} -> deny(conn, reason)
    end
  end

  defp foreign_torrent(%{mime: mime, meta: %{"torrent" => %{} = meta}}) do
    cond do
      mime != TorrentFile.mime() -> :not_torrent
      meta["private"] == true -> :private
      true -> {:ok, meta}
    end
  end

  defp foreign_torrent(_info), do: :not_torrent

  # Рой сводится — по хешу анонса: v1 или начало v2.
  defp tracked?(ns_key, meta) do
    announced =
      for key <- ["v1", "v2"],
          hex = meta[key],
          is_binary(hex),
          {:ok, hash} = Base.decode16(hex, case: :lower),
          do: binary_part(hash, 0, 20)

    if Enum.any?(announced, &Store.tracked_swarm(ns_key, &1)), do: :ok, else: :not_tracked
  end

  defp torrent_bytes(ns_key, hash, %{on_node: true, size: size}) when size > 0,
    do: {:ok, ns_key |> Store.stream(hash, 0, size - 1) |> Enum.join()}

  defp torrent_bytes(_ns_key, _hash, _info), do: :swarm_only

  # Ссылка ядра на чужой торрент: хеш анонса — в пути и в паспорте, рой гибрида — в теле `ref`.
  defp tracked(conn, ns, hex, action) do
    with {:ok, info_hash} <- info_hash(hex),
         {:ok, claims} <- authorize(conn, "cas:track", ns, info_hash),
         {:ok, body, conn} <- Plug.Conn.read_body(conn, length: 1024),
         {:ok, swarm} <- tracked_swarm(body, info_hash) do
      ns_key = Quota.bind(claims["iss"], ns)

      {:ok, refs} =
        case action do
          :ref -> Store.track(ns_key, info_hash, swarm)
          :unref -> Store.untrack(ns_key, info_hash)
        end

      json(conn, 200, %{refs: refs})
    else
      :bad_hash -> error(conn, 404, "not_found")
      {:error, reason} when reason in [:invalid, :expired, :forbidden] -> deny(conn, reason)
      _ -> error(conn, 400, "bad_request")
    end
  end

  defp info_hash(hex) do
    case Base.decode16(hex, case: :lower) do
      {:ok, hash} when byte_size(hash) == 20 -> {:ok, hash}
      _ -> :bad_hash
    end
  end

  defp tracked_swarm("", info_hash), do: {:ok, info_hash}

  defp tracked_swarm(body, info_hash) do
    case Jason.decode(body) do
      {:ok, %{"swarm" => hex}} when is_binary(hex) ->
        with :bad_hash <- info_hash(hex), do: :error

      {:ok, %{}} ->
        {:ok, info_hash}

      _ ->
        :error
    end
  end

  # Ошибки трекера — по BEP 3: 200 и `failure reason`, его клиент показывает человеку.
  defp announce(conn, ns, token) do
    query = raw_query(conn.query_string)

    with {:ok, claims} <- SwarmGrant.verify(token, ns),
         ns_key = Quota.bind(claims["iss"], ns),
         {:ok, peer} <- announced_peer(conn, query),
         {:ok, hash, swarm} <- granted_swarm(ns_key, query["info_hash"], claims),
         {:ok, result} <- Tracker.register({ns_key, swarm}, peer, claims) do
      {v4, v6} =
        result.peers
        |> with_node_peer(swarm)
        |> Enum.split_with(fn {ip, _port} -> tuple_size(ip) == 4 end)

      # Копия отпущена (Ш6д) — анонсы чаще: раздающие приходят к пиру узла быстрее. У чужого торрента
      # (Р357) файла на узле нет и не будет — обычный срок.
      interval =
        if is_nil(hash) or Store.on_node?(hash),
          do: Tracker.interval(),
          else: min(@released_interval, Tracker.interval())

      bencoded(conn, %{
        "interval" => interval,
        "min interval" => 60,
        "complete" => result.complete,
        "incomplete" => result.incomplete,
        "peers" => compact(v4),
        "peers6" => compact(v6)
      })
    else
      {:error, expired} when expired in [:expired, :key_expired] ->
        bencoded(conn, %{"failure reason" => "swarm pass expired"})

      {:error, :unknown_torrent} ->
        bencoded(conn, %{"failure reason" => "unknown torrent"})

      {:error, :bad_request} ->
        bencoded(conn, %{"failure reason" => "bad announce"})

      {:error, _} ->
        bencoded(conn, %{"failure reason" => "swarm pass refused"})
    end
  end

  # `info_hash` и `peer_id` — байты, а не UTF-8: разбор строки запроса без проверки текста.
  defp raw_query(string) do
    for pair <- String.split(string, "&", trim: true), into: %{} do
      case String.split(pair, "=", parts: 2) do
        [key, value] -> {URI.decode_www_form(key), URI.decode_www_form(value)}
        [key] -> {URI.decode_www_form(key), ""}
      end
    end
  end

  defp announced_peer(conn, query) do
    with peer_id when is_binary(peer_id) and byte_size(peer_id) == 20 <- query["peer_id"],
         {port, ""} when port in 1..65_535 <- Integer.parse(query["port"] || ""),
         {left, ""} when left >= 0 <- Integer.parse(query["left"] || "0") do
      numwant =
        case Integer.parse(query["numwant"] || "") do
          {n, ""} when n >= 0 -> n
          _ -> nil
        end

      {:ok,
       %{
         peer_id: peer_id,
         ip: conn.remote_ip,
         port: port,
         left: left,
         event: query["event"],
         numwant: numwant
       }}
    else
      _ -> {:error, :bad_request}
    end
  end

  # Рой — только торрента файла, который есть в неймспейсе пропуска, или чужого торрента, который
  # в неймспейсе сводит ядро (Р357; файла у него нет — `nil`).
  defp granted_swarm(ns, info, c) do
    case swarm_of(ns, info) do
      {:ok, hash, swarm} ->
        if SwarmGrant.matches?(c, hash, swarm), do: {:ok, hash, swarm}, else: {:error, :forbidden}

      error ->
        case SwarmGrant.resolve(ns, c["resource"], info) do
          {:ok, swarm} -> {:ok, nil, swarm}
          :unknown -> error
        end
    end
  end

  defp swarm_of(ns_key, info_hash) when is_binary(info_hash) do
    info_hash
    |> Torrent.by_info_hash()
    |> Enum.find_value(fn {hash, swarm} ->
      match?({:ok, _}, Store.stat(ns_key, hash)) && {:ok, hash, swarm}
    end)
    |> case do
      nil ->
        case Store.tracked_swarm(ns_key, info_hash) do
          nil -> {:error, :unknown_torrent}
          swarm -> {:ok, nil, swarm}
        end

      found ->
        found
    end
  end

  defp swarm_of(_ns_key, _info_hash), do: {:error, :bad_request}

  # Пока узел собирает файл роя (Ш6д), раздающие получают и адрес его пира: за NAT они подключаются к
  # нему сами (Р244).
  defp with_node_peer(peers, swarm) do
    with true <- Recall.active_swarm?(swarm),
         {_ip, _port} = address <- Peer.address() do
      [address | List.delete(peers, address)]
    else
      _ -> peers
    end
  end

  defp compact(peers), do: for({ip, port} <- peers, into: <<>>, do: address(ip) <> <<port::16>>)

  defp address({a, b, c, d}), do: <<a, b, c, d>>

  defp address(ip) when tuple_size(ip) == 8,
    do: for(part <- Tuple.to_list(ip), into: <<>>, do: <<part::16>>)

  defp bencoded(conn, map) do
    conn
    |> put_resp_content_type("text/plain", nil)
    |> put_resp_header("cache-control", "no-store")
    |> send_resp(200, Bencode.encode(map))
  end

  defp deny(conn, :expired), do: error(conn, 401, "passport_expired")
  defp deny(conn, :key_expired), do: error(conn, 401, "key_expired")
  defp deny(conn, :forbidden), do: error(conn, 403, "passport_forbidden")
  defp deny(conn, _), do: error(conn, 401, "passport_invalid")

  defp parse_hash(hex) do
    case Base.decode16(hex, case: :lower) do
      {:ok, hash} when byte_size(hash) == 32 -> {:ok, hash}
      _ -> :bad_hash
    end
  end

  defp secure_headers(conn) do
    conn
    |> put_resp_header("x-content-type-options", "nosniff")
    |> put_resp_header("content-security-policy", "default-src 'none'; sandbox")
    |> put_resp_header("referrer-policy", "no-referrer")
    |> put_resp_header("cross-origin-resource-policy", "cross-origin")
  end

  defp error(conn, status, code) do
    conn |> put_resp_header("kitsunebi-error", code) |> json(status, %{error: code})
  end

  defp json(conn, status, body) do
    conn
    |> put_resp_content_type("application/json")
    |> Traffic.respond(status, Jason.encode!(body))
  end

  @exposed_headers "content-length, content-range, kitsunebi-error, etag, location, upload-offset, upload-complete, upload-length, upload-limit, kitsunebi-blob-size, kitsunebi-revision, kitsunebi-verified-range, retry-after"

  # Публичное (Р307) читает любая страница: только чтение и без учётных данных.
  defp cors(%{path_info: ["v1", "public" | _]} = conn, _opts) do
    conn
    |> put_resp_header("access-control-allow-origin", "*")
    |> put_resp_header("access-control-allow-methods", "GET, HEAD, OPTIONS")
    |> put_resp_header("access-control-allow-headers", "range")
    |> put_resp_header("access-control-expose-headers", @exposed_headers)
    |> put_resp_header("access-control-max-age", "600")
  end

  # Браузерный клиент KitsuLAN грузит и читает с другого источника: только разрешённые инстансы.
  # `Vary: Origin` — на любом ответе: иначе ответ `<img>` (без Origin и CORS) из кеша браузера
  # достаётся `fetch` того же адреса, и тот падает на CORS.
  defp cors(conn, _opts) do
    origin = List.first(get_req_header(conn, "origin"))
    conn = put_resp_header(conn, "vary", "origin")

    if origin && origin in Application.get_env(:kitsunebi, :cors_origins, []) do
      conn
      |> put_resp_header("access-control-allow-origin", origin)
      |> put_resp_header(
        "access-control-allow-methods",
        "GET, HEAD, PUT, POST, PATCH, DELETE, OPTIONS"
      )
      |> put_resp_header(
        "access-control-allow-headers",
        "authorization, content-type, kitsunebi-batch-quota, kitsunebi-passport, kitsunebi-torrent-name, last-event-id, range, upload-complete, upload-offset, upload-length, upload-draft-interop-version"
      )
      |> put_resp_header("access-control-expose-headers", @exposed_headers)
      |> put_resp_header("access-control-max-age", "600")
    else
      conn
    end
  end
end

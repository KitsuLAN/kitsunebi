import Config

# Parse once before any storage or network service starts. Never export file
# settings to the process environment or to child processes.
file_env =
  case System.get_env("KITSUNEBI_CONFIG") do
    nil ->
      %{}

    path ->
      parsed = Kitsunebi.ConfigFile.load!(path)
      Kitsunebi.ConfigFile.validate_dependencies!(parsed)

      config :kitsunebi,
        resources_file: Path.expand(path),
        startup_config: Map.take(parsed, [:resources, :env])

      parsed.env
  end

get = fn key -> System.get_env(key) || file_env[key] end
optional = fn key, fallback -> get.(key) || fallback end

# Узел настраивается окружением: подписанты паспортов (ядра инстансов KitsuLAN) и источники
# браузерных клиентов — через запятую.
list = fn name ->
  name |> optional.("") |> String.split(",", trim: true) |> Enum.map(&String.trim/1)
end

if get.("KITSUNEBI_TRUSTED_ISSUERS"),
  do: config(:kitsunebi, trusted_issuers: list.("KITSUNEBI_TRUSTED_ISSUERS"))

if file = get.("KITSUNEBI_TRUSTED_ISSUERS_FILE"),
  do: config(:kitsunebi, trusted_issuers_file: file)

if get.("KITSUNEBI_ADMIN_ISSUERS"),
  do: config(:kitsunebi, admin_issuers: list.("KITSUNEBI_ADMIN_ISSUERS"))

if file = get.("KITSUNEBI_ADMIN_ISSUERS_FILE"),
  do: config(:kitsunebi, admin_issuers_file: file)

if get.("KITSUNEBI_STATS_ISSUERS"),
  do: config(:kitsunebi, stats_issuers: list.("KITSUNEBI_STATS_ISSUERS"))

if file = get.("KITSUNEBI_STATS_ISSUERS_FILE"),
  do: config(:kitsunebi, stats_issuers_file: file)

if get.("KITSUNEBI_CORS_ORIGINS"),
  do: config(:kitsunebi, cors_origins: list.("KITSUNEBI_CORS_ORIGINS"))

if get.("KITSUNEBI_WSS") == "1", do: config(:kitsunebi, wss: true)

config :kitsunebi, bind: Kitsunebi.ConfigFile.bind!(file_env)
if port = get.("KITSUNEBI_PORT"), do: config(:kitsunebi, port: String.to_integer(port))
if dir = get.("KITSUNEBI_TRAFFIC_DIR"), do: config(:kitsunebi, :traffic_dir, dir)
if dir = get.("KITSUNEBI_DATA_DIR"), do: config(:kitsunebi, data_dir: dir)

case optional.("KITSUNEBI_SHARD_LAYOUT", "aligned") do
  "aligned" -> config :kitsunebi, shard_layout: :aligned
  "packed" -> config :kitsunebi, shard_layout: :packed
  _ -> raise "KITSUNEBI_SHARD_LAYOUT должен быть aligned или packed"
end

# Запас диска сверх загрузки (байты): без настройки — 5 % диска, не меньше 2 ГиБ (`Kitsunebi.Retention`).
if bytes = get.("KITSUNEBI_DISK_RESERVE_BYTES"),
  do: config(:kitsunebi, disk_reserve_bytes: String.to_integer(bytes))

# Пир узла (Ш6д): адрес его API во внутренней сети, общий токен — сам или файл, который пир пишет
# при каждом запуске (Р306), адрес пира для раздающих (`ip:порт` или `имя:порт`, Р244) и каталог, куда
# он собирает файлы (общий том).
for {env, key} <- [
      {"KITSUNEBI_PEER_URL", :peer_url},
      {"KITSUNEBI_PEER_TOKEN", :peer_token},
      {"KITSUNEBI_PEER_TOKEN_FILE", :peer_token_file},
      {"KITSUNEBI_PEER_ADDRESS", :peer_address},
      {"KITSUNEBI_RECALL_DIR", :recall_dir}
    ],
    env != "KITSUNEBI_PEER_URL" or get.("KITSUNEBI_PEER_ENABLED") != "0" or
      System.get_env(env) != nil,
    value = get.(env),
    value not in [nil, ""],
    do: config(:kitsunebi, [{key, value}])

# Хранилище S3 (Р345, `Kitsunebi.S3`): шарды — объекты корзины, локальный диск — приёмка и кеш. Без
# KITSUNEBI_S3_BUCKET — диск, как раньше. Адресация корзины путём — по умолчанию (`false` — именем, как
# у AWS). Бюджет — сколько байтов кусков держать в S3 (по умолчанию без предела; настройка узла из
# панели KitsuLAN — главнее). Кеш прочитанных кусков — 1 ГиБ.
# Пустая переменная — как не заданная: Compose и Helm передают необязательные настройки пустыми.
set = fn name ->
  case get.(name) do
    "" -> nil
    value -> value
  end
end

if bucket = set.("KITSUNEBI_S3_BUCKET") do
  required = fn name ->
    set.(name) || raise "#{name} обязателен, когда задан KITSUNEBI_S3_BUCKET"
  end

  config :kitsunebi, :s3,
    endpoint: required.("KITSUNEBI_S3_ENDPOINT"),
    bucket: bucket,
    region: set.("KITSUNEBI_S3_REGION") || "us-east-1",
    access_key_id: required.("KITSUNEBI_S3_ACCESS_KEY_ID"),
    secret_access_key: required.("KITSUNEBI_S3_SECRET_ACCESS_KEY"),
    prefix: set.("KITSUNEBI_S3_PREFIX") || "",
    path_style: set.("KITSUNEBI_S3_PATH_STYLE") != "false"

  if bytes = set.("KITSUNEBI_S3_BUDGET_BYTES"),
    do: config(:kitsunebi, s3_budget_bytes: String.to_integer(bytes))
end

if bytes = set.("KITSUNEBI_CHUNK_CACHE_BYTES") do
  limit = String.to_integer(bytes)
  if limit < 0, do: raise("KITSUNEBI_CHUNK_CACHE_BYTES must be non-negative")
  config(:kitsunebi, chunk_cache_bytes: limit)
end

if bytes = set.("KITSUNEBI_CACHE_BYTES"),
  do: config(:kitsunebi, cache_bytes: String.to_integer(bytes))

# Зеркало (Р307, В3): за какими издателями следить и откуда брать их публичное — `издатель@источник`
# через запятую (`Kitsunebi.Follow`).
if optional.("KITSUNEBI_FOLLOW", "") != "",
  do: config(:kitsunebi, follow: list.("KITSUNEBI_FOLLOW"))

if groups = set.("KITSUNEBI_RELEASE_GROUPS"),
  do: config(:kitsunebi, release_groups: Jason.decode!(groups))

cond do
  get.("KITSUNEBI_REPLICATION_MODE") == "off" and
      is_nil(System.get_env("KITSUNEBI_MIRROR_INTERVAL")) ->
    config(:kitsunebi, mirror_interval_ms: :infinity)

  seconds = get.("KITSUNEBI_MIRROR_INTERVAL") ->
    config(:kitsunebi, mirror_interval_ms: String.to_integer(seconds) * 1000)

  get.("KITSUNEBI_REPLICATION_MODE") == "mirror" ->
    config(:kitsunebi, mirror_interval_ms: 300_000)

  true ->
    :ok
end

# Внешний адрес узла для `.torrent` (трекер и веб-сид); без него — адрес из запроса.
if url = get.("KITSUNEBI_PUBLIC_URL"), do: config(:kitsunebi, public_url: url)

# Край KitsuLAN (Ш7б): от кого верить адресу клиента в `X-Real-IP` — адреса, сети или имена служб
# Compose через запятую (`edge`). Пусто — никому.
if optional.("KITSUNEBI_TRUSTED_PROXIES", "") != "",
  do: config(:kitsunebi, trusted_proxies: list.("KITSUNEBI_TRUSTED_PROXIES"))

if config_env() == :prod and is_nil(get.("KITSUNEBI_PORT")),
  do: config(:kitsunebi, port: 4200)

# К6.4.4. Внешнее разрешение хостера. После восстановления сменить поколение.
if epoch = set.("KITSUNEBI_RETENTION_EPOCH") do
  unless Regex.match?(~r/\A[0-9a-f]{32,64}\z/, epoch),
    do: raise("invalid KITSUNEBI_RETENTION_EPOCH")

  count = String.to_integer(optional.("KITSUNEBI_RETENTION_MAX_REMOVE", "1000"))
  percent = String.to_integer(optional.("KITSUNEBI_RETENTION_MAX_PERCENT", "10"))
  unless count in 1..50_000 and percent in 1..100, do: raise("invalid retention limits")
  config :kitsunebi, :retention_apply, {epoch, count, percent}
end

external_worker = get.("KITSUNEBI_UPDATE_WORKER")
bundled_worker = "/opt/kitsunebi/kn-update-worker"

if worker = external_worker || (File.regular?(bundled_worker) && bundled_worker) do
  mirror = get.("KITSUNEBI_UPDATE_MIRROR")

  settings = [
    worker: worker,
    mirror: mirror in ["1", "apply-only"],
    generate: mirror != "apply-only",
    # Existing installations explicitly configured a worker for automatic updates.
    automatic: not is_nil(external_worker),
    bases: String.to_integer(optional.("KITSUNEBI_UPDATE_BASES", "1")),
    evict: get.("KITSUNEBI_UPDATE_EVICT") == "1",
    bytes_per_ms: String.to_integer(optional.("KITSUNEBI_UPDATE_BYTES_PER_MS", "0")),
    cache_bytes: String.to_integer(optional.("KITSUNEBI_UPDATE_CACHE_BYTES", "1073741824")),
    work_bytes: String.to_integer(optional.("KITSUNEBI_UPDATE_WORK_BYTES", "8589934592")),
    timeout_ms: String.to_integer(optional.("KITSUNEBI_UPDATE_TIMEOUT_MS", "600000")),
    ttl: String.to_integer(optional.("KITSUNEBI_UPDATE_TTL", "604800")),
    min_saving: String.to_integer(optional.("KITSUNEBI_UPDATE_SAVING", "15")),
    queue: String.to_integer(optional.("KITSUNEBI_UPDATE_QUEUE", "64"))
  ]

  unless settings[:cache_bytes] >= 0 and settings[:work_bytes] >= 96 * 1024 * 1024 and
           settings[:timeout_ms] in 1..86_400_000 and settings[:ttl] in 1..31_536_000 and
           settings[:min_saving] in 0..100 and settings[:queue] in 1..4096,
         do: raise("invalid update worker limits")

  unless file_env["KITSUNEBI_UPDATE_MIRROR"] == "off" and
           is_nil(System.get_env("KITSUNEBI_UPDATE_MIRROR")),
         do: config(:kitsunebi, :updates, settings)
end

# Explicit HTTPS endpoint on this host. Never infer one from Bandit's HTTP port.
if get.("KITSUNEBI_MDNS") == "1" do
  config :kitsunebi, :mdns,
    worker: System.fetch_env!("KITSUNEBI_MDNS_WORKER"),
    host: get.("KITSUNEBI_MDNS_HOST") || raise("missing KITSUNEBI_MDNS_HOST"),
    port: String.to_integer(optional.("KITSUNEBI_MDNS_PORT", "443")),
    interfaces: list.("KITSUNEBI_MDNS_INTERFACES")
end

if dir = get.("KITSUNEBI_LAN_IDENTITY") do
  unless get.("KITSUNEBI_MDNS") == "1", do: raise("LAN identity requires mDNS")

  {:ok, ip} =
    :inet.parse_strict_address(String.to_charlist(System.fetch_env!("KITSUNEBI_LAN_IP")))

  config :kitsunebi, :lan_tls, dir: Path.expand(dir), ip: ip
  if get.("KITSUNEBI_LAN_ONLY") == "1", do: config(:kitsunebi, port: nil)
else
  if get.("KITSUNEBI_LAN_ONLY") == "1", do: raise("LAN only requires identity")
end

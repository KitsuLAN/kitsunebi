import Config

# Узел настраивается окружением: подписанты паспортов (ядра инстансов KitsuLAN) и источники
# браузерных клиентов — через запятую.
list = fn name ->
  name |> System.get_env("") |> String.split(",", trim: true) |> Enum.map(&String.trim/1)
end

if System.get_env("KITSUNEBI_TRUSTED_ISSUERS"),
  do: config(:kitsunebi, trusted_issuers: list.("KITSUNEBI_TRUSTED_ISSUERS"))

if file = System.get_env("KITSUNEBI_TRUSTED_ISSUERS_FILE"),
  do: config(:kitsunebi, trusted_issuers_file: file)

if System.get_env("KITSUNEBI_CORS_ORIGINS"),
  do: config(:kitsunebi, cors_origins: list.("KITSUNEBI_CORS_ORIGINS"))

if port = System.get_env("KITSUNEBI_PORT"), do: config(:kitsunebi, port: String.to_integer(port))
if dir = System.get_env("KITSUNEBI_DATA_DIR"), do: config(:kitsunebi, data_dir: dir)

# Удержание больших файлов (Ш6г): бюджет узла в байтах (по умолчанию 90 % диска с данными). От скольких
# людей рой здоров — по правилу размещения ядра (Ш6е).
for {env, key} <- [
      {"KITSUNEBI_MAX_BYTES", :max_bytes}
    ],
    value = System.get_env(env),
    value not in [nil, ""] do
  case Integer.parse(value) do
    {number, ""} when number > 0 -> config :kitsunebi, [{key, number}]
    _ -> raise "#{env} — целое больше нуля, получено: #{value}"
  end
end

# Пир узла (Ш6д): адрес его API во внутренней сети, общий токен, адрес пира для раздающих (`ip:порт`
# или `имя:порт`, Р244) и каталог, куда он собирает файлы (общий том).
for {env, key} <- [
      {"KITSUNEBI_PEER_URL", :peer_url},
      {"KITSUNEBI_PEER_TOKEN", :peer_token},
      {"KITSUNEBI_PEER_ADDRESS", :peer_address},
      {"KITSUNEBI_RECALL_DIR", :recall_dir}
    ],
    value = System.get_env(env),
    value not in [nil, ""],
    do: config(:kitsunebi, [{key, value}])

# Внешний адрес узла для `.torrent` (трекер и веб-сид); без него — адрес из запроса.
if url = System.get_env("KITSUNEBI_PUBLIC_URL"), do: config(:kitsunebi, public_url: url)

# Край KitsuLAN (Ш7б): от кого верить адресу клиента в `X-Real-IP` — адреса, сети или имена служб
# Compose через запятую (`edge`). Пусто — никому.
if System.get_env("KITSUNEBI_TRUSTED_PROXIES", "") != "",
  do: config(:kitsunebi, trusted_proxies: list.("KITSUNEBI_TRUSTED_PROXIES"))

if config_env() == :prod and is_nil(System.get_env("KITSUNEBI_PORT")),
  do: config(:kitsunebi, port: 4200)

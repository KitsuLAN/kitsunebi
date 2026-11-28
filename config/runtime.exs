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

# Внешний адрес узла для `.torrent` (трекер и веб-сид); без него — адрес из запроса.
if url = System.get_env("KITSUNEBI_PUBLIC_URL"), do: config(:kitsunebi, public_url: url)

if config_env() == :prod and is_nil(System.get_env("KITSUNEBI_PORT")),
  do: config(:kitsunebi, port: 4200)

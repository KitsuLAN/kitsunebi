import Config

config :kitsunebi,
  data_dir: "data",
  shard_max_bytes: 128 * 1024 * 1024,
  collect_grace: 86_400,
  trusted_issuers: [],
  cors_origins: []

# Ответ 104 загрузки по частям (`Kitsunebi.Resumable`, draft-16 § 12): Plug его не знает, а без
# причины статуса не отправляет. Меняется — перекомпилировать Plug (`mix deps.compile plug --force`).
config :plug, :statuses, %{104 => "Upload Resumption Supported"}

import_config "#{config_env()}.exs"

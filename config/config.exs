import Config

config :kitsunebi,
  data_dir: "data",
  shard_max_bytes: 128 * 1024 * 1024,
  collect_grace: 86_400,
  trusted_issuers: [],
  cors_origins: []

import_config "#{config_env()}.exs"

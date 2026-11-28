import Config

config :kitsunebi,
  data_dir: "data",
  shard_max_bytes: 128 * 1024 * 1024

import_config "#{config_env()}.exs"

import Config

config :kitsunebi,
  data_dir: Path.join(System.tmp_dir!(), "kitsunebi-test-#{System.unique_integer([:positive])}"),
  shard_max_bytes: 1024 * 1024

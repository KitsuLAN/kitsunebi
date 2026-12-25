import Config

# Каталог данных — свой на каждый прогон: счётчик `System.unique_integer` в свежей ВМ повторяется, и
# прогон видел бы данные прошлого.
config :kitsunebi,
  data_dir:
    Path.join(
      System.tmp_dir!(),
      "kitsunebi-test-" <> Base.encode16(:crypto.strong_rand_bytes(8), case: :lower)
    ),
  shard_max_bytes: 1024 * 1024,
  # Зеркало в тестах проходит только по вызову.
  probe_scheduler: false,
  snapshot_scheduler: false,
  mirror_interval_ms: :infinity

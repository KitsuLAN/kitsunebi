import Config

if config_env() == :prod do
  config :kitsunebi, data_dir: System.get_env("KITSUNEBI_DATA_DIR", "/var/lib/kitsunebi")
end

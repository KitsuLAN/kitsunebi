defmodule Kitsunebi.MixProject do
  use Mix.Project

  def project do
    [
      app: :kitsunebi,
      version: "0.1.0",
      elixir: "~> 1.20",
      start_permanent: Mix.env() == :prod,
      deps: deps(),
      releases: [kitsunebi: [include_executables_for: [:unix]]]
    ]
  end

  def application do
    [
      extra_applications: [:logger, :crypto, :inets],
      mod: {Kitsunebi.Application, []}
    ]
  end

  defp deps do
    [
      {:rustler, "~> 0.38.0", runtime: false},
      {:bandit, "~> 1.15"},
      {:plug, "~> 1.20"},
      {:jason, "~> 1.4"},
      {:exqlite, "~> 0.43.0"},
      {:vix, "~> 0.44.0"},
      # Исходящие запросы превью (Ш6в): соединение с проверенным адресом, имя — для TLS.
      {:mint, "~> 1.7"}
    ]
  end
end

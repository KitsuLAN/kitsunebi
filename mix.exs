defmodule Kitsunebi.MixProject do
  use Mix.Project

  def project do
    [
      app: :kitsunebi,
      version: "0.5.0-alpha.3",
      elixir: "~> 1.20",
      start_permanent: Mix.env() == :prod,
      elixirc_paths: elixirc_paths(Mix.env()),
      deps: deps(),
      releases: [kitsunebi: [include_executables_for: [:unix], steps: [:assemble, &commands/1]]]
    ]
  end

  # Keep the generated Elixir Release runner and its original command names.
  defp commands(release) do
    path = Path.join(release.path, "bin/kitsunebi")
    [shebang, script] = String.split(File.read!(path), "\n", parts: 2)

    File.write!(path, [
      shebang,
      "\n",
      File.read!(Path.join(__DIR__, "config/commands.sh")),
      script
    ])

    release
  end

  def application do
    [
      extra_applications: [:logger, :crypto, :inets],
      mod: {Kitsunebi.Application, []}
    ]
  end

  # Поддельный S3 для тестов (Р345) — `test/support`.
  defp elixirc_paths(:test), do: ["lib", "test/support"]
  defp elixirc_paths(_), do: ["lib"]

  defp deps do
    [
      {:rustler, "~> 0.38.0", runtime: false},
      {:bandit, "~> 1.15"},
      {:plug, "~> 1.20"},
      {:jason, "~> 1.4"},
      {:exqlite, "~> 0.43.0"},
      {:vix, "~> 0.44.0"},
      # Исходящие запросы превью (Ш6в): соединение с проверенным адресом, имя — для TLS.
      {:mint, "~> 1.7"},
      # Хранилище S3 (Р345): запросы с подписью AWS SigV4 (`Kitsunebi.S3`). Та же версия, что у ядра KitsuLAN.
      {:req, "~> 0.7.5"}
    ]
  end
end

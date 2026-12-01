# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.BuildInfo do
  @moduledoc """
  Какая это сборка (Р299): версия, коммит, время коммита, были ли незакоммиченные правки и когда
  собрано — для статистики узла в панели администратора KitsuLAN.

  Значения фиксируются при компиляции. В Docker их передают аргументы сборки (`KITSUNEBI_COMMIT`,
  `KITSUNEBI_COMMIT_TIME`, `KITSUNEBI_DIRTY` — их считает `deploy/build.sh` KitsuLAN); без них модуль
  спрашивает git, а без git пишет `unknown`. При разработке модуль пересобирается, когда меняется
  коммит или набор незакоммиченных правок.
  """

  @version Mix.Project.config()[:version]

  defmodule Git do
    @moduledoc false

    @doc "Коммит, время коммита и признак незакоммиченных правок из окружения или git."
    def describe do
      case System.get_env("KITSUNEBI_COMMIT") do
        commit when commit in [nil, ""] ->
          from_git()

        commit ->
          %{
            commit: commit,
            commit_time: System.get_env("KITSUNEBI_COMMIT_TIME", "unknown"),
            dirty: System.get_env("KITSUNEBI_DIRTY") == "true"
          }
      end
    end

    defp from_git do
      with {commit, 0} <- git(["rev-parse", "--short=12", "HEAD"]),
           {commit_time, 0} <- git(["show", "-s", "--format=%cI", "HEAD"]),
           {status, 0} <- git(["status", "--porcelain"]) do
        %{commit: String.trim(commit), commit_time: String.trim(commit_time), dirty: status != ""}
      else
        _ -> %{commit: "unknown", commit_time: "unknown", dirty: false}
      end
    end

    defp git(args) do
      System.cmd("git", args, stderr_to_stdout: true)
    rescue
      ErlangError -> {"", 1}
    end
  end

  @git Git.describe()
  @built_at DateTime.utc_now() |> DateTime.truncate(:second) |> DateTime.to_iso8601()

  @doc false
  def __mix_recompile__?, do: Git.describe() != @git

  @doc "Версия, коммит, время коммита, незакоммиченные правки, время сборки."
  def info, do: Map.merge(@git, %{version: @version, built_at: @built_at})
end

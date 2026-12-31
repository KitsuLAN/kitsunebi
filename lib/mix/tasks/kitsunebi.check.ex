# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Mix.Tasks.Kitsunebi.Check do
  use Mix.Task
  @shortdoc "Validate kitsunebi.conf without starting the node"
  @requirements ["compile"]
  def run([path]) do
    Kitsunebi.ConfigFile.check!(path)
  rescue
    error in ArgumentError -> Mix.raise(error.message)
  end

  def run(_), do: Mix.raise("usage: mix kitsunebi.check PATH")
end

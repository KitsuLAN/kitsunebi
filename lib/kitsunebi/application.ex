# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Application do
  @moduledoc false

  use Application

  @impl true
  def start(_type, _args) do
    data_dir = Application.fetch_env!(:kitsunebi, :data_dir)

    children = [
      {Kitsunebi.Index, path: Path.join(data_dir, "index.sqlite3")},
      Kitsunebi.Shards
    ]

    Supervisor.start_link(children, strategy: :rest_for_one, name: Kitsunebi.Supervisor)
  end
end

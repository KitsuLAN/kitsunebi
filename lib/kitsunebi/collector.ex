# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Collector do
  @moduledoc """
  Сборщик раз в час: файлы без ссылок старше суток (Р205) и загрузки, на которые так и не
  сослались, — прочь; шарды, где живого меньше половины, — в компакцию.
  """

  use GenServer
  require Logger

  @every :timer.hours(1)

  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, name: __MODULE__)

  @impl true
  def init(_opts) do
    schedule()
    {:ok, nil}
  end

  @impl true
  def handle_info(:collect, state) do
    grace = Application.get_env(:kitsunebi, :collect_grace, 86_400)
    collected = Kitsunebi.Store.collect(grace)
    compacted = Kitsunebi.Store.compact()

    if collected > 0 or compacted != [],
      do: Logger.info("collected #{collected} files, compacted shards #{inspect(compacted)}")

    schedule()
    {:noreply, state}
  end

  defp schedule, do: Process.send_after(self(), :collect, @every)
end

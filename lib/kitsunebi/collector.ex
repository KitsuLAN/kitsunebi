# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Collector do
  @moduledoc """
  Сборщик раз в час: файлы без ссылок старше суток (Р205) и загрузки, на которые так и не
  сослались, — прочь; копии больших файлов после срока — по правилам удержания (Ш6г,
  `Kitsunebi.Retention`); шарды, где живого меньше половины, — в компакцию.

  Итог последнего прохода и время следующего помнит таблица ETS — для статистики узла (Р299).
  """

  use GenServer
  require Logger

  @every :timer.hours(1)
  @table __MODULE__

  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, name: __MODULE__)

  @doc """
  Проходы сборщика: `last` — последний (`at`, `collected` файлов, `released` копий, `compacted`
  шардов) или `nil`, `next_at` — когда следующий; время — Unix, секунды.
  """
  def info do
    %{last: lookup(:last), next_at: lookup(:next_at)}
  end

  defp lookup(key) do
    case :ets.lookup(@table, key) do
      [{^key, value}] -> value
      [] -> nil
    end
  end

  @impl true
  def init(_opts) do
    :ets.new(@table, [:named_table, :protected, :set, read_concurrency: true])
    schedule()
    {:ok, nil}
  end

  @impl true
  def handle_info(:collect, state) do
    grace = Application.get_env(:kitsunebi, :collect_grace, 86_400)
    :ok = Kitsunebi.Lan.Relay.expire()
    collected = Kitsunebi.Store.collect(grace)
    released = Kitsunebi.Retention.run()
    compacted = Kitsunebi.Store.compact()

    if collected > 0 or released > 0 or compacted != [],
      do:
        Logger.info(
          "collected #{collected} files, released #{released} copies, compacted shards #{inspect(compacted)}"
        )

    :ets.insert(
      @table,
      {:last,
       %{
         at: System.system_time(:second),
         collected: collected,
         released: released,
         compacted: length(compacted)
       }}
    )

    schedule()
    {:noreply, state}
  end

  defp schedule do
    :ets.insert(@table, {:next_at, System.system_time(:second) + div(@every, 1000)})
    Process.send_after(self(), :collect, @every)
  end
end

# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Probe.Scheduler do
  @moduledoc """
  Один фоновый проход за раз. Непроверенные источники не считаются здоровыми.
  Повторяем обход с перемешиванием, чтобы долгий первый файл не занимал каждый проход.
  """
  use GenServer
  alias Kitsunebi.{Peer, Probe, Store}

  @period :timer.minutes(5)
  @budget :timer.minutes(2)

  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, name: __MODULE__)

  @impl true
  def init(_) do
    if Application.get_env(:kitsunebi, :probe_scheduler, true),
      do: Process.send_after(self(), :scan, 30_000)

    {:ok, nil}
  end

  @impl true
  def handle_info(:scan, _) do
    result =
      if Peer.configured?() do
        bounded(
          fn ->
            Store.releasable(System.system_time(:second))
            |> Enum.map(& &1.hash)
            |> Enum.shuffle()
            |> Probe.run()
          end,
          @budget
        )
      end

    Process.send_after(self(), :scan, @period)
    {:noreply, result}
  end

  def bounded(fun, ms) do
    task = Task.Supervisor.async_nolink(Kitsunebi.Shards.Tasks, fun)
    Task.yield(task, ms) || Task.shutdown(task, :brutal_kill) || :timeout
  end
end

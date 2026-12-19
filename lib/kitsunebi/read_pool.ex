# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.ReadPool do
  @moduledoc """
  Короткие снимки SQLite для HTTP. Функция получает запросы одного читателя.
  Диск, сеть и любые записи остаются в процессе запроса после COMMIT.
  """
  use Supervisor
  alias Kitsunebi.Index
  @workers [__MODULE__.A, __MODULE__.B, __MODULE__.C, __MODULE__.D]

  def start_link(path), do: Supervisor.start_link(__MODULE__, path, name: __MODULE__)

  @impl true
  def init(path) do
    children =
      for name <- @workers do
        %{id: name, start: {GenServer, :start_link, [Index, {:reader, path}, [name: name]]}}
      end

    Supervisor.init(children, strategy: :one_for_one)
  end

  if Mix.env() == :test do
    # Отдельный слушатель старого стенда замеряет каждый SQL через ReaderProbe.
    def read(fun) do
      if Process.get(Kitsunebi.ReaderProbe), do: fun.(&Index.query/2), else: snapshot(fun)
    end
  else
    def read(fun), do: snapshot(fun)
  end

  defp snapshot(fun) do
    worker =
      Enum.at(@workers, rem(System.unique_integer([:positive, :monotonic]), length(@workers)))

    GenServer.call(worker, {:snapshot, fun}, :infinity)
  catch
    :exit, _ -> :reader_unavailable
  end
end

# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Shards.Cache do
  @moduledoc """
  Кеш кусков, прочитанных из S3 (Р345): файл на кусок в `<каталог данных>/cache`, имя —
  `<шард>-<смещение>-<размер>`. Шарды неизменяемы, номера не повторяются — кусок в кеше всегда
  верен; его BLAKE3 всё равно сверяет `Kitsunebi.Store`. Чтение из кеша отмечает время файла, и раз в
  минуту, если кеш больше предела (`KITSUNEBI_CACHE_BYTES`, по умолчанию 1 ГиБ), давно не читанные
  куски уходят, пока он не станет на десятую часть меньше предела.
  """

  use GenServer

  alias Kitsunebi.S3

  @default_limit 1024 * 1024 * 1024
  @every 60_000

  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, name: __MODULE__)

  @doc """
  Серия кусков шарда `[{offset, size}]` по возрастанию смещения: все в кеше — из кеша; нет — одним
  запросом части объекта от первого куска до последнего, недостающие — в кеш.
  """
  @spec fetch_run(pos_integer(), [{non_neg_integer(), pos_integer()}]) ::
          {:ok, [binary()]} | {:error, term()}
  def fetch_run(shard, parts) do
    cached = Enum.map(parts, fn {offset, size} -> cached(file(shard, offset, size), size) end)

    if Enum.all?(cached) do
      {:ok, cached}
    else
      [{from, _} | _] = parts
      {last, last_size} = List.last(parts)

      with {:ok, data} <- S3.get_range(S3.shard_key(shard), from, last + last_size - from) do
        {:ok,
         for {{offset, size}, hit} <- Enum.zip(parts, cached) do
           hit ||
             data
             |> binary_part(offset - from, size)
             |> :binary.copy()
             |> tap(&keep(file(shard, offset, size), &1))
         end}
      end
    end
  end

  defp file(shard, offset, size), do: Path.join(dir(), "#{shard}-#{offset}-#{size}")

  defp cached(file, size) do
    case File.read(file) do
      {:ok, data} when byte_size(data) == size ->
        File.touch(file)
        data

      _ ->
        nil
    end
  end

  @doc "Куски шарда — прочь из кеша (шард удалён сжатием)."
  @spec drop(pos_integer()) :: :ok
  def drop(shard) do
    prefix = "#{shard}-"

    case File.ls(dir()) do
      {:ok, names} ->
        for name <- names, String.starts_with?(name, prefix), do: File.rm(Path.join(dir(), name))

      {:error, _} ->
        :ok
    end

    :ok
  end

  @doc "Сколько байтов в кеше (статистика узла)."
  @spec bytes() :: non_neg_integer()
  def bytes, do: entries() |> Enum.map(&elem(&1, 1)) |> Enum.sum()

  # Временный файл и переименование: читатель не увидит половину куска.
  defp keep(file, data) do
    tmp = file <> ".#{System.unique_integer([:positive])}.tmp"

    with :ok <- File.mkdir_p(dir()),
         :ok <- File.write(tmp, data),
         :ok <- File.rename(tmp, file) do
      :ok
    else
      _ -> File.rm(tmp)
    end
  end

  defp dir, do: Path.join(Application.fetch_env!(:kitsunebi, :data_dir), "cache")

  defp limit, do: Application.get_env(:kitsunebi, :cache_bytes, @default_limit)

  # {путь, размер, время}: самые давние первыми.
  defp entries do
    case File.ls(dir()) do
      {:ok, names} ->
        for name <- names,
            not String.ends_with?(name, ".tmp"),
            path = Path.join(dir(), name),
            {:ok, %{size: size, mtime: mtime}} <- [File.stat(path, time: :posix)],
            do: {path, size, mtime}

      {:error, _} ->
        []
    end
  end

  @impl true
  def init(_opts) do
    # Недописанные куски прошлого запуска — прочь.
    for name <- File.ls!(ensure_dir()),
        String.ends_with?(name, ".tmp"),
        do: File.rm(Path.join(dir(), name))

    Process.send_after(self(), :evict, @every)
    {:ok, nil}
  end

  defp ensure_dir do
    File.mkdir_p!(dir())
    dir()
  end

  @impl true
  def handle_info(:evict, state) do
    evict()
    Process.send_after(self(), :evict, @every)
    {:noreply, state}
  end

  @doc false
  def evict do
    entries = Enum.sort_by(entries(), &elem(&1, 2))
    total = entries |> Enum.map(&elem(&1, 1)) |> Enum.sum()
    target = div(limit() * 9, 10)

    if total > limit() do
      Enum.reduce_while(entries, total, fn {path, size, _}, left ->
        if left <= target do
          {:halt, left}
        else
          File.rm(path)
          {:cont, left - size}
        end
      end)
    end

    :ok
  end
end

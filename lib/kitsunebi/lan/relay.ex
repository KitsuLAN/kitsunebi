# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Lan.Relay do
  @moduledoc """
  Explicit, time-limited LAN replication of operator-approved files.
  The source file is a local staging file. No HTTP endpoint can grant a lease.
  """
  alias Kitsunebi.{Index, Retention, Store}

  # This namespace is never registered in public_namespaces.
  defp ns, do: Index.ns_key("local:lan-relay", "v1")

  @doc "Recheck the file and share it for up to 30 days. Budget counts unique active bytes."
  def keep(path, <<_::256>> = hash, size, seconds, budget)
      when is_integer(size) and size >= 0 and is_integer(budget) and budget >= 0 and
             is_integer(seconds) and seconds in 1..2_592_000 do
    with :ok <- fits(&Index.query/2, hash, size, budget, System.system_time(:second)),
         {:ok, %{type: :regular, size: ^size}} <- File.stat(path),
         :ok <- Retention.make_room(size + div(size, 16384) * 64),
         {:ok, up} <- ingest(path, size),
         {:ok, %{size: ^size}} <- Store.finish(up, expect: hash) do
      Index.transaction(fn q ->
        now = System.system_time(:second)

        with :ok <- fits(q, hash, size, budget, now),
             {:ok, %{on_node: true, size: ^size}} <- Store.stat(ns(), hash, q) do
          q.("UPDATE objects SET pins=1 WHERE ns=?1 AND hash=?2", [ns(), {:blob, hash}])

          q.(
            "INSERT OR REPLACE INTO lan_replicas(hash,size,expires) VALUES(?1,?2,?3)",
            [{:blob, hash}, size, now + seconds]
          )

          :ok
        else
          {:error, _} = error -> error
          _ -> {:error, :missing}
        end
      end)
    else
      {:ok, _} -> {:error, :size}
      error -> error
    end
  end

  def keep(_, _, _, _, _), do: {:error, :invalid}

  defp ingest(path, size) do
    result =
      File.stream!(path, 262_144, [])
      |> Enum.reduce_while({:ok, Store.upload(ns(), size)}, fn bytes, {:ok, up} ->
        case Store.feed(up, bytes) do
          {:ok, _} = next -> {:cont, next}
          error -> {:halt, error}
        end
      end)

    case result do
      {:ok, %{total: ^size}} -> result
      {:ok, _} -> {:error, :size}
      error -> error
    end
  rescue
    e in File.Error -> {:error, e.reason}
  end

  defp fits(q, hash, size, budget, now) do
    [[used]] =
      q.(
        "SELECT COALESCE(SUM(size),0) FROM lan_replicas WHERE expires>?1 AND hash<>?2",
        [now, {:blob, hash}]
      )

    if used + size <= budget, do: :ok, else: {:error, :budget}
  end

  @doc false
  def lookup(hash) do
    case Index.query(
           "SELECT 1 FROM lan_replicas WHERE hash=?1 AND expires>?2",
           [{:blob, hash}, System.system_time(:second)]
         ) do
      [[1]] -> {:ok, ns()}
      _ -> :not_found
    end
  end

  def withdraw(<<_::256>> = hash), do: Index.transaction(fn q -> remove(q, hash) end)

  def expire do
    Index.transaction(fn q ->
      for [hash] <-
            q.("SELECT hash FROM lan_replicas WHERE expires<=?1", [System.system_time(:second)]),
          do: remove(q, hash)

      :ok
    end)
  end

  defp remove(q, hash) do
    q.("DELETE FROM lan_replicas WHERE hash=?1", [{:blob, hash}])
    q.("UPDATE objects SET pins=0 WHERE ns=?1 AND hash=?2", [ns(), {:blob, hash}])
    :ok
  end
end

# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.HTTP.Ranges do
  @moduledoc "KNR1: independent verified answers for one immutable object."
  import Plug.Conn
  alias Kitsunebi.{Verified, Traffic}
  @group 16_384
  @count 64
  @max 4 * 1024 * 1024
  @response @max + 256 * 1024

  def handle(conn, ns, hash, size) do
    with_slot(conn, fn c -> serve(c, ns, hash, size) end)
  end

  def with_slot(conn, fun) do
    conn = put_resp_header(conn, "cache-control", "private, no-store")
    slot = Enum.find(1..8, &match?({:ok, _}, Registry.register(__MODULE__, &1, nil)))

    if slot do
      try do
        fun.(conn)
      after
        Registry.unregister(__MODULE__, slot)
      end
    else
      conn |> put_resp_header("retry-after", "1") |> send_resp(429, "")
    end
  end

  defp serve(conn, ns, hash, size) do
    deadline = System.monotonic_time(:millisecond) + 15_000
    max = 6 + 16 * @count

    with ["application/octet-stream"] <- get_req_header(conn, "content-type"),
         {:ok, body, conn} when byte_size(body) <= max <-
           Traffic.read_body(conn, length: max + 1, read_length: max + 1, read_timeout: 5000),
         {:ok, ranges} <- normalize(body, size),
         {:ok, replies, total} <- prepare(ranges, ns, hash, size, deadline) do
      first = <<"KNR1", hash::binary-size(32), length(replies)::16>>

      conn =
        conn |> put_resp_header("content-length", Integer.to_string(total)) |> send_chunked(200)

      stream =
        Stream.concat([
          [first]
          | Enum.map(replies, fn r ->
              Stream.concat([<<r.first::64, r.last + 1::64, r.length::64>>], r.body)
            end)
        ])

      Enum.reduce_while(stream, conn, fn bytes, c ->
        if System.monotonic_time(:millisecond) >= deadline do
          {:halt, c}
        else
          case Traffic.chunk(c, bytes) do
            {:ok, next} -> {:cont, next}
            {:error, _} -> {:halt, c}
          end
        end
      end)
    else
      {:more, _, c} -> send_resp(c, 413, "")
      {:ok, _, c} -> send_resp(c, 413, "")
      {:error, :bandwidth_unavailable} -> Traffic.unavailable(conn)
      {:error, :no_tree} -> send_resp(conn, 404, "")
      {:error, status} when is_integer(status) -> send_resp(conn, status, "")
      list when is_list(list) -> send_resp(conn, 415, "")
      _ -> send_resp(conn, 400, "")
    end
  end

  defp normalize(<<"KNR1", n::16, bytes::binary>>, size)
       when n in 1..@count and byte_size(bytes) == 16 * n do
    ranges = for <<a::64, b::64 <- bytes>>, do: {a, b}

    if Enum.all?(ranges, fn {a, b} -> a < b and b <= size end) do
      runs =
        ranges
        |> Enum.sort()
        |> Enum.reduce([], fn {a, b}, acc ->
          a = div(a, @group) * @group
          b = min(size, div(b + @group - 1, @group) * @group)

          case acc do
            [{x, y} | rest] when a <= y -> [{x, max(y, b)} | rest]
            _ -> [{a, b} | acc]
          end
        end)

      if Enum.sum(for {a, b} <- runs, do: b - a) > @max,
        do: {:error, 413},
        else: {:ok, Enum.reverse(runs)}
    else
      {:error, 416}
    end
  end

  defp normalize(<<"KNR1", n::16, _::binary>>, _) when n > @count, do: {:error, 413}
  defp normalize(_, _), do: {:error, 400}

  defp prepare(ranges, ns, hash, size, deadline) do
    Enum.reduce_while(ranges, {:ok, [], 38}, fn {a, b}, {:ok, replies, total} ->
      if System.monotonic_time(:millisecond) >= deadline do
        {:halt, {:error, 503}}
      else
        case Verified.encode(ns, hash, size, a, b - 1) do
          {:ok, r} when total + 24 + r.length <= @response ->
            {:cont, {:ok, replies ++ [r], total + 24 + r.length}}

          {:ok, _} ->
            {:halt, {:error, 413}}

          err ->
            {:halt, err}
        end
      end
    end)
  end
end

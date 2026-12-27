# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.HTTP.Pairs do
  @moduledoc "KNP1 — bounded selection of immutable post-order Bao pairs."
  import Plug.Conn
  alias Kitsunebi.{Store, Traffic}
  @max 4096
  @limit 6 + 4 * @max

  def handle(conn, hash) do
    deadline = System.monotonic_time(:millisecond) + 15_000

    with ["application/octet-stream"] <- get_req_header(conn, "content-type"),
         {:ok, body, c} when byte_size(body) <= @limit <-
           Traffic.read_body(conn,
             length: @limit + 1,
             read_length: @limit + 1,
             read_timeout: 5000
           ),
         <<"KNP1", n::16, raw::binary>> when n in 1..@max and byte_size(raw) == n * 4 <- body,
         {:ok, size} <- Store.outboard(hash) do
      offsets = for <<i::32 <- raw>>, do: i * 64

      cond do
        offsets != Enum.sort(Enum.uniq(offsets)) ->
          send_resp(c, 400, "")

        List.last(offsets) + 64 > size ->
          send_resp(c, 416, "")

        true ->
          pairs = Store.outboard_pairs(hash, offsets, deadline)

          if IO.iodata_length(pairs) == 64 * n do
            Traffic.respond(c, 200, [<<"KNP1", hash::binary-size(32), n::16>>, pairs])
          else
            send_resp(c, 503, "")
          end
      end
    else
      :not_found -> send_resp(conn, 404, "")
      {:error, :bandwidth_unavailable} -> Traffic.unavailable(conn)
      {:more, _, c} -> send_resp(c, 413, "")
      {:ok, _, c} -> send_resp(c, 413, "")
      <<"KNP1", n::16, _::binary>> when n > @max -> send_resp(conn, 413, "")
      headers when is_list(headers) -> send_resp(conn, 415, "")
      _ -> send_resp(conn, 400, "")
    end
  end
end

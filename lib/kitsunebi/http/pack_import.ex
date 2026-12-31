# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.HTTP.PackImport do
  @moduledoc false
  import Plug.Conn
  alias Kitsunebi.{Native, Quota, Store, Traffic, Retention}
  alias Kitsunebi.HTTP.{Ranges, Pack}
  @max 16 * 1024 * 1024
  @manifest 4 * 1024 * 1024

  def handle(conn, root, claims) do
    conn =
      conn
      |> Traffic.attach(claims["iss"])
      |> put_resp_header("cache-control", "private, no-store")

    slot = Enum.find(1..2, &match?({:ok, _}, Registry.register(Ranges, {:knf, &1}, nil)))

    if slot do
      try do
        serve(conn, root, claims)
      after
        Registry.unregister(Ranges, {:knf, slot})
      end
    else
      conn |> put_resp_header("retry-after", "1") |> send_resp(429, "")
    end
  end

  defp serve(conn, root, claims) do
    limit = min(@max, claims["max_bytes"])

    with ["application/octet-stream"] <- get_req_header(conn, "content-type"),
         {:ok, body, conn} <- read(conn, limit + 1, []) do
      with true <- Native.blake3_hash(body) == root,
           {:ok, rows, data} <- parse(body),
           version = hex(root),
           manifest =
             Jason.encode!(
               Jason.OrderedObject.new(
                 files: rows,
                 format: "kitsunebi-release/1",
                 name: "knf-files",
                 version: version
               )
             ),
           true <- byte_size(manifest) <= @manifest || {:error, :limit},
           hash = Native.blake3_hash(manifest),
           {:ok, _, []} <- Native.manifest_graph(hash, manifest),
           bytes =
             Enum.reduce(data, byte_size(manifest), fn {_, v}, sum -> sum + byte_size(v) end),
           true <- bytes <= claims["max_bytes"] || {:error, :limit},
           :ok <- Retention.make_room(bytes),
           ns = Quota.bind(claims["iss"], claims["namespace"]),
           {:ok, _} <- Store.put_batch(ns, [{hash, manifest} | data]) do
        conn
        |> put_resp_content_type("application/json")
        |> Traffic.respond(
          201,
          Jason.encode!(%{
            manifest: hex(hash),
            pack: version,
            files: length(rows),
            unique: length(data)
          })
        )
      else
        {:error, :limit} -> send_resp(conn, 413, "")
        {:error, why} when why in [:storage_full, :quota, :no_space] -> send_resp(conn, 507, "")
        {:error, :storage} -> send_resp(conn, 503, "")
        false -> send_resp(conn, 422, "")
        :invalid -> send_resp(conn, 422, "")
        {:error, :bad_manifest} -> send_resp(conn, 422, "")
        _ -> send_resp(conn, 503, "")
      end
    else
      {:limit, c} -> c |> put_resp_header("connection", "close") |> send_resp(413, "")
      {:error, :bandwidth_unavailable} -> Traffic.unavailable(conn)
      list when is_list(list) -> send_resp(conn, 415, "")
      _ -> send_resp(conn, 400, "")
    end
  end

  defp read(conn, left, acc) do
    case Traffic.read_body(conn, length: left, read_length: min(left, 1_048_576)) do
      {:more, b, c} when byte_size(b) < left ->
        read(c, left - byte_size(b), [b | acc])

      {:ok, b, c} when byte_size(b) < left ->
        {:ok, IO.iodata_to_binary(Enum.reverse([b | acc])), c}

      {_, _, c} ->
        {:limit, c}

      error ->
        error
    end
  end

  defp hex(hash), do: Base.encode16(hash, case: :lower)

  defp parse(<<"KNF1", 0::32, 12::32>>), do: {:ok, [], []}

  defp parse(<<"KNF1", n::32, rest::binary>> = body)
       when n in 1..16384 and byte_size(rest) >= 4 * (n + 1) do
    start = 12 + 4 * n
    <<first::32, _::binary-size(^n * 4 - 4), last::32, _::binary>> = rest

    if first == start and last <= byte_size(body) and last >= first + 47 * n do
      records(body, rest, n, last, nil, %{}, [], [])
    else
      :invalid
    end
  end

  defp parse(<<"KNF1", n::32, _::binary>>) when n > 16384, do: {:error, :limit}
  defp parse(_), do: :invalid

  defp records(body, _, 0, pos, _, _, rows, data) when pos == byte_size(body),
    do: {:ok, Enum.reverse(rows), data}

  defp records(body, <<a::32, b::32, _::binary>> = table, n, pos, prev, seen, rows, data)
       when n > 0 and (b - a) in 47..1070 and b <= byte_size(body) do
    with <<len::16, name::binary-size(len), off::64, size::32, h::binary-size(32)>> <-
           binary_part(body, a, b - a),
         true <- (is_nil(prev) or name > prev) and size <= 65536 and off + size <= byte_size(body),
         true <- Pack.valid?(:binary.split(name, "/", [:global])) do
      row = Jason.OrderedObject.new(blake3: hex(h), path: name, size: size)
      <<_::32, tail::binary>> = table

      case seen do
        %{^h => {^off, ^size}} ->
          records(body, tail, n - 1, pos, name, seen, [row | rows], data)

        %{^h => _} ->
          :invalid

        _ when off == pos ->
          bytes = binary_part(body, off, size)

          if Native.blake3_hash(bytes) == h do
            records(
              body,
              tail,
              n - 1,
              pos + size,
              name,
              Map.put(seen, h, {off, size}),
              [row | rows],
              [{h, bytes} | data]
            )
          else
            :invalid
          end

        _ ->
          :invalid
      end
    else
      _ -> :invalid
    end
  end

  defp records(_, _, _, _, _, _, _, _), do: :invalid
end

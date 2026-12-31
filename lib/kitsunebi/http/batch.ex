# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.HTTP.Batch do
  @moduledoc "Пакеты целых объектов. Формат и ограничения описаны в docs/contracts/batch.md."
  import Plug.Conn
  alias Kitsunebi.{Quota, Ingest, Native, Passport, Retention, Store, Traffic}

  @count 128
  @object 64 * 1024
  @payload 2 * 1024 * 1024
  @type_name "application/octet-stream"

  def handle(conn, kind, claims) do
    limit = if kind == :upload, do: @payload + 36 * @count + 6, else: 32 * @count + 6
    max = claims["max_bytes"]
    conn = Traffic.attach(conn, claims["iss"])

    cond do
      kind == :upload and not (is_integer(max) and max > 0) ->
        error(conn, 403, "passport_forbidden")

      get_req_header(conn, "content-type") != [@type_name] ->
        error(conn, 415, "unsupported_media_type")

      true ->
        case read_batch(conn, limit + 1, []) do
          {:ok, data, conn} when byte_size(data) <= limit ->
            process(conn, kind, claims, data)

          {:more, _, conn} ->
            error(conn, 413, "batch_limit")

          {:ok, _, conn} ->
            error(conn, 413, "batch_limit")

          {:error, :bandwidth_unavailable} ->
            Traffic.unavailable(conn)

          {:error, _} ->
            error(conn, 400, "bad_request")
        end
    end
  end

  @presence_limit 4096
  def present(conn, claims) do
    conn = Traffic.attach(conn, claims["iss"])

    if get_req_header(conn, "content-type") == [@type_name] do
      limit = 6 + 32 * @presence_limit

      case read_batch(conn, limit + 1, []) do
        {:ok, <<"KNH1", n::16, raw::binary>> = request, conn}
        when n in 1..@presence_limit and byte_size(raw) == 32 * n ->
          hashes = for <<hash::binary-size(32) <- raw>>, do: hash

          if Enum.all?(
               hashes,
               &match?({:ok, _}, Passport.download_object(claims, claims["namespace"], &1))
             ) do
            ns = Kitsunebi.Index.ns_key(claims["iss"], claims["namespace"])

            found =
              hashes
              |> Enum.uniq()
              |> Enum.chunk_every(256)
              |> Enum.flat_map(&present_in_index(ns, &1))
              |> MapSet.new()

            bits =
              for h <- hashes,
                  into: <<>>,
                  do: if(MapSet.member?(found, h), do: <<1::1>>, else: <<0::1>>)

            padding = rem(8 - rem(n, 8), 8)

            conn
            |> put_resp_content_type(@type_name, nil)
            |> Traffic.respond(
              200,
              <<"KNH1", n::16, Native.blake3_hash(request)::binary, bits::bitstring,
                0::size(padding)>>
            )
          else
            error(conn, 403, "passport_forbidden")
          end

        {:more, _, conn} ->
          error(conn, 413, "batch_limit")

        {:ok, body, conn} when byte_size(body) > limit ->
          error(conn, 413, "batch_limit")

        {:error, :bandwidth_unavailable} ->
          Traffic.unavailable(conn)

        _ ->
          error(conn, 400, "batch_format")
      end
    else
      error(conn, 415, "unsupported_media_type")
    end
  end

  defp present_in_index(ns, hashes) do
    params = Enum.map_join(hashes, ",", fn _ -> "?" end)

    sql = """
    SELECT o.hash FROM objects AS o
    WHERE o.ns=? AND o.on_node=1 AND o.hash IN (#{params})
      AND (o.size=0 OR EXISTS (SELECT 1 FROM object_chunks m
        WHERE m.ns=o.ns AND m.object=o.hash AND m.idx=0))
      AND NOT EXISTS (SELECT 1 FROM object_chunks m
        LEFT JOIN chunks c ON c.hash=m.chunk
        LEFT JOIN damaged d ON d.chunk=m.chunk
        WHERE m.ns=o.ns AND m.object=o.hash AND (d.chunk IS NOT NULL OR c.hash IS NULL))
    """

    for [hash] <- Kitsunebi.Index.query(sql, [ns | Enum.map(hashes, &{:blob, &1})]), do: hash
  end

  defp read_batch(conn, left, acc) do
    case Traffic.read_body(conn, length: left, read_length: left) do
      {:more, part, next} when byte_size(part) < left and byte_size(part) > 0 ->
        read_batch(next, left - byte_size(part), [part | acc])

      {:ok, part, next} ->
        {:ok, IO.iodata_to_binary(Enum.reverse([part | acc])), next}

      result ->
        result
    end
  end

  defp process(conn, kind, claims, <<"KNB1", count::16, body::binary>>) when count in 1..@count do
    ns = Quota.bind(claims["iss"], claims["namespace"])

    items = get_req_header(conn, "kitsunebi-batch-quota") == ["items"]

    case execute(kind, claims, ns, count, body, items) do
      {:ok, results} ->
        conn
        |> put_resp_content_type(@type_name, nil)
        |> Traffic.respond(200, [<<"KNB1", count::16>>, results])

      {:error, :format} ->
        error(conn, 400, "bad_request")

      {:error, :limit} ->
        error(conn, 413, "batch_limit")

      {:error, :quota} ->
        error(conn, 507, "publisher_quota_exceeded")

      {:error, :no_space} ->
        error(conn, 507, "insufficient_storage")

      {:error, _} ->
        error(conn, 503, "storage_unavailable")
    end
  end

  defp process(conn, _, _, _), do: error(conn, 400, "bad_request")

  defp execute(:upload, claims, ns, count, body, items) do
    total = byte_size(body) - count * 36

    cond do
      total < 0 ->
        {:error, :format}

      total > min(@payload, claims["max_bytes"]) ->
        {:error, :limit}

      true ->
        with {:ok, entries} <- parse(body, count, []) do
          valid = for {hash, 201, data} <- entries, do: {hash, data}

          {selected, skipped} = Quota.select_batch(ns, Enum.uniq_by(valid, &elem(&1, 0)))

          with :ok <- check_support(items, skipped), :ok <- store(ns, selected) do
            {:ok,
             Enum.map(entries, fn {hash, status, _} ->
               result(
                 hash,
                 if(status == 201 and MapSet.member?(skipped, hash), do: 507, else: status)
               )
             end)}
          end
        end
    end
  end

  defp execute(:download, claims, ns, count, body, _) when byte_size(body) == 32 * count do
    hashes = for <<hash::binary-size(32) <- body>>, do: hash

    {items, _} =
      Enum.map_reduce(hashes, @payload, fn hash, left ->
        case read(claims, ns, hash, left) do
          {:ok, data} -> {result(hash, 200, data), left - byte_size(data)}
          {:error, status} -> {result(hash, status), left}
        end
      end)

    {:ok, items}
  end

  defp execute(_, _, _, _, _, _), do: {:error, :format}

  # Старые декодеры KNB1 считают неизвестный статус нарушением целостности.
  defp check_support(items, skipped) do
    if items or MapSet.size(skipped) == 0, do: :ok, else: {:error, :quota}
  end

  defp store(_, []), do: :ok

  defp store(ns, entries) do
    size = Enum.sum(Enum.map(entries, fn {_, data} -> byte_size(data) end))
    with :ok <- Retention.make_room(size), do: Ingest.finish_batch(ns, entries)
  end

  defp parse(<<>>, 0, acc), do: {:ok, Enum.reverse(acc)}

  defp parse(<<hash::binary-size(32), size::32, data::binary-size(size), tail::binary>>, n, acc)
       when n > 0 do
    status =
      cond do
        size > @object -> 413
        Native.blake3_hash(data) != hash -> 422
        true -> 201
      end

    parse(tail, n - 1, [{hash, status, data} | acc])
  end

  defp parse(_, _, _), do: {:error, :format}

  defp read(claims, ns, hash, left) do
    with {:ok, _} <- Passport.download_object(claims, claims["namespace"], hash),
         {:ok, %{on_node: true, size: size}} <- Store.stat(ns, hash) do
      cond do
        size > @object -> {:error, 413}
        size > left -> {:error, 429}
        true -> bytes(ns, hash, size)
      end
    else
      {:error, :forbidden} -> {:error, 403}
      :not_found -> {:error, 404}
      {:ok, %{on_node: false}} -> {:error, 503}
    end
  end

  defp bytes(ns, hash, size) do
    data = if size == 0, do: <<>>, else: Store.stream(ns, hash, 0, size - 1) |> Enum.join()

    if byte_size(data) == size and Native.blake3_hash(data) == hash,
      do: {:ok, data},
      else: {:error, 503}
  rescue
    RuntimeError -> {:error, 503}
  end

  defp result(hash, status, data \\ <<>>),
    do: [<<hash::binary, status::16, byte_size(data)::32>>, data]

  defp error(conn, status, reason) do
    conn
    |> put_resp_header("kitsunebi-error", reason)
    |> put_resp_content_type("application/json")
    |> Traffic.respond(status, Jason.encode!(%{error: reason}))
  end
end

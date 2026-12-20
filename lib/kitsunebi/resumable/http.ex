# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Resumable.HTTP do
  @moduledoc """
  HTTP протокола `Kitsunebi.Resumable`: создание — из `PUT …/blob` основного роутера (`create/3`),
  остальное — этот роутер, смонтированный на `/v1/uploads`.

  - Создание — `PUT /v1/ns/{неймспейс}/blob` с `Upload-Complete` (и, если известен, `Upload-Length`):
    паспорт загрузки, как у обычного `PUT`. Клиенту, который видит ответы 1xx и прислал версию
    совместимости, сначала уходит `104` с адресом загрузки. `?0` — ответ `201` с `Location`,
    `Upload-Complete: ?0` и `Upload-Limit`; `?1` — ответ обычной загрузки. Браузер создаёт загрузку
    пустой (`?0`) и дописывает её `PATCH` (§ 17.2).
  - `HEAD /v1/uploads/{id}` — смещение (`Upload-Offset`), `PATCH` — дописать
    (`application/partial-upload`, `Upload-Offset`, `Upload-Complete`), `DELETE` — отменить.
  - Расхождение смещения — `409` и задача `mismatching-upload-offset`; размеры не сходятся — `400` и
    `inconsistent-upload-length` (RFC 9457).
  """

  use Plug.Router

  alias Kitsunebi.{Ingest, Torrent, Traffic}
  alias Kitsunebi.HTTP.Address
  alias Kitsunebi.Resumable.Session, as: Uploads

  @interop "11"
  @read_length 1_000_000
  @problems "https://iana.org/assignments/http-problem-types#"

  plug(:match)
  plug(:dispatch)

  head "/:id" do
    offset(conn, id)
  end

  patch "/:id" do
    append(conn, id)
  end

  delete "/:id" do
    cancel(conn, id)
  end

  match _ do
    send_resp(conn, 404, "")
  end

  @doc "Ветка `PUT …/blob`: создание загрузки, если есть `Upload-Complete`; иначе `:plain`."
  def create(conn, ns_key, max) do
    with {:ok, complete} <- field(conn, "upload-complete", &boolean/1),
         {:ok, length} <- optional(conn, "upload-length") do
      if length != nil and length > max do
        conn
        |> limits(max, 86_400)
        |> put_resp_header("upload-complete", "?0")
        |> put_resp_header("kitsunebi-error", "too_large")
        |> json(413, %{error: "too_large"})
      else
        id = Uploads.create(ns_key, max, length, conn.assigns.traffic_issuer)
        location = "#{Address.base_url(conn)}/v1/uploads/#{id}"
        conn = inform_created(conn, location, max)
        :ok = Uploads.begin(id, 0, self())
        receive_part(conn, id, ns_key, complete, location)
      end
    else
      :absent -> :plain
      :invalid -> incomplete(conn, 400)
    end
  end

  defp offset(conn, id) do
    case Uploads.info(id) do
      {:ok, info} ->
        conn
        |> put_resp_header("upload-offset", Integer.to_string(info.offset))
        |> put_resp_header("upload-complete", boolean_value(info.complete))
        |> then(
          &if(info.length,
            do: put_resp_header(&1, "upload-length", Integer.to_string(info.length)),
            else: &1
          )
        )
        |> limits(info.max, info.max_age)
        |> put_resp_header("cache-control", "no-store")
        |> send_resp(204, "")

      :not_found ->
        send_resp(conn, 404, "")
    end
  end

  defp append(conn, id) do
    with :ok <- partial_upload?(conn),
         {:ok, offset} <- required(conn, "upload-offset", &integer/1),
         {:ok, complete} <- required(conn, "upload-complete", &boolean/1),
         {:ok, %{ns_key: ns_key, issuer: issuer}} <- Uploads.info(id) do
      conn = Traffic.attach(conn, issuer)

      case Uploads.begin(id, offset, self()) do
        :ok ->
          receive_part(conn, id, ns_key, complete, nil)

        {:conflict, expected} ->
          conn
          |> put_resp_header("upload-offset", Integer.to_string(expected))
          |> put_resp_header("upload-complete", "?0")
          |> problem(409, "mismatching-upload-offset", "смещение загрузки другое", %{
            "expected-offset" => expected,
            "provided-offset" => offset
          })

        # Загрузка уже закончена: повтор последнего дописывания получает тот же ответ (§ 8.2).
        {:completed, result} when complete and offset == result.size ->
          conn |> put_resp_header("upload-complete", "?1") |> json(201, Ingest.reply(result))

        {:completed, result} ->
          conn
          |> put_resp_header("upload-offset", Integer.to_string(result.size))
          |> put_resp_header("upload-complete", "?1")
          |> problem(409, "mismatching-upload-offset", "загрузка уже закончена", %{
            "expected-offset" => result.size,
            "provided-offset" => offset
          })

        :not_found ->
          send_resp(conn, 404, "")
      end
    else
      :not_found -> send_resp(conn, 404, "")
      :unsupported -> incomplete(conn, 415)
      _ -> incomplete(conn, 400)
    end
  end

  defp cancel(conn, id) do
    :ok = Uploads.cancel(id)
    send_resp(conn, 204, "")
  end

  # --- Приём байтов ---

  defp receive_part(conn, id, ns_key, complete, location) do
    case pump(conn, id) do
      {:ok, conn} when complete ->
        case Uploads.finish(id, self(), &Ingest.finish(ns_key, &1)) do
          {:ok, result} ->
            # Торрент большого файла считается сразу: первый `.torrent` не будет ждать.
            Task.start(fn -> Torrent.hashes(ns_key, result.hash) end)
            conn |> put_resp_header("upload-complete", "?1") |> json(201, Ingest.reply(result))

          {:error, :inconsistent_length} ->
            conn
            |> put_resp_header("upload-complete", "?0")
            |> problem(400, "inconsistent-upload-length", "размер загрузки не сходится")

          # S3 недоступен (Р345): байты приняты, загрузку можно завершить позже.
          {:error, :quota} ->
            quota_error(conn)

          {:error, :storage} ->
            conn
            |> put_resp_header("upload-complete", "?0")
            |> json(503, %{error: "storage_unavailable"})

          {:error, _} ->
            conn
            |> put_resp_header("upload-complete", "?0")
            |> json(500, %{error: "store_failed"})
        end

      {:ok, conn} ->
        {:ok, info} = Uploads.info(id)

        conn
        |> then(&if(location, do: put_resp_header(&1, "location", location), else: &1))
        |> put_resp_header("upload-offset", Integer.to_string(info.offset))
        |> put_resp_header("upload-complete", "?0")
        |> limits(info.max, info.max_age)
        |> send_resp(if(location, do: 201, else: 204), "")

      {:error, conn, :quota} ->
        quota_error(conn)

      {:error, conn, :bandwidth_unavailable} ->
        Traffic.unavailable(conn)

      {:error, conn, :too_large} ->
        conn
        |> put_resp_header("connection", "close")
        |> put_resp_header("upload-complete", "?0")
        |> put_resp_header("kitsunebi-error", "too_large")
        |> json(413, %{error: "too_large"})

      {:error, conn, :length_exceeded} ->
        conn
        |> put_resp_header("connection", "close")
        |> put_resp_header("upload-complete", "?0")
        |> problem(400, "inconsistent-upload-length", "байтов больше заявленного размера")

      # Связь оборвалась: принятое остаётся, клиент спросит смещение и продолжит.
      {:error, conn, _} ->
        conn
    end
  end

  defp quota_error(conn) do
    conn
    |> put_resp_header("connection", "close")
    |> put_resp_header("upload-complete", "?0")
    |> put_resp_header("kitsunebi-error", "publisher_quota_exceeded")
    |> json(507, %{error: "publisher_quota_exceeded"})
  end

  defp pump(conn, id) do
    case Traffic.read_body(conn,
           length: @read_length,
           read_length: @read_length,
           read_timeout: 60_000
         ) do
      {:more, data, conn} ->
        case Uploads.feed(id, self(), data) do
          :ok -> pump(conn, id)
          {:error, reason} -> {:error, conn, reason}
        end

      {:ok, data, conn} ->
        case Uploads.feed(id, self(), data) do
          :ok -> {:ok, conn}
          {:error, reason} -> {:error, conn, reason}
        end

      {:error, reason} ->
        {:error, conn, reason}
    end
  end

  # 104 — только клиенту той же версии черновика (§ 12): иначе он не поймёт ответ.
  defp inform_created(conn, location, max) do
    if get_req_header(conn, "upload-draft-interop-version") == [@interop] do
      inform(conn, 104, [
        {"location", location},
        {"upload-limit", "max-size=#{max}, max-age=86400"},
        {"upload-draft-interop-version", @interop}
      ])
    else
      conn
    end
  end

  # --- Поля (RFC 9651) ---

  defp partial_upload?(conn) do
    cond do
      get_req_header(conn, "content-encoding") != [] -> :unsupported
      match?(["application/partial-upload" <> _], get_req_header(conn, "content-type")) -> :ok
      true -> :unsupported
    end
  end

  defp field(conn, name, parse) do
    case get_req_header(conn, name) do
      [] -> :absent
      [value] -> parse.(value)
      _ -> :invalid
    end
  end

  defp required(conn, name, parse) do
    case field(conn, name, parse) do
      :absent -> :invalid
      other -> other
    end
  end

  defp optional(conn, name) do
    case field(conn, name, &integer/1) do
      :absent -> {:ok, nil}
      other -> other
    end
  end

  defp boolean(value) do
    case value |> String.split(";") |> hd() |> String.trim() do
      "?1" -> {:ok, true}
      "?0" -> {:ok, false}
      _ -> :invalid
    end
  end

  defp integer(value) do
    case value |> String.split(";") |> hd() |> String.trim() |> Integer.parse() do
      {n, ""} when n >= 0 and n < 1_000_000_000_000_000 -> {:ok, n}
      _ -> :invalid
    end
  end

  defp boolean_value(true), do: "?1"
  defp boolean_value(false), do: "?0"

  defp limits(conn, max, max_age),
    do: put_resp_header(conn, "upload-limit", "max-size=#{max}, max-age=#{max_age}")

  defp incomplete(conn, status) do
    conn |> put_resp_header("upload-complete", "?0") |> send_resp(status, "")
  end

  defp problem(conn, status, type, title, extra \\ %{}) do
    body = Map.merge(%{"type" => @problems <> type, "title" => title}, extra)

    conn
    |> put_resp_content_type("application/problem+json", nil)
    |> Traffic.respond(status, Jason.encode!(body))
  end

  defp json(conn, status, body) do
    conn
    |> put_resp_content_type("application/json")
    |> Traffic.respond(status, Jason.encode!(body))
  end
end

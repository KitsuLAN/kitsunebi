# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.HTTP.Node do
  @moduledoc """
  Узел целиком — для ядра KitsuLAN, его панели администратора (Р299). Паспорт — без неймспейса, с
  действием `node:usage`, `node:stats` или `node:settings` (`Kitsunebi.Passport.verify_node/2`):

  - `GET /v1/node/stats` (`node:stats`) — статистика узла (`Kitsunebi.Stats`), не старше минуты.
  - `POST /v1/node/usage` (`node:usage` или прежнее `node:stats`), тело `{"namespaces": [имя, …]}` — до 1000 имён: сколько
    файлов и байтов в каждом неймспейсе подписанта паспорта (Р300).
  - `GET /v1/node/settings` и `PUT` (`node:settings`) — настройки узла (`Kitsunebi.Settings`):
    `{"max_bytes": байты | null}` — бюджет (`null` — 90 % диска); в ответе ещё бюджет в действии
    (`budget_bytes`) и размер диска.

  Паспорт — только в заголовке (`Authorization: Bearer` или `Kitsunebi-Passport`): из строки запроса
  он попал бы в журналы. Край KitsuLAN эти адреса наружу не пускает — ядро ходит по внутреннему.
  """

  use Plug.Router

  alias Kitsunebi.{Bandwidth, Follow, Passport, Quota, Replication, Settings, Stats, Updates}

  plug(:match)
  plug(:dispatch)

  post "/retention/:issuer/:ns/branches/:branch/runs/:id/:action"
       when action in ["trial", "plan", "apply"] do
    check = fn ->
      case authorize(conn, "node:settings") do
        {:error, :forbidden} when action in ["plan", "apply"] ->
          Passport.verify_retention(token(conn), issuer, ns, branch)

        result ->
          result
      end
    end

    with {:ok, claims} <- check.(),
         true <- issuer in Passport.trusted_issuers() do
      authorized = fn ->
        match?({:ok, ^claims}, check.()) and
          issuer in Passport.trusted_issuers()
      end

      Kitsunebi.HTTP.SnapshotRules.confirm(
        conn,
        issuer,
        ns,
        branch,
        id,
        action,
        {:admin, claims["iss"]},
        authorized,
        if(claims["action"] == "node:retention", do: {:policy, claims["etag"]})
      )
    else
      false -> deny(conn, :forbidden)
      {:error, reason} -> deny(conn, reason)
    end
  end

  match "/retention/:issuer/:ns/*path" do
    with {:ok, claims} <- authorize(conn, "node:settings"),
         true <- issuer in Passport.trusted_issuers() do
      Kitsunebi.HTTP.SnapshotRules.handle(conn, issuer, ns, path, claims["iss"])
    else
      false -> deny(conn, :forbidden)
      {:error, reason} -> deny(conn, reason)
    end
  end

  post "/snapshots/:ns/:branch/preview" do
    with {:ok, _} <- authorize(conn, "node:settings"),
         [token] <- get_req_header(conn, "kitsunebi-snapshot-passport") do
      Kitsunebi.HTTP.Snapshots.preview(conn, token, ns, branch, :admin)
    else
      {:error, reason} -> deny(conn, reason)
      _ -> deny(conn, :invalid)
    end
  end

  get "/stats" do
    with {:ok, _} <- authorize(conn, "node:stats") do
      json(conn, 200, Stats.get())
    else
      {:error, reason} -> deny(conn, reason)
    end
  end

  post "/usage" do
    with {:ok, claims} <- authorize(conn, "node:usage"),
         {:ok, body, conn} <- Plug.Conn.read_body(conn, length: 300_000),
         {:ok, %{"namespaces" => names}} when is_list(names) <- Jason.decode(body),
         true <- length(names) <= Stats.max_namespaces(),
         true <- Enum.all?(names, &(is_binary(&1) and &1 != "" and byte_size(&1) <= 256)) do
      json(conn, 200, Stats.usage(claims["iss"], Enum.uniq(names)))
    else
      {:error, reason} when reason in [:invalid, :expired, :forbidden] -> deny(conn, reason)
      _ -> error(conn, 400, "bad_request")
    end
  end

  get "/traffic" do
    with {:ok, claims} <- authorize(conn, "node:usage") do
      traffic(conn, claims["iss"])
    else
      {:error, reason} -> deny(conn, reason)
    end
  end

  get "/traffic/all" do
    with {:ok, _} <- authorize(conn, "node:stats") do
      traffic(conn, :all)
    else
      {:error, reason} -> deny(conn, reason)
    end
  end

  defp traffic(conn, who) do
    case Kitsunebi.Traffic.report(who) do
      :unavailable -> error(conn, 503, "traffic_unavailable")
      result -> json(conn, 200, result)
    end
  end

  get "/bandwidth" do
    with {:ok, claims} <- authorize(conn, "node:usage") do
      json(conn, 200, Bandwidth.report(claims["iss"]))
    else
      {:error, reason} -> deny(conn, reason)
    end
  end

  get "/bandwidth/all" do
    with {:ok, _} <- authorize(conn, "node:settings") do
      json(conn, 200, Bandwidth.report(:all))
    else
      {:error, reason} -> deny(conn, reason)
    end
  end

  put "/bandwidth/all" do
    with {:ok, _} <- authorize(conn, "node:settings"),
         {:ok, body, conn} <- Plug.Conn.read_body(conn, length: 2048),
         {:ok, %{"incoming_bytes_per_second" => i, "outgoing_bytes_per_second" => o} = params} <-
           Jason.decode(body),
         true <- valid_rate?(i) and valid_rate?(o),
         {key, weight} <-
           bandwidth_target(
             Map.drop(params, ["incoming_bytes_per_second", "outgoing_bytes_per_second"])
           ),
         true <- is_integer(weight) and weight in 1..100 do
      rule = %{
        incoming_bytes_per_second: i,
        outgoing_bytes_per_second: o,
        weight: weight
      }

      rule = if key == "*", do: Map.put(rule, :policy, params["policy"]), else: rule

      case Bandwidth.set(key, rule) do
        :unavailable -> error(conn, 503, "bandwidth_unavailable")
        result -> json(conn, 200, result)
      end
    else
      {:error, reason} when reason in [:invalid, :expired, :forbidden] -> deny(conn, reason)
      _ -> error(conn, 400, "bad_request")
    end
  end

  defp valid_rate?(n), do: is_nil(n) or (is_integer(n) and n in 1024..1_000_000_000_000)

  defp bandwidth_target(%{"scope" => "node", "policy" => mode} = p)
       when map_size(p) == 2 and mode in ["weighted", "equal", "strict"], do: {"*", 1}

  defp bandwidth_target(%{"scope" => "shared", "weight" => w} = p) when map_size(p) == 2,
    do: {"", w}

  defp bandwidth_target(%{"scope" => "publisher", "issuer" => key, "weight" => w} = p)
       when map_size(p) == 3 and is_binary(key) do
    if key in (Passport.trusted_issuers() ++ Follow.issuers()), do: {key, w}
  end

  defp bandwidth_target(_), do: nil

  get "/replicas" do
    with {:ok, _} <- authorize(conn, "node:stats") do
      json(conn, 200, %{groups: Kitsunebi.ReleaseGroup.report()})
    else
      {:error, reason} -> deny(conn, reason)
    end
  end

  get "/replication" do
    with {:ok, claims} <- authorize(conn, "node:usage") do
      replication(conn, claims["iss"])
    else
      {:error, reason} -> deny(conn, reason)
    end
  end

  get "/replication/all" do
    with {:ok, _} <- authorize(conn, "node:settings") do
      replication(conn, :all)
    else
      {:error, reason} -> deny(conn, reason)
    end
  end

  put "/replication/all" do
    with {:ok, _} <- authorize(conn, "node:settings"),
         {:ok, body, conn} <- Plug.Conn.read_body(conn, length: 2048),
         {:ok, %{"issuer" => issuer, "mode" => mode, "min_seeders" => minimum} = params}
         when map_size(params) == 3 <- Jason.decode(body),
         true <- is_binary(issuer) and issuer in (Passport.trusted_issuers() ++ Follow.issuers()),
         true <- mode in ["standard", "verified", "keep"],
         true <- is_nil(minimum) or (is_integer(minimum) and minimum in 1..10) do
      case Replication.configure(issuer, mode, minimum) do
        :ok -> replication(conn, issuer)
        _ -> error(conn, 503, "storage_unavailable")
      end
    else
      {:error, reason} when reason in [:invalid, :expired, :forbidden] -> deny(conn, reason)
      _ -> error(conn, 400, "bad_request")
    end
  end

  defp replication(conn, who) do
    case Replication.report(who) do
      :reader_unavailable -> error(conn, 503, "storage_unavailable")
      report -> json(conn, 200, report)
    end
  end

  get "/quota" do
    with {:ok, claims} <- authorize(conn, "node:usage") do
      json(conn, 200, Quota.get(claims["iss"]))
    else
      {:error, reason} -> deny(conn, reason)
    end
  end

  get "/quotas" do
    with {:ok, _} <- authorize(conn, "node:settings") do
      case Quota.report() do
        :reader_unavailable -> error(conn, 503, "storage_unavailable")
        result -> json(conn, 200, result)
      end
    else
      {:error, reason} -> deny(conn, reason)
    end
  end

  put "/quotas" do
    with {:ok, _} <- authorize(conn, "node:settings"),
         {:ok, body, conn} <- Plug.Conn.read_body(conn, length: 300_000),
         {:ok, %{"issuer" => issuer, "max_bytes" => limit} = params} <- Jason.decode(body),
         true <- is_binary(issuer) and issuer in (Passport.trusted_issuers() ++ Follow.issuers()),
         true <- is_nil(limit) or (is_integer(limit) and limit in 0..9_223_372_036_854_775_807),
         names = Map.get(params, "namespaces", []),
         true <- is_list(names) and length(names) <= Stats.max_namespaces(),
         true <- Enum.all?(names, &(is_binary(&1) and byte_size(&1) in 1..256)),
         %{issuer: ^issuer} = result <- Quota.configure(issuer, limit, Enum.uniq(names)) do
      json(conn, 200, result)
    else
      {:error, reason} when reason in [:invalid, :expired, :forbidden] -> deny(conn, reason)
      _ -> error(conn, 400, "bad_request")
    end
  end

  get "/knd1/releases" do
    with {:ok, _} <- authorize(conn, "node:settings"),
         cursor = fetch_query_params(conn).query_params["after"] || "0",
         true <- is_binary(cursor) and byte_size(cursor) <= 19,
         {id, ""} when id in 0..9_223_372_036_854_775_807 <- Integer.parse(cursor) do
      json(conn, 200, %{releases: Updates.Queue.releases(id)})
    else
      {:error, reason} -> deny(conn, reason)
      _ -> error(conn, 400, "bad_request")
    end
  end

  post "/knd1/releases/:id/:action" do
    with {:ok, _} <- authorize(conn, "node:settings"),
         true <- action in ["generate", "retry", "cancel"] and byte_size(id) <= 19,
         {key, ""} when key in 1..9_223_372_036_854_775_807 <- Integer.parse(id),
         :ok <- Updates.command(key, action) do
      json(conn, if(action == "cancel", do: 200, else: 202), %{id: key, action: action})
    else
      {:error, reason} when reason in [:invalid, :expired, :forbidden] -> deny(conn, reason)
      {:error, :disabled} -> error(conn, 409, "generation_disabled")
      {:error, :busy} -> error(conn, 409, "already_pending")
      {:error, :stale} -> error(conn, 409, "stale_release")
      {:error, _} -> error(conn, 503, "unavailable")
      _ -> error(conn, 400, "bad_request")
    end
  end

  get "/knd1" do
    with {:ok, _} <- authorize(conn, "node:settings") do
      json(conn, 200, Updates.configuration())
    else
      {:error, reason} -> deny(conn, reason)
    end
  end

  put "/knd1" do
    with {:ok, _} <- authorize(conn, "node:settings"),
         {:ok, body, conn} <- Plug.Conn.read_body(conn, length: 1024),
         {:ok, %{"automatic" => enabled} = data} when map_size(data) == 1 and is_boolean(enabled) <-
           Jason.decode(body),
         {:ok, result} <- Updates.set_automatic(enabled) do
      json(conn, 200, result)
    else
      {:error, reason} when reason in [:invalid, :expired, :forbidden] -> deny(conn, reason)
      {:error, :disabled} -> error(conn, 409, "generation_disabled")
      _ -> error(conn, 400, "bad_request")
    end
  end

  get "/resources" do
    with {:ok, _} <- authorize(conn, "node:settings") do
      json(conn, 200, Kitsunebi.Resources.report())
    else
      {:error, reason} -> deny(conn, reason)
    end
  end

  post "/resources/reload" do
    with {:ok, _} <- authorize(conn, "node:settings") do
      case Kitsunebi.Resources.reload() do
        {:ok, report} -> json(conn, 200, report)
        {:error, msg} -> json(conn, 400, %{error: "bad_config", detail: msg})
      end
    else
      {:error, reason} -> deny(conn, reason)
    end
  end

  put "/resources" do
    with {:ok, _} <- authorize(conn, "node:settings"),
         {:ok, body, conn} <- Plug.Conn.read_body(conn, length: 4096),
         {:ok, params} <- Jason.decode(body),
         {:ok, result} <- Kitsunebi.Resources.configure(params) do
      json(conn, 200, result)
    else
      :file_managed -> error(conn, 409, "file_managed")
      {:error, reason} when reason in [:invalid, :expired, :forbidden] -> deny(conn, reason)
      _ -> error(conn, 400, "bad_request")
    end
  end

  get "/settings" do
    with {:ok, _} <- authorize(conn, "node:settings") do
      json(conn, 200, Stats.settings())
    else
      {:error, reason} -> deny(conn, reason)
    end
  end

  put "/settings" do
    with {:ok, _} <- authorize(conn, "node:settings"),
         {:ok, body, conn} <- Plug.Conn.read_body(conn, length: 1024),
         {:ok, %{"max_bytes" => max}} <- Jason.decode(body),
         true <- is_nil(max) or (is_integer(max) and max > 0) do
      :ok = Settings.put_max_bytes(max)
      Stats.forget()
      json(conn, 200, Stats.settings())
    else
      {:error, reason} when reason in [:invalid, :expired, :forbidden] -> deny(conn, reason)
      _ -> error(conn, 400, "bad_request")
    end
  end

  match _ do
    send_resp(conn, 404, "")
  end

  defp authorize(conn, action), do: Passport.verify_node(token(conn), action)

  defp token(conn) do
    List.first(get_req_header(conn, "kitsunebi-passport")) ||
      case get_req_header(conn, "authorization") do
        ["Bearer " <> token] -> token
        _ -> nil
      end
  end

  defp deny(conn, :expired), do: error(conn, 401, "passport_expired")
  defp deny(conn, :forbidden), do: error(conn, 403, "passport_forbidden")
  defp deny(conn, _), do: error(conn, 401, "passport_invalid")

  defp error(conn, status, code),
    do: conn |> put_resp_header("kitsunebi-error", code) |> json(status, %{error: code})

  defp json(conn, status, body) do
    conn
    |> put_resp_content_type("application/json")
    |> put_resp_header("cache-control", "no-store")
    |> send_resp(status, Jason.encode!(body))
  end
end

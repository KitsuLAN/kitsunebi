# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.HTTP.Snapshots do
  @moduledoc false
  import Plug.Conn
  alias Kitsunebi.{Quota, Snapshots}

  # В отличие от чтения истории не регистрируем старые пространства
  # через Quota.bind. Проверка не создаёт строк даже для пустой ветви.
  def preview(conn, token, ns, branch, scope),
    do: manage(conn, token, ns, branch, "snapshot:preview", scope)

  def manage(conn, token, ns, branch, action, scope \\ :publisher) do
    conn = put_resp_header(conn, "cache-control", "private, no-store")

    with {:ok, claims} <- Kitsunebi.Passport.snapshot(token, action, ns, branch),
         true <- Snapshots.valid?(branch) do
      case read_body(conn, length: if(action == "snapshot:prune", do: 131_072, else: 65536)) do
        {:ok, bytes, conn} ->
          case Jason.decode(bytes) do
            {:ok, policy} when is_map(policy) ->
              key = Kitsunebi.Index.ns_key(claims["iss"], ns)

              result =
                case action do
                  "snapshot:preview" ->
                    Kitsunebi.SnapshotPreview.run(key, branch, policy, scope)

                  "snapshot:pin" ->
                    Kitsunebi.SnapshotRetention.pin(key, branch, claims, policy)

                  "snapshot:prune" ->
                    Kitsunebi.SnapshotRetention.prune(key, branch, claims, policy)
                end

              respond(conn, result)

            _ ->
              error(conn, 400, :bad_request)
          end

        {:more, _, conn} ->
          error(conn, 413, :preview_limit)

        _ ->
          error(conn, 400, :bad_request)
      end
    else
      false -> error(conn, 400, :bad_request)
      {:error, :expired} -> error(conn, 401, :passport_expired)
      {:error, :forbidden} -> error(conn, 403, :passport_forbidden)
      _ -> error(conn, 401, :passport_invalid)
    end
  end

  def handle(conn, claims, ns, branch, request) do
    key = Quota.bind(claims["iss"], ns)

    cond do
      not is_nil(branch) and not Snapshots.valid?(branch) ->
        error(conn, 400, :bad_request)

      request == :events ->
        events(fetch_query_params(conn), claims, key, branch)

      request == :publish ->
        publish(conn, claims, key, branch)

      true ->
        respond(conn, dispatch(fetch_query_params(conn), claims, key, branch, request))
    end
  end

  defp events(conn, claims, key, branch) do
    cursor =
      case get_req_header(conn, "last-event-id") do
        [] -> Map.get(conn.query_params, "after")
        [id] -> id
        _ -> :invalid
      end

    parsed =
      case cursor do
        nil -> {:ok, nil}
        "0" -> {:ok, 0}
        text -> number(text)
      end

    cond do
      claims["exp"] <= System.system_time(:second) ->
        error(conn, 401, :passport_expired)

      parsed == {:error, :bad_request} ->
        error(conn, 400, :bad_request)

      true ->
        {:ok, after_revision} = parsed
        Kitsunebi.HTTP.SnapshotStream.open(conn, claims, key, branch, after_revision)
    end
  end

  defp respond(conn, result) do
    case result do
      {:ok, item} ->
        json(conn, 200, item)

      {:created, item} ->
        json(conn, 201, item)

      {:replay, item} ->
        json(conn, 200, item)

      {:conflict, revision} ->
        json(conn, 409, %{error: "revision_conflict", current: revision})

      {:error, :forbidden} ->
        error(conn, 403, :passport_forbidden)

      {:error, :not_found} ->
        error(conn, 404, :not_found)

      {:error, reason} when reason in [:operation_reused, :public_namespace] ->
        error(conn, 409, reason)

      {:error, reason} when reason in [:missing_object, :manifest_limit, :bad_manifest] ->
        error(conn, 422, reason)

      {:error, :storage_full} ->
        error(conn, 507, :storage_full)

      {:error, :operation_removed} ->
        error(conn, 410, :operation_removed)

      {:error, :backup_required} ->
        error(conn, 403, :backup_required)

      {:error, :history_changed} ->
        error(conn, 409, :history_changed)

      {:error, :preview_limit} ->
        error(conn, 413, :preview_limit)

      {:error, :busy} ->
        error(conn, 503, :busy)

      {:error, :bad_request} ->
        error(conn, 400, :bad_request)

      _ ->
        error(conn, 500, :storage_error)
    end
  end

  defp dispatch(conn, claims, ns, _, :branches) do
    cursor = Map.get(conn.query_params, "after", "")

    if cursor == "" or Snapshots.valid?(cursor),
      do: {:ok, Snapshots.branches(ns, claims["branch"], cursor)},
      else: {:error, :bad_request}
  end

  defp dispatch(_, _, ns, branch, :head), do: Snapshots.get(ns, branch, 0)

  defp dispatch(_, _, ns, branch, {:revision, text}) do
    with {:ok, rev} <- number(text), do: Snapshots.get(ns, branch, rev)
  end

  defp dispatch(conn, _, ns, branch, :history) do
    case Map.fetch(conn.query_params, "before") do
      :error ->
        {:ok, Snapshots.history(ns, branch, 0)}

      {:ok, text} ->
        with {:ok, rev} <- number(text), do: {:ok, Snapshots.history(ns, branch, rev)}
    end
  end

  # Preserve Bandit's read state even for malformed or oversized bodies.
  defp publish(conn, claims, ns, branch) do
    case read_body(conn, length: 4096) do
      {:ok, body, conn} ->
        case Jason.decode(body) do
          {:ok, doc} -> respond(conn, Snapshots.publish(ns, branch, claims, doc))
          _ -> error(conn, 400, :bad_request)
        end

      {:more, _, conn} ->
        error(conn, 400, :bad_request)

      {:error, _} ->
        error(conn, 400, :bad_request)
    end
  end

  defp number(text) do
    if is_binary(text) and byte_size(text) <= 19 and Regex.match?(~r/\A[1-9][0-9]*\z/, text) and
         String.to_integer(text) <= 9_223_372_036_854_775_807,
       do: {:ok, String.to_integer(text)},
       else: {:error, :bad_request}
  end

  defp error(conn, status, code) do
    conn
    |> put_resp_header("kitsunebi-error", Atom.to_string(code))
    |> json(status, %{error: code})
  end

  defp json(conn, status, body),
    do:
      conn |> put_resp_content_type("application/json") |> send_resp(status, Jason.encode!(body))
end

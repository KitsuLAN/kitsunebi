# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.HTTP.SnapshotRules do
  @moduledoc false
  import Plug.Conn
  alias Kitsunebi.{Index, Passport, SnapshotApply, SnapshotRules, Snapshots}

  def publisher(%{method: "POST"} = conn, token, ns, ["branches", branch, "runs", id, "apply"]) do
    case Passport.snapshot(token, "retention:apply", ns, branch) do
      {:ok, claims} ->
        authorized = fn ->
          Passport.snapshot(token, "retention:apply", ns, branch) == {:ok, claims}
        end

        confirm(
          conn,
          claims["iss"],
          ns,
          branch,
          id,
          "apply",
          {:publisher, claims["iss"]},
          authorized,
          claims["resource"]
        )

      _ ->
        error(conn, 403, :passport_forbidden)
    end
  end

  def publisher(conn, token, ns, path) do
    branch =
      case path do
        ["branches", name | _] -> name
        _ -> "*"
      end

    case Passport.snapshot(token, "retention:read", ns, branch) do
      {:ok, claims} -> handle(conn, claims["iss"], ns, path, nil)
      {:error, :expired} -> error(conn, 401, :passport_expired)
      {:error, :forbidden} -> error(conn, 403, :passport_forbidden)
      _ -> error(conn, 401, :passport_invalid)
    end
  end

  def confirm(conn, issuer, ns, branch, id, action, actor, authorized, resource \\ nil) do
    with true <- byte_size(ns) in 1..256 and Snapshots.valid?(branch) and byte_size(id) == 22,
         {:ok, bytes, conn} <- read_body(conn, length: 8192),
         {:ok, body} when is_map(body) <- Jason.decode(bytes) do
      key = Index.ns_key(issuer, ns)

      result =
        cond do
          not allowed_resource?(resource, action, body) -> {:error, :passport_forbidden}
          action == "trial" -> Kitsunebi.SnapshotTrial.run(key, branch, id, body, authorized)
          action == "plan" -> SnapshotApply.plan(key, branch, id, body, authorized)
          action == "apply" -> SnapshotApply.execute(key, branch, id, body, actor, authorized)
        end

      respond(conn, result)
    else
      {:more, _, conn} -> error(conn, 413, :too_large)
      _ -> error(conn, 400, :bad_request)
    end
  end

  defp allowed_resource?(nil, _, _), do: true
  defp allowed_resource?({:policy, tag}, "plan", body), do: body["etag"] == tag
  defp allowed_resource?({:policy, tag}, "apply", %{"receipt" => %{"etag" => tag}}), do: true
  defp allowed_resource?(plan, "apply", body) when is_binary(plan), do: plan == body["plan"]
  defp allowed_resource?(_, _, _), do: false

  def handle(conn, issuer, ns, path, actor) do
    key = Index.ns_key(issuer, ns)

    case path do
      ["default" | rest] when byte_size(ns) in 1..256 ->
        dispatch(conn, key, "", rest, actor)

      ["branches", branch | rest] when byte_size(ns) in 1..256 ->
        if Snapshots.valid?(branch),
          do: dispatch(conn, key, branch, rest, actor),
          else: error(conn, 400, :bad_request)

      _ ->
        error(conn, 404, :not_found)
    end
  end

  defp dispatch(%{method: "GET"} = conn, key, branch, ["runs"], _) do
    conn = fetch_query_params(conn)

    respond(
      conn,
      Kitsunebi.SnapshotRuns.list(key, branch, Map.get(conn.query_params, "after", ""))
    )
  end

  defp dispatch(%{method: "GET"} = conn, key, branch, [], _) do
    rule = SnapshotRules.get(key, branch)
    next = Kitsunebi.SnapshotScheduler.next_window(rule, System.system_time(:second))

    respond(
      conn,
      {:ok, Map.merge(rule, %{next_window: next, activation: SnapshotApply.settings(key, rule)})}
    )
  end

  defp dispatch(%{method: "POST"} = conn, key, branch, ["preview"], _) do
    conn = fetch_query_params(conn)
    cursor = Map.get(conn.query_params, "after", "")

    if cursor == "" or (branch == "" and Snapshots.valid?(cursor)) do
      respond(conn, SnapshotRules.preview(key, branch, cursor))
    else
      error(conn, 400, :bad_request)
    end
  end

  defp dispatch(conn, _, _, _, nil), do: error(conn, 403, :passport_forbidden)

  defp dispatch(%{method: "POST"} = conn, key, branch, ["enable"], actor) do
    with [tag] <- get_req_header(conn, "if-match"),
         [] <- get_req_header(conn, "if-none-match"),
         {:ok, bytes, conn} <- read_body(conn, length: 1024),
         {:ok, body} <- Jason.decode(bytes) do
      respond(conn, SnapshotApply.enable(key, branch, actor, tag, body))
    else
      [] -> error(conn, 428, :precondition_required)
      _ -> error(conn, 400, :bad_request)
    end
  end

  defp dispatch(%{method: "PUT"} = conn, key, branch, [], actor) do
    with {:ok, bytes, conn} <- read_body(conn, length: 8192),
         {:ok, rule} when is_map(rule) <- Jason.decode(bytes) do
      change(conn, key, branch, actor, rule)
    else
      {:more, _, conn} -> error(conn, 413, :too_large)
      _ -> error(conn, 400, :bad_request)
    end
  end

  defp dispatch(%{method: "POST"} = conn, key, branch, [action], actor)
       when action in ["pause", "resume"] do
    change(conn, key, branch, actor, if(action == "pause", do: :pause, else: :resume))
  end

  defp dispatch(conn, _, _, _, _), do: error(conn, 404, :not_found)

  defp change(conn, key, branch, actor, op) do
    case {get_req_header(conn, "if-match"), get_req_header(conn, "if-none-match")} do
      {[], ["*"]} -> respond(conn, SnapshotRules.change(key, branch, actor, :create, op))
      {[tag], []} -> respond(conn, SnapshotRules.change(key, branch, actor, tag, op))
      {[], []} -> error(conn, 428, :precondition_required)
      _ -> error(conn, 400, :bad_request)
    end
  end

  defp respond(conn, {:ok, result}) do
    conn =
      if Map.has_key?(result, :etag) and not Map.has_key?(result, :branches),
        do: put_resp_header(conn, "etag", result.etag),
        else: conn

    json(conn, 200, result)
  end

  defp respond(conn, {:error, reason}) do
    status =
      case reason do
        :precondition_failed -> 412
        :bad_request -> 400
        :storage_full -> 507
        :retention_disabled -> 403
        r when r in [:review_required, :already_applied, :no_changes] -> 409
        :passport_forbidden -> 403
        :backup_invalid -> 403
        r when r in [:backup_expired, :backup_stale, :report_required] -> 409
        :busy -> 503
        :preview_limit -> 413
        r when r in [:history_changed, :rule_changed, :missing_object] -> 409
        _ -> 500
      end

    error(conn, status, if(status == 500, do: :storage_error, else: reason))
  end

  defp error(conn, status, code),
    do:
      conn
      |> put_resp_header("kitsunebi-error", Atom.to_string(code))
      |> json(status, %{error: code})

  defp json(conn, status, data) do
    conn
    |> put_resp_header("cache-control", "private, no-store")
    |> put_resp_content_type("application/json")
    |> send_resp(status, Jason.encode!(data))
  end
end

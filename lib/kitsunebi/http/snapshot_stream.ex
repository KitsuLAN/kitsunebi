# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.HTTP.SnapshotStream do
  @moduledoc false
  import Plug.Conn
  alias Kitsunebi.{Passport, SnapshotEvents, Snapshots}
  @heartbeat 15_000

  def open(conn, claims, ns, branch, cursor) do
    # Регистрация до первого чтения закрывает окно между историей и подпиской.
    SnapshotEvents.subscribe({ns, branch}, fn subscription ->
      conn =
        conn
        |> put_resp_content_type("text/event-stream")
        |> put_resp_header("cache-control", "private, no-store, no-transform")
        |> put_resp_header("x-accel-buffering", "no")
        |> send_chunked(200)

      state = %{
        ns: ns,
        branch: branch,
        sub: subscription,
        issuer: claims["iss"],
        heartbeat: Application.get_env(:kitsunebi, :snapshot_heartbeat_ms, @heartbeat),
        expiry: claims["exp"] * 1000
      }

      case chunk(conn, ": connected\n\n") do
        {:ok, conn} -> loop(conn, state, cursor)
        {:error, _} -> conn
      end
    end)
  end

  defp active?(s),
    do: s.expiry > System.system_time(:millisecond) and s.issuer in Passport.trusted_issuers()

  defp loop(conn, s, cursor) do
    with true <- active?(s),
         events = Snapshots.events(s.ns, s.branch, cursor),
         {:ok, conn, last} <- emit(conn, s, events, cursor || 0) do
      left = s.expiry - System.system_time(:millisecond)

      if left > 0 do
        case SnapshotEvents.wait(s.sub, min(left, s.heartbeat)) do
          :changed ->
            loop(conn, s, last)

          :timeout ->
            # Повторно читаем историю и при потере сигнала после фиксации.
            with true <- active?(s), {:ok, conn} <- chunk(conn, ": keepalive\n\n") do
              loop(conn, s, last)
            else
              _ -> conn
            end
        end
      else
        conn
      end
    else
      false -> conn
      {:stop, conn} -> conn
    end
  end

  defp emit(conn, _, [], last), do: {:ok, conn, last}

  defp emit(conn, s, [{kind, item} | rest], _) do
    data = [
      "id: ",
      Integer.to_string(item.revision),
      "\nevent: ",
      Atom.to_string(kind),
      "\ndata: ",
      Jason.encode_to_iodata!(item),
      "\n\n"
    ]

    with true <- active?(s), {:ok, next} <- chunk(conn, data) do
      emit(next, s, rest, item.revision)
    else
      _ -> {:stop, conn}
    end
  end
end

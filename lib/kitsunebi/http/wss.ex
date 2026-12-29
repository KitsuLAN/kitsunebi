# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.HTTP.WSS do
  @moduledoc "KNW1. Multiplexed public verified ranges over Bandit."
  @behaviour WebSock
  alias Kitsunebi.{Store, Traffic, Verified}
  import Plug.Conn

  @limit 4 * 1024 * 1024
  @timeout 30_000

  def upgrade(conn, before_read \\ fn -> :ok end) do
    cond do
      not Application.get_env(:kitsunebi, :wss, false) ->
        send_resp(conn, 404, "")

      Enum.any?(
        ["origin", "authorization", "kitsunebi-passport"],
        &(get_req_header(conn, &1) != [])
      ) or conn.query_string != "" ->
        send_resp(conn, 403, "")

      get_req_header(conn, "upgrade") != ["websocket"] ->
        send_resp(conn, 426, "")

      true ->
        opts = [
          timeout: 60_000,
          max_frame_size: 64,
          max_fragmented_message_size: 64,
          compress: false
        ]

        upgrade_adapter(conn, :websocket, {__MODULE__, before_read, opts})
    end
  end

  @impl true
  def init(hook), do: {:ok, %{last: 0, jobs: %{}, before_read: hook}}

  @impl true
  def handle_in(
        {<<"KNW1", 1, id::64, hash::binary-size(32), first::64, len::32>>, [opcode: :binary]},
        %{last: last} = state
      )
      when id > last do
    state = %{state | last: id}

    cond do
      len == 0 or len > @limit -> reply(id, 416, "", state)
      map_size(state.jobs) >= 8 -> reply(id, 429, "", state)
      true -> start(state, id, hash, first, len)
    end
  end

  def handle_in({<<"KNW1", 2, id::64>>, [opcode: :binary]}, state) do
    {:ok, stop_job(state, id)}
  end

  def handle_in(_, state), do: {:stop, :normal, 1002, state}

  defp start(%{before_read: hook} = state, id, hash, first, len) do
    task =
      Task.Supervisor.async_nolink(__MODULE__.Tasks, fn ->
        hook.()
        fetch(hash, first, len)
      end)

    timer = Process.send_after(self(), {:expired, id}, @timeout)
    {:ok, put_in(state, [:jobs, id], {task, timer})}
  rescue
    RuntimeError -> reply(id, 429, "", state)
  end

  defp fetch(hash, first, len) do
    with {:ok, ns} <- Store.public_ns(hash),
         {:ok, %{size: size}} <- Store.stat(ns, hash),
         true <- first + len <= size,
         {:ok, r} <- Verified.encode(ns, hash, size, first, first + len - 1),
         issuer = Traffic.public(hash),
         :ok <- Traffic.reserve_frame(issuer, r.length + 15),
         body = r.body |> Enum.to_list() |> IO.iodata_to_binary(),
         {:ok, ^ns} <- Store.public_ns(hash) do
      {200, issuer, body}
    else
      false -> 416
      :unavailable -> 503
      _ -> 404
    end
  end

  defp stop_job(state, id) do
    case Map.pop(state.jobs, id) do
      {nil, _} ->
        state

      {{task, timer}, jobs} ->
        Process.cancel_timer(timer)
        Task.shutdown(task, :brutal_kill)
        %{state | jobs: jobs}
    end
  end

  @impl true
  def handle_info({:expired, id}, state) do
    if Map.has_key?(state.jobs, id),
      do: reply(id, 504, "", stop_job(state, id)),
      else: {:ok, state}
  end

  def handle_info({:DOWN, ref, :process, _, _}, state), do: finish(ref, 503, state)
  def handle_info({ref, result}, state) when is_reference(ref), do: finish(ref, result, state)
  def handle_info(_, state), do: {:ok, state}

  defp finish(ref, result, state) do
    case Enum.find(state.jobs, fn {_, {task, _}} -> task.ref == ref end) do
      nil ->
        {:ok, state}

      {id, {_, timer}} ->
        Process.cancel_timer(timer)
        Process.demonitor(ref, [:flush])
        state = %{state | jobs: Map.delete(state.jobs, id)}

        case result do
          {200, issuer, data} ->
            Traffic.record_frame(issuer, byte_size(data) + 15)
            reply(id, 200, data, state)

          status ->
            reply(id, status, "", state)
        end
    end
  end

  defp reply(id, status, data, state),
    do: {:push, {:binary, <<"KNW1", 3, id::64, status::16, data::binary>>}, state}

  @impl true
  def terminate(_, state), do: Enum.each(Map.keys(state.jobs), &stop_job(state, &1))
end

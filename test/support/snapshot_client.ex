# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.SnapshotClient do
  @moduledoc "HTTP/1.1 клиент тестов и замеров SSE. Принимает события независимо от границ TCP."
  alias Mint.HTTP

  def connect(url, token) do
    %{host: host, port: port, path: path} = URI.parse(url)
    {:ok, http} = HTTP.connect(:http, host, port, mode: :passive, protocols: [:http1])

    %{
      http: http,
      path: path,
      auth: [{"authorization", "Bearer " <> token}],
      buffer: "",
      done: false,
      headers: [],
      count: 0
    }
  end

  def close(c), do: HTTP.close(c.http)

  def stats(c) do
    {:ok, stat} = :inet.getstat(HTTP.get_socket(c.http), [:send_oct, :recv_oct])
    %{requests: c.count, sent: stat[:send_oct], received: stat[:recv_oct]}
  end

  def stream(c, cursor \\ nil) do
    headers = if is_nil(cursor), do: [], else: [{"last-event-id", to_string(cursor)}]
    c = get(c, "/events", [{"accept", "text/event-stream"} | headers])
    {": connected", c} = frame(c)
    c
  end

  def poll(c) do
    c = get(c, "", [])
    c = finish(c)
    {Jason.decode!(c.buffer), c}
  end

  defp get(c, suffix, headers) do
    {:ok, http, _} = HTTP.request(c.http, "GET", c.path <> suffix, c.auth ++ headers, nil)
    %{c | http: http, buffer: "", done: false, headers: [], count: c.count + 1}
  end

  defp finish(%{done: true} = c), do: c
  defp finish(c), do: finish(recv(c))

  defp recv(c) do
    {:ok, http, messages} = HTTP.recv(c.http, 0, 20_000)

    Enum.reduce(messages, %{c | http: http}, fn
      {:status, _, 200}, acc -> acc
      {:headers, _, h}, acc -> %{acc | headers: h}
      {:data, _, bytes}, acc -> %{acc | buffer: acc.buffer <> bytes}
      {:done, _}, acc -> %{acc | done: true}
    end)
  end

  def frame(c) do
    case :binary.split(c.buffer, "\n\n") do
      [raw, rest] -> {raw, %{c | buffer: rest}}
      [""] when c.done -> {:done, c}
      [_] when c.done -> raise "incomplete event"
      [_] -> frame(recv(c))
    end
  end

  def event(c) do
    case frame(c) do
      {": keepalive", next} ->
        event(next)

      {:done, next} ->
        {:done, next}

      {raw, next} ->
        ["id: " <> id, "event: " <> kind, "data: " <> data] = String.split(raw, "\n")
        item = Jason.decode!(data)
        true = to_string(item["revision"]) == id
        {{kind, item}, next}
    end
  end
end

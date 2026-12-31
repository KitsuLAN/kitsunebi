# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Peer do
  @moduledoc """
  Связь с пиром узла (Ш6д, `peer/peer.py`): процесс с libtorrent рядом с узлом, во внутренней сети.
  HTTP с общим токеном, адрес — `KITSUNEBI_PEER_URL`. Нет адреса — пира нет: отпущенные копии не
  возвращаются, рой не проверяется (`configured?/0`).

  Токен — `KITSUNEBI_PEER_TOKEN`, когда пир на другой машине; рядом с узлом — файл
  `KITSUNEBI_PEER_TOKEN_FILE` на общем томе: пир пишет в него новый токен при каждом запуске, как куки
  Tor и bitcoind (Р306 KitsuLAN), а узел читает его при каждом обращении.

  Пир — участник роя: собирает отпущенный файл у раздающих (`recall/3`, поток — `stream/4`) и
  проверяет раздающих пробой куска (`probe/3`). Адрес пира для раздающих — `KITSUNEBI_PEER_ADDRESS`
  (`ip:порт`, Р244): его трекер подмешивает в ответы, пока идёт сбор (`address/0`).
  """

  require Logger

  @call_timeout 70_000
  @health_timeout 2_000
  @stream_timeout 65_000

  @doc "Есть ли пир."
  def configured?, do: is_binary(url()) and url() != ""

  @doc "Отвечает ли пир (`/health`, 2 секунды) — для статистики узла (Р299)."
  def alive?,
    do: configured?() and match?({:ok, _}, do_call("GET", "/health", nil, nil, @health_timeout))

  defp url, do: Application.get_env(:kitsunebi, :peer_url)

  # Задан сам — он; иначе — из файла пира, заново при каждом обращении: пир перезапустился — новый.
  defp token do
    case Application.get_env(:kitsunebi, :peer_token) do
      value when is_binary(value) and value != "" -> {:ok, value}
      _ -> token_file(Application.get_env(:kitsunebi, :peer_token_file))
    end
  end

  defp token_file(path) when is_binary(path) do
    with {:ok, content} <- File.read(path),
         value when value != "" <- String.trim(content) do
      {:ok, value}
    else
      _ -> {:error, :no_token}
    end
  end

  defp token_file(_), do: {:error, :no_token}

  @doc "Адрес пира для раздающих — `{ip, порт}` или `nil`: имя разрешается при каждом вызове."
  def address do
    with value when is_binary(value) <- Application.get_env(:kitsunebi, :peer_address),
         [host, port] <- String.split(value, ":", parts: 2),
         {port, ""} <- Integer.parse(port),
         {:ok, ip} <- :inet.getaddr(String.to_charlist(host), :inet) do
      {ip, port}
    else
      _ -> nil
    end
  end

  @doc "Собрать файл: `.torrent` без трекера и адреса раздающих. Ход сбора или ошибка."
  def recall(hex, torrent, peers, swarm \\ nil, rates \\ {0, 0}) do
    call("POST", "/recall", %{
      hash: hex,
      background_down: elem(rates, 0),
      background_up: elem(rates, 1),
      swarm: swarm && Base.encode16(swarm, case: :lower),
      torrent: Base.encode64(torrent),
      peers: for({ip, port} <- peers, do: [:inet.ntoa(ip) |> to_string(), port])
    })
  end

  @doc "Ход сбора: `{:ok, %{\"progress\", \"done\", \"peers\", \"seeds\", \"size\"}}` или `:not_found`."
  def status(hex) do
    case call("GET", "/recall/" <> hex, nil) do
      {:error, {:status, 404}} -> :not_found
      other -> other
    end
  end

  @doc "Убрать сбор с файлом — узел забрал его к себе."
  def forget(hex), do: call("DELETE", "/recall/" <> hex, nil)

  @doc "Проба раздающего `{ip, порт}`: случайный кусок со сверкой хеша. `{:ok, прошла?}` или ошибка."
  def probe(torrent, {ip, port}) do
    with {:ok, %{"ok" => ok} = reply} <-
           call(
             "POST",
             "/probe",
             %{torrent: Base.encode64(torrent), ip: to_string(:inet.ntoa(ip)), port: port}
           ) do
      {:ok, ok, reply["reason"]}
    end
  end

  @doc """
  Поток собираемого файла с байта `offset`: `on_data.(кусок)` на каждый пришедший кусок — пир отдаёт
  их по мере сборки; `on_data` отвечает `:cont` или `:halt` (дальше не нужно). `:ok`, когда ответ
  кончился, или `{:error, причина}`.
  """
  def stream(hex, offset, on_data) do
    uri = URI.parse(url())

    with {:ok, token} <- token(),
         {:ok, conn} <-
           Mint.HTTP.connect(String.to_existing_atom(uri.scheme), uri.host, uri.port,
             mode: :passive,
             protocols: [:http1]
           ),
         {:ok, conn, ref} <-
           Mint.HTTP.request(
             conn,
             "GET",
             "/recall/#{hex}/stream",
             [{"kitsunebi-peer-token", token}, {"range", "bytes=#{offset}-"}],
             nil
           ) do
      try do
        receive_stream(conn, ref, on_data)
      after
        Mint.HTTP.close(conn)
      end
    else
      {:error, reason} -> {:error, reason}
      {:error, _conn, reason} -> {:error, reason}
    end
  end

  defp receive_stream(conn, ref, on_data) do
    case Mint.HTTP.recv(conn, 0, @stream_timeout) do
      {:ok, conn, responses} ->
        Enum.reduce_while(responses, :more, fn
          {:status, ^ref, status}, acc when status in [200, 206] ->
            {:cont, acc}

          {:status, ^ref, status}, _ ->
            {:halt, {:error, {:status, status}}}

          {:data, ^ref, data}, acc ->
            if on_data.(data) == :halt, do: {:halt, :ok}, else: {:cont, acc}

          {:done, ^ref}, _ ->
            {:halt, :ok}

          _, acc ->
            {:cont, acc}
        end)
        |> case do
          :more -> receive_stream(conn, ref, on_data)
          result -> result
        end

      {:error, _conn, reason, _} ->
        {:error, reason}
    end
  end

  # JSON-запрос к пиру.
  defp call(method, path, body) do
    with true <- configured?() || {:error, :no_peer},
         {:ok, token} <- token() |> log_missing() do
      do_call(method, path, body, token, @call_timeout)
    end
  end

  defp log_missing({:error, :no_token} = error), do: log(error)
  defp log_missing(found), do: found

  # `token` — `nil` только для `/health`: пир отвечает на него всем.
  defp do_call(method, path, body, token, timeout) do
    uri = URI.parse(url())
    payload = if body, do: Jason.encode!(body), else: nil

    headers =
      if(token, do: [{"kitsunebi-peer-token", token}], else: []) ++
        if(payload, do: [{"content-type", "application/json"}], else: [])

    with {:ok, conn} <-
           Mint.HTTP.connect(String.to_existing_atom(uri.scheme), uri.host, uri.port,
             mode: :passive,
             protocols: [:http1],
             transport_opts: [timeout: timeout]
           ),
         {:ok, conn, ref} <- Mint.HTTP.request(conn, method, path, headers, payload) do
      try do
        collect(conn, ref, %{status: nil, body: []}, timeout)
      after
        Mint.HTTP.close(conn)
      end
    else
      {:error, reason} -> log({:error, reason})
      {:error, _conn, reason} -> log({:error, reason})
    end
  end

  defp collect(conn, ref, acc, timeout) do
    case Mint.HTTP.recv(conn, 0, timeout) do
      {:ok, conn, responses} ->
        acc =
          Enum.reduce(responses, acc, fn
            {:status, ^ref, status}, acc -> %{acc | status: status}
            {:data, ^ref, data}, acc -> %{acc | body: [acc.body, data]}
            {:done, ^ref}, acc -> Map.put(acc, :done, true)
            _, acc -> acc
          end)

        if Map.get(acc, :done), do: reply(acc), else: collect(conn, ref, acc, timeout)

      {:error, _conn, reason, _} ->
        log({:error, reason})
    end
  end

  defp reply(%{status: 200, body: body}), do: {:ok, Jason.decode!(IO.iodata_to_binary(body))}
  defp reply(%{status: status}), do: {:error, {:status, status}}

  defp log({:error, reason} = error) do
    Logger.warning("пир узла: #{inspect(reason)}")
    error
  end
end

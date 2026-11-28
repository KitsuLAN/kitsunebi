# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Outbound do
  @moduledoc """
  Исходящие запросы узла по присланным ссылкам (Ш6в, Р130, Р222): превью и их картинки.

  - Адрес: только `http` и `https`, без логина в адресе, не длиннее 2048 знаков.
  - Имя разрешается здесь же, каждый адрес проверяется (`Kitsunebi.Outbound.Policy`); соединение —
    с уже проверенным адресом, а имя идёт в TLS (SNI, проверка сертификата) и `Host`: второго
    разрешения имени, через которое подменили бы адрес, нет. Системный прокси не используется — с ним
    узел не видел бы, куда на самом деле соединяется.
  - Переадресации — вручную, не больше пяти, каждая — через ту же проверку.
  - Тело — не больше `max_bytes`: длиннее — отказ, остальное не читается; общий срок — 10 секунд.

  Ошибки не несут адреса: в журнал не попадает, кто что присылал.
  """

  alias Kitsunebi.Outbound.Policy

  @max_redirects 5
  @timeout_ms 10_000
  @resolve_timeout_ms 5_000
  @max_url 2048
  @max_addresses 16
  @user_agent "Mozilla/5.0 (compatible; KitsunebiBot/1.0; +https://github.com/KitsuLAN/kitsunebi)"

  @type response :: %{
          url: String.t(),
          status: pos_integer(),
          content_type: String.t(),
          body: binary()
        }

  @doc """
  `GET` по ссылке: `{:ok, ответ}` (статус 2xx) или `{:error, причина}` — `:bad_url`, `:blocked`,
  `:unresolved`, `:too_large`, `:timeout`, `:too_many_redirects`, `{:status, код}`, `:failed`.
  """
  @spec get(String.t(), keyword()) :: {:ok, response()} | {:error, term()}
  def get(url, opts) do
    max = Keyword.fetch!(opts, :max_bytes)
    accept = Keyword.get(opts, :accept, "*/*")
    deadline = System.monotonic_time(:millisecond) + @timeout_ms
    follow(url, max, accept, deadline, @max_redirects, MapSet.new())
  end

  defp follow(_url, _max, _accept, _deadline, -1, _seen), do: {:error, :too_many_redirects}

  defp follow(url, max, accept, deadline, redirects, seen) do
    with {:ok, uri} <- check_url(url),
         url = URI.to_string(uri),
         :ok <- if(MapSet.member?(seen, url), do: {:error, :too_many_redirects}, else: :ok),
         {:ok, addresses} <- resolve(uri.host),
         {:ok, response} <- request(uri, addresses, max, accept, deadline) do
      case response do
        %{status: status, location: location}
        when status in [301, 302, 303, 307, 308] and is_binary(location) ->
          next = uri |> URI.merge(location) |> Map.put(:fragment, nil) |> URI.to_string()
          follow(next, max, accept, deadline, redirects - 1, MapSet.put(seen, url))

        %{status: status} when status in 200..299 ->
          {:ok, Map.take(%{response | url: url}, [:url, :status, :content_type, :body])}

        %{status: status} ->
          {:error, {:status, status}}
      end
    end
  end

  # --- Адрес ---

  @doc false
  # Ссылка из текста бывает IRI — с кириллицей в пути: байты не из ASCII кодируются, как это делает
  # браузер. Имя хоста не из ASCII (IDN) не поддерживается: его не разрешить без Punycode.
  def check_url(url) when is_binary(url) and byte_size(url) <= @max_url do
    case url |> URI.encode(&(&1 < 128)) |> URI.new() do
      {:ok, %URI{scheme: scheme, host: host, userinfo: nil} = uri}
      when scheme in ["http", "https"] and is_binary(host) and host != "" ->
        {:ok, %{uri | fragment: nil}}

      _ ->
        {:error, :bad_url}
    end
  end

  def check_url(_url), do: {:error, :bad_url}

  defp resolve(host) do
    charhost = String.to_charlist(host)

    case :inet.parse_address(charhost) do
      {:ok, ip} ->
        if allowed?(ip), do: {:ok, [ip]}, else: {:error, :blocked}

      {:error, _} ->
        task = Task.async(fn -> lookup(charhost) end)

        case Task.yield(task, @resolve_timeout_ms) || Task.shutdown(task, :brutal_kill) do
          {:ok, []} ->
            {:error, :unresolved}

          {:ok, addresses} when length(addresses) > @max_addresses ->
            {:error, :blocked}

          {:ok, addresses} ->
            if Enum.all?(addresses, &allowed?/1), do: {:ok, addresses}, else: {:error, :blocked}

          _ ->
            {:error, :unresolved}
        end
    end
  end

  # Только тестам: локальный сервер с образцами страниц. В бою — всегда политика.
  defp allowed?(ip),
    do: Application.get_env(:kitsunebi, :outbound_allow_private, false) or Policy.public?(ip)

  # Все адреса имени, IPv4 первыми: одно запрещённое — отказ всему имени.
  defp lookup(host) do
    v4 =
      case :inet.getaddrs(host, :inet),
        do: (
          {:ok, list} -> list
          _ -> []
        )

    v6 =
      case :inet.getaddrs(host, :inet6),
        do: (
          {:ok, list} -> list
          _ -> []
        )

    Enum.uniq(v4 ++ v6)
  end

  # --- Запрос ---

  defp request(uri, [ip | rest], max, accept, deadline) do
    case request_to(uri, ip, max, accept, deadline) do
      {:error, :connect} when rest != [] -> request(uri, rest, max, accept, deadline)
      {:error, :connect} -> {:error, :failed}
      result -> result
    end
  end

  defp request_to(uri, ip, max, accept, deadline) do
    scheme = String.to_existing_atom(uri.scheme)
    left = max(deadline - System.monotonic_time(:millisecond), 1)

    transport =
      if scheme == :https,
        do: [timeout: left, cacerts: :public_key.cacerts_get()],
        else: [timeout: left]

    case Mint.HTTP.connect(scheme, ip, uri.port,
           hostname: uri.host,
           mode: :passive,
           protocols: [:http1],
           transport_opts: transport
         ) do
      {:ok, conn} ->
        path = (uri.path || "/") <> if(uri.query, do: "?" <> uri.query, else: "")

        headers = [
          {"user-agent", @user_agent},
          {"accept", accept},
          {"accept-encoding", "identity"}
        ]

        try do
          case Mint.HTTP.request(conn, "GET", path, headers, nil) do
            {:ok, conn, ref} ->
              receive_response(conn, ref, max, deadline, %{
                status: nil,
                headers: [],
                body: [],
                size: 0
              })

            {:error, _conn, _} ->
              {:error, :failed}
          end
        after
          Mint.HTTP.close(conn)
        end

      {:error, _} ->
        {:error, :connect}
    end
  end

  defp receive_response(conn, ref, max, deadline, acc) do
    left = deadline - System.monotonic_time(:millisecond)

    if left <= 0 do
      {:error, :timeout}
    else
      case Mint.HTTP.recv(conn, 0, left) do
        {:ok, conn, responses} ->
          case collect(responses, ref, max, acc) do
            {:done, acc} -> {:ok, finish(acc)}
            # Переадресация: тело не нужно.
            {:more, %{status: status} = acc} when status in 300..399 -> {:ok, finish(acc)}
            {:more, acc} -> receive_response(conn, ref, max, deadline, acc)
            {:error, reason} -> {:error, reason}
          end

        {:error, _conn, %Mint.TransportError{reason: :timeout}, _} ->
          {:error, :timeout}

        {:error, _conn, _error, _} ->
          {:error, :failed}
      end
    end
  end

  defp collect([], _ref, _max, acc), do: {:more, acc}

  defp collect([response | rest], ref, max, acc) do
    case response do
      {:status, ^ref, status} ->
        collect(rest, ref, max, %{acc | status: status})

      {:headers, ^ref, headers} ->
        declared =
          case List.keyfind(headers, "content-length", 0) do
            {_, value} -> String.to_integer(value) |> then(&{:ok, &1})
            nil -> :unknown
          end

        if match?({:ok, n} when n > max, declared) and acc.status in 200..299,
          do: {:error, :too_large},
          else: collect(rest, ref, max, %{acc | headers: acc.headers ++ headers})

      {:data, ^ref, data} ->
        size = acc.size + byte_size(data)

        if size > max and acc.status in 200..299,
          do: {:error, :too_large},
          else: collect(rest, ref, max, %{acc | body: [acc.body, data], size: size})

      {:done, ^ref} ->
        {:done, acc}

      _ ->
        collect(rest, ref, max, acc)
    end
  rescue
    ArgumentError -> {:error, :failed}
  end

  defp finish(acc) do
    header = fn name -> acc.headers |> List.keyfind(name, 0) |> then(&(&1 && elem(&1, 1))) end

    %{
      url: nil,
      status: acc.status,
      location: header.("location"),
      content_type: header.("content-type") || "",
      body: IO.iodata_to_binary(acc.body)
    }
  end
end

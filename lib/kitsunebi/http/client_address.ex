# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.HTTP.ClientAddress do
  @moduledoc """
  Настоящий адрес клиента за краем KitsuLAN (Ш7б, Р264). Край (Angie) ставит адрес клиента в
  `X-Real-IP`; ему верят, только если запрос пришёл от доверенного прокси —
  `KITSUNEBI_TRUSTED_PROXIES`: адреса, сети или имена служб Compose (`edge`). Иначе трекер записал бы
  раздающим адрес края, а подставной заголовок подменял бы адрес пира.

  Имена перерешиваются процессом `Kitsunebi.HTTP.ClientAddress.Proxies`: адрес контейнера меняется,
  когда его пересоздают.
  """

  @behaviour Plug

  import Plug.Conn

  alias Kitsunebi.HTTP.ClientAddress.Proxies

  @impl true
  def init(opts), do: opts

  @impl true
  def call(conn, _opts) do
    with [value | _] <- get_req_header(conn, "x-real-ip"),
         true <- Proxies.trusted?(conn.remote_ip),
         {:ok, address} <- value |> String.trim() |> String.to_charlist() |> :inet.parse_address() do
      %{conn | remote_ip: address}
    else
      _ -> conn
    end
  end
end

defmodule Kitsunebi.HTTP.ClientAddress.Proxies do
  @moduledoc """
  Доверенные прокси: сети из настройки `:trusted_proxies`; имена перерешиваются раз в 30 с, итог
  лежит в `:persistent_term` и переписывается, только когда изменился.
  """

  use GenServer

  import Bitwise

  @key {__MODULE__, :networks}
  @refresh_ms 30_000

  def start_link(_), do: GenServer.start_link(__MODULE__, [], name: __MODULE__)

  @doc "Пришёл ли запрос от доверенного прокси."
  @spec trusted?(:inet.ip_address()) :: boolean()
  def trusted?(address) do
    case :persistent_term.get(@key, []) do
      [] -> false
      networks -> Enum.any?(networks, &inside?(address, &1))
    end
  end

  @doc "Перерешить имена сейчас (тесты)."
  def refresh, do: GenServer.call(__MODULE__, :refresh)

  @impl true
  def init(_) do
    publish(resolve())
    if names?(), do: Process.send_after(self(), :refresh, @refresh_ms)
    {:ok, nil}
  end

  @impl true
  def handle_call(:refresh, _from, state) do
    publish(resolve())
    {:reply, :ok, state}
  end

  @impl true
  def handle_info(:refresh, state) do
    publish(resolve())
    Process.send_after(self(), :refresh, @refresh_ms)
    {:noreply, state}
  end

  defp names?, do: Enum.any?(entries(), &(parse_network(&1) == :error))

  defp entries, do: Application.get_env(:kitsunebi, :trusted_proxies, [])

  defp publish(networks) do
    if :persistent_term.get(@key, nil) != networks, do: :persistent_term.put(@key, networks)
  end

  # Сеть — `{адрес, длина префикса}`; имя — все его адреса, каждый целиком.
  defp resolve do
    Enum.flat_map(entries(), fn entry ->
      case parse_network(entry) do
        {:ok, network} ->
          [network]

        :error ->
          for family <- [:inet, :inet6],
              {:ok, addresses} <- [:inet.getaddrs(String.to_charlist(entry), family)],
              address <- addresses,
              do: {address, bits(address)}
      end
    end)
  end

  @doc false
  def parse_network(entry) do
    {address, prefix} =
      case String.split(entry, "/", parts: 2) do
        [address, prefix] -> {address, Integer.parse(prefix)}
        [address] -> {address, nil}
      end

    with {:ok, ip} <- :inet.parse_strict_address(String.to_charlist(address)) do
      case prefix do
        nil ->
          {:ok, {ip, bits(ip)}}

        {length, ""} when length >= 0 ->
          if length <= bits(ip), do: {:ok, {ip, length}}, else: :error

        _ ->
          :error
      end
    else
      _ -> :error
    end
  end

  defp bits(ip) when tuple_size(ip) == 4, do: 32
  defp bits(ip) when tuple_size(ip) == 8, do: 128

  defp inside?(address, {network, length})
       when tuple_size(address) == tuple_size(network) do
    size = bits(address)
    mask = bnot((1 <<< (size - length)) - 1) &&& (1 <<< size) - 1
    (number(address) &&& mask) == (number(network) &&& mask)
  end

  defp inside?(_address, _network), do: false

  defp number(ip) when tuple_size(ip) == 4,
    do: ip |> Tuple.to_list() |> Enum.reduce(0, &(&2 * 256 + &1))

  defp number(ip) when tuple_size(ip) == 8,
    do: ip |> Tuple.to_list() |> Enum.reduce(0, &(&2 * 65_536 + &1))
end

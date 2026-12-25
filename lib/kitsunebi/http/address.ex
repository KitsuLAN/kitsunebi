# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.HTTP.Address do
  @moduledoc "Внешний адрес узла: из настройки `public_url` или из запроса (за прокси — его Host)."

  def base_url(conn) do
    case Application.get_env(:kitsunebi, :public_url) do
      url when is_binary(url) and url != "" ->
        String.trim_trailing(url, "/")

      _ ->
        default? =
          (conn.scheme == :https and conn.port == 443) or
            (conn.scheme == :http and conn.port == 80)

        "#{conn.scheme}://#{conn.host}#{if default?, do: "", else: ":#{conn.port}"}"
    end
  end

  # Локальный трекер libtorrent ожидает под /announce. Префикс прокси сохраняем.
  def announce(base, ns, pass) do
    root =
      case URI.parse(base) do
        %URI{host: host, path: path}
        when host in ["localhost", "127.0.0.1", "::1"] and path in [nil, "", "/"] ->
          String.trim_trailing(base, "/") <> "/announce"

        _ ->
          base
      end

    "#{root}/v1/ns/#{ns}/swarm/#{pass}/announce"
  end
end

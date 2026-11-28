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
end

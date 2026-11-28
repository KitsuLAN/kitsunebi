# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Outbound.Policy do
  @moduledoc """
  Куда узлу можно ходить по присланным ссылкам (Р130): только публичные адреса. Запрещены частные,
  петля, служебные, документационные, CGNAT, многоадресные, NAT64, Teredo, 6to4 и собственные адреса
  узла. IPv6 — только глобальный одноадресный `2000::/3` без служебных кусков; IPv4 внутри IPv6
  (`::ffff:a.b.c.d`) — запрещён целиком.

  Диапазоны — реестр особых адресов IANA; список сведён по образцам Chatto
  (`cli/internal/ssrf/address.go`, Apache-2.0) и Fluxer (`fluxer_common/src/public_ip.rs`, AGPL-3.0).
  """

  import Bitwise

  @ipv4_blocked [
    {{0, 0, 0, 0}, 8},
    {{10, 0, 0, 0}, 8},
    {{100, 64, 0, 0}, 10},
    {{127, 0, 0, 0}, 8},
    {{169, 254, 0, 0}, 16},
    {{172, 16, 0, 0}, 12},
    {{192, 0, 0, 0}, 24},
    {{192, 0, 2, 0}, 24},
    {{192, 31, 196, 0}, 24},
    {{192, 52, 193, 0}, 24},
    {{192, 88, 99, 0}, 24},
    {{192, 168, 0, 0}, 16},
    {{192, 175, 48, 0}, 24},
    {{198, 18, 0, 0}, 15},
    {{198, 51, 100, 0}, 24},
    {{203, 0, 113, 0}, 24},
    {{224, 0, 0, 0}, 4},
    {{240, 0, 0, 0}, 4}
  ]

  # Внутри 2000::/3: Teredo и прочее из 2001::/23, документация, 6to4, AS112, пробный 3fff::/20.
  @ipv6_blocked [
    {{0x2001, 0, 0, 0, 0, 0, 0, 0}, 23},
    {{0x2001, 0xDB8, 0, 0, 0, 0, 0, 0}, 32},
    {{0x2002, 0, 0, 0, 0, 0, 0, 0}, 16},
    {{0x2620, 0x4F, 0x8000, 0, 0, 0, 0, 0}, 48},
    {{0x3FFF, 0, 0, 0, 0, 0, 0, 0}, 20}
  ]

  @doc "Публичный ли адрес; свои адреса узла — нет."
  @spec public?(:inet.ip_address()) :: boolean()
  def public?(ip), do: allowed_range?(ip) and ip not in own_addresses()

  defp allowed_range?({_, _, _, _} = ip),
    do: not Enum.any?(@ipv4_blocked, fn {net, bits} -> in_net?(ip, net, bits, 8) end)

  defp allowed_range?({_, _, _, _, _, _, _, _} = ip) do
    in_net?(ip, {0x2000, 0, 0, 0, 0, 0, 0, 0}, 3, 16) and
      not Enum.any?(@ipv6_blocked, fn {net, bits} -> in_net?(ip, net, bits, 16) end)
  end

  defp allowed_range?(_), do: false

  defp in_net?(ip, net, bits, width) do
    total = tuple_size(ip) * width
    mask = (1 <<< total) - (1 <<< (total - bits))
    band(to_int(ip, width), mask) == band(to_int(net, width), mask)
  end

  defp to_int(tuple, width),
    do: tuple |> Tuple.to_list() |> Enum.reduce(0, fn part, acc -> (acc <<< width) + part end)

  # Адреса своих сетевых интерфейсов: публичный адрес узла — тоже «внутрь», если он на интерфейсе.
  defp own_addresses do
    case :persistent_term.get({__MODULE__, :own}, nil) do
      nil ->
        own =
          case :inet.getifaddrs() do
            {:ok, interfaces} -> for {_, opts} <- interfaces, {:addr, addr} <- opts, do: addr
            _ -> []
          end

        :persistent_term.put({__MODULE__, :own}, own)
        own

      own ->
        own
    end
  end
end

# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Bencode do
  @moduledoc """
  Bencode (BEP 3): целые, строки байтов, списки и словари; ключи словаря — по возрастанию байтов.
  `{:raw, bytes}` вставляется как есть: так словарь `info` попадает в `.torrent` теми же байтами, по
  которым посчитан его хеш.
  """

  @spec encode(term()) :: binary()
  def encode(value), do: value |> encode_iodata() |> IO.iodata_to_binary()

  defp encode_iodata({:raw, bytes}) when is_binary(bytes), do: bytes
  defp encode_iodata(int) when is_integer(int), do: ["i", Integer.to_string(int), "e"]

  defp encode_iodata(bin) when is_binary(bin),
    do: [Integer.to_string(byte_size(bin)), ":", bin]

  defp encode_iodata(list) when is_list(list), do: ["l", Enum.map(list, &encode_iodata/1), "e"]

  defp encode_iodata(map) when is_map(map) do
    pairs =
      map
      |> Enum.sort_by(fn {key, _} -> key end)
      |> Enum.map(fn {key, value} when is_binary(key) ->
        [encode_iodata(key), encode_iodata(value)]
      end)

    ["d", pairs, "e"]
  end

  @doc "Разобрать bencode целиком: `{:ok, значение}` или `:error` (в том числе при хвосте)."
  @spec decode(binary()) :: {:ok, term()} | :error
  def decode(data) do
    case parse(data) do
      {:ok, value, ""} -> {:ok, value}
      _ -> :error
    end
  rescue
    _ -> :error
  end

  @doc """
  Словарь верхнего уровня и исходные байты значения ключа `key` в нём — `info` чужого `.torrent` (Р357
  KitsuLAN): по этим байтам считается хеш торрента, а разбор и сборка заново могли бы их изменить. Нет
  ключа — `nil`; не словарь или хвост после него — `:error`.
  """
  @spec decode_dict_raw(binary(), binary()) :: {:ok, map(), binary() | nil} | :error
  def decode_dict_raw(<<"d", rest::binary>>, key) do
    case dict_raw(rest, %{}, key, nil) do
      {:ok, map, raw, ""} -> {:ok, map, raw}
      _ -> :error
    end
  rescue
    _ -> :error
  end

  def decode_dict_raw(_data, _key), do: :error

  defp dict_raw(<<"e", rest::binary>>, acc, _key, raw), do: {:ok, acc, raw, rest}

  defp dict_raw(data, acc, key, raw) do
    {:ok, name, rest} = parse(data)
    {:ok, value, after_value} = parse(rest)

    raw =
      if name == key,
        do: binary_part(rest, 0, byte_size(rest) - byte_size(after_value)),
        else: raw

    dict_raw(after_value, Map.put(acc, name, value), key, raw)
  end

  defp parse(<<"i", rest::binary>>) do
    [digits, rest] = :binary.split(rest, "e")
    {:ok, String.to_integer(digits), rest}
  end

  defp parse(<<"l", rest::binary>>), do: parse_list(rest, [])
  defp parse(<<"d", rest::binary>>), do: parse_map(rest, %{})

  defp parse(<<digit, _::binary>> = data) when digit in ?0..?9 do
    [length, rest] = :binary.split(data, ":")
    length = String.to_integer(length)
    <<bytes::binary-size(^length), rest::binary>> = rest
    {:ok, bytes, rest}
  end

  defp parse(_), do: :error

  defp parse_list(<<"e", rest::binary>>, acc), do: {:ok, Enum.reverse(acc), rest}

  defp parse_list(data, acc) do
    {:ok, value, rest} = parse(data)
    parse_list(rest, [value | acc])
  end

  defp parse_map(<<"e", rest::binary>>, acc), do: {:ok, acc, rest}

  defp parse_map(data, acc) do
    {:ok, key, rest} = parse(data)
    {:ok, value, rest} = parse(rest)
    parse_map(rest, Map.put(acc, key, value))
  end
end

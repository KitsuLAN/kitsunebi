# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.TorrentFile do
  @moduledoc """
  Чужой `.torrent`, присланный файлом (Р357 KitsuLAN). При приёме узел распознаёт его (`process/3`):
  тип — `application/x-bittorrent`, сведения — `meta.torrent`: хеши v1 (SHA-1 словаря `info`) и v2 (SHA-256,
  у торрентов BEP 52), приватный ли, имя, размер, число файлов. По просьбе ядра узел сводит людей в его рое
  (реестр `tracked`, `Kitsunebi.Tracker`) и отдаёт тот же `.torrent` с трекером неймспейса первым
  (`with_tracker/2`): словарь `info` — теми же байтами, хеш и рой не меняются. Байтов раздачи узел не
  хранит и не раздаёт.
  """

  alias Kitsunebi.{Bencode, Store}

  # Обычный `.torrent` — килобайты; у очень больших раздач — единицы мегабайт.
  @max_bytes 8 * 1024 * 1024
  @mime "application/x-bittorrent"
  @name_limit 255

  @type t :: %{
          v1: binary() | nil,
          v2: binary() | nil,
          private: boolean(),
          name: String.t(),
          size: non_neg_integer(),
          files: non_neg_integer()
        }

  @doc "Тип чужого `.torrent`."
  def mime, do: @mime

  @doc """
  Распознать `.torrent` при приёме (`Kitsunebi.Ingest`): сведения — в `meta.torrent`, тип — свой. Не
  торрент — `:skip`.
  """
  @spec process(integer(), binary(), non_neg_integer()) :: {:ok, map()} | :skip
  def process(ns, hash, size) when size > 0 and size <= @max_bytes do
    with "d" <- ns |> Store.stream(hash, 0, 0) |> Enum.join(),
         {:ok, torrent, _raw} <- parse(ns |> Store.stream(hash, 0, size - 1) |> Enum.join()) do
      meta = %{"torrent" => meta(torrent)}
      :ok = Store.put_mime(ns, hash, @mime)
      :ok = Store.put_meta(ns, hash, meta)
      {:ok, meta}
    else
      _ -> :skip
    end
  end

  def process(_ns, _hash, _size), do: :skip

  @doc """
  Разобрать `.torrent`: сведения (`t:t/0`) и исходные байты словаря `info`; не торрент (нет `info`, ни
  `pieces` v1, ни `meta version` 2, нет размеров файлов) — `:error`.
  """
  @spec parse(binary()) :: {:ok, t(), binary()} | :error
  def parse(data) do
    with {:ok, _top, raw} when is_binary(raw) <- Bencode.decode_dict_raw(data, "info"),
         {:ok, %{} = info} <- Bencode.decode(raw),
         v1? = is_binary(info["pieces"]),
         v2? = info["meta version"] == 2,
         true <- v1? or v2?,
         {:ok, sizes} <- sizes(info, v1?) do
      {:ok,
       %{
         v1: if(v1?, do: :crypto.hash(:sha, raw)),
         v2: if(v2?, do: :crypto.hash(:sha256, raw)),
         private: info["private"] == 1,
         name: name(info),
         size: Enum.sum(sizes),
         files: length(sizes)
       }, raw}
    else
      _ -> :error
    end
  end

  @doc """
  Тот же `.torrent` с трекером `announce_url` первым (Р357): `announce` — он, `announce-list` — он, затем
  прежние уровни; словарь `info` — исходными байтами. Не торрент — `:error`.
  """
  @spec with_tracker(binary(), String.t()) :: {:ok, binary()} | :error
  def with_tracker(data, announce_url) do
    with {:ok, top, raw} when is_binary(raw) <- Bencode.decode_dict_raw(data, "info") do
      tiers = for tier <- tiers(top), tier != [announce_url], do: tier

      top =
        top
        |> Map.put("info", {:raw, raw})
        |> Map.put("announce", announce_url)
        |> Map.put("announce-list", [[announce_url] | tiers])

      {:ok, Bencode.encode(top)}
    else
      _ -> :error
    end
  end

  @doc "Сведения для `meta.torrent`: строковые ключи, хеши — hex."
  def meta(torrent) do
    %{
      "v1" => torrent.v1 && Base.encode16(torrent.v1, case: :lower),
      "v2" => torrent.v2 && Base.encode16(torrent.v2, case: :lower),
      "private" => torrent.private,
      "name" => torrent.name,
      "size" => torrent.size,
      "files" => torrent.files
    }
  end

  # Уровни трекеров: `announce-list` (BEP 12) — списки адресов, иначе один `announce`.
  defp tiers(%{"announce-list" => list}) when is_list(list) do
    for tier when is_list(tier) <- list,
        tier = Enum.filter(tier, &is_binary/1),
        tier != [],
        do: tier
  end

  defp tiers(%{"announce" => url}) when is_binary(url), do: [[url]]
  defp tiers(_top), do: []

  # Размеры файлов: v1 — `length` или `files`; только v2 — листья `file tree` (BEP 52).
  defp sizes(%{"length" => length}, true) when is_integer(length) and length >= 0,
    do: {:ok, [length]}

  defp sizes(%{"files" => files}, true) when is_list(files) do
    sizes = for %{"length" => length} when is_integer(length) and length >= 0 <- files, do: length
    if sizes != [] and length(sizes) == length(files), do: {:ok, sizes}, else: :error
  end

  defp sizes(%{"file tree" => tree}, _v1?) when is_map(tree) do
    case leaves(tree) do
      [] -> :error
      sizes -> {:ok, sizes}
    end
  end

  defp sizes(_info, _v1?), do: :error

  defp leaves(tree) do
    Enum.flat_map(tree, fn
      {"", %{"length" => length}} when is_integer(length) -> [length]
      {_name, %{} = subtree} -> leaves(subtree)
      _ -> []
    end)
  end

  defp name(info) do
    case info["name"] do
      name when is_binary(name) ->
        if String.valid?(name), do: String.slice(name, 0, @name_limit), else: "torrent"

      _ ->
        "torrent"
    end
  end
end

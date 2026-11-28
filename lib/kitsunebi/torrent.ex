# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Torrent do
  @moduledoc """
  Торрент файла (Ш6б, Р217): один гибрид v1+v2+v3 — один рой для qBittorrent, Transmission и Tixati.

  - Хеши кусков зависят только от содержимого: считаются один раз (`Kitsunebi.Native.torrent_*`) и
    хранятся по BLAKE3 файла (`torrents`). Длина куска — степень двойки по размеру, 256 КиБ…4 МиБ
    (Р208).
  - Словарь `info` зависит ещё и от имени файла: собирается по запросу и запоминается
    (`torrent_infos`) вместе с хешами v1 (SHA-1) и v2 (SHA-256) — по ним трекер узнаёт файл.
  - В `info`: v1 — `length`, `pieces`; v2 — `file tree`, `meta version`; v3 — `piece_hashes`
    (SHA2-256 кусков) и `info_pow` (SHA3-256, 20 битов); `private` — рой только через трекер узла
    (Р216). Слой кусков v2 — в `piece layers` вне `info`.
  """

  alias Kitsunebi.{Bencode, Index, Native, Store}

  @min_piece 256 * 1024
  @max_piece 4 * 1024 * 1024
  # Около полутора тысяч кусков на файл: `.torrent` невелик, а куски не слишком крупные.
  @target_pieces 1500
  @pow_algorithm "SHA3-256"
  @pow_bits 20
  @name_limit 255

  @doc "Длина куска для файла размера `size`."
  def piece_length(size) do
    wanted = max(div(size + @target_pieces - 1, @target_pieces), 1)
    wanted |> next_power_of_two() |> max(@min_piece) |> min(@max_piece)
  end

  defp next_power_of_two(n), do: Integer.pow(2, ceil(:math.log2(n)))

  @doc """
  Хеши кусков файла `hash` неймспейса с именем `ns`: из индекса, иначе — проходом по файлу. Нет
  файла — `:not_found`.
  """
  def hashes(ns, hash), do: hashes_in(Index.ns_key(ns), hash)

  @doc """
  То же по ключу неймспейса. Узел считает хеши и прежде, чем отпустить копию (Ш6г): без них файл
  после этого не скачать никому.
  """
  def hashes_in(ns_key, hash) do
    case Index.query(
           "SELECT piece_length, size, v1, v3, layer, root FROM torrents WHERE hash = ?1",
           [{:blob, hash}]
         ) do
      [[piece_length, size, v1, v3, layer, root]] ->
        {:ok, %{piece_length: piece_length, size: size, v1: v1, v3: v3, layer: layer, root: root}}

      [] ->
        compute(ns_key, hash)
    end
  end

  defp compute(ns, hash) do
    with {:ok, %{size: size, on_node: true}} when size > 0 <- Store.stat(ns, hash) do
      piece_length = piece_length(size)
      hasher = Native.torrent_new(piece_length)
      ns |> Store.stream(hash, 0, size - 1) |> Enum.each(&Native.torrent_update(hasher, &1))
      {v1, v3, layer, root} = Native.torrent_finish(hasher)

      Index.query(
        "INSERT OR IGNORE INTO torrents (hash, piece_length, size, v1, v3, layer, root) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        [
          {:blob, hash},
          piece_length,
          size,
          {:blob, v1},
          {:blob, v3},
          {:blob, layer},
          {:blob, root}
        ]
      )

      {:ok, %{piece_length: piece_length, size: size, v1: v1, v3: v3, layer: layer, root: root}}
    else
      {:ok, _empty_or_released} -> :not_found
      :not_found -> :not_found
    end
  end

  @doc """
  Словарь `info` файла под именем `name`: `{:ok, %{info: байты, v1: 20 байтов, v2: 32 байта}}`.
  """
  def info(ns, hash, name) do
    name = clean_name(name)

    case Index.query("SELECT info, v1, v2 FROM torrent_infos WHERE hash = ?1 AND name = ?2", [
           {:blob, hash},
           name
         ]) do
      [[info, v1, v2]] ->
        {:ok, %{info: info, v1: v1, v2: v2}}

      [] ->
        with {:ok, hashes} <- hashes(ns, hash), do: build_info(hash, name, hashes)
    end
  end

  defp build_info(hash, name, h) do
    fields = %{
      "file tree" => %{name => %{"" => %{"length" => h.size, "pieces root" => h.root}}},
      "length" => h.size,
      "meta version" => 2,
      "name" => name,
      "piece length" => h.piece_length,
      "pieces" => h.v1,
      "private" => 1,
      "piece_hashes" => %{"SHA2-256" => h.v3}
    }

    pow_key = "#{@pow_algorithm}-#{@pow_bits}"
    unproven = Bencode.encode(Map.put(fields, "info_pow", %{pow_key => :binary.copy(<<0>>, 40)}))
    pow = Native.torrent_info_pow(unproven, @pow_bits)
    info = Bencode.encode(Map.put(fields, "info_pow", %{pow_key => pow}))
    {v1, v2} = {Native.sha1(info), Native.sha256(info)}

    Index.query(
      "INSERT OR IGNORE INTO torrent_infos (hash, name, info, v1, v2, v2_short) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
      [
        {:blob, hash},
        name,
        {:blob, info},
        {:blob, v1},
        {:blob, v2},
        {:blob, binary_part(v2, 0, 20)}
      ]
    )

    {:ok, %{info: info, v1: v1, v2: v2}}
  end

  @doc """
  Файл `.torrent`: `announce` — трекер узла, `url-list` — веб-сид (BEP 19), оба по пропуску роя;
  `piece layers` — у файла больше одного куска. Копии на узле нет (Ш6г) — `web_seed?` ложно, веб-сида
  в файле нет: качать только у раздающих.
  """
  def file(ns, hash, name, passport, base_url, web_seed? \\ true) do
    with {:ok, %{info: info}} <- info(ns, hash, name),
         {:ok, %{layer: layer, root: root}} <- hashes(ns, hash) do
      hex = Base.encode16(hash, case: :lower)

      # Имя неймспейса — латиница, цифры и `:`: в пути как есть.
      ns_url = "#{base_url}/v1/ns/#{ns}"

      torrent =
        %{
          "announce" => "#{ns_url}/swarm/#{passport}/announce",
          "created by" => "Kitsunebi",
          "creation date" => System.system_time(:second),
          "info" => {:raw, info}
        }
        |> then(&if(layer == "", do: &1, else: Map.put(&1, "piece layers", %{root => layer})))
        # Пропуск — в пути: веб-сид со строкой запроса libtorrent в локальной сети не пустит.
        |> then(
          &if(web_seed?,
            do: Map.put(&1, "url-list", ["#{ns_url}/swarm/#{passport}/blob/#{hex}"]),
            else: &1
          )
        )

      {:ok, Bencode.encode(torrent)}
    end
  end

  @doc """
  Торренты по хешу `info` из анонса (20 байтов: SHA-1 v1 или начало SHA-256 v2): `[{файл, рой}]`.
  Рой — хеш v1 словаря: клиенты гибрида анонсируют оба хеша, а рой у них один.
  """
  def by_info_hash(info_hash) when byte_size(info_hash) == 20 do
    for [hash, v1] <-
          Index.query(
            "SELECT hash, v1 FROM torrent_infos WHERE v1 = ?1 OR v2_short = ?1",
            [{:blob, info_hash}]
          ),
        do: {hash, v1}
  end

  def by_info_hash(_), do: []

  @doc """
  `.torrent` без трекера и веб-сида — для пира узла (Ш6д): словарь `info` под именем `name` и слой
  кусков v2, только из индекса. Рой узнаётся по тому же `info`, что у раздающих.
  """
  def bare(hash, name) do
    with [[info]] <-
           Index.query("SELECT info FROM torrent_infos WHERE hash = ?1 AND name = ?2", [
             {:blob, hash},
             name
           ]),
         [[layer, root]] <-
           Index.query("SELECT layer, root FROM torrents WHERE hash = ?1", [{:blob, hash}]) do
      %{"info" => {:raw, info}}
      |> then(&if(layer == "", do: &1, else: Map.put(&1, "piece layers", %{root => layer})))
      |> Bencode.encode()
      |> then(&{:ok, &1})
    else
      _ -> :not_found
    end
  end

  @doc "Имена, под которыми файл `hash` скачивали, с роем каждого: `[{имя, рой}]`."
  def named_swarms(hash) do
    for [name, v1] <-
          Index.query("SELECT name, v1 FROM torrent_infos WHERE hash = ?1", [{:blob, hash}]),
        do: {name, v1}
  end

  @doc "Рои файла `hash` — по одному на имя, под которым его скачивали (Ш6г: кто раздаёт)."
  def swarms(hash) do
    for [v1] <- Index.query("SELECT v1 FROM torrent_infos WHERE hash = ?1", [{:blob, hash}]),
        do: v1
  end

  @doc "Имя файла в торренте: путь — одно имя, без разделителей и управляющих символов."
  def clean_name(name) when is_binary(name) do
    name
    |> String.replace(~r/[\x00-\x1f\x7f\/\\]/u, "_")
    |> String.trim()
    |> String.slice(0, @name_limit)
    |> case do
      "" -> "file"
      "." -> "file"
      ".." -> "file"
      clean -> clean
    end
  end

  def clean_name(_), do: "file"
end

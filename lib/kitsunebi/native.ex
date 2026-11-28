# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Native do
  @moduledoc """
  Горячие пути на Rust (Р207): BLAKE3, нарезка FastCDC (16/64/256 КиБ, Р208), rapidhash v3 имени
  неймспейса (Р17). Остальное — на BEAM.
  """

  use Rustler, otp_app: :kitsunebi, crate: "kitsunebi_nif"

  @doc "Потоковый BLAKE3: новый хешер."
  def blake3_new, do: :erlang.nif_error(:nif_not_loaded)

  @doc "Добавить байты в хешер."
  def blake3_update(_hasher, _data), do: :erlang.nif_error(:nif_not_loaded)

  @doc "Дайджест — 32 байта."
  def blake3_finalize(_hasher), do: :erlang.nif_error(:nif_not_loaded)

  @doc "BLAKE3 целиком — 32 байта."
  def blake3_hash(_data), do: :erlang.nif_error(:nif_not_loaded)

  @doc """
  Длины кусков в буфере. Пока поток не кончился (`last` — `false`), неполный последний кусок не
  отдаётся: его байты остаются в начале следующего буфера.
  """
  def fastcdc_cut(_data, _last), do: :erlang.nif_error(:nif_not_loaded)

  @doc "rapidhash v3 имени неймспейса — ключ хранения."
  def namespace_key(_name), do: :erlang.nif_error(:nif_not_loaded)

  @doc "ThumbHash по RGBA (`width`×`height`, не больше 100×100)."
  def thumbhash(_width, _height, _rgba), do: :erlang.nif_error(:nif_not_loaded)

  @doc "Хешер торрента (Ш6б) с длиной куска — степенью двойки не меньше 16 КиБ."
  def torrent_new(_piece_length), do: :erlang.nif_error(:nif_not_loaded)

  def torrent_update(_hasher, _data), do: :erlang.nif_error(:nif_not_loaded)

  @doc "`{v1, v3, layer, root}` — SHA-1 и SHA2-256 кусков, слой кусков и корень дерева v2."
  def torrent_finish(_hasher), do: :erlang.nif_error(:nif_not_loaded)

  @doc "`info_pow` v3 над словарём `info` с зануленным значением: 40 байтов, хеш и nonce."
  def torrent_info_pow(_info_with_zero_pow, _difficulty), do: :erlang.nif_error(:nif_not_loaded)

  def torrent_info_pow_valid(_info_with_zero_pow, _difficulty, _value),
    do: :erlang.nif_error(:nif_not_loaded)

  @doc "Метатеги и `title` страницы для превью (Ш6в): `[{ключ, значение}]`, кодировка — по метке."
  def page_meta(_html, _charset), do: :erlang.nif_error(:nif_not_loaded)

  @doc "Диск с каталогом (Ш6г): `{всего, свободно}` байтов или `nil`."
  def disk_space(_path), do: :erlang.nif_error(:nif_not_loaded)

  def sha1(_data), do: :erlang.nif_error(:nif_not_loaded)
  def sha256(_data), do: :erlang.nif_error(:nif_not_loaded)
end

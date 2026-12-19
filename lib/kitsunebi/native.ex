# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Native do
  @moduledoc """
  Горячие пути на Rust (Р207): BLAKE3, нарезка FastCDC (16/64/256 КиБ, Р208), дерево BLAKE3 для
  проверяемой раздачи (Р301). Остальное — на BEAM.
  """

  def manifest_graph(_root, _bytes), do: :erlang.nif_error(:nif_not_loaded)

  def core_version, do: :erlang.nif_error(:nif_not_loaded)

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

  @doc """
  Строитель дерева BLAKE3 файла (Р301): группы по 16 КиБ, порядок post-order. Корень — BLAKE3 всего
  содержимого.
  """
  def tree_new, do: :erlang.nif_error(:nif_not_loaded)

  @doc "Подать байты; ответ — пары узлов дерева (по 64 байта), закрывшихся за этот вызов."
  def tree_update(_builder, _data), do: :erlang.nif_error(:nif_not_loaded)

  @doc "`{корень, пары}` — адрес файла и пары правого края дерева. Строитель после этого пуст."
  def tree_finish(_builder), do: :erlang.nif_error(:nif_not_loaded)

  @doc """
  План ответа на запрос байтов `start..end` файла размера `size`, округлённый до целых групп:
  `{первый байт, конец, шаги}`; шаг — `{:parent, смещение пары в дереве}` или `{:leaf, начало,
  длина}`, в порядке кодирования `bao-tree`.
  """
  def tree_plan(_size, _start, _end), do: :erlang.nif_error(:nif_not_loaded)

  @doc "Проверить ответ по корню: `{:ok, данные групп}` или `{:error, причина}`."
  def tree_decode(_root, _size, _start, _end, _encoded), do: :erlang.nif_error(:nif_not_loaded)

  @doc """
  Доказательство размера (Р303) из ответа `…/verified` на последнюю группу файла:
  `{:ok, доказательство}` или `{:error, причина}`.
  """
  def size_proof(_root, _size, _answer), do: :erlang.nif_error(:nif_not_loaded)

  @doc "Доказывает ли `proof`, что файл с адресом `root` длиной ровно `size` байтов."
  def size_verify(_root, _size, _proof), do: :erlang.nif_error(:nif_not_loaded)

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

  def retire_local_shard(_dir, _id), do: :erlang.nif_error(:nif_not_loaded)

  def sha1(_data), do: :erlang.nif_error(:nif_not_loaded)
  def sha256(_data), do: :erlang.nif_error(:nif_not_loaded)
end

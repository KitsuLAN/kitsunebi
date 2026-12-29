# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Settings do
  @moduledoc """
  Настройки узла, которые меняет администратор KitsuLAN из панели (Р299), — в индексе (`settings`):
  переживают перезапуск, источник один. Поддерживаются:

  - `automatic_knd1` — генерация при публикации новой версии релиза.
  - `max_bytes` — бюджет узла в байтах (Ш6г, Р228); нет — 90 % диска с данными
    (`Kitsunebi.Retention.budget/0`).

  Бюджет нужен каждой загрузке, поэтому значение держится и в `:persistent_term`: меняется оно редко.
  """

  alias Kitsunebi.Index

  @doc "Бюджет узла: байты или `nil` — по умолчанию."
  def max_bytes do
    case :persistent_term.get({__MODULE__, :max_bytes}, :unread) do
      :unread ->
        value = read("max_bytes")
        :persistent_term.put({__MODULE__, :max_bytes}, value)
        value

      value ->
        value
    end
  end

  @doc "Поставить бюджет: байты больше нуля или `nil` — по умолчанию."
  def put_max_bytes(nil) do
    Index.query("DELETE FROM settings WHERE name = 'max_bytes'")
    :persistent_term.put({__MODULE__, :max_bytes}, nil)
    :ok
  end

  def put_max_bytes(bytes) when is_integer(bytes) and bytes > 0 do
    Index.query(
      "INSERT INTO settings (name, value) VALUES ('max_bytes', ?1) " <>
        "ON CONFLICT (name) DO UPDATE SET value = excluded.value",
      [Jason.encode!(bytes)]
    )

    :persistent_term.put({__MODULE__, :max_bytes}, bytes)
    :ok
  end

  def automatic_knd1(default, q \\ &Index.query/2) do
    case read("automatic_knd1", q) do
      nil -> default
      value -> value == true
    end
  end

  def put_automatic_knd1(enabled) when is_boolean(enabled) do
    Index.query(
      "INSERT INTO settings (name, value) VALUES ('automatic_knd1', ?1) " <>
        "ON CONFLICT (name) DO UPDATE SET value = excluded.value",
      [Jason.encode!(enabled)]
    )

    :ok
  end

  defp read(name, q \\ &Index.query/2) do
    case q.("SELECT value FROM settings WHERE name = ?1", [name]) do
      [[value]] -> Jason.decode!(value)
      [] -> nil
    end
  end
end

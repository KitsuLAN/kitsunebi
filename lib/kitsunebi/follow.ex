# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Follow do
  @moduledoc """
  За кем узел следит как зеркало (Р307 KitsuLAN, В3): `KITSUNEBI_FOLLOW=издатель@источник,…` —
  издатель `kitsulan:<hex>` и адрес узла, откуда брать его публичное (`https://chat.example/files`).
  Синхронизирует `Kitsunebi.Mirror`.

  Издатель, за которым следят, — доверенный только для публичных документов: указателей релизов и
  списков источников. Паспорта узел принимает лишь от своих подписантов (`trusted_issuers`): иначе
  инстанс, за которым следит друг, мог бы грузить на его узел что угодно.
  """

  @doc "`[{издатель, источник}]` из настройки."
  def followed do
    for entry <- Application.get_env(:kitsunebi, :follow, []),
        [issuer, source] <- [String.split(entry, "@", parts: 2)],
        String.starts_with?(issuer, "kitsulan:"),
        source != "",
        do: {issuer, String.trim_trailing(source, "/")}
  end

  @doc "Издатели, за которыми узел следит."
  def issuers do
    Enum.uniq(Enum.map(followed(), &elem(&1, 0)) ++ Map.keys(Kitsunebi.ReleaseGroup.groups()))
  end
end

# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Resumable do
  @moduledoc """
  Загрузка по частям с продолжением после обрыва (Ш6б, Р215, Р220) — «tus 2.0»: черновик IETF
  «Resumable Uploads for HTTP», draft-16, версия совместимости `Upload-Draft-Interop-Version: 11`.
  Его предшественник tus 1.0 сюда не входит: другой протокол (`Tus-Resumable: 1.0.0`), понадобится —
  отдельным модулем рядом.

  - `Kitsunebi.Resumable.HTTP` — протокол: создание из `PUT /v1/ns/{неймспейс}/blob` с
    `Upload-Complete`, `HEAD`, `PATCH`, `DELETE /v1/uploads/{id}`.
  - `Kitsunebi.Resumable.Session` — сама загрузка: процесс на адрес загрузки, байты — в шарды по
    мере прихода, конец — общий с обычным `PUT` (`Kitsunebi.Ingest`).
  """

  @doc "Реестр и супервизор загрузок — в дерево приложения."
  def child_specs, do: Kitsunebi.Resumable.Session.child_specs()
end

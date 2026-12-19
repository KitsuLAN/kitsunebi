# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Ingest do
  @moduledoc """
  Конец приёма файла — общий для загрузки одним `PUT` и по частям: индекс, разбор картинки, видео или
  чужого `.torrent` (Р357; он уточняет тип и сведения) и ответ клиенту `{blake3, size, mime, meta}`.
  """

  alias Kitsunebi.Store

  @spec finish(integer(), %Store.Upload{}) :: {:ok, map()} | {:error, term()}
  def finish(ns, up) do
    with {:ok, info} <- Store.finish(up) do
      describe(ns, info)

      {:ok, stored} = Store.stat(ns, info.hash)

      {:ok,
       %{
         hash: info.hash,
         blake3: Base.encode16(info.hash, case: :lower),
         size: info.size,
         mime: stored.mime,
         meta: stored.meta
       }}
    end
  end

  def finish_batch(ns, entries) do
    with {:ok, infos} <- Store.put_batch(ns, entries) do
      Enum.each(infos, &describe(ns, &1))
      :ok
    end
  end

  defp describe(ns, info) do
    with :skip <- Kitsunebi.Images.process(ns, info.hash, info.mime),
         :skip <- Kitsunebi.Video.process(ns, info.hash, info.mime),
         do: Kitsunebi.TorrentFile.process(ns, info.hash, info.size)
  end

  @doc "Ответ клиенту по результату `finish/2`."
  def reply(result), do: Map.take(result, [:blake3, :size, :mime, :meta])
end

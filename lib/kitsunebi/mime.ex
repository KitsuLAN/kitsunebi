# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Mime do
  @moduledoc """
  Тип файла — по первым байтам, при загрузке; заявленный клиентом тип не берётся. HTML, SVG и
  прочий исполняемый в браузере текст типа не получают: они — `application/octet-stream` и отдаются
  только скачиванием (Р129).

  Встраивать (`inline`) можно только «пассивные» типы: картинки, видео, звук и простой текст.
  """

  @octet "application/octet-stream"

  @doc "Тип по началу файла (хватает 512 байтов)."
  def sniff(<<0x89, "PNG", 0x0D, 0x0A, 0x1A, 0x0A, _::binary>>), do: "image/png"
  def sniff(<<0xFF, 0xD8, 0xFF, _::binary>>), do: "image/jpeg"
  def sniff(<<"GIF87a", _::binary>>), do: "image/gif"
  def sniff(<<"GIF89a", _::binary>>), do: "image/gif"
  def sniff(<<"RIFF", _::binary-size(4), "WEBP", _::binary>>), do: "image/webp"
  def sniff(<<"RIFF", _::binary-size(4), "WAVE", _::binary>>), do: "audio/wav"
  def sniff(<<_::binary-size(4), "ftypavif", _::binary>>), do: "image/avif"
  def sniff(<<_::binary-size(4), "ftypavis", _::binary>>), do: "image/avif"

  # Звук в MP4 (iTunes): M4A, M4B — по главному бренду; без него звук узнаёт `Kitsunebi.Video`.
  def sniff(<<_::binary-size(4), "ftyp", brand::binary-size(4), _::binary>>)
      when brand in ["M4A ", "M4B "],
      do: "audio/mp4"

  # HEIF — тоже `ftyp`, но картинка, а не видео: по главному бренду.
  def sniff(<<_::binary-size(4), "ftyp", brand::binary-size(4), _::binary>>)
      when brand in ~w(heic heix heim heis hevc hevx),
      do: "image/heic"

  def sniff(<<_::binary-size(4), "ftyp", brand::binary-size(4), _::binary>>)
      when brand in ~w(mif1 msf1),
      do: "image/heif"

  def sniff(<<_::binary-size(4), "ftypqt", _::binary>>), do: "video/quicktime"
  def sniff(<<_::binary-size(4), "ftyp", _::binary>>), do: "video/mp4"
  def sniff(<<0x1A, 0x45, 0xDF, 0xA3, _::binary>>), do: "video/webm"
  def sniff(<<"OggS", _::binary>>), do: "audio/ogg"
  def sniff(<<"fLaC", _::binary>>), do: "audio/flac"
  def sniff(<<"ID3", _::binary>>), do: "audio/mpeg"
  def sniff(<<0xFF, b, _::binary>>) when b in [0xFB, 0xF3, 0xF2], do: "audio/mpeg"
  def sniff(<<"%PDF-", _::binary>>), do: "application/pdf"
  def sniff(<<"PK", 3, 4, _::binary>>), do: "application/zip"
  def sniff(head), do: if(plain_text?(head), do: "text/plain; charset=utf-8", else: @octet)

  @doc "Можно ли показать в браузере на месте, а не только скачать."
  def inline?("image/" <> kind), do: kind in ~w(png jpeg gif webp avif)
  def inline?("video/" <> kind), do: kind in ~w(mp4 webm quicktime)
  def inline?("audio/" <> _), do: true
  def inline?("text/plain" <> _), do: true
  def inline?(_), do: false

  # Текст, но не разметка, которую браузер мог бы исполнить. Начало могло оборвать многобайтовый
  # символ на конце — это не мешает.
  defp plain_text?(head) do
    utf8? =
      case :unicode.characters_to_binary(head) do
        text when is_binary(text) -> true
        {:incomplete, _, _} -> true
        _ -> false
      end

    start = String.trim_leading(head)

    utf8? and not String.contains?(head, <<0>>) and
      not String.starts_with?(start, ["<", "\uFEFF<"])
  end
end

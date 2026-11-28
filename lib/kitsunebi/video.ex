# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Video do
  @moduledoc """
  Видео MP4 и MOV: размеры кадра — без них клиент покажет видео карточкой файла, а не плеером.
  Берутся из `tkhd` видеодорожки (`hdlr` — `vide`), как его покажут: поворот на четверть оборота в
  матрице дорожки меняет местами ширину и высоту. MP4 без видеодорожки, но со звуковой (`soun`) —
  звук: тип становится `audio/mp4`. Читается только `moov`: `mdat` с кадрами
  пропускается по размеру бокса, где бы `moov` ни лежал — в начале или в конце файла.
  """

  alias Kitsunebi.Store

  # `moov` больше — не читаем: у обычного ролика он — килобайты.
  @max_moov 16 * 1024 * 1024

  @doc """
  Сохранить размеры кадра видео `hash` в индексе (или тип `audio/mp4`, если видео в нём нет); не
  MP4 или не читается — `:skip`.
  """
  def process(ns, hash, mime) when mime in ["video/mp4", "video/quicktime"] do
    with {:ok, %{meta: meta, size: size}} when meta == %{} <- Store.stat(ns, hash),
         {:ok, moov} <- find_moov(ns, hash, 0, size) do
      case dimensions(moov) do
        {:ok, {width, height}} ->
          meta = %{"width" => width, "height" => height}
          :ok = Store.put_meta(ns, hash, meta)
          {:ok, meta}

        :error ->
          if sound_only?(moov), do: Store.put_mime(ns, hash, "audio/mp4")
          :skip
      end
    else
      _ -> :skip
    end
  end

  def process(_ns, _hash, _mime), do: :skip

  @doc "Размеры кадра из данных `moov`."
  def dimensions(moov) do
    moov
    |> boxes()
    |> Enum.filter(&match?({"trak", _}, &1))
    |> Enum.find_value(:error, fn {"trak", trak} -> video_track(boxes(trak)) end)
  end

  defp sound_only?(moov) do
    handlers =
      for {"trak", trak} <- boxes(moov),
          {"mdia", mdia} <- boxes(trak),
          {"hdlr", <<_::binary-size(8), handler::binary-size(4), _::binary>>} <- boxes(mdia),
          do: handler

    "soun" in handlers and "vide" not in handlers
  end

  defp video_track(children) do
    with {"mdia", mdia} <- List.keyfind(children, "mdia", 0),
         {"hdlr", <<_::binary-size(8), "vide", _::binary>>} <-
           List.keyfind(boxes(mdia), "hdlr", 0),
         {"tkhd", tkhd} <- List.keyfind(children, "tkhd", 0),
         {:ok, size} <- tkhd_size(tkhd) do
      {:ok, size}
    else
      _ -> nil
    end
  end

  # tkhd: версия 0 — времена по 4 байта, 1 — по 8; матрица 3×3 (16.16), потом ширина и высота (16.16).
  defp tkhd_size(
         <<0, _::24, _::binary-size(20), _::binary-size(16), matrix::binary-size(36), w::32,
           h::32, _::binary>>
       ),
       do: shown(matrix, w, h)

  defp tkhd_size(
         <<1, _::24, _::binary-size(32), _::binary-size(16), matrix::binary-size(36), w::32,
           h::32, _::binary>>
       ),
       do: shown(matrix, w, h)

  defp tkhd_size(_), do: :error

  defp shown(<<a::signed-32, _b::32, _u::32, _c::32, d::signed-32, _::binary>>, w, h) do
    {width, height} = {div(w, 65_536), div(h, 65_536)}

    cond do
      width == 0 or height == 0 -> :error
      a == 0 and d == 0 -> {:ok, {height, width}}
      true -> {:ok, {width, height}}
    end
  end

  # Боксы данных: {тип, содержимое}.
  defp boxes(<<size::32, type::binary-size(4), rest::binary>>)
       when size >= 8 and size - 8 <= byte_size(rest) do
    length = size - 8
    <<body::binary-size(^length), tail::binary>> = rest
    [{type, body} | boxes(tail)]
  end

  defp boxes(<<1::32, type::binary-size(4), size::64, rest::binary>>)
       when size >= 16 and size - 16 <= byte_size(rest) do
    length = size - 16
    <<body::binary-size(^length), tail::binary>> = rest
    [{type, body} | boxes(tail)]
  end

  defp boxes(<<0::32, type::binary-size(4), body::binary>>), do: [{type, body}]
  defp boxes(_), do: []

  # Верхние боксы файла читаются по заголовку: до `moov` — без чтения данных.
  defp find_moov(ns, hash, offset, size) when offset + 8 <= size do
    head = read(ns, hash, offset, min(offset + 15, size - 1))

    case head do
      <<box::32, "moov", _::binary>> when box >= 8 and box - 8 <= @max_moov ->
        {:ok, read(ns, hash, offset + 8, offset + box - 1)}

      <<1::32, "moov", box::64, _::binary>> when box >= 16 and box - 16 <= @max_moov ->
        {:ok, read(ns, hash, offset + 16, offset + box - 1)}

      <<0::32, "moov", _::binary>> when size - offset - 8 <= @max_moov ->
        {:ok, read(ns, hash, offset + 8, size - 1)}

      <<1::32, _::binary-size(4), box::64, _::binary>> when box >= 16 ->
        find_moov(ns, hash, offset + box, size)

      <<box::32, _::binary>> when box >= 8 ->
        find_moov(ns, hash, offset + box, size)

      _ ->
        :error
    end
  end

  defp find_moov(_ns, _hash, _offset, _size), do: :error

  defp read(ns, hash, first, last), do: ns |> Store.stream(hash, first, last) |> Enum.join()
end

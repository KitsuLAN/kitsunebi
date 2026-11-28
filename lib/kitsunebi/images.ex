# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Images do
  @moduledoc """
  Картинки (Р209): размеры — чтобы лента не прыгала, заглушка ThumbHash (около 25 байтов) — её видно
  сразу, уменьшенная копия WebP не больше 800×800 (Р211: покрывает ленту и на экранах Retina) — её
  листают вместо оригинала, отдача выбирает её по подсказке размера (Р210). Делает узел: байты
  уже у него. Копия — отдельный файл того же неймспейса; ссылки на неё ставятся и снимаются вместе с
  оригиналом (`Kitsunebi.Store.ref/2`).

  Размеры читаются из заголовка без распаковки; картинки больше 100 мегапикселей не обрабатываются —
  защита от «бомб». Копия — без метаданных (EXIF снимает и клиент, Р200), с учётом поворота из EXIF.
  """

  alias Kitsunebi.{Native, Store}
  alias Vix.Vips.{Image, Operation}

  @max_pixels 100_000_000
  @preview 800
  @hash_side 100

  @doc """
  Обработать загруженную картинку `hash` неймспейса `ns`: сведения о ней сохраняются в индексе и
  возвращаются. Не картинка, уже обработана или не читается — `:skip`.
  """
  def process(ns, hash, "image/" <> _) do
    with {:ok, %{meta: meta, size: size}} when meta == %{} <- Store.stat(ns, hash),
         data = ns |> Store.stream(hash, 0, size - 1) |> Enum.join(),
         {:ok, described} <- describe(data),
         {:ok, preview} <- store(ns, described.preview) do
      meta = %{
        "width" => described.width,
        "height" => described.height,
        "thumbhash" => Base.encode64(described.thumbhash),
        "preview" => Base.encode16(preview.hash, case: :lower),
        "preview_width" => described.preview_width,
        "preview_height" => described.preview_height
      }

      :ok = Store.put_meta(ns, hash, meta)
      {:ok, meta}
    else
      _ -> :skip
    end
  end

  def process(_ns, _hash, _mime), do: :skip

  @doc "Размеры, ThumbHash и WebP-копия картинки из байтов."
  def describe(data) do
    with {:ok, image} <- Image.new_from_buffer(data),
         {width, height} = {Image.width(image), Image.height(image)},
         true <- width * height <= @max_pixels or {:error, :too_many_pixels},
         {:ok, preview} <-
           Operation.thumbnail_buffer(data, @preview, height: @preview, size: :VIPS_SIZE_DOWN),
         {:ok, webp} <- Image.write_to_buffer(preview, ".webp[Q=80,strip]"),
         {:ok, tiny} <- Operation.thumbnail_buffer(data, @hash_side, height: @hash_side),
         {:ok, rgba} <- rgba(tiny) do
      {:ok,
       %{
         width: width,
         height: height,
         preview: webp,
         preview_width: Image.width(preview),
         preview_height: Image.height(preview),
         thumbhash: Native.thumbhash(Image.width(tiny), Image.height(tiny), rgba)
       }}
    end
  end

  # Пиксели для ThumbHash: sRGB, 8 бит, четыре канала.
  defp rgba(image) do
    with {:ok, srgb} <- Operation.colourspace(image, :VIPS_INTERPRETATION_sRGB),
         {:ok, bytes} <- Operation.cast(srgb, :VIPS_FORMAT_UCHAR),
         {:ok, four} <- alpha(bytes) do
      Image.write_to_binary(four)
    end
  end

  defp alpha(image) do
    case Image.bands(image) do
      4 -> {:ok, image}
      3 -> Operation.bandjoin_const(image, [255.0])
      bands when bands > 4 -> Operation.extract_band(image, 0, n: 4)
      _ -> {:error, :bands}
    end
  end

  defp store(ns, data) do
    {:ok, up} = Store.feed(Store.upload(ns, byte_size(data)), data)
    Store.finish(up)
  end
end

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
  У анимации (GIF, анимированный WebP) копии нет: неподвижный первый кадр подменил бы её в ленте.
  Этот кадр хранится отдельно (`still`, тоже до 800×800 и тоже производный файл) — его отдают по
  `?still=1`, когда клиент не хочет движения: окно не в фокусе, анимация выключена (Р292).
  Размеры — как картинку покажут: при повороте из EXIF на четверть оборота ширина и высота меняются
  местами, как и у копии.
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
         {:ok, preview} <- store_copy(ns, "preview", described.preview),
         {:ok, still} <- store_copy(ns, "still", described.still) do
      meta =
        preview
        |> Map.merge(still)
        |> Map.merge(%{
          "width" => described.width,
          "height" => described.height,
          "thumbhash" => Base.encode64(described.thumbhash)
        })

      :ok = Store.put_meta(ns, hash, meta)
      {:ok, meta}
    else
      _ -> :skip
    end
  end

  def process(_ns, _hash, _mime), do: :skip

  @doc """
  Размеры, ThumbHash и WebP-копия картинки из байтов. У анимации копии нет (`preview` — `nil`), зато
  есть её неподвижный первый кадр (`still`); у неподвижной картинки — наоборот.
  """
  def describe(data) do
    with {:ok, image} <- Image.new_from_buffer(data),
         {width, height} = shown_size(image),
         true <- width * height <= @max_pixels or {:error, :too_many_pixels},
         {:ok, copy} <- copy(data),
         {:ok, tiny} <- Operation.thumbnail_buffer(data, @hash_side, height: @hash_side),
         {:ok, rgba} <- rgba(tiny) do
      animated = animated?(image)

      {:ok,
       %{
         width: width,
         height: height,
         preview: if(animated, do: nil, else: copy),
         still: if(animated, do: copy),
         thumbhash: Native.thumbhash(Image.width(tiny), Image.height(tiny), rgba)
       }}
    end
  end

  # Уменьшенная WebP-копия; у анимации `thumbnail` берёт первый кадр — он и есть неподвижный кадр.
  defp copy(data) do
    with {:ok, copy} <-
           Operation.thumbnail_buffer(data, @preview, height: @preview, size: :VIPS_SIZE_DOWN),
         {:ok, webp} <- Image.write_to_buffer(copy, ".webp[Q=80,strip]") do
      {:ok, %{data: webp, width: Image.width(copy), height: Image.height(copy)}}
    end
  end

  # Поворот EXIF 5–8 — на четверть оборота.
  defp shown_size(image) do
    case Image.header_value(image, "orientation") do
      {:ok, orientation} when orientation in 5..8 -> {Image.height(image), Image.width(image)}
      _ -> {Image.width(image), Image.height(image)}
    end
  end

  defp animated?(image) do
    match?({:ok, pages} when pages > 1, Image.header_value(image, "n-pages"))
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

  # Производный файл — `preview` или `still`: его хеш и размеры под этим ключом в сведениях оригинала.
  defp store_copy(_ns, _key, nil), do: {:ok, %{}}

  defp store_copy(ns, key, copy) do
    {:ok, up} = Store.feed(Store.upload(ns, byte_size(copy.data)), copy.data)

    with {:ok, stored} <- Store.finish(up) do
      {:ok,
       %{
         key => Base.encode16(stored.hash, case: :lower),
         (key <> "_width") => copy.width,
         (key <> "_height") => copy.height
       }}
    end
  end
end

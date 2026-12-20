# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Images do
  @moduledoc """
  Картинки (Р209): размеры — чтобы лента не прыгала, заглушка ThumbHash (около 25 байтов) — её видно
  сразу, уменьшенные копии WebP — их листают вместо оригинала, отдача выбирает копию по подсказке
  размера (Р210). Копии — ступенями: не больше 800×800 (Р211: покрывает ленту и на экранах Retina),
  256×256 и 128×128 (Р367 KitsuLAN: аватары и значки сообществ не тянут копию на 800). Делает узел:
  байты уже у него. Копия — отдельный файл того же неймспейса; ссылки на неё ставятся и снимаются
  вместе с оригиналом (`Kitsunebi.Store.ref/2`).

  Размеры читаются из заголовка без распаковки; картинки больше 100 мегапикселей не обрабатываются —
  защита от «бомб». Копия — без метаданных (EXIF снимает и клиент, Р200), с учётом поворота из EXIF.
  У анимации (GIF, анимированный WebP) копии нет: неподвижный первый кадр подменил бы её в ленте.
  Этот кадр хранится отдельно (`still`, теми же ступенями и тоже производными файлами) — его отдают
  по `?still=1`, когда клиент не хочет движения: окно не в фокусе, анимация выключена (Р292).
  Размеры — как картинку покажут: при повороте из EXIF на четверть оборота ширина и высота меняются
  местами, как и у копии.
  """

  alias Kitsunebi.{Index, Native, Store}
  alias Vix.Vips.{Image, Operation}

  @max_pixels 100_000_000
  @preview 800
  # Ступени копий, от большей к меньшей. Ключ ступени 800 — без стороны (`preview`, `still`): под
  # ним копию знает ядро KitsuLAN; меньшие — `preview_256`, `still_128` и т. д.
  @steps [@preview, 256, 128]
  @kinds ["preview", "still"]
  @hash_side 100

  @doc """
  Обработать загруженную картинку `hash` неймспейса `ns`: сведения о ней сохраняются в индексе и
  возвращаются. Не картинка, уже обработана или не читается — `:skip`.
  """
  def process(ns, hash, "image/" <> _) do
    with {:ok, %{meta: meta, size: size}} when meta == %{} <- Store.stat(ns, hash),
         data = ns |> Store.stream(hash, 0, size - 1) |> Enum.join(),
         {:ok, described} <- describe(data),
         {:ok, preview} <- store_copies(ns, "preview", described.preview),
         {:ok, still} <- store_copies(ns, "still", described.still),
         meta =
           preview
           |> Map.merge(still)
           |> Map.merge(%{
             "width" => described.width,
             "height" => described.height,
             "thumbhash" => Base.encode64(described.thumbhash)
           }),
         # Слиянием: файл мог уже быть в сообщении (его загрузили снова) — копиям его ссылки.
         :ok <- Store.merge_meta(ns, hash, meta) do
      {:ok, meta}
    else
      _ -> :skip
    end
  end

  def process(_ns, _hash, _mime), do: :skip

  @doc """
  Дописать меньшие ступени копий картинкам, обработанным до них (Р367 KitsuLAN): у оригинала на узле
  есть `preview` или `still`, а ступени 128 нет. Копии делаются из байтов оригинала; у новой копии
  ссылок столько же, сколько у оригинала. По одной картинке — можно прервать и запустить снова.
  Отпущенные узлом (Ш6г) пропускаются: байтов нет, отдача берёт прежнюю копию.
  `%{added: n, failed: n}`.
  """
  def add_steps do
    add_steps(0, %{added: 0, failed: 0})
  end

  defp add_steps(after_row, done) do
    rows =
      Index.query(
        """
        SELECT rowid, ns, hash, meta FROM objects
        WHERE rowid > ?1 AND on_node = 1 AND meta IS NOT NULL
          AND ((json_extract(meta, '$.preview') IS NOT NULL
                AND json_extract(meta, '$.preview_128') IS NULL)
            OR (json_extract(meta, '$.still') IS NOT NULL
                AND json_extract(meta, '$.still_128') IS NULL))
        ORDER BY rowid LIMIT 100
        """,
        [after_row]
      )

    case rows do
      [] ->
        done

      rows ->
        done =
          Enum.reduce(rows, done, fn [_row, ns, hash, meta], done ->
            case add_steps(ns, hash, Jason.decode!(meta)) do
              :ok -> %{done | added: done.added + 1}
              _ -> %{done | failed: done.failed + 1}
            end
          end)

        add_steps(rows |> List.last() |> hd(), done)
    end
  end

  defp add_steps(ns, hash, meta) do
    kind = Enum.find(@kinds, &Map.has_key?(meta, &1))
    sides = for side <- @steps, not Map.has_key?(meta, step_key(kind, side)), do: side

    with {:ok, %{size: size, on_node: true}} <- Store.stat(ns, hash),
         data = ns |> Store.stream(hash, 0, size - 1) |> Enum.join(),
         {:ok, copies} <- copies(data, sides),
         {:ok, added} <- store_copies(ns, kind, copies) do
      Store.merge_meta(ns, hash, added)
    end
  end

  @doc "Ключи производных файлов картинки в её сведениях: копии всех ступеней и неподвижные кадры."
  def derived_keys, do: for(kind <- @kinds, side <- @steps, do: step_key(kind, side))

  @doc """
  Копии вида `kind` (`"preview"`, `"still"`) по сведениям картинки — `{hex, ширина, высота}`, от
  меньшей ступени к большей.
  """
  def steps(meta, kind) do
    for side <- Enum.reverse(@steps),
        key = step_key(kind, side),
        hex = meta[key],
        is_binary(hex),
        do: {hex, meta[key <> "_width"], meta[key <> "_height"]}
  end

  defp step_key(kind, @preview), do: kind
  defp step_key(kind, side), do: "#{kind}_#{side}"

  @doc """
  Размеры, ThumbHash и WebP-копии картинки из байтов (`%{сторона ступени => копия}`). У анимации
  копий нет (`preview` — `nil`), зато есть её неподвижный первый кадр (`still`); у неподвижной
  картинки — наоборот.
  """
  def describe(data) do
    with {:ok, image} <- Image.new_from_buffer(data),
         {width, height} = shown_size(image),
         true <- width * height <= @max_pixels or {:error, :too_many_pixels},
         {:ok, copies} <- copies(data, @steps),
         {:ok, tiny} <- Operation.thumbnail_buffer(data, @hash_side, height: @hash_side),
         {:ok, rgba} <- rgba(tiny) do
      animated = animated?(image)

      {:ok,
       %{
         width: width,
         height: height,
         preview: if(animated, do: nil, else: copies),
         still: if(animated, do: copies),
         thumbhash: Native.thumbhash(Image.width(tiny), Image.height(tiny), rgba)
       }}
    end
  end

  # Уменьшенные WebP-копии ступеней `sides`. Из байтов — только ступень 800 (у анимации
  # `thumbnail` берёт первый кадр — он и есть неподвижный кадр), меньшие — из неё: оригинал
  # разбирается один раз. Ступень 800 — в память (не больше 800×800 точек): из байтов картинка
  # читается только по порядку и один раз.
  defp copies(data, sides) do
    with {:ok, large} <-
           Operation.thumbnail_buffer(data, @preview, height: @preview, size: :VIPS_SIZE_DOWN),
         {:ok, large} <- Image.copy_memory(large) do
      Enum.reduce_while(sides, {:ok, %{}}, fn side, {:ok, copies} ->
        case step(large, side) do
          {:ok, copy} -> {:cont, {:ok, Map.put(copies, side, copy)}}
          error -> {:halt, error}
        end
      end)
    end
  end

  defp step(large, @preview), do: webp(large)

  defp step(large, side) do
    with {:ok, small} <-
           Operation.thumbnail_image(large, side, height: side, size: :VIPS_SIZE_DOWN),
         do: webp(small)
  end

  defp webp(image) do
    with {:ok, webp} <- Image.write_to_buffer(image, ".webp[Q=80,strip]") do
      {:ok, %{data: webp, width: Image.width(image), height: Image.height(image)}}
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

  # Производные файлы — копии вида `kind` по ступеням: хеш и размеры каждой под ключом ступени в
  # сведениях оригинала. Одинаковые байты (у маленькой картинки ступени совпадают) — один файл.
  defp store_copies(_ns, _kind, nil), do: {:ok, %{}}

  defp store_copies(ns, kind, copies) do
    Enum.reduce_while(copies, {:ok, %{}}, fn {side, copy}, {:ok, meta} ->
      case store_copy(ns, step_key(kind, side), copy) do
        {:ok, stored} -> {:cont, {:ok, Map.merge(meta, stored)}}
        error -> {:halt, error}
      end
    end)
  end

  defp store_copy(ns, key, copy) do
    with {:ok, up} <- Store.feed(Store.upload(ns, byte_size(copy.data)), copy.data),
         {:ok, stored} <- Store.finish(up) do
      {:ok,
       %{
         key => Base.encode16(stored.hash, case: :lower),
         (key <> "_width") => copy.width,
         (key <> "_height") => copy.height
       }}
    end
  end
end

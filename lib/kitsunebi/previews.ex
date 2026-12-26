# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Previews do
  @moduledoc """
  Превью ссылок (Ш6в, Р222–Р225): карточка страницы — заголовок, описание, сайт, цвет и картинка.

  - Страница загружается через `Kitsunebi.Outbound` (защита от SSRF); разбираются OpenGraph,
    Twitter-карточки, `<title>` и `description` (`Kitsunebi.Native.page_meta/2`). Ссылка прямо на
    картинку — карточка-картинка. Плееров и встроенного HTML нет (Р225).
  - Картинка декодируется и перекодируется в WebP до 1200×630 — чужие байты не отдаются, SVG не
    принимается — и ложится файлом в неймспейс сообщения (Р223): дальше её обрабатывает
    `Kitsunebi.Images`, ссылку ставит ядро.
  - В режиме галереи берём до 20 разных адресов Open Graph или запасные Twitter Image.
    На загрузку картинок отводится 14 секунд и 20 МиБ на страницу, до 5 МиБ на файл.
    Ошибка загрузки расходует лимит одной попытки. Совпадающие после перекодирования
    файлы возвращаем один раз. В обычном режиме скачиваем только обложку.
  - Кеш по адресу: карточка — сутки, «превью нет» — час (как у Chatto). Сбой, который пройдёт сам
    (сайт не ответил, `5xx`, `429` — просит подождать), — пять минут: иначе один отказ сайта прятал
    бы превью на час. Причина — в журнал, без адреса. Картинка из кеша в другом
    неймспейсе — копией объекта на тех же кусках (`Kitsunebi.Store.copy/3`), без повторной загрузки.
  - Длинное обрезается, а не отменяет превью: заголовок — 256 знаков, описание — 400, сайт — 100.
  """

  alias Kitsunebi.{Index, Mime, Native, Outbound, Store}
  alias Vix.Vips.{Image, Operation}

  require Logger

  @fetch_bytes 5 * 1024 * 1024
  @gallery_limit 20
  @gallery_bytes 20 * 1024 * 1024
  @gallery_ms 14_000
  @html_bytes 2 * 1024 * 1024
  @success_ttl 86_400
  @failure_ttl 3_600
  @retry_ttl 300
  @max_title 256
  @max_description 400
  @max_site 100
  @max_pixels 50_000_000
  @image_width 1200
  @image_height 630
  @accept "text/html,application/xhtml+xml;q=0.9,image/*;q=0.8,*/*;q=0.1"
  @pictures ~w(image/png image/jpeg image/gif image/webp image/avif)

  @doc """
  Превью ссылки для неймспейса с ключом `ns` (`Index.ns_key/2`): `{:ok, карточка}` или `:none`. В
  карточке `image` — файл неймспейса `{blake3, size, mime, meta}` или `nil`. Кеш — по адресу на весь
  узел (страница публичная); где лежит картинка из кеша, он помнит ключом неймспейса.
  """
  def preview(ns, url, gallery \\ false) do
    # Отдельный ключ для полного набора. Старые запросы и кеши остаются однокадровыми.
    key = if gallery, do: "gallery:" <> url, else: url

    case cached(key) do
      {:ok, :none} ->
        :none

      {:ok, card} ->
        if Enum.all?(images(card), &ensure_image(ns, &1)),
          do: {:ok, reply(ns, card, gallery)},
          else: fetch_and_cache(ns, url, key, gallery)

      :miss ->
        fetch_and_cache(ns, url, key, gallery)
    end
  end

  defp cached(url) do
    now = System.system_time(:second)

    case Index.query("SELECT result FROM previews WHERE url = ?1 AND expires_at > ?2", [url, now]) do
      [["none"]] -> {:ok, :none}
      [[json]] -> {:ok, Jason.decode!(json)}
      [] -> :miss
    end
  end

  defp remember(url, result, ttl) do
    json =
      case result do
        :none -> "none"
        {:ok, card} -> Jason.encode!(card)
      end

    Index.query(
      "INSERT OR REPLACE INTO previews (url, result, expires_at) VALUES (?1, ?2, ?3)",
      [url, json, System.system_time(:second) + ttl]
    )
  end

  defp fetch_and_cache(ns, url, key, gallery) do
    {result, ttl} = build(ns, url, gallery)
    remember(key, result, ttl)

    case result do
      {:ok, card} -> {:ok, reply(ns, card, gallery)}
      :none -> :none
    end
  end

  defp images(card), do: card["images"] || List.wrap(card["image"])

  defp ensure_image(ns, %{"blake3" => hex, "ns_key" => from}) do
    hash = Base.decode16!(hex, case: :lower)
    match?({:ok, _}, Store.stat(ns, hash)) or Store.copy(from, ns, hash) == :ok
  end

  # В ответе нет ключей исходного неймспейса или адресов изображений.
  defp reply(ns, card, gallery) do
    files =
      for %{"blake3" => hex} <- images(card),
          {:ok, info} <- [Store.stat(ns, Base.decode16!(hex, case: :lower))] do
        %{blake3: hex, size: info.size, mime: info.mime, meta: info.meta}
      end

    card = card |> Map.delete("images") |> Map.put("image", List.first(files))
    if gallery, do: Map.put(card, "images", files), else: card
  end

  # --- Загрузка и разбор ---

  # Результат и сколько его помнить.
  defp build(ns, url, gallery) do
    case Outbound.get(url, max_bytes: @fetch_bytes, accept: @accept) do
      {:ok, %{body: body, content_type: content_type, url: final}} ->
        cond do
          Mime.sniff(body) in @pictures ->
            case store_image(ns, body) do
              {:ok, hex} ->
                {{:ok,
                  %{
                    "type" => "image",
                    "url" => url,
                    "image" => %{"blake3" => hex, "ns_key" => ns}
                  }}, @success_ttl}

              :none ->
                {:none, @failure_ttl}
            end

          html?(content_type, body) ->
            page(
              ns,
              url,
              final,
              binary_part(body, 0, min(byte_size(body), @html_bytes)),
              content_type,
              gallery
            )

          true ->
            {:none, @failure_ttl}
        end

      {:error, reason} ->
        {:none, if(fetch_failed(reason), do: @retry_ttl, else: @failure_ttl)}
    end
  end

  # Пройдёт ли сбой сам: сайт не ответил, перегружен или просит подождать.
  defp fetch_failed(reason) do
    Logger.info("превью: загрузка не удалась — #{inspect(reason)}")

    case reason do
      {:status, status} -> status >= 500 or status in [408, 425, 429]
      _ -> reason in [:timeout, :failed, :unresolved]
    end
  end

  defp html?(content_type, body) do
    String.contains?(content_type, "html") or
      (content_type == "" and
         String.match?(binary_part(body, 0, min(512, byte_size(body))), ~r/<html|<!doctype html/i))
  end

  defp page(ns, url, final, html, content_type, gallery) do
    tags = Native.page_meta(html, charset(content_type, html))

    tag = fn keys ->
      Enum.find_value(keys, fn key ->
        case List.keyfind(tags, key, 0) do
          {_, value} -> nonempty(value)
          nil -> nil
        end
      end)
    end

    title = tag.(["og:title", "twitter:title", "title"])
    description = tag.(["og:description", "description", "twitter:description"])

    urls = image_urls(tags, final) |> Enum.take(if(gallery, do: @gallery_limit, else: 1))
    {pictures, ttl} = fetch_images(ns, urls)
    image = List.first(pictures)

    if title == nil and description == nil and image == nil do
      {:none, min(ttl, @failure_ttl)}
    else
      {{:ok,
        %{
          "type" => kind(tags),
          "url" => url,
          "title" => cut(title, @max_title),
          "description" => cut(description, @max_description),
          "site_name" =>
            cut(tag.(["og:site_name", "application-name"]) || host(final), @max_site),
          "color" => color(tag.(["theme-color"])),
          "images" => pictures
        }}, ttl}
    end
  end

  # secure_url заменяет адрес своего og:image, а не создаёт ещё одну плитку.
  defp image_urls(tags, base) do
    og =
      Enum.reduce(tags, [], fn
        {key, value}, acc when key in ["og:image", "og:image:url"] and value != "" ->
          [value | acc]

        {"og:image:secure_url", "https://" <> _ = value}, acc ->
          [value | Enum.drop(acc, 1)]

        _, acc ->
          acc
      end)

    candidates =
      if og == [] do
        for {k, v} <- tags, k in ["twitter:image", "twitter:image:src"], v != "", do: v
      else
        Enum.reverse(og)
      end

    candidates |> Enum.map(&absolute(base, &1)) |> Enum.reject(&is_nil/1) |> Enum.uniq()
  end

  # Последовательная обработка ограничивает память libvips. Срок общий для всех картинок.
  defp fetch_images(ns, urls) do
    deadline = System.monotonic_time(:millisecond) + @gallery_ms

    {pics, _, ttl} =
      Enum.reduce_while(urls, {[], @gallery_bytes, @success_ttl}, fn url, {pics, left, ttl} ->
        remaining = deadline - System.monotonic_time(:millisecond)

        if remaining <= 0 or left <= 0 do
          {:halt, {pics, left, if(remaining <= 0, do: @retry_ttl, else: ttl)}}
        else
          limit = min(@fetch_bytes, left)
          task = Task.async(fn -> Outbound.get(url, max_bytes: limit, accept: "image/*") end)

          case Task.yield(task, remaining) || Task.shutdown(task, :brutal_kill) do
            {:ok, {:ok, %{body: bytes}}} ->
              next =
                case store_image(ns, bytes) do
                  {:ok, hex} -> [%{"blake3" => hex, "ns_key" => ns} | pics]
                  :none -> pics
                end

              {:cont, {next, left - byte_size(bytes), ttl}}

            {:ok, {:error, reason}} ->
              {:cont, {pics, left - limit, if(fetch_failed(reason), do: @retry_ttl, else: ttl)}}

            _ ->
              {:halt, {pics, left, @retry_ttl}}
          end
        end
      end)

    {pics |> Enum.reverse() |> Enum.uniq_by(& &1["blake3"]), ttl}
  end

  # Статья — с большой картинкой: так её рисует клиент.
  defp kind(tags) do
    og_type = List.keyfind(tags, "og:type", 0)
    card = List.keyfind(tags, "twitter:card", 0)

    if match?({_, "article" <> _}, og_type) or match?({_, "summary_large_image"}, card),
      do: "article",
      else: "link"
  end

  defp charset(content_type, html) do
    from_header = Regex.run(~r/charset=["']?([\w-]+)/i, content_type, capture: :all_but_first)
    head = binary_part(html, 0, min(byte_size(html), 2048))
    from_meta = Regex.run(~r/<meta[^>]+charset=["']?([\w-]+)/i, head, capture: :all_but_first)

    case from_header || from_meta do
      [label] -> label
      nil -> "utf-8"
    end
  end

  defp absolute(base, url) do
    case URI.merge(base, url) |> URI.to_string() do
      "http" <> _ = full -> full
      _ -> nil
    end
  rescue
    _ -> nil
  end

  defp host(url), do: URI.parse(url).host

  defp color("#" <> hex) when byte_size(hex) == 6 do
    case Integer.parse(hex, 16) do
      {value, ""} -> value
      _ -> nil
    end
  end

  defp color(_), do: nil

  defp nonempty(value) do
    case String.trim(value) do
      "" -> nil
      text -> text
    end
  end

  defp cut(nil, _limit), do: nil

  defp cut(text, limit) do
    if String.length(text) <= limit, do: text, else: String.slice(text, 0, limit - 1) <> "…"
  end

  # --- Картинка ---

  # Чужие байты не хранятся: картинка декодируется и перекодируется (WebP до 1200×630).
  defp store_image(ns, bytes) do
    with true <- Mime.sniff(bytes) in @pictures,
         {:ok, image} <- Image.new_from_buffer(bytes),
         true <- Image.width(image) * Image.height(image) <= @max_pixels,
         {:ok, small} <-
           Operation.thumbnail_buffer(bytes, @image_width,
             height: @image_height,
             size: :VIPS_SIZE_DOWN
           ),
         {:ok, webp} <- Image.write_to_buffer(small, ".webp[Q=82,strip]"),
         {:ok, up} <- Store.feed(Store.upload(ns, byte_size(webp)), webp),
         {:ok, info} <- Store.finish(up) do
      Kitsunebi.Images.process(ns, info.hash, info.mime)
      {:ok, Base.encode16(info.hash, case: :lower)}
    else
      _ -> :none
    end
  end
end

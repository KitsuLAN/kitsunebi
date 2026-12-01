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
  def preview(ns, url) do
    case cached(url) do
      {:ok, :none} -> :none
      {:ok, card} -> with_image_in(ns, url, card)
      :miss -> fetch_and_cache(ns, url)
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

  defp fetch_and_cache(ns, url) do
    {result, ttl} = build(ns, url)
    remember(url, result, ttl)

    case result do
      {:ok, card} -> {:ok, reply(ns, card)}
      :none -> :none
    end
  end

  # Картинка карточки из кеша могла лечь в другой неймспейс или уйти со сборщиком.
  defp with_image_in(ns, url, %{"image" => %{"blake3" => hex, "ns_key" => from}} = card) do
    hash = Base.decode16!(hex, case: :lower)

    cond do
      match?({:ok, _}, Store.stat(ns, hash)) ->
        {:ok, reply(ns, card)}

      Store.copy(from, ns, hash) == :ok ->
        {:ok, reply(ns, card)}

      true ->
        fetch_and_cache(ns, url)
    end
  end

  defp with_image_in(ns, _url, card), do: {:ok, reply(ns, card)}

  # Ответ ядру: сведения о картинке — из индекса неймспейса.
  defp reply(ns, card) do
    image =
      with %{"blake3" => hex} <- card["image"],
           {:ok, info} <- Store.stat(ns, Base.decode16!(hex, case: :lower)) do
        %{blake3: hex, size: info.size, mime: info.mime, meta: info.meta}
      else
        _ -> nil
      end

    card |> Map.delete("image") |> Map.put("image", image)
  end

  # --- Загрузка и разбор ---

  # Результат и сколько его помнить.
  defp build(ns, url) do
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
              content_type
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

  defp page(ns, url, final, html, content_type) do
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

    image_url =
      tag.([
        "og:image:secure_url",
        "og:image",
        "og:image:url",
        "twitter:image",
        "twitter:image:src"
      ])

    # Картинка не загрузилась из-за сбоя, что пройдёт сам, — карточку помнить недолго.
    {image, ttl} =
      with url when is_binary(url) <- image_url && absolute(final, image_url),
           {:ok, %{body: bytes}} <- Outbound.get(url, max_bytes: @fetch_bytes, accept: "image/*"),
           {:ok, hex} <- store_image(ns, bytes) do
        {%{"blake3" => hex, "ns_key" => ns}, @success_ttl}
      else
        {:error, reason} -> {nil, if(fetch_failed(reason), do: @retry_ttl, else: @success_ttl)}
        _ -> {nil, @success_ttl}
      end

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
          "image" => image
        }}, ttl}
    end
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
         {:ok, webp} <- Image.write_to_buffer(small, ".webp[Q=82,strip]") do
      {:ok, up} = Store.feed(Store.upload(ns, byte_size(webp)), webp)

      with {:ok, info} <- Store.finish(up) do
        Kitsunebi.Images.process(ns, info.hash, info.mime)
        {:ok, Base.encode16(info.hash, case: :lower)}
      end
    else
      _ -> :none
    end
  end
end

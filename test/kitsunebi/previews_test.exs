# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.PreviewsSite do
  @moduledoc false
  # Сайт с образцами страниц для превью; считает запросы.
  use Plug.Router

  plug(:count)
  plug(:match)
  plug(:dispatch)

  def count(conn, _opts) do
    Agent.update(:previews_site, &Map.update(&1, conn.request_path, 1, fn n -> n + 1 end))
    conn
  end

  def picture(width, height) do
    {:ok, xyz} = Vix.Vips.Operation.xyz(width, height)
    {:ok, band} = Vix.Vips.Operation.extract_band(xyz, 0)
    {:ok, rgb} = Vix.Vips.Operation.bandjoin([band, band, band])
    {:ok, rgb} = Vix.Vips.Operation.cast(rgb, :VIPS_FORMAT_UCHAR)
    {:ok, png} = Vix.Vips.Image.write_to_buffer(rgb, ".png")
    png
  end

  get "/page" do
    html(conn, """
    <!doctype html><html><head><title>Не этот</title>
    <meta property="og:title" content="Kitsunebi — лисьи огни">
    <meta property="og:description" content="#{String.duplicate("Описание. ", 100)}">
    <meta property="og:site_name" content="Лисий сайт"><meta property="og:type" content="article">
    <meta property="og:image" content="/picture.png"><meta name="theme-color" content="#ff8800">
    </head><body>текст</body></html>
    """)
  end

  get "/лиса" do
    html(conn, "<html><head><title>Кириллица в пути</title></head></html>")
  end

  get "/gallery/:count" do
    tags =
      for i <- 1..String.to_integer(count),
          into: "",
          do: ~s(<meta property="og:image" content="/photo/#{i}">)

    html(conn, "<html><head>" <> tags <> tags <> "</head></html>")
  end

  get "/mixed" do
    html(conn, """
    <html><head>
    <meta property="og:image" content="/gone">
    <meta property="og:image" content="/photo/1">
    <meta property="og:image" content="/photo/1?alias">
    <meta property="og:image" content="/photo/2">
    <meta name="twitter:image" content="/photo/3">
    </head></html>
    """)
  end

  get "/photo/:id" do
    conn
    |> put_resp_content_type("image/png")
    |> send_resp(200, picture(80 + String.to_integer(id), 64))
  end

  get "/plain" do
    html(conn, "<html><head><title>Только заголовок</title></head></html>")
  end

  get "/empty" do
    html(conn, "<html><body>ничего</body></html>")
  end

  get "/svg-image" do
    html(
      conn,
      ~s(<html><head><meta property="og:title" content="t"><meta property="og:image" content="/x.svg"></head></html>)
    )
  end

  get "/x.svg" do
    conn
    |> put_resp_content_type("image/svg+xml")
    |> send_resp(200, ~s(<svg xmlns="http://www.w3.org/2000/svg"/>))
  end

  get "/picture.png" do
    conn |> put_resp_content_type("image/png") |> send_resp(200, picture(1600, 900))
  end

  get "/busy" do
    send_resp(conn, 503, "")
  end

  get "/gone" do
    send_resp(conn, 404, "")
  end

  get "/moved" do
    conn |> put_resp_header("location", "/page") |> send_resp(302, "")
  end

  match _ do
    send_resp(conn, 404, "")
  end

  defp html(conn, body), do: conn |> put_resp_content_type("text/html") |> send_resp(200, body)
end

defmodule Kitsunebi.PreviewsTest do
  use ExUnit.Case, async: false
  import Plug.Test
  import Plug.Conn

  alias Kitsunebi.{Index, Outbound, Passport, Previews, Store}
  alias Kitsunebi.Outbound.Policy
  alias Kitsunebi.HTTP.Router

  # Превью зовут с ключом неймспейса (Р300): ключ — от подписанта и имени.
  @issuer "kitsulan:" <> String.duplicate("a", 64)

  setup do
    {:ok, _} = Agent.start_link(fn -> %{} end, name: :previews_site)
    {:ok, server} = Bandit.start_link(plug: Kitsunebi.PreviewsSite, port: 0, startup_log: false)
    {:ok, {_, port}} = ThousandIsland.listener_info(server)
    Application.put_env(:kitsunebi, :outbound_allow_private, true)
    on_exit(fn -> Application.delete_env(:kitsunebi, :outbound_allow_private) end)
    # Свой адрес на каждый тест: кеш превью — по адресу.
    site = "http://127.0.0.1:#{port}"
    tag = System.unique_integer([:positive])
    ns = "kitsulan:guild:#{tag}"
    %{site: site, tag: tag, ns: ns, key: Index.ns_key(@issuer, ns)}
  end

  defp hits(path), do: Agent.get(:previews_site, &Map.get(&1, path, 0))

  test "a page gives a card with a re-encoded picture in the namespace", ctx do
    url = "#{ctx.site}/page?#{ctx.tag}"
    assert {:ok, card} = Previews.preview(ctx.key, url)

    assert %{
             "type" => "article",
             "title" => "Kitsunebi — лисьи огни",
             "site_name" => "Лисий сайт",
             "color" => 0xFF8800
           } =
             card

    assert String.length(card["description"]) == 400 and
             String.ends_with?(card["description"], "…")

    assert %{
             blake3: hex,
             mime: "image/webp",
             meta: %{"width" => w, "height" => h, "thumbhash" => _}
           } = card["image"]

    assert w <= 1200 and h <= 630 and {w, h} == {1120, 630}
    assert {:ok, _} = Store.stat(ctx.key, Base.decode16!(hex, case: :lower))
  end

  test "the cache answers again and copies the picture to another namespace without fetching",
       ctx do
    url = "#{ctx.site}/page?#{ctx.tag}"
    {:ok, first} = Previews.preview(ctx.key, url)
    other = Index.ns_key(@issuer, "kitsulan:direct:#{ctx.tag}")
    {:ok, second} = Previews.preview(other, url)

    assert second["image"].blake3 == first["image"].blake3
    assert {hits("/page"), hits("/picture.png")} == {1, 1}

    assert {:ok, _} =
             Store.stat(other, Base.decode16!(second["image"].blake3, case: :lower))
  end

  test "a direct picture link, a title-only page, redirects; nothing to show and SVG are not cards",
       ctx do
    assert {:ok, %{"type" => "image", "image" => %{mime: "image/webp"}}} =
             Previews.preview(ctx.key, "#{ctx.site}/picture.png?#{ctx.tag}")

    assert {:ok, %{"type" => "link", "title" => "Только заголовок", "image" => nil}} =
             Previews.preview(ctx.key, "#{ctx.site}/plain?#{ctx.tag}")

    assert {:ok, %{"title" => "Kitsunebi — лисьи огни"}} =
             Previews.preview(ctx.key, "#{ctx.site}/moved?#{ctx.tag}")

    assert {:ok, %{"title" => "Кириллица в пути"}} =
             Previews.preview(ctx.key, "#{ctx.site}/лиса?#{ctx.tag}")

    assert :none = Previews.preview(ctx.key, "#{ctx.site}/empty?#{ctx.tag}")
    assert :none = Previews.preview(ctx.key, "#{ctx.site}/empty?#{ctx.tag}")
    assert hits("/empty") == 1

    assert {:ok, %{"title" => "t", "image" => nil}} =
             Previews.preview(ctx.key, "#{ctx.site}/svg-image?#{ctx.tag}")
  end

  test "a failure that passes by itself is remembered for minutes, a real \"no\" for an hour",
       ctx do
    expires = fn url ->
      [[at]] = Index.query("SELECT expires_at FROM previews WHERE url = ?1", [url])
      at - System.system_time(:second)
    end

    busy = "#{ctx.site}/busy?#{ctx.tag}"
    gone = "#{ctx.site}/gone?#{ctx.tag}"
    assert :none = Previews.preview(ctx.key, busy)
    assert :none = Previews.preview(ctx.key, gone)
    assert expires.(busy) in 295..300
    assert expires.(gone) in 3595..3600
  end

  test "private and special addresses are refused; only public ones pass", ctx do
    Application.delete_env(:kitsunebi, :outbound_allow_private)
    assert {:error, :blocked} = Outbound.get("#{ctx.site}/page", max_bytes: 1000)
    assert {:error, :bad_url} = Outbound.get("ftp://example.com/x", max_bytes: 1000)
    assert {:error, :bad_url} = Outbound.get("http://user:pw@example.com/", max_bytes: 1000)

    Application.put_env(:kitsunebi, :outbound_allow_private, true)
    assert {:error, :too_large} = Outbound.get("#{ctx.site}/page", max_bytes: 100)
    assert {:error, {:status, 404}} = Outbound.get("#{ctx.site}/nowhere", max_bytes: 1000)
    assert {:ok, %{url: final}} = Outbound.get("#{ctx.site}/moved", max_bytes: 10_000)
    assert final == "#{ctx.site}/page"

    for ip <- [
          {10, 1, 2, 3},
          {172, 20, 0, 1},
          {192, 168, 1, 1},
          {100, 64, 0, 1},
          {169, 254, 169, 254},
          {0, 0, 0, 0},
          {224, 0, 0, 1},
          {0, 0, 0, 0, 0, 0, 0, 1},
          {0xFC00, 0, 0, 0, 0, 0, 0, 1},
          {0xFE80, 0, 0, 0, 0, 0, 0, 1},
          {0, 0, 0, 0, 0, 0xFFFF, 0x7F00, 1},
          {0x2001, 0xDB8, 0, 0, 0, 0, 0, 1},
          {0x2002, 0, 0, 0, 0, 0, 0, 1},
          {0x64, 0xFF9B, 0, 0, 0, 0, 0, 1}
        ] do
      refute Policy.public?(ip), inspect(ip)
    end

    assert Policy.public?({93, 184, 215, 14})
    assert Policy.public?({0x2606, 0x2800, 0x21F, 0, 0, 0, 0, 1})
  end

  test "broken images and duplicate content do not displace the next image", ctx do
    {:ok, card} = Previews.preview(ctx.key, "#{ctx.site}/mixed", true)
    assert [first, second] = card["images"]
    assert first == card["image"]
    refute first.blake3 == second.blake3
    assert hits("/photo/3") == 0
  end

  test "gallery caps unique images, copies cached files and keeps the legacy reply", ctx do
    url = "#{ctx.site}/gallery/21"
    {:ok, legacy} = Previews.preview(ctx.key, url)
    refute Map.has_key?(legacy, "images")
    assert hits("/photo/2") == 0
    {:ok, card} = Previews.preview(ctx.key, url, true)
    assert length(card["images"]) == 20
    assert hd(card["images"]) == legacy["image"]
    assert hits("/photo/21") == 0
    assert hits("/photo/2") == 1
    other = Index.ns_key(@issuer, ctx.ns <> "-other")
    {:ok, copy} = Previews.preview(other, url, true)
    assert Enum.map(copy["images"], & &1.blake3) == Enum.map(card["images"], & &1.blake3)
    assert hits("/gallery/21") == 2
    refute Jason.encode!(copy) =~ "ns_key"
  end

  test "the HTTP route is the core's only", ctx do
    {public, private} = :crypto.generate_key(:eddsa, :ed25519)
    Application.put_env(:kitsunebi, :trusted_issuers, [Passport.issuer(public)])
    now = System.system_time(:second)

    sign = fn action ->
      %{
        "iss" => Passport.issuer(public),
        "namespace" => ctx.ns,
        "action" => action,
        "resource" => "*",
        "iat" => now,
        "exp" => now + 60
      }
      |> Passport.sign(private)
    end

    call = fn passport, url ->
      conn(:post, "/v1/ns/#{ctx.ns}/previews", Jason.encode!(%{url: url}))
      |> put_req_header("kitsunebi-passport", passport)
      |> Router.call(Router.init([]))
    end

    for count <- [1, 10, 11, 20, 21] do
      body = Jason.encode!(%{url: "#{ctx.site}/gallery/#{count}", gallery: true})

      response =
        conn(:post, "/v1/ns/#{ctx.ns}/previews", body)
        |> put_req_header("kitsunebi-passport", sign.("cas:preview"))
        |> Router.call(Router.init([]))

      assert response.status == 200
      card = Jason.decode!(response.resp_body)
      assert length(card["images"]) == min(count, 20)
      assert card["image"] == hd(card["images"])
    end

    ok = call.(sign.("cas:preview"), "#{ctx.site}/plain?#{ctx.tag}")
    assert ok.status == 200 and Jason.decode!(ok.resp_body)["title"] == "Только заголовок"
    assert call.(sign.("cas:preview"), "#{ctx.site}/empty?#{ctx.tag}").status == 204
    assert call.(sign.("cas:download"), "#{ctx.site}/plain?#{ctx.tag}").status == 403
  end
end

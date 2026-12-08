# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.ImagesTest do
  use ExUnit.Case, async: false
  import Plug.Test
  import Plug.Conn

  alias Kitsunebi.{Images, Index, Passport, Store}
  alias Kitsunebi.HTTP.Router
  alias Vix.Vips.{Image, Operation}

  setup do
    {public, private} = :crypto.generate_key(:eddsa, :ed25519)
    issuer = Passport.issuer(public)
    Application.put_env(:kitsunebi, :trusted_issuers, [issuer])
    ns = "kitsulan:guild:#{System.unique_integer([:positive])}"
    now = System.system_time(:second)

    token = fn claims ->
      %{"iss" => issuer, "namespace" => ns, "iat" => now, "exp" => now + 300}
      |> Map.merge(claims)
      |> Passport.sign(private)
    end

    %{ns: ns, token: token, issuer: issuer}
  end

  # Картинка 1200×800 с градиентом — не одноцветная, чтобы ThumbHash был осмысленным.
  defp picture(format) do
    {:ok, x} = Operation.xyz(1200, 800)
    {:ok, band} = Operation.extract_band(x, 0)
    {:ok, image} = Operation.bandjoin([band, band, band])
    {:ok, image} = Operation.cast(image, :VIPS_FORMAT_UCHAR)
    {:ok, data} = Image.write_to_buffer(image, format)
    data
  end

  defp put(ctx, data) do
    conn =
      conn(:put, "/v1/ns/#{ctx.ns}/blob", data)
      |> put_req_header(
        "authorization",
        "Bearer " <> ctx.token.(%{"action" => "cas:upload", "max_bytes" => 50_000_000})
      )
      |> Router.call(Router.init([]))

    Jason.decode!(conn.resp_body)
  end

  test "an uploaded picture gets its size, a ThumbHash and WebP previews of three steps", ctx do
    %{"mime" => "image/png", "meta" => meta} = put(ctx, picture(".png"))

    assert %{"width" => 1200, "height" => 800, "preview_width" => 800, "preview_height" => 533} =
             meta

    assert %{"preview_256_width" => 256, "preview_256_height" => 171} = meta
    assert %{"preview_128_width" => 128, "preview_128_height" => 85} = meta

    assert [meta["preview"], meta["preview_256"], meta["preview_128"]] |> Enum.uniq() |> length() ==
             3

    assert byte_size(Base.decode64!(meta["thumbhash"])) in 10..40

    download = ctx.token.(%{"action" => "cas:download", "resource" => "*"})

    conn =
      Router.call(
        conn(:get, "/v1/ns/#{ctx.ns}/blob/#{meta["preview"]}?passport=#{download}"),
        Router.init([])
      )

    assert conn.status == 200
    assert get_resp_header(conn, "content-type") == ["image/webp"]
    {:ok, preview} = Image.new_from_buffer(conn.resp_body)
    assert {Image.width(preview), Image.height(preview)} == {800, 533}
  end

  test "a size hint gets the smallest preview that covers it, a larger one or none the original",
       ctx do
    %{"blake3" => hex, "meta" => meta} = put(ctx, picture(".png"))
    download = ctx.token.(%{"action" => "cas:download", "resource" => "blake3:" <> hex})

    get = fn query ->
      Router.call(
        conn(:get, "/v1/ns/#{ctx.ns}/blob/#{hex}?passport=#{download}" <> query),
        Router.init([])
      )
    end

    covered = get.("&width=640&height=427&format=webp")
    assert get_resp_header(covered, "content-type") == ["image/webp"]
    assert get_resp_header(covered, "etag") == [~s("#{meta["preview"]}")]
    assert get.("&width=800").resp_body == covered.resp_body

    # Аватар 128×128 у картинки 3:2: ступень 128 (128×85) не покрывает высоту — берётся 256.
    for {query, key} <- [
          {"&width=128", "preview_128"},
          {"&width=128&height=85", "preview_128"},
          {"&width=128&height=128", "preview_256"},
          {"&height=171", "preview_256"},
          {"&width=257", "preview"},
          {"&width=320&height=320", "preview"}
        ] do
      assert get_resp_header(get.(query), "etag") == [~s("#{meta[key]}")], query
    end

    for query <- ["", "&width=1024&height=683", "&height=600", "&width=0", "&width=abc"] do
      conn = get.(query)
      assert get_resp_header(conn, "content-type") == ["image/png"], query
      assert get_resp_header(conn, "etag") == [~s("#{hex}")]
    end
  end

  test "a size hint on a file without a preview is ignored", ctx do
    data = "not a picture"
    %{"blake3" => hex} = put(ctx, data)
    download = ctx.token.(%{"action" => "cas:download", "resource" => "*"})
    path = "/v1/ns/#{ctx.ns}/blob/#{hex}?passport=#{download}&width=100&height=100"
    assert Router.call(conn(:get, path), Router.init([])).resp_body == data
  end

  test "a photo turned a quarter by EXIF reports its shown size", ctx do
    {:ok, image} = Image.new_from_buffer(picture(".png"))

    {:ok, turned} =
      Image.mutate(image, fn mut ->
        :ok = Vix.Vips.MutableImage.set(mut, "orientation", :gint, 6)
      end)

    {:ok, jpeg} = Image.write_to_buffer(turned, ".jpg")
    %{"meta" => meta} = put(ctx, jpeg)

    assert %{"width" => 800, "height" => 1200, "preview_width" => 533, "preview_height" => 800} =
             meta

    assert {meta["preview_128_width"], meta["preview_128_height"]} == {85, 128}
  end

  test "a small picture is not enlarged, its steps are one file referenced once; JPEG works too",
       ctx do
    {:ok, small} = Operation.black(120, 90)
    {:ok, data} = Image.write_to_buffer(small, ".jpg")
    %{"mime" => "image/jpeg", "blake3" => hex, "meta" => meta} = put(ctx, data)
    assert {meta["preview_width"], meta["preview_height"]} == {120, 90}
    assert {meta["preview_128_width"], meta["preview_128_height"]} == {120, 90}
    assert meta["preview_128"] == meta["preview"] and meta["preview_256"] == meta["preview"]

    ns = Index.ns_key(ctx.issuer, ctx.ns)
    {:ok, _} = Store.ref(ns, Base.decode16!(hex, case: :lower))
    assert {:ok, %{refs: 1}} = Store.stat(ns, Base.decode16!(meta["preview"], case: :lower))
  end

  # Три разных кадра: одинаковые GIF склеивает в один.
  defp animation(width \\ 64, height \\ 48) do
    {:ok, xyz} = Operation.xyz(width, 3 * height)
    {:ok, frames} = Operation.extract_band(xyz, 1)
    {:ok, frames} = Operation.cast(frames, :VIPS_FORMAT_UCHAR)

    {:ok, frames} =
      Image.mutate(frames, fn mut ->
        :ok = Vix.Vips.MutableImage.set(mut, "page-height", :gint, height)
      end)

    {:ok, gif} = Image.write_to_buffer(frames, ".gif")
    gif
  end

  test "an animation keeps its size and placeholder, gets no preview but a still first frame",
       ctx do
    %{"mime" => "image/gif", "blake3" => hex, "meta" => meta} = put(ctx, animation())
    assert %{"width" => 64, "height" => 48, "thumbhash" => _} = meta
    refute Map.has_key?(meta, "preview")
    assert %{"still" => still_hex, "still_width" => 64, "still_height" => 48} = meta

    download = ctx.token.(%{"action" => "cas:download", "resource" => "blake3:" <> hex})

    get = fn query ->
      Router.call(
        conn(:get, "/v1/ns/#{ctx.ns}/blob/#{hex}?passport=#{download}" <> query),
        Router.init([])
      )
    end

    # Кадр — по `still=1` и тем же паспортом; с подсказкой размера и без неё — анимация как есть.
    still = get.("&still=1&width=128&height=128")
    assert get_resp_header(still, "content-type") == ["image/webp"]
    assert get_resp_header(still, "etag") == [~s("#{still_hex}")]

    for query <- ["", "&width=128&height=128", "&still=0"] do
      assert get_resp_header(get.(query), "content-type") == ["image/gif"], query
    end
  end

  test "still=1 gets the smallest still frame that covers the hint, else the largest", ctx do
    %{"blake3" => hex, "meta" => meta} = put(ctx, animation(400, 300))
    assert %{"still_width" => 400, "still_height" => 300} = meta
    assert %{"still_256_width" => 256, "still_256_height" => 192} = meta
    assert %{"still_128_width" => 128, "still_128_height" => 96} = meta
    download = ctx.token.(%{"action" => "cas:download", "resource" => "blake3:" <> hex})

    for {query, key} <- [
          {"&width=128&height=96", "still_128"},
          {"&width=128&height=128", "still_256"},
          {"", "still"},
          {"&width=1000", "still"}
        ] do
      path = "/v1/ns/#{ctx.ns}/blob/#{hex}?passport=#{download}&still=1" <> query
      conn = Router.call(conn(:get, path), Router.init([]))
      assert get_resp_header(conn, "etag") == [~s("#{meta[key]}")], query
    end
  end

  test "still=1 on a picture without animation is ignored", ctx do
    %{"blake3" => hex, "meta" => meta} = put(ctx, picture(".png"))
    refute Map.has_key?(meta, "still")
    download = ctx.token.(%{"action" => "cas:download", "resource" => "blake3:" <> hex})
    path = "/v1/ns/#{ctx.ns}/blob/#{hex}?passport=#{download}&still=1"

    assert get_resp_header(Router.call(conn(:get, path), Router.init([])), "content-type") == [
             "image/png"
           ]
  end

  test "the still frame lives as long as the animation is referenced", ctx do
    %{"blake3" => hex, "meta" => %{"still" => still_hex}} = put(ctx, animation())
    ns = Index.ns_key(ctx.issuer, ctx.ns)
    {hash, still} = {Base.decode16!(hex, case: :lower), Base.decode16!(still_hex, case: :lower)}

    {:ok, _} = Store.ref(ns, hash)
    assert {:ok, %{refs: 1}} = Store.stat(ns, still)
    {:ok, _} = Store.unref(ns, hash)
    Store.collect(-1)
    assert :not_found = Store.stat(ns, still)
  end

  test "a broken picture is stored without a preview", ctx do
    data = <<0x89, "PNG", 0x0D, 0x0A, 0x1A, 0x0A>> <> :crypto.strong_rand_bytes(500)
    assert %{"mime" => "image/png", "meta" => %{}} = put(ctx, data)
  end

  test "the previews of every step live as long as the picture is referenced", ctx do
    %{"blake3" => hex, "meta" => meta} = put(ctx, picture(".png"))
    ns = Index.ns_key(ctx.issuer, ctx.ns)
    hash = Base.decode16!(hex, case: :lower)

    previews =
      for key <- ["preview", "preview_256", "preview_128"],
          do: Base.decode16!(meta[key], case: :lower)

    {:ok, _} = Store.ref(ns, hash)
    for preview <- previews, do: assert({:ok, %{refs: 1}} = Store.stat(ns, preview))
    Store.collect(-1)
    for preview <- previews, do: assert({:ok, _} = Store.stat(ns, preview))

    {:ok, _} = Store.unref(ns, hash)
    for preview <- previews, do: assert({:ok, %{refs: 0}} = Store.stat(ns, preview))
    Store.collect(-1)
    assert :not_found = Store.stat(ns, hash)
    for preview <- previews, do: assert(:not_found = Store.stat(ns, preview))
  end

  test "pictures processed before the small steps get them, referenced as the original is", ctx do
    ns = Index.ns_key(ctx.issuer, ctx.ns)
    small = ["preview_256", "preview_128", "still_256", "still_128"]

    # Как до ступеней: только `preview` и `still`; на картинку уже две ссылки.
    uploaded =
      for data <- [picture(".png"), animation(400, 300)] do
        %{"blake3" => hex, "meta" => meta} = put(ctx, data)
        hash = Base.decode16!(hex, case: :lower)

        :ok =
          Store.put_meta(
            ns,
            hash,
            Map.drop(meta, Enum.flat_map(small, &[&1, &1 <> "_width", &1 <> "_height"]))
          )

        {hash, meta}
      end

    [{picture, _}, {animation, _}] = uploaded
    {:ok, _} = Store.ref(ns, picture)
    {:ok, _} = Store.ref(ns, picture)

    assert %{added: added, failed: 0} = Images.add_steps()
    assert added >= 2
    assert %{added: 0} = Images.add_steps()

    for {hash, before} <- uploaded do
      {:ok, %{meta: meta}} = Store.stat(ns, hash)
      assert Map.take(meta, Map.keys(before)) == before
    end

    copy = fn hash, key ->
      {:ok, %{meta: meta}} = Store.stat(ns, hash)
      Base.decode16!(meta[key], case: :lower)
    end

    {picture_128, animation_128} = {copy.(picture, "preview_128"), copy.(animation, "still_128")}
    assert {:ok, %{refs: 2}} = Store.stat(ns, picture_128)
    assert {:ok, %{refs: 0}} = Store.stat(ns, animation_128)

    {:ok, _} = Store.unref(ns, picture)
    assert {:ok, %{refs: 1}} = Store.stat(ns, picture_128)
    {:ok, _} = Store.unref(ns, picture)
    Store.collect(-1)
    assert :not_found = Store.stat(ns, picture_128)
    assert :not_found = Store.stat(ns, animation_128)
  end
end

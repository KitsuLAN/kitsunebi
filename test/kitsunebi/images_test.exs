# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.ImagesTest do
  use ExUnit.Case, async: false
  import Plug.Test
  import Plug.Conn

  alias Kitsunebi.{Index, Passport, Store}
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

  test "an uploaded picture gets its size, a ThumbHash and a WebP preview", ctx do
    %{"mime" => "image/png", "meta" => meta} = put(ctx, picture(".png"))

    assert %{"width" => 1200, "height" => 800, "preview_width" => 800, "preview_height" => 533} =
             meta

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

  test "a size hint the preview covers gets the preview, a larger one or none the original",
       ctx do
    %{"blake3" => hex, "meta" => %{"preview" => preview_hex}} = put(ctx, picture(".png"))
    download = ctx.token.(%{"action" => "cas:download", "resource" => "blake3:" <> hex})

    get = fn query ->
      Router.call(
        conn(:get, "/v1/ns/#{ctx.ns}/blob/#{hex}?passport=#{download}" <> query),
        Router.init([])
      )
    end

    covered = get.("&width=640&height=427&format=webp")
    assert get_resp_header(covered, "content-type") == ["image/webp"]
    assert get_resp_header(covered, "etag") == [~s("#{preview_hex}")]
    assert get.("&width=800").resp_body == covered.resp_body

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
  end

  test "a small picture is not enlarged; JPEG works too", ctx do
    {:ok, small} = Operation.black(120, 90)
    {:ok, data} = Image.write_to_buffer(small, ".jpg")
    %{"mime" => "image/jpeg", "meta" => meta} = put(ctx, data)
    assert {meta["preview_width"], meta["preview_height"]} == {120, 90}
  end

  # Три разных кадра 64×48: одинаковые GIF склеивает в один.
  defp animation do
    {:ok, xyz} = Operation.xyz(64, 3 * 48)
    {:ok, frames} = Operation.extract_band(xyz, 1)
    {:ok, frames} = Operation.cast(frames, :VIPS_FORMAT_UCHAR)

    {:ok, frames} =
      Image.mutate(frames, fn mut ->
        :ok = Vix.Vips.MutableImage.set(mut, "page-height", :gint, 48)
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

  test "the preview lives as long as the picture is referenced", ctx do
    %{"blake3" => hex, "meta" => %{"preview" => preview_hex}} = put(ctx, picture(".png"))
    ns = Index.ns_key(ctx.issuer, ctx.ns)

    {hash, preview} =
      {Base.decode16!(hex, case: :lower), Base.decode16!(preview_hex, case: :lower)}

    {:ok, _} = Store.ref(ns, hash)
    assert {:ok, %{refs: 1}} = Store.stat(ns, preview)
    Store.collect(-1)
    assert {:ok, _} = Store.stat(ns, preview)

    {:ok, _} = Store.unref(ns, hash)
    assert {:ok, %{refs: 0}} = Store.stat(ns, preview)
    Store.collect(-1)
    assert :not_found = Store.stat(ns, hash)
    assert :not_found = Store.stat(ns, preview)
  end
end

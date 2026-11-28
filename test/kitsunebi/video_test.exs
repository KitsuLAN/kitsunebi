# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.VideoTest do
  use ExUnit.Case, async: false
  import Plug.Test
  import Plug.Conn

  alias Kitsunebi.{Mime, Passport}
  alias Kitsunebi.HTTP.Router

  setup do
    {public, private} = :crypto.generate_key(:eddsa, :ed25519)
    issuer = Passport.issuer(public)
    Application.put_env(:kitsunebi, :trusted_issuers, [issuer])
    ns = "kitsulan:guild:#{System.unique_integer([:positive])}"
    now = System.system_time(:second)

    token =
      %{"iss" => issuer, "namespace" => ns, "iat" => now, "exp" => now + 300}
      |> Map.merge(%{"action" => "cas:upload", "max_bytes" => 50_000_000})
      |> Passport.sign(private)

    %{ns: ns, token: token}
  end

  defp put(ctx, data) do
    conn(:put, "/v1/ns/#{ctx.ns}/blob", data)
    |> put_req_header("authorization", "Bearer " <> ctx.token)
    |> Router.call(Router.init([]))
    |> Map.fetch!(:resp_body)
    |> Jason.decode!()
  end

  defp box(type, body), do: <<byte_size(body) + 8::32, type::binary, body::binary>>

  # tkhd версии 0: матрица — поворот на 90° (a = 0, b = 1, c = −1, d = 0) или без поворота.
  defp tkhd(width, height, turned) do
    one = 0x10000

    matrix =
      if turned,
        do:
          <<0::32, one::32, 0::32, -one::signed-32, 0::32, 0::32, 0::32, 0::32, 0x40000000::32>>,
        else: <<one::32, 0::32, 0::32, 0::32, one::32, 0::32, 0::32, 0::32, 0x40000000::32>>

    box(
      "tkhd",
      <<0, 0, 0, 3>> <>
        :binary.copy(<<0>>, 20 + 16) <> matrix <> <<width * one::32, height * one::32>>
    )
  end

  defp track(handler, tkhd),
    do: box("trak", tkhd <> box("mdia", box("hdlr", <<0::32, 0::32, handler::binary, 0::96, 0>>)))

  test "the frame size comes from the video track, turned as it will be shown; mdat is skipped",
       ctx do
    frames = :crypto.strong_rand_bytes(300_000)

    mp4 =
      box("ftyp", "isom" <> <<512::32>> <> "isomiso2mp41") <>
        box("mdat", frames) <>
        box(
          "moov",
          box("mvhd", :binary.copy(<<0>>, 100)) <>
            track("soun", tkhd(0, 0, false)) <> track("vide", tkhd(1920, 1080, true))
        )

    assert %{"mime" => "video/mp4", "meta" => %{"width" => 1080, "height" => 1920}} =
             put(ctx, mp4)

    flat =
      box("ftyp", "qt  " <> <<0::32>>) <>
        box("moov", track("vide", tkhd(640, 360, false))) <> box("mdat", "x")

    assert %{"mime" => "video/quicktime", "meta" => %{"width" => 640, "height" => 360}} =
             put(ctx, flat)
  end

  test "an MP4 with sound and no picture is audio", ctx do
    sound =
      box("ftyp", "isom" <> <<0::32>>) <>
        box("moov", track("soun", tkhd(0, 0, false))) <> box("mdat", "aac")

    assert %{"mime" => "audio/mp4", "meta" => %{}} = put(ctx, sound)
    assert Mime.sniff(<<0, 0, 0, 20, "ftypM4A ", 0::32, "M4A ">>) == "audio/mp4"
  end

  test "a video without a readable moov is stored without a size", ctx do
    assert %{"mime" => "video/mp4", "meta" => %{}} =
             put(ctx, box("ftyp", "isom" <> <<0::32>>) <> box("mdat", "x"))
  end

  test "HEIF is a picture, not a video" do
    assert Mime.sniff(<<0, 0, 0, 24, "ftypheic", 0::32, "mif1heic">>) == "image/heic"
    assert Mime.sniff(<<0, 0, 0, 24, "ftypmif1", 0::32, "mif1heic">>) == "image/heif"
    assert Mime.sniff(<<0, 0, 0, 24, "ftypisom", 0::32, "isomiso2">>) == "video/mp4"
  end
end

# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.TorrentFileTest do
  use ExUnit.Case, async: false
  import Plug.Test
  import Plug.Conn

  alias Kitsunebi.{Bencode, Passport, TorrentFile}
  alias Kitsunebi.HTTP.Router

  @tracker "http://tracker.example/announce"

  setup do
    {public, private} = :crypto.generate_key(:eddsa, :ed25519)
    issuer = Passport.issuer(public)
    Application.put_env(:kitsunebi, :trusted_issuers, [issuer])
    ns = "kitsulan:guild:#{System.unique_integer([:positive])}"
    now = System.system_time(:second)

    sign = fn claims ->
      %{"iss" => issuer, "sub" => "1", "namespace" => ns, "iat" => now, "exp" => now + 3600}
      |> Map.merge(claims)
      |> SwarmFixture.aliases()
      |> Passport.sign(private)
    end

    %{ns: ns, sign: sign}
  end

  defp call(method, path, headers \\ [], body \\ "") do
    Enum.reduce(headers, conn(method, path, body), fn {k, v}, conn ->
      put_req_header(conn, k, v)
    end)
    |> Router.call(Router.init([]))
  end

  defp upload(ctx, data) do
    token = ctx.sign.(%{"action" => "cas:upload", "max_bytes" => 100_000_000})
    conn = call(:put, "/v1/ns/#{ctx.ns}/blob", [{"authorization", "Bearer " <> token}], data)
    assert conn.status == 201, conn.resp_body
    Jason.decode!(conn.resp_body)
  end

  defp hex(bytes), do: Base.encode16(bytes, case: :lower)

  defp v1_info(extra \\ %{}) do
    Map.merge(
      %{
        "name" => "film.mkv",
        "piece length" => 16_384,
        "pieces" => :crypto.strong_rand_bytes(40),
        "length" => 20_000
      },
      extra
    )
  end

  defp hybrid_info do
    v1_info(%{
      "meta version" => 2,
      "file tree" => %{
        "film.mkv" => %{
          "" => %{"length" => 20_000, "pieces root" => :crypto.strong_rand_bytes(32)}
        }
      }
    })
  end

  defp torrent_file(info, extra \\ %{}),
    do: %{"announce" => @tracker, "info" => info} |> Map.merge(extra) |> Bencode.encode()

  defp track(ctx, info_hash, action, body \\ "", resource \\ nil) do
    token =
      ctx.sign.(%{"action" => "cas:track", "resource" => resource || "btih:" <> hex(info_hash)})

    call(
      :post,
      "/v1/ns/#{ctx.ns}/tracked/#{hex(info_hash)}/#{action}",
      [{"authorization", "Bearer " <> token}, {"content-type", "application/json"}],
      body
    )
  end

  defp grant(ctx, swarm, attachment \\ nil),
    do:
      ctx.sign.(%{
        "action" => "cas:swarm4",
        "serial" => 1,
        "epoch" => 0,
        "resource" => "btih:" <> hex(swarm),
        "attachment" => attachment
      })

  defp announce(ctx, info_hash, peer_id, port, extra \\ "") do
    query =
      "info_hash=#{URI.encode_www_form(info_hash)}&peer_id=#{URI.encode_www_form(peer_id)}&port=#{port}&left=0&compact=1" <>
        extra

    conn =
      call(
        :get,
        "/v1/ns/#{ctx.ns}/swarm/#{grant(ctx, Map.get(ctx, :canonical, info_hash))}/announce?" <>
          query
      )

    {:ok, reply} = Bencode.decode(conn.resp_body)
    reply
  end

  test "пакет сохраняет распознавание торрента и пропускает обычные данные" do
    ns = Kitsunebi.Index.ns_key("batch", "#{System.unique_integer([:positive])}")
    torrent = torrent_file(v1_info())

    entries =
      for data <- ["", "other", "dictionary", torrent] do
        {Kitsunebi.Native.blake3_hash(data), data}
      end

    for _ <- 1..2 do
      :ok = Kitsunebi.Ingest.finish_batch(ns, entries)

      for {hash, data} <- entries do
        assert {:ok, info} = Kitsunebi.Store.stat(ns, hash)
        assert info.mime == TorrentFile.mime() == (data == torrent)
      end
    end
  end

  describe "parse" do
    test "a v1 file: SHA-1 of the raw info, name, size and one file" do
      info = v1_info()
      raw = Bencode.encode(info)

      assert {:ok, torrent, ^raw} = TorrentFile.parse(torrent_file(info))
      assert torrent.v1 == :crypto.hash(:sha, raw)
      assert torrent.v2 == nil
      assert %{private: false, name: "film.mkv", size: 20_000, files: 1} = torrent
    end

    test "several files, a hybrid and a private torrent" do
      files =
        v1_info()
        |> Map.delete("length")
        |> Map.put("files", [
          %{"length" => 10, "path" => ["a"]},
          %{"length" => 32, "path" => ["b"]}
        ])

      assert {:ok, %{size: 42, files: 2}, _raw} = TorrentFile.parse(torrent_file(files))

      hybrid = hybrid_info()
      raw = Bencode.encode(hybrid)
      assert {:ok, torrent, ^raw} = TorrentFile.parse(torrent_file(hybrid))
      assert torrent.v1 == :crypto.hash(:sha, raw)
      assert torrent.v2 == :crypto.hash(:sha256, raw)

      v2_only = Map.drop(hybrid, ["pieces", "length"])

      assert {:ok, %{v1: nil, size: 20_000, files: 1}, _raw} =
               TorrentFile.parse(torrent_file(v2_only))

      assert {:ok, %{private: true}, _raw} =
               TorrentFile.parse(torrent_file(v1_info(%{"private" => 1})))
    end

    test "not a torrent" do
      assert :error = TorrentFile.parse("hello")
      assert :error = TorrentFile.parse(Bencode.encode(%{"announce" => @tracker}))
      assert :error = TorrentFile.parse(torrent_file(%{"name" => "x"}))
      assert :error = TorrentFile.parse(torrent_file(v1_info()) <> "tail")
    end

    test "the tracker goes first and the info bytes stay the same" do
      info = v1_info()
      raw = Bencode.encode(info)
      ours = "http://node/v1/ns/x/swarm/p/announce"

      data =
        torrent_file(info, %{
          "announce-list" => [[@tracker], ["udp://other.example:80", ours]],
          "comment" => "keep me"
        })

      assert {:ok, out} = TorrentFile.with_tracker(data, ours)
      assert {:ok, _top, ^raw} = Bencode.decode_dict_raw(out, "info")
      {:ok, top} = Bencode.decode(out)
      assert top["announce"] == ours
      assert top["comment"] == "keep me"
      assert [[^ours], [@tracker], ["udp://other.example:80", ^ours]] = top["announce-list"]

      assert {:ok, out} = TorrentFile.with_tracker(torrent_file(info), ours)
      assert {:ok, %{"announce-list" => [[^ours], [@tracker]]}} = Bencode.decode(out)
    end
  end

  test "an uploaded .torrent is recognized", ctx do
    info = hybrid_info()
    raw = Bencode.encode(info)

    assert %{"mime" => "application/x-bittorrent", "meta" => %{"torrent" => torrent}} =
             upload(ctx, torrent_file(info))

    assert torrent == %{
             "v1" => hex(:crypto.hash(:sha, raw)),
             "v2" => hex(:crypto.hash(:sha256, raw)),
             "private" => false,
             "name" => "film.mkv",
             "size" => 20_000,
             "files" => 1
           }

    assert %{"mime" => "text/plain" <> _, "meta" => meta} = upload(ctx, "d4:spam")
    refute Map.has_key?(meta, "torrent")
  end

  describe "tracked swarm" do
    test "peers of a foreign torrent keep announcing after the last reference", ctx do
      v1 = :crypto.strong_rand_bytes(20)
      a = String.duplicate("a", 20)
      b = String.duplicate("b", 20)

      assert %{"failure reason" => "unknown torrent"} = announce(ctx, v1, a, 6881)

      conn = track(ctx, v1, "ref")
      assert conn.status == 200
      assert %{"refs" => 1} = Jason.decode!(conn.resp_body)
      assert %{"refs" => 2} = ctx |> track(v1, "ref") |> Map.fetch!(:resp_body) |> Jason.decode!()

      assert %{"peers" => "", "interval" => interval} = announce(ctx, v1, a, 6881)
      assert interval == Kitsunebi.Tracker.interval()
      assert %{"peers" => <<127, 0, 0, 1, 6881::16>>} = announce(ctx, v1, b, 6882)

      assert %{"refs" => 1} =
               ctx |> track(v1, "unref") |> Map.fetch!(:resp_body) |> Jason.decode!()

      assert %{"peers" => <<127, 0, 0, 1, 6882::16>>} = announce(ctx, v1, a, 6881)

      assert %{"refs" => 0} =
               ctx |> track(v1, "unref") |> Map.fetch!(:resp_body) |> Jason.decode!()

      assert %{"interval" => _} = announce(ctx, v1, a, 6881)
    end

    test "both hashes of a hybrid share one swarm", ctx do
      v1 = :crypto.strong_rand_bytes(20)
      v2 = :crypto.strong_rand_bytes(20)
      body = Jason.encode!(%{swarm: hex(v1)})
      assert track(ctx, v1, "ref", body).status == 200
      assert track(ctx, v2, "ref", body).status == 200

      assert %{"failure reason" => "swarm pass refused"} =
               announce(Map.put(ctx, :canonical, <<0::160>>), v1, String.duplicate("a", 20), 6881)

      announce(ctx, v1, String.duplicate("a", 20), 6881)

      assert %{"peers" => <<127, 0, 0, 1, 6881::16>>} =
               announce(Map.put(ctx, :canonical, v1), v2, String.duplicate("b", 20), 6882)
    end

    test "the pass names the hash, the action and the namespace", ctx do
      v1 = :crypto.strong_rand_bytes(20)
      other = :crypto.strong_rand_bytes(20)

      assert track(ctx, v1, "ref", "", "btih:" <> hex(other)).status == 403
      assert track(ctx, v1, "ref", "", "*").status == 403
      assert track(ctx, v1, "ref", Jason.encode!(%{swarm: "zz"})).status == 400

      token = ctx.sign.(%{"action" => "cas:ref", "resource" => "btih:" <> hex(v1)})

      conn =
        call(:post, "/v1/ns/#{ctx.ns}/tracked/#{hex(v1)}/ref", [
          {"authorization", "Bearer " <> token}
        ])

      assert conn.status == 403

      assert %{"failure reason" => "unknown torrent"} =
               announce(ctx, v1, String.duplicate("a", 20), 6881)
    end
  end

  describe "tracked .torrent" do
    test "is served with the namespace tracker first while tracked", ctx do
      info = v1_info()
      raw = Bencode.encode(info)
      v1 = :crypto.hash(:sha, raw)
      %{"blake3" => blob} = upload(ctx, torrent_file(info))
      path = "/v1/ns/#{ctx.ns}/blob/#{blob}/tracked?passport=#{grant(ctx, v1, blob)}"

      conn = call(:get, path)
      assert conn.status == 404
      assert get_resp_header(conn, "kitsunebi-error") == ["not_tracked"]

      assert track(ctx, v1, "ref").status == 200
      conn = call(:get, path)
      assert conn.status == 200
      assert get_resp_header(conn, "content-type") == ["application/x-bittorrent"]
      assert [disposition] = get_resp_header(conn, "content-disposition")
      assert disposition =~ "film.mkv.torrent"

      assert {:ok, _top, ^raw} = Bencode.decode_dict_raw(conn.resp_body, "info")
      {:ok, top} = Bencode.decode(conn.resp_body)

      # Трекер неймспейса — по короткому ключу узла из пропуска (Р366 KitsuLAN).
      [_, key] = Regex.run(~r{/swarm/([^/]+)/announce$}, top["announce"])
      assert Kitsunebi.NodeKey.key?(key)
      ours = "http://www.example.com/v1/ns/#{ctx.ns}/swarm/#{key}/announce"
      assert top["announce"] == ours
      assert top["announce-list"] == [[ours], [@tracker]]

      # Пропуск на другой файл не подходит.
      other =
        ctx.sign.(%{
          "action" => "cas:swarm",
          "resource" => "blake3:" <> String.duplicate("0", 64)
        })

      assert call(:get, "/v1/ns/#{ctx.ns}/blob/#{blob}/tracked?passport=#{other}").status == 403
    end

    test "a private torrent or another file is not served", ctx do
      info = v1_info(%{"private" => 1})
      %{"blake3" => blob} = upload(ctx, torrent_file(info))
      assert track(ctx, :crypto.hash(:sha, Bencode.encode(info)), "ref").status == 200

      conn =
        call(
          :get,
          "/v1/ns/#{ctx.ns}/blob/#{blob}/tracked?passport=#{grant(ctx, :crypto.hash(:sha, Bencode.encode(info)), blob)}"
        )

      assert conn.status == 403
      assert get_resp_header(conn, "kitsunebi-error") == ["private_torrent"]

      %{"blake3" => plain} = upload(ctx, "just text")

      conn =
        call(
          :get,
          "/v1/ns/#{ctx.ns}/blob/#{plain}/tracked?passport=#{grant(ctx, <<0::160>>, plain)}"
        )

      assert conn.status == 404
      assert get_resp_header(conn, "kitsunebi-error") == ["not_torrent"]
    end
  end
end

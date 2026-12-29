# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.TorrentTest do
  use ExUnit.Case, async: false
  import Plug.Test
  import Plug.Conn

  alias Kitsunebi.{Bencode, Native, Passport, Torrent}
  alias Kitsunebi.HTTP.Router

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

    %{ns: ns, sign: sign, issuer: issuer}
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
    conn.resp_body |> Jason.decode!() |> Map.fetch!("blake3")
  end

  defp grant(ctx, hex),
    do:
      ctx.sign.(%{
        "action" => "cas:swarm4",
        "serial" => 1,
        "epoch" => 0,
        "resource" => "blake3:" <> hex
      })

  defp torrent(ctx, hex, name) do
    conn =
      call(
        :get,
        "/v1/ns/#{ctx.ns}/blob/#{hex}/torrent?passport=#{grant(ctx, hex)}&name=#{URI.encode_www_form(name)}"
      )

    assert conn.status == 200, conn.resp_body
    {:ok, torrent} = Bencode.decode(conn.resp_body)
    torrent
  end

  # Независимый расчёт по BEP 52: листья — SHA-256 блоков по 16 КиБ, за концом файла — нули.
  defp merkle(nodes, width, pad) do
    nodes = nodes ++ List.duplicate(pad, width - length(nodes))
    reduce(nodes)
  end

  defp reduce([root]), do: root

  defp reduce(nodes),
    do:
      nodes
      |> Enum.chunk_every(2)
      |> Enum.map(fn [a, b] -> :crypto.hash(:sha256, a <> b) end)
      |> reduce()

  defp blocks(data), do: for(<<block::binary-size(16_384) <- data>>, do: block) ++ tail(data)

  defp tail(data),
    do:
      if(rem(byte_size(data), 16_384) == 0,
        do: [],
        else: [
          binary_part(
            data,
            byte_size(data) - rem(byte_size(data), 16_384),
            rem(byte_size(data), 16_384)
          )
        ]
      )

  defp pieces(data, length),
    do:
      for(
        i <- 0..div(byte_size(data) - 1, length),
        do: binary_part(data, i * length, min(length, byte_size(data) - i * length))
      )

  defp pow2(n), do: Integer.pow(2, ceil(:math.log2(max(n, 1))))

  test "piece length is a power of two from 256 KiB to 4 MiB" do
    assert Torrent.piece_length(1) == 256 * 1024
    assert Torrent.piece_length(50_000_000) == 256 * 1024
    assert Torrent.piece_length(1_000_000_000) == 1024 * 1024
    assert Torrent.piece_length(4 * 1024 * 1024 * 1024) == 4 * 1024 * 1024
    assert Torrent.piece_length(100 * 1024 * 1024 * 1024) == 4 * 1024 * 1024
  end

  test "a hybrid v1+v2+v3 torrent whose hashes match an independent count", ctx do
    data = :crypto.strong_rand_bytes(3 * 1024 * 1024 + 12_345)
    hex = upload(ctx, data)

    %{"info" => info, "piece layers" => layers, "announce" => announce, "url-list" => [seed]} =
      torrent(ctx, hex, "мод/сборка.zip")

    piece = 256 * 1024

    assert %{
             "name" => "мод_сборка.zip",
             "length" => length,
             "piece length" => ^piece,
             "private" => 1
           } = info

    assert length == byte_size(data)

    # v1: SHA-1 кусков; v3: SHA2-256 кусков.
    pieces = pieces(data, piece)
    assert info["pieces"] == Enum.map_join(pieces, &:crypto.hash(:sha, &1))

    assert info["piece_hashes"] == %{
             "SHA2-256" => Enum.map_join(pieces, &:crypto.hash(:sha256, &1))
           }

    # v2: слой кусков и корень — по BEP 52.
    leaves = Enum.map(blocks(data), &:crypto.hash(:sha256, &1))
    root = merkle(leaves, pow2(length(leaves)), <<0::256>>)

    assert %{"мод_сборка.zip" => %{"" => %{"length" => ^length, "pieces root" => ^root}}} =
             info["file tree"]

    layer =
      for p <- pieces, do: merkle(Enum.map(blocks(p), &:crypto.hash(:sha256, &1)), 16, <<0::256>>)

    assert layers == %{root => IO.iodata_to_binary(layer)}

    # v3: доказательство работы над `info` с зануленным значением.
    %{"SHA3-256-20" => pow} = info["info_pow"]
    zeroed = Bencode.encode(Map.put(info, "info_pow", %{"SHA3-256-20" => <<0::320>>}))
    assert Native.torrent_info_pow_valid(zeroed, 20, pow)

    # Трекер и веб-сид — по короткому ключу узла из того же пропуска (Р366 KitsuLAN), не по паспорту;
    # веб-сид отдаёт файл.
    [_, key] = Regex.run(~r{/v1/ns/[^/]+/swarm/([^/]+)/announce$}, announce)
    assert Kitsunebi.NodeKey.key?(key)
    refute announce =~ grant(ctx, hex)

    # Веб-сид — без строки запроса: пропуск в пути (защита от SSRF в libtorrent).
    assert seed =~ "/v1/ns/#{ctx.ns}/swarm/#{key}/blob/#{hex}"
    refute seed =~ "?"
    path = URI.parse(seed).path
    assert call(:get, path, [{"range", "bytes=0-99"}]).resp_body == binary_part(data, 0, 100)
    assert call(:get, String.replace(path, key, "garbage")).status == 401
  end

  test "a file of one piece has no piece layers", ctx do
    hex = upload(ctx, :crypto.strong_rand_bytes(100_000))
    torrent = torrent(ctx, hex, "small.bin")
    refute Map.has_key?(torrent, "piece layers")
    assert byte_size(torrent["info"]["pieces"]) == 20
  end

  describe "tracker" do
    setup ctx do
      hex = upload(ctx, :crypto.strong_rand_bytes(600_000))
      %{"info" => info} = torrent(ctx, hex, "shared.bin")
      info_bytes = Bencode.encode(info)

      %{
        hex: hex,
        swarm: grant(ctx, hex),
        v1: :crypto.hash(:sha, info_bytes),
        v2: binary_part(:crypto.hash(:sha256, info_bytes), 0, 20)
      }
    end

    defp announce(ctx, passport, info_hash, peer_id, port, extra \\ "") do
      query =
        "info_hash=#{URI.encode_www_form(info_hash)}&peer_id=#{URI.encode_www_form(peer_id)}&port=#{port}&left=0&compact=1" <>
          extra

      conn = call(:get, "/v1/ns/#{ctx.ns}/swarm/#{passport}/announce?" <> query)
      {:ok, reply} = Bencode.decode(conn.resp_body)
      reply
    end

    test "read-only SDK discovery requires a public reference and fresh scoped grant", ctx do
      key = Kitsunebi.Quota.bind(ctx.issuer, ctx.ns)
      hash = Base.decode16!(ctx.hex, case: :lower)
      url = "/v1/ns/#{ctx.ns}/blob/#{ctx.hex}/peers/#{Base.encode16(ctx.v1, case: :lower)}"
      query = fn token -> call(:get, url, [{"authorization", "Bearer " <> token}]) end
      assert query.(ctx.swarm).status == 404
      :ok = Kitsunebi.Store.set_public(key, ctx.issuer, ctx.ns, true)
      assert query.(ctx.swarm).status == 404
      {:ok, _} = Kitsunebi.Store.ref(key, hash)
      assert query.(grant(ctx, String.duplicate("a", 64))).status == 403
      assert %{"peers" => ""} = announce(ctx, ctx.swarm, ctx.v1, String.duplicate("a", 20), 6881)
      conn = query.(ctx.swarm)
      assert get_resp_header(conn, "cache-control") == ["private, no-store"]

      assert %{"peers" => [%{"ip" => "127.0.0.1", "port" => 6881}], "piece_length" => 262_144} =
               Jason.decode!(conn.resp_body)

      assert [_] = Kitsunebi.Tracker.peers([ctx.v1])
      revoke = ctx.sign.(%{"action" => "cas:revoke_swarm", "epoch" => 1})

      assert call(:post, "/v1/ns/#{ctx.ns}/swarm/revoke", [{"kitsunebi-passport", revoke}]).status ==
               200

      assert query.(ctx.swarm).status == 403
    end

    test "peers of a hybrid torrent meet whichever hash they announce", ctx do
      a = String.duplicate("a", 20)
      b = String.duplicate("b", 20)
      assert %{"peers" => "", "interval" => _} = announce(ctx, ctx.swarm, ctx.v1, a, 6881)

      assert %{"peers" => <<127, 0, 0, 1, 6881::16>>, "complete" => 1} =
               announce(ctx, ctx.swarm, ctx.v2, b, 6882)

      assert %{"peers" => <<127, 0, 0, 1, 6882::16>>} = announce(ctx, ctx.swarm, ctx.v1, a, 6881)

      # Ушедший пир ещё получает список, но других больше не видит в нём.
      announce(ctx, ctx.swarm, ctx.v1, b, 6882, "&event=stopped")
      assert %{"peers" => "", "complete" => 0} = announce(ctx, ctx.swarm, ctx.v1, a, 6881)
    end

    test "announces are bound to one file and revocation drops live peers", ctx do
      other = upload(ctx, :crypto.strong_rand_bytes(300_000))
      peer = String.duplicate("d", 20)

      assert %{"failure reason" => "swarm pass refused"} =
               announce(ctx, grant(ctx, other), ctx.v1, peer, 6881)

      assert %{"interval" => _} = announce(ctx, ctx.swarm, ctx.v1, peer, 6881)
      assert [_] = Kitsunebi.Tracker.peers([ctx.v1])
      revoke = ctx.sign.(%{"action" => "cas:revoke_swarm", "epoch" => 1})

      assert call(:post, "/v1/ns/#{ctx.ns}/swarm/revoke", [{"kitsunebi-passport", revoke}]).status ==
               200

      assert [] = Kitsunebi.Tracker.peers([ctx.v1])

      assert %{"failure reason" => "swarm pass refused"} =
               announce(ctx, ctx.swarm, ctx.v1, peer, 6881)
    end

    test "a pass of another namespace, an expired pass or an unknown torrent is refused", ctx do
      peer = String.duplicate("c", 20)

      other =
        ctx.sign.(%{
          "action" => "cas:swarm",
          "resource" => "*",
          "namespace" => "kitsulan:guild:0"
        })

      assert %{"failure reason" => "swarm pass refused"} =
               announce(ctx, other, ctx.v1, peer, 6881)

      now = System.system_time(:second)

      expired =
        ctx.sign.(%{
          "action" => "cas:swarm",
          "resource" => "*",
          "iat" => now - 7200,
          "exp" => now - 3600
        })

      assert %{"failure reason" => "swarm pass expired"} =
               announce(ctx, expired, ctx.v1, peer, 6881)

      assert %{"failure reason" => "unknown torrent"} =
               announce(ctx, ctx.swarm, String.duplicate("z", 20), peer, 6881)

      download = ctx.sign.(%{"action" => "cas:download", "resource" => "*"})

      assert %{"failure reason" => "swarm pass refused"} =
               announce(ctx, download, ctx.v1, peer, 6881)
    end
  end

  test "bencode round-trips and keeps raw info bytes" do
    value = %{"b" => [1, -2, "x"], "a" => %{"" => "bytes\x00"}}
    assert {:ok, ^value} = value |> Bencode.encode() |> Bencode.decode()
    assert Bencode.encode(%{"info" => {:raw, "i1e"}}) == "d4:infoi1ee"
    assert :error = Bencode.decode("i1eX")
  end
end

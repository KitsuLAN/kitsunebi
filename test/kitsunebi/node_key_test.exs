# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.NodeKeyTest do
  # Доверенные подписанты и секрет узла — общие для всех тестов.
  use ExUnit.Case, async: false
  import Plug.Test
  import Plug.Conn

  alias Kitsunebi.{Bencode, NodeKey, Passport}
  alias Kitsunebi.HTTP.Router

  setup do
    {public, private} = :crypto.generate_key(:eddsa, :ed25519)
    issuer = Passport.issuer(public)
    Application.put_env(:kitsunebi, :trusted_issuers, [issuer])
    ns = "kitsulan:guild:#{System.unique_integer([:positive])}"
    now = System.system_time(:second)

    sign = fn claims ->
      %{"iss" => issuer, "sub" => "42", "namespace" => ns, "iat" => now, "exp" => now + 3600}
      |> Map.merge(claims)
      |> then(fn c -> if c["exp"] == :omit, do: Map.delete(c, "exp"), else: c end)
      |> SwarmFixture.aliases()
      |> Passport.sign(private)
    end

    data = :crypto.strong_rand_bytes(50_000)
    upload = sign.(%{"action" => "cas:upload", "max_bytes" => 1_000_000})
    conn = call(:put, "/v1/ns/#{ns}/blob", [{"authorization", "Bearer " <> upload}], data)
    hex = conn.resp_body |> Jason.decode!() |> Map.fetch!("blake3")

    %{ns: ns, sign: sign, issuer: issuer, data: data, hex: hex, now: now}
  end

  defp call(method, path, headers \\ [], body \\ "") do
    Enum.reduce(headers, conn(method, path, body), fn {k, v}, conn ->
      put_req_header(conn, k, v)
    end)
    |> Router.call(Router.init([]))
  end

  defp exchange(ctx, passport, ns \\ nil) do
    call(:post, "/v1/ns/#{ns || ctx.ns}/key", [{"kitsunebi-passport", passport}])
  end

  defp key!(ctx, claims) do
    conn = exchange(ctx, ctx.sign.(claims))
    assert conn.status == 200, conn.resp_body
    assert get_resp_header(conn, "cache-control") == ["no-store"]
    %{"key" => key, "expires_at" => exp} = Jason.decode!(conn.resp_body)
    assert exp == ctx.now + 3600
    key
  end

  defp kitsunebi_error(conn), do: get_resp_header(conn, "kitsunebi-error")

  test "ключ на скачивание неймспейса: 64 символа, отдаёт его файлы, только этого неймспейса",
       ctx do
    key = key!(ctx, %{"action" => "cas:download", "resource" => "*"})
    assert byte_size(key) == 64 and NodeKey.key?(key)

    conn = call(:get, "/v1/ns/#{ctx.ns}/blob/#{ctx.hex}?key=#{key}")
    assert conn.status == 200
    assert conn.resp_body == ctx.data
    assert call(:head, "/v1/ns/#{ctx.ns}/blob/#{ctx.hex}?key=#{key}").status == 200

    # Неймспейс в ключ не входит, но его проверяет HMAC: в чужом неймспейсе ключ — подделка.
    conn = call(:get, "/v1/ns/kitsulan:guild:0/blob/#{ctx.hex}?key=#{key}")
    assert conn.status == 401
    assert kitsunebi_error(conn) == ["passport_invalid"]
  end

  test "ключ на файл открывает только этот файл", ctx do
    key = key!(ctx, %{"action" => "cas:download", "resource" => "blake3:" <> ctx.hex})
    assert call(:get, "/v1/ns/#{ctx.ns}/blob/#{ctx.hex}?key=#{key}").status == 200

    other = String.duplicate("a", 64)
    assert call(:get, "/v1/ns/#{ctx.ns}/blob/#{other}?key=#{key}").status == 401
  end

  test "ключ с изменённым байтом или сроком не проходит", ctx do
    key = key!(ctx, %{"action" => "cas:download", "resource" => "*"})

    {:ok, <<head::binary-size(3), exp::32, rest::binary>>} =
      Base.url_decode64(key, padding: false)

    longer = Base.url_encode64(<<head::binary, exp + 86_400::32, rest::binary>>, padding: false)

    conn = call(:get, "/v1/ns/#{ctx.ns}/blob/#{ctx.hex}?key=#{longer}")
    assert conn.status == 401
    assert kitsunebi_error(conn) == ["passport_invalid"]
  end

  test "истёкший ключ — key_expired: клиент меняет паспорт снова", ctx do
    claims = %{
      "iss" => ctx.issuer,
      "sub" => "42",
      "namespace" => ctx.ns,
      "action" => "cas:download",
      "resource" => "*",
      "exp" => ctx.now - 120
    }

    {:ok, key} = NodeKey.mint(claims)
    conn = call(:get, "/v1/ns/#{ctx.ns}/blob/#{ctx.hex}?key=#{key}")
    assert conn.status == 401
    assert kitsunebi_error(conn) == ["key_expired"]
  end

  test "подписанта убрали из доверенных — его ключи не проходят", ctx do
    key = key!(ctx, %{"action" => "cas:download", "resource" => "*"})
    Application.put_env(:kitsunebi, :trusted_issuers, [])
    assert call(:get, "/v1/ns/#{ctx.ns}/blob/#{ctx.hex}?key=#{key}").status == 401
  end

  test "обмен: только скачивание и пропуск в рой, паспорт — в заголовке, неймспейс — свой", ctx do
    upload = ctx.sign.(%{"action" => "cas:upload", "max_bytes" => 10})
    conn = exchange(ctx, upload)
    assert conn.status == 403
    assert kitsunebi_error(conn) == ["passport_forbidden"]

    download = ctx.sign.(%{"action" => "cas:download", "resource" => "*"})
    assert exchange(ctx, download, "kitsulan:guild:0").status == 403
    assert call(:post, "/v1/ns/#{ctx.ns}/key?passport=#{download}").status == 401

    expired = ctx.sign.(%{"action" => "cas:download", "resource" => "*", "exp" => ctx.now - 120})
    assert kitsunebi_error(exchange(ctx, expired)) == ["passport_expired"]
  end

  test "человек паспорта сохраняется: id, guest, core, без него; другое — key_unsupported", ctx do
    for sub <- ["42", "guest", "core", nil] do
      key = key!(ctx, %{"action" => "cas:download", "resource" => "*", "sub" => sub})
      assert {:ok, %{"sub" => ^sub}} = NodeKey.verify(key, "cas:download", ctx.ns, nil)
    end

    for sub <- ["042", "Барсук", "-1"] do
      conn =
        exchange(ctx, ctx.sign.(%{"action" => "cas:download", "resource" => "*", "sub" => sub}))

      assert conn.status == 400
      assert kitsunebi_error(conn) == ["key_unsupported"]
    end
  end

  describe "рой" do
    setup ctx do
      %{
        key:
          key!(ctx, %{
            "action" => "cas:swarm4",
            "serial" => 1,
            "epoch" => 0,
            "resource" => "blake3:" <> ctx.hex
          })
      }
    end

    test "трекер и веб-сид принимают ключ в пути", ctx do
      seed = "/v1/ns/#{ctx.ns}/swarm/#{ctx.key}/blob/#{ctx.hex}"
      assert call(:get, seed, [{"range", "bytes=0-9"}]).resp_body == binary_part(ctx.data, 0, 10)

      torrent = call(:get, "/v1/ns/#{ctx.ns}/blob/#{ctx.hex}/torrent?key=#{ctx.key}&name=x")
      assert torrent.status == 200
      {:ok, %{"info" => info, "announce" => announce}} = Bencode.decode(torrent.resp_body)
      assert announce =~ "/swarm/#{ctx.key}/announce"

      info_hash = :crypto.hash(:sha, Bencode.encode(info))

      query =
        URI.encode_query(%{
          "info_hash" => info_hash,
          "peer_id" => "-KL0001-" <> String.duplicate("a", 12),
          "port" => "6881",
          "uploaded" => "0",
          "downloaded" => "0",
          "left" => "0",
          "compact" => "1"
        })

      permanent =
        ctx.sign.(%{
          "action" => "cas:swarm4",
          "serial" => 1,
          "epoch" => 0,
          "resource" => "blake3:" <> ctx.hex,
          "permanent" => true,
          "exp" => :omit
        })

      %{"key" => permanent_key} = Jason.decode!(exchange(ctx, permanent).resp_body)

      for base <- ["http://localhost:4200", "http://127.0.0.1:4200", "http://[::1]:4200"] do
        url = Kitsunebi.HTTP.Address.announce(base, ctx.ns, ctx.key)
        assert url == base <> "/announce/v1/ns/#{ctx.ns}/swarm/#{ctx.key}/announce"

        assert {:ok, %{"interval" => _}} =
                 Bencode.decode(call(:get, URI.parse(url).path <> "?" <> query).resp_body)
      end

      assert Kitsunebi.HTTP.Address.announce("https://localhost/files", "abc", "key") ==
               "https://localhost/files/v1/ns/abc/swarm/key/announce"

      for key <- [ctx.key, permanent_key] do
        reply = call(:get, "/v1/ns/#{ctx.ns}/swarm/#{key}/announce?" <> query)
        assert {:ok, %{"interval" => _}} = Bencode.decode(reply.resp_body)
      end
    end

    test "restore verifies persisted state and rejects stale or conflicting confirmations", ctx do
      send_state = fn fields ->
        jwt =
          ctx.sign.(
            Map.merge(%{"verify" => true, "epoch" => 1, "action" => "cas:revoke_swarm"}, fields)
          )

        call(:post, "/v1/ns/#{ctx.ns}/swarm/revoke", [{"kitsunebi-passport", jwt}])
      end

      assert %{"verified" => true} = Jason.decode!(send_state.(%{}).resp_body)

      state = %{
        "action" => "cas:swarm_state",
        "resource" => "blake3:" <> ctx.hex,
        "serial" => 2,
        "seq" => 8,
        "blocked" => true
      }

      assert %{"verified" => true} = Jason.decode!(send_state.(state).resp_body)

      for stale <- [
            %{"epoch" => 0},
            %{state | "serial" => 1},
            %{state | "seq" => 7},
            %{state | "blocked" => false}
          ] do
        assert send_state.(stale).status == 403
      end

      assert %{"verified" => true} = Jason.decode!(send_state.(state).resp_body)
    end

    test "revoked JWTs and address keys cannot be reused, including as downloads", ctx do
      grant = fn epoch ->
        ctx.sign.(%{
          "action" => "cas:swarm4",
          "serial" => 1,
          "resource" => "blake3:" <> ctx.hex,
          "epoch" => epoch
        })
      end

      legacy = ctx.sign.(%{"action" => "cas:swarm", "resource" => "*"})
      assert exchange(ctx, legacy).status == 403

      assert call(:get, "/v1/ns/#{ctx.ns}/blob/#{ctx.hex}/verified", [
               {"kitsunebi-passport", legacy}
             ]).status == 403

      assert call(:get, "/v1/ns/#{ctx.ns}/blob/#{ctx.hex}/swarm?passport=#{legacy}").status == 403

      assert call(:get, "/v1/ns/#{ctx.ns}/blob/#{ctx.hex}/swarm?passport=#{grant.(0)}").status ==
               200

      assert call(:get, "/v1/ns/#{ctx.ns}/blob/#{ctx.hex}", [{"kitsunebi-passport", legacy}]).status ==
               403

      seed = fn key, hex -> call(:get, "/v1/ns/#{ctx.ns}/swarm/#{key}/blob/#{hex}") end
      assert seed.(ctx.key, String.duplicate("0", 64)).status == 403
      assert seed.(legacy, ctx.hex).status == 403
      assert seed.(grant.(0), ctx.hex).status == 200

      revoke = fn epoch ->
        token = ctx.sign.(%{"action" => "cas:revoke_swarm", "epoch" => epoch})

        assert call(:post, "/v1/ns/#{ctx.ns}/swarm/revoke", [{"kitsunebi-passport", token}]).status ==
                 200
      end

      revoke.(2)
      revoke.(1)
      assert exchange(ctx, grant.(0)).status == 403

      for token <- [ctx.key, grant.(0), grant.(1)] do
        assert seed.(token, ctx.hex).status == 403
      end

      assert seed.(grant.(2), ctx.hex).status == 200
    end

    test "explicit permanent passes survive years and are removed on revocation", ctx do
      scope = %{
        "action" => "cas:swarm4",
        "serial" => 1,
        "epoch" => 0,
        "resource" => "blake3:" <> ctx.hex,
        "exp" => :omit
      }

      grant = Map.put(scope, "permanent", true)
      token = ctx.sign.(grant)
      assert {:ok, _} = Passport.verify_exchange(token, ctx.ns, ctx.now + 10 * 365 * 86400)

      for invalid <- [
            scope,
            Map.put(grant, "exp", ctx.now + 1),
            Map.put(grant, "action", "cas:download"),
            Map.put(grant, "iat", ctx.now + 3600)
          ] do
        assert {:error, _} = Passport.verify_exchange(ctx.sign.(invalid), ctx.ns)
      end

      assert {:error, _} =
               Passport.swarm(
                 ctx.sign.(Map.put(grant, "action", "cas:revoke_swarm")),
                 ctx.ns,
                 "cas:revoke_swarm"
               )

      assert {:ok, _} =
               Passport.verify_exchange(
                 ctx.sign.(Map.put(scope, "exp", ctx.now + 365 * 86400)),
                 ctx.ns
               )

      %{"key" => key, "expires_at" => 0} = exchange(ctx, token).resp_body |> Jason.decode!()
      path = "/v1/ns/#{ctx.ns}/swarm/#{key}/blob/#{ctx.hex}"
      assert call(:get, path).status == 200
      revoke = ctx.sign.(%{"action" => "cas:revoke_swarm", "epoch" => 1})

      assert call(:post, "/v1/ns/#{ctx.ns}/swarm/revoke", [{"kitsunebi-passport", revoke}]).status ==
               200

      assert call(:get, path).status == 401
      assert exchange(ctx, token).status == 403

      assert [] ==
               Kitsunebi.Index.query("SELECT digest FROM swarm_passes WHERE digest=?", [
                 {:blob, :crypto.hash(:sha256, key)}
               ])
    end

    test "expired swarm passport is refused", ctx do
      pass =
        ctx.sign.(%{
          "action" => "cas:swarm4",
          "serial" => 1,
          "resource" => "blake3:" <> ctx.hex,
          "epoch" => 0,
          "exp" => ctx.now - 120
        })

      reply = call(:get, "/v1/ns/#{ctx.ns}/swarm/#{pass}/announce?info_hash=x")
      assert {:ok, %{"failure reason" => "swarm pass expired"}} = Bencode.decode(reply.resp_body)
    end
  end

  describe "секрет узла" do
    setup do
      dir = Path.join(System.tmp_dir!(), "kitsunebi-key-#{System.unique_integer([:positive])}")
      original = Application.fetch_env!(:kitsunebi, :data_dir)

      on_exit(fn ->
        NodeKey.load!(original)
        File.rm_rf!(dir)
      end)

      %{dir: dir}
    end

    test "32 байта, 0600; при новом старте — тот же, ключи проходят", %{dir: dir} = ctx do
      :ok = NodeKey.load!(dir)
      path = Path.join(dir, "node_key")
      assert byte_size(File.read!(path)) == 32
      assert File.stat!(path).mode |> Bitwise.band(0o777) == 0o600

      key = key!(ctx, %{"action" => "cas:download", "resource" => "*"})
      :ok = NodeKey.load!(dir)
      assert {:ok, _} = NodeKey.verify(key, "cas:download", ctx.ns, nil)
    end

    test "секрет не того размера — старт не идёт", %{dir: dir} do
      File.mkdir_p!(dir)
      File.write!(Path.join(dir, "node_key"), "короткий")
      assert_raise RuntimeError, ~r/ожидалось 32 байта/, fn -> NodeKey.load!(dir) end
    end
  end
end

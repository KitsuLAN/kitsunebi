# SPDX-License-Identifier: AGPL-3.0-or-later
# Diagnostic only. Run with mix test examples/volunteer_audit_test.exs.
defmodule Kitsunebi.VolunteerAudit do
  use ExUnit.Case, async: false
  import Plug.Test
  import Plug.Conn
  alias Kitsunebi.{Index, Passport, Probe, Replication, Retention, Store, Torrent, Tracker}

  setup do
    assert Mix.env() == :test

    assert String.starts_with?(
             Path.basename(Application.fetch_env!(:kitsunebi, :data_dir)),
             "kitsunebi-test-"
           )

    refute Kitsunebi.Peer.configured?()
    refute System.get_env("KITSUNEBI_DATA_DIR")
    refute System.get_env("KITSUNEBI_TRAFFIC_DIR")
    refute System.get_env("KITSUNEBI_S3_BUCKET")
    original = Application.get_env(:kitsunebi, :trusted_issuers)
    on_exit(fn -> Application.put_env(:kitsunebi, :trusted_issuers, original) end)
    {pub, priv} = :crypto.generate_key(:eddsa, :ed25519)
    issuer = Passport.issuer(pub)
    Application.put_env(:kitsunebi, :trusted_issuers, [issuer])
    ns = "kitsulan:guild:42"
    now = System.system_time(:second)

    sign = fn action, more ->
      base = %{
        "iss" => issuer,
        "namespace" => ns,
        "sub" => "core",
        "iat" => now,
        "action" => action
      }

      ttl = if action == "cas:swarm4", do: %{"permanent" => true}, else: %{"exp" => now + 300}
      base |> Map.merge(ttl) |> Map.merge(more) |> SwarmFixture.aliases() |> Passport.sign(priv)
    end

    url = "/v1/ns/" <> ns

    call = fn method, path, token, body ->
      conn(method, url <> path, body)
      |> put_req_header("kitsunebi-passport", token)
      |> Kitsunebi.HTTP.Router.call([])
    end

    bytes = :crypto.strong_rand_bytes(300_000)

    upload = fn ->
      call.(:put, "/blob", sign.("cas:upload", %{"max_bytes" => byte_size(bytes)}), bytes)
    end

    %{status: 201, resp_body: body} = upload.()
    hex = Jason.decode!(body)["blake3"]
    scope = %{"resource" => "blake3:" <> hex}
    blob = "/blob/" <> hex

    for {op, payload} <- [{"ref", ""}, {"hold", Jason.encode!(%{until: now - 1, healthy: 2})}] do
      assert call.(:post, blob <> "/" <> op, sign.("cas:" <> op, scope), payload).status == 200
    end

    key = Index.ns_key(issuer, ns)
    hash = Base.decode16!(hex, case: :lower)
    :ok = Replication.configure(issuer, "verified", 2)
    {:ok, %{v1: swarm}} = Torrent.info(key, hash, "first.bin")

    pass = fn sub, time ->
      sign.(
        "cas:swarm4",
        Map.merge(scope, %{"serial" => 1, "sub" => sub, "epoch" => 0, "iat" => time})
      )
    end

    %{
      issuer: issuer,
      sign: sign,
      call: call,
      key: key,
      hash: hash,
      swarm: swarm,
      pass: pass,
      now: now,
      blob: blob,
      upload: upload
    }
  end

  defp peer(c, id, event) do
    p = %{
      peer_id: <<id::160>>,
      ip: {127, 0, 0, id},
      port: 6881,
      left: 0,
      event: event,
      numwant: nil
    }

    sub = to_string(id)
    {:ok, claims} = Passport.verify_exchange(c.pass.(sub, c.now), "kitsulan:guild:42")
    {:ok, _} = Tracker.register({c.key, c.swarm}, p, claims)

    if event == "started" do
      source = Enum.find(Tracker.peers([c.swarm]), &(&1.person == {c.issuer, claims["source"]}))
      :ok = Probe.record(c.hash, source, true, c.now)
    end
  end

  for scenario <- [:stopped, :revoked, :renamed, :upgrade, :active, :expired_probes] do
    test Atom.to_string(scenario), c do
      observe(c, unquote(scenario))
    end
  end

  defp observe(c, scenario) do
    ids = if scenario == :upgrade, do: [1], else: [1, 2]
    for id <- ids, do: peer(c, id, "started")

    case scenario do
      :stopped ->
        for id <- ids, do: peer(c, id, "stopped")

      :revoked ->
        for id <- ids do
          token = c.sign.("cas:revoke_swarm", %{"sub" => to_string(id), "epoch" => 1})
          assert c.call.(:post, "/swarm/revoke", token, "").status == 200
        end

      :upgrade ->
        Index.query("INSERT INTO probes(hash,person,at,ok) VALUES(?,?,?,1)", [
          {:blob, c.hash},
          "1",
          c.now - 60
        ])

      :expired_probes ->
        for source <- Tracker.peers([c.swarm]),
            do: Probe.record(c.hash, source, true, c.now - 86_400)

      other when other in [:active, :renamed] ->
        :ok
    end

    name = if scenario == :renamed, do: "second.bin", else: "first.bin"
    {:ok, %{v1: requested}} = Torrent.info(c.key, c.hash, name)

    Retention.run(c.now)
    {:ok, info} = Store.stat(c.key, c.hash)

    if scenario in [:stopped, :revoked, :upgrade, :expired_probes], do: assert(info.on_node)
    if scenario == :active, do: refute(info.on_node)

    token =
      c.sign.("cas:download", %{"resource" => "blake3:" <> Base.encode16(c.hash, case: :lower)})

    status = Retention.swarm_status(c.key, c.hash, info, name)
    assert status.torrent.seeders == Tracker.counts([requested], c.key).seeders
    if scenario == :renamed, do: assert(status.seeders == 2 and status.torrent.seeders == 0)
    http = c.call.(:get, c.blob, token, "").status

    IO.inspect(
      %{
        http: http,
        live: Tracker.counts([requested], c.key).seeders,
        displayed: status.torrent.seeders,
        content: status.seeders,
        verified: Probe.healthy_people(c.hash, c.now),
        on_node: info.on_node
      },
      label: "audit #{scenario}",
      width: 200
    )
  end

  test "one source across namespaces, no persistent probe or raw account ID", c do
    ns = "kitsulan:guild:42"
    jwt = c.pass.("123456789", c.now)
    {:ok, claims} = Passport.verify_exchange(jwt, ns)
    assert byte_size(claims["source"]) == 43
    assert byte_size(claims["sub"]) == 43
    before_count = Map.get(Tracker.probe_totals(c.now), true, 0)

    for n <- [1, 2] do
      name = ns <> to_string(n)
      ns_key = Index.ns_key(c.issuer, name)
      other = %{claims | "namespace" => name, "sub" => String.duplicate(to_string(n), 43)}

      p = %{
        peer_id: <<n::160>>,
        ip: {127, 0, 0, n},
        port: 6881,
        left: 0,
        event: "started",
        numwant: nil
      }

      assert {:ok, _} = Tracker.register({ns_key, c.swarm}, p, other)
      peer = Enum.find(Tracker.peers([c.swarm]), &(&1.ip == p.ip))
      assert :ok = Probe.record(c.hash, peer, true, c.now)
    end

    assert Probe.healthy_people(c.hash, c.now) == 1
    assert Tracker.probe_totals(c.now)[true] == before_count + 2
    assert [] == Index.query("SELECT person FROM probes WHERE hash=?", [{:blob, c.hash}])

    # Истечение не зависит от того, успел ли отработать сборщик.
    assert Probe.healthy_people(c.hash, c.now + 86400) == 0
    assert Map.get(Tracker.probe_totals(c.now + 86400), true, 0) == 0
    assert :ok = Tracker.revoke(Index.ns_key(c.issuer, ns <> "1"), String.duplicate("1", 43), 1)
    assert Probe.healthy_people(c.hash, c.now) == 1
    assert :ok = Tracker.revoke(Index.ns_key(c.issuer, ns <> "2"), String.duplicate("2", 43), 1)
    assert Probe.healthy_people(c.hash, c.now) == 0
  end

  test "pressure without volunteers", c do
    on_exit(fn -> Kitsunebi.Settings.put_max_bytes(nil) end)
    Kitsunebi.Settings.put_max_bytes(1)

    for mode <- ["keep", "verified", "standard"] do
      :ok = Replication.configure(c.issuer, mode, 2)
      Retention.run(c.now)
      {:ok, info} = Store.stat(c.key, c.hash)
      IO.inspect(info.on_node, label: "audit pressure #{mode}")
    end
  end

  test "permanent exports and object lifecycle", c do
    keys =
      for n <- 1..10 do
        response = c.call.(:post, "/key", c.pass.("1", c.now - n), "")
        assert response.status == 200
        Jason.decode!(response.resp_body)["key"]
      end

    path = "/swarm/" <> hd(keys) <> c.blob
    get = fn -> c.call.(:get, path, "", "").status end
    assert {:ok, %{on_node: true}} = Store.stat(c.key, c.hash)

    token =
      c.sign.("cas:unref", %{"resource" => "blake3:" <> Base.encode16(c.hash, case: :lower)})

    assert c.call.(:post, c.blob <> "/unref", token, "").status == 200
    Store.collect(0)
    assert :not_found = Store.stat(c.key, c.hash)
    gone = get.()

    [[remaining]] =
      Index.query(
        "SELECT COUNT(*) FROM swarm_passes WHERE digest IN (" <>
          Enum.map_join(keys, ",", fn _ -> "?" end) <> ")",
        Enum.map(keys, &{:blob, :crypto.hash(:sha256, &1)})
      )

    assert length(Enum.uniq(keys)) == 1
    assert remaining == 1
    assert c.upload.().status == 201

    IO.inspect(
      %{
        keys: length(Enum.uniq(keys)),
        remaining: remaining,
        after_gc: gone,
        after_upload: get.()
      },
      label: "audit lifetime"
    )
  end

  test "web suspension, replay, GC and scoped revocation", c do
    ns = "kitsulan:guild:42"
    resource = "blake3:" <> Base.encode16(c.hash, case: :lower)
    scope = %{"resource" => resource, "sub" => "1", "epoch" => 0}

    for action <- ["cas:swarm2", "cas:swarm3"] do
      old = c.sign.(action, Map.put(scope, "serial", 1))
      assert c.call.(:post, "/key", old, "").status == 403
    end

    invalid = c.sign.("cas:swarm4", Map.merge(scope, %{"serial" => 1, "source" => "42"}))
    assert c.call.(:post, "/key", invalid, "").status == 403
    jwt = c.pass.("1", c.now)
    key = Jason.decode!(c.call.(:post, "/key", jwt, "").resp_body)["key"]
    assert c.call.(:get, c.blob <> "/torrent?name=first.bin", jwt, "").status == 200
    path = "/swarm/" <> key <> c.blob

    state = fn serial, seq, blocked ->
      token =
        c.sign.(
          "cas:swarm_state",
          Map.merge(scope, %{"serial" => serial, "seq" => seq, "blocked" => blocked})
        )

      assert c.call.(:post, "/swarm/revoke", token, "").status == 200
    end

    peer(c, 1, "started")
    peer(c, 2, "started")
    state.(1, 2, true)
    assert c.call.(:get, path, "", "").status == 403
    assert {:ok, _} = Kitsunebi.SwarmGrant.verify(key, ns)

    assert c.call.(:post, c.blob <> "/unref", c.sign.("cas:unref", %{"resource" => resource}), "").status ==
             200

    Store.collect(0)
    assert :not_found = Store.stat(c.key, c.hash)

    query =
      URI.encode_query(%{
        "info_hash" => c.swarm,
        "peer_id" => String.duplicate("x", 20),
        "port" => "6881",
        "left" => "0",
        "uploaded" => "0",
        "downloaded" => "0"
      })

    announce = fn ->
      Kitsunebi.Bencode.decode(
        c.call.(:get, "/swarm/" <> key <> "/announce?" <> query, "", "").resp_body
      )
    end

    assert {:ok, %{"interval" => _}} = announce.()
    assert c.upload.().status == 201
    assert c.call.(:get, path, "", "").status == 403
    state.(1, 3, false)
    state.(1, 2, true)
    assert c.call.(:get, path, "", "").status == 200
    state.(2, 4, false)
    state.(1, 3, false)
    assert {:ok, %{"failure reason" => _}} = announce.()
    assert {:error, _} = Kitsunebi.SwarmGrant.verify(jwt, ns)
    assert {:ok, _} = Kitsunebi.SwarmGrant.verify(c.pass.("2", c.now), ns)
    assert [%{ip: {127, 0, 0, 2}}] = Tracker.peers([c.swarm])

    assert {:ok, _} =
             Kitsunebi.SwarmGrant.verify(c.sign.("cas:swarm4", Map.put(scope, "serial", 2)), ns)
  end
end

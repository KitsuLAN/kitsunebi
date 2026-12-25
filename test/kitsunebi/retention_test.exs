# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.RetentionTest do
  use ExUnit.Case, async: false
  import Plug.Test
  import Plug.Conn

  alias Kitsunebi.{Bencode, Index, Passport, Retention, Settings, Store, Torrent, Tracker}
  alias Kitsunebi.HTTP.Router

  setup do
    {public, private} = :crypto.generate_key(:eddsa, :ed25519)
    issuer = Passport.issuer(public)
    Application.put_env(:kitsunebi, :trusted_issuers, [issuer])
    on_exit(fn -> Settings.put_max_bytes(nil) end)
    tag = System.unique_integer([:positive])
    now = System.system_time(:second)

    sign = fn ns, claims ->
      %{"iss" => issuer, "sub" => "core", "namespace" => ns, "iat" => now, "exp" => now + 3600}
      |> Map.merge(claims)
      |> SwarmFixture.aliases()
      |> Passport.sign(private)
    end

    %{
      ns: "kitsulan:guild:#{tag}",
      other: "kitsulan:direct:#{tag}",
      sign: sign,
      now: now,
      issuer: issuer
    }
  end

  defp call(method, path, headers \\ [], body \\ "") do
    Enum.reduce(headers, conn(method, path, body), fn {k, v}, conn ->
      put_req_header(conn, k, v)
    end)
    |> Router.call(Router.init([]))
  end

  defp upload(ctx, ns, data) do
    token = ctx.sign.(ns, %{"action" => "cas:upload", "max_bytes" => byte_size(data)})
    call(:put, "/v1/ns/#{ns}/blob", [{"authorization", "Bearer " <> token}], data)
  end

  # Загрузить, сослаться и дать срок — как ядро при отправке большого вложения.
  defp held(ctx, ns, data, until) do
    conn = upload(ctx, ns, data)
    assert conn.status == 201, conn.resp_body
    hex = Jason.decode!(conn.resp_body)["blake3"]
    assert %{"refs" => 1} = core(ctx, ns, hex, "ref")

    assert %{"hold_until" => ^until, "on_node" => true} =
             core(ctx, ns, hex, "hold", %{until: until})

    {hex, Base.decode16!(hex, case: :lower)}
  end

  defp core(ctx, ns, hex, action, body \\ nil) do
    token = ctx.sign.(ns, %{"action" => "cas:" <> action, "resource" => "blake3:" <> hex})
    payload = if body, do: Jason.encode!(body), else: ""

    conn =
      call(:post, "/v1/ns/#{ns}/blob/#{hex}/#{action}", [{"kitsunebi-passport", token}], payload)

    assert conn.status == 200, conn.resp_body
    Jason.decode!(conn.resp_body)
  end

  defp swarm_pass(ctx, ns, hex),
    do:
      ctx.sign.(ns, %{
        "action" => "cas:swarm4",
        "serial" => 1,
        "epoch" => 0,
        "resource" => "blake3:" <> hex
      })

  # Люди, которые раздают файл под его именем в неймспейсе `ns`, — по клиенту на человека; пробу
  # куска они прошли (Ш6д: здоровье — по пробам, а не по словам анонса).
  defp seeders(ctx, ns, hash, count, person \\ nil) do
    key = Index.ns_key(ctx.issuer, ns)
    {:ok, %{v1: swarm}} = Torrent.info(key, hash, "file.bin")

    for n <- 1..count//1 do
      Tracker.announce({key, swarm}, %{
        peer_id: String.pad_leading("#{n}", 20, "p"),
        person: person || "person-#{n}",
        ip: {127, 0, 0, n},
        port: 6881,
        left: 0,
        event: nil,
        numwant: nil
      })

      peer =
        Enum.find(
          Tracker.peers([swarm]),
          &(&1.key == {{key, swarm}, String.pad_leading("#{n}", 20, "p")})
        )

      :ok = Kitsunebi.Probe.record(hash, peer, true)
    end
  end

  defp data(size), do: :crypto.strong_rand_bytes(size)

  defp on_node?(ctx, ns, hash),
    do: match?({:ok, %{on_node: true}}, Store.stat(Index.ns_key(ctx.issuer, ns), hash))

  test "client counts only include the requesting namespace", ctx do
    bytes = data(300_000)
    {hex, hash} = held(ctx, ctx.ns, bytes, ctx.now + 1000)
    held(ctx, ctx.other, bytes, ctx.now + 1000)
    seeders(ctx, ctx.ns, hash, 1, "first")
    seeders(ctx, ctx.other, hash, 1, "second")
    assert Tracker.counts(Torrent.swarms(hash)).seeders == 2

    for ns <- [ctx.ns, ctx.other] do
      pass = ctx.sign.(ns, %{"action" => "cas:download", "resource" => "blake3:" <> hex})
      status = call(:get, "/v1/ns/#{ns}/blob/#{hex}/swarm?passport=#{pass}")
      assert %{"seeders" => 1, "leechers" => 0} = Jason.decode!(status.resp_body)
    end
  end

  test "the disk keeps a reserve for the database: 5 % of it, at least 2 GiB, at most a quarter" do
    gib = 1024 * 1024 * 1024
    previous = Application.get_env(:kitsunebi, :disk_reserve_bytes)
    on_exit(fn -> Application.put_env(:kitsunebi, :disk_reserve_bytes, previous) end)
    Application.delete_env(:kitsunebi, :disk_reserve_bytes)

    assert Retention.reserve(1_000 * gib) == 50 * gib
    assert Retention.reserve(20 * gib) == 2 * gib
    assert Retention.reserve(4 * gib) == gib

    Application.put_env(:kitsunebi, :disk_reserve_bytes, 123)
    assert Retention.reserve(1_000 * gib) == 123
  end

  test "after the term a healthy swarm lets the copy go; the file lives on as a torrent", ctx do
    bytes = data(700_000)
    {hex, hash} = held(ctx, ctx.ns, bytes, ctx.now - 10)
    seeders(ctx, ctx.ns, hash, 2)

    Retention.run()
    refute on_node?(ctx, ctx.ns, hash)

    # Скачать с узла — нельзя; «файл уже есть» — нет; торрент — без веб-сида.
    download = ctx.sign.(ctx.ns, %{"action" => "cas:download", "resource" => "*"})
    gone = call(:get, "/v1/ns/#{ctx.ns}/blob/#{hex}?passport=#{download}")
    assert {gone.status, get_resp_header(gone, "kitsunebi-error")} == {410, ["swarm_only"]}

    upload_pass = ctx.sign.(ctx.ns, %{"action" => "cas:upload", "max_bytes" => 1})

    head =
      call(:head, "/v1/ns/#{ctx.ns}/blob/#{hex}", [{"authorization", "Bearer " <> upload_pass}])

    assert head.status == 404

    pass = swarm_pass(ctx, ctx.ns, hex)
    file = call(:get, "/v1/ns/#{ctx.ns}/blob/#{hex}/torrent?passport=#{pass}&name=file.bin")
    assert file.status == 200
    {:ok, torrent} = Bencode.decode(file.resp_body)
    refute Map.has_key?(torrent, "url-list")
    assert is_binary(torrent["announce"])

    status = call(:get, "/v1/ns/#{ctx.ns}/blob/#{hex}/swarm?passport=#{pass}")

    assert Jason.decode!(status.resp_body) == %{
             "on_node" => false,
             "seeders" => 2,
             "leechers" => 0,
             "recall" => nil
           }

    # Загрузили снова — копия вернулась, байты те же.
    assert upload(ctx, ctx.ns, bytes).status == 201
    assert on_node?(ctx, ctx.ns, hash)
    back = call(:get, "/v1/ns/#{ctx.ns}/blob/#{hex}?passport=#{download}")
    assert {back.status, back.resp_body} == {200, bytes}
  end

  test "seeders who did not pass a probe do not make a swarm healthy", ctx do
    {_, hash} = held(ctx, ctx.ns, data(300_000), ctx.now - 10)
    {:ok, %{v1: swarm}} = Torrent.info(Index.ns_key(ctx.issuer, ctx.ns), hash, "file.bin")

    for n <- 1..3 do
      Tracker.announce({ctx.ns, swarm}, %{
        peer_id: String.pad_leading("u#{n}", 20, "p"),
        person: "unprobed-#{n}",
        ip: {127, 0, 0, n},
        port: 6881,
        left: 0,
        event: nil,
        numwant: nil
      })
    end

    Kitsunebi.Probe.record(hash, hd(Tracker.peers([swarm])), false)
    Retention.run()
    assert on_node?(ctx, ctx.ns, hash)
  end

  test "the rule's threshold travels with the term: three people needed, two are not enough",
       ctx do
    bytes = data(300_000)
    {hex, hash} = held(ctx, ctx.ns, bytes, ctx.now - 10)

    assert %{"hold_until" => _} =
             core(ctx, ctx.ns, hex, "hold", %{until: ctx.now - 10, healthy: 3})

    seeders(ctx, ctx.ns, hash, 2)
    Retention.run()
    assert on_node?(ctx, ctx.ns, hash)

    seeders(ctx, ctx.ns, hash, 3)
    Retention.run()
    refute on_node?(ctx, ctx.ns, hash)
  end

  test "two clients of one person are one seeder: the copy stays", ctx do
    {_, hash} = held(ctx, ctx.ns, data(300_000), ctx.now - 10)
    seeders(ctx, ctx.ns, hash, 3, "same-person")
    assert Tracker.counts(Torrent.swarms(hash)) == %{seeders: 1, leechers: 0}
    Retention.run()
    assert on_node?(ctx, ctx.ns, hash)
  end

  test "within the term or pinned the copy stays even with a healthy swarm", ctx do
    {_, young} = held(ctx, ctx.ns, data(300_000), ctx.now + 3600)
    {pinned_hex, pinned} = held(ctx, ctx.ns, data(300_000), ctx.now - 10)
    assert %{"pins" => 1} = core(ctx, ctx.ns, pinned_hex, "hold", %{pin: true})

    for hash <- [young, pinned] do
      Torrent.hashes(Index.ns_key(ctx.issuer, ctx.ns), hash)
      seeders(ctx, ctx.ns, hash, 3)
    end

    Retention.run()
    assert on_node?(ctx, ctx.ns, young) and on_node?(ctx, ctx.ns, pinned)

    # Закреп снят — копию можно отпустить.
    assert %{"pins" => 0} = core(ctx, ctx.ns, pinned_hex, "hold", %{pin: false})
    Retention.run()
    refute on_node?(ctx, ctx.ns, pinned)
  end

  test "after the term without seeders the copy stays until the node needs room", ctx do
    {_, hash} = held(ctx, ctx.ns, data(400_000), ctx.now - 1_000_000)
    Retention.run()
    assert on_node?(ctx, ctx.ns, hash)

    # Хеши торрента посчитаны до отпуска: без них файл пропал бы.
    assert {:ok, _} = Torrent.hashes(Index.ns_key(ctx.issuer, ctx.ns), hash)

    Settings.put_max_bytes(Store.live_bytes() - 1)
    Retention.run()
    refute on_node?(ctx, ctx.ns, hash)
  end

  test "an upload over the budget is refused unless copies past their term make room", ctx do
    # Копии после срока от других тестов — прочь: место должно найтись только в этом.
    Settings.put_max_bytes(1)
    Retention.run()
    Settings.put_max_bytes(Store.live_bytes() + 100_000)
    assert upload(ctx, ctx.ns, data(50_000)).status == 201
    refused = upload(ctx, ctx.ns, data(200_000))

    assert {refused.status, get_resp_header(refused, "kitsunebi-error")} ==
             {507, ["insufficient_storage"]}

    Settings.put_max_bytes(nil)
    {_, old} = held(ctx, ctx.other, data(300_000), ctx.now - 2_000_000)
    Settings.put_max_bytes(Store.live_bytes() + 100_000)
    assert upload(ctx, ctx.ns, data(200_000)).status == 201
    refute on_node?(ctx, ctx.other, old)
  end

  test "the same content in two namespaces: the copy goes for both and comes back for both",
       ctx do
    bytes = data(500_000)
    {hex, hash} = held(ctx, ctx.ns, bytes, ctx.now - 10)
    {^hex, ^hash} = held(ctx, ctx.other, bytes, ctx.now - 10)
    seeders(ctx, ctx.other, hash, 2)

    Retention.run()
    refute on_node?(ctx, ctx.ns, hash) or on_node?(ctx, ctx.other, hash)

    assert upload(ctx, ctx.other, bytes).status == 201
    assert on_node?(ctx, ctx.ns, hash) and on_node?(ctx, ctx.other, hash)
  end

  test "a verified floor survives disk pressure, stale probes and a weaker hold", ctx do
    alias Kitsunebi.{Probe, Replication}
    {hex, hash} = held(ctx, ctx.ns, data(300_000), ctx.now - 1)
    core(ctx, ctx.ns, hex, "hold", %{until: ctx.now - 1, healthy: 1})
    :ok = Replication.configure(ctx.issuer, "verified", 3)
    seeders(ctx, ctx.ns, hash, 2)
    [first, second] = Tracker.peers(Torrent.swarms(hash))
    Probe.record(hash, first, true, ctx.now - 86400)
    Probe.record(hash, second, false, ctx.now)
    assert Probe.healthy_people(hash, ctx.now) == 0
    Settings.put_max_bytes(1)
    Retention.run(ctx.now)
    assert on_node?(ctx, ctx.ns, hash)
    assert upload(ctx, ctx.ns, data(100)).status == 507
    seeders(ctx, ctx.ns, hash, 3)
    Retention.run(ctx.now)
    refute on_node?(ctx, ctx.ns, hash)
    :ok = Replication.configure(ctx.issuer, "keep", nil)
    assert %{missing_files: 1, missing_bytes: 300_000} = Replication.report(ctx.issuer)
    :ok = Replication.configure(ctx.issuer, "standard", nil)
  end

  test "a second publisher protects the shared hash until both rules permit release", ctx do
    alias Kitsunebi.{Quota, Replication}
    bytes = data(300_000)
    {hex, hash} = held(ctx, ctx.ns, bytes, ctx.now - 1)
    core(ctx, ctx.ns, hex, "hold", %{until: ctx.now - 1, healthy: 3})
    {pub, _} = :crypto.generate_key(:eddsa, :ed25519)
    issuer = Passport.issuer(pub)
    ns = Quota.bind(issuer, ctx.other)
    {:ok, _} = Store.copy_ref(Index.ns_key(ctx.issuer, ctx.ns), ns, hash)
    {:ok, _} = Store.hold(ns, hash, {:until, ctx.now - 1})
    seeders(ctx, ctx.ns, hash, 2)
    :ok = Replication.configure(issuer, "verified", 1)
    Retention.run(ctx.now)
    assert on_node?(ctx, ctx.ns, hash)
    seeders(ctx, ctx.ns, hash, 3)
    assert Enum.any?(Store.releasable(ctx.now), &(&1.hash == hash))
    :ok = Replication.configure(issuer, "keep", nil)
    assert :protected = Store.release_copy(hash, {:healthy, ctx.now})
    assert :protected = Store.release_copy(hash)
    Settings.put_max_bytes(1)
    Retention.run(ctx.now)
    assert on_node?(ctx, ctx.ns, hash)
    assert %{missing_files: 0} = Replication.report(issuer)
    :ok = Replication.configure(issuer, "verified", 1)
    {:ok, _} = Store.hold(ns, hash, {:pin, true})
    assert :protected = Store.release_copy(hash, {:healthy, ctx.now})
    {:ok, _} = Store.hold(ns, hash, {:pin, false})
    Retention.run(ctx.now)
    refute on_node?(ctx, ctx.ns, hash)
    assert %{missing_files: 1} = Replication.report(issuer)
    Settings.put_max_bytes(nil)
    assert upload(ctx, ctx.ns, bytes).status == 201
    assert %{missing_files: 0} = Replication.report(issuer)
  end

  test "publisher minimum applies without an explicit file threshold and keep permits garbage collection",
       ctx do
    alias Kitsunebi.Replication
    {_, hash} = held(ctx, ctx.ns, data(300_000), ctx.now - 1)
    on_exit(fn -> Replication.configure(ctx.issuer, "standard", nil) end)
    :ok = Replication.configure(ctx.issuer, "verified", 1)
    seeders(ctx, ctx.ns, hash, 1)
    Retention.run(ctx.now)
    refute on_node?(ctx, ctx.ns, hash)
    :ok = Replication.configure(ctx.issuer, "keep", nil)
    {hex, other} = held(ctx, ctx.ns, data(300_000), ctx.now - 1)
    refute Enum.any?(Store.without_torrent(ctx.now), fn {_, h} -> h == other end)
    core(ctx, ctx.ns, hex, "unref")
    Store.collect(0)
    assert :not_found = Store.stat(Index.ns_key(ctx.issuer, ctx.ns), other)
  end

  test "a stopped or revoked seeder cannot authorize release, even with late probe results",
       ctx do
    alias Kitsunebi.{Probe, Replication}
    {_, hash} = held(ctx, ctx.ns, data(300_000), ctx.now - 10)
    ns = Index.ns_key(ctx.issuer, ctx.ns)
    {:ok, %{v1: swarm}} = Torrent.info(ns, hash, "file.bin")
    :ok = Replication.configure(ctx.issuer, "verified", 2)

    peer = %{
      peer_id: <<1::160>>,
      ip: {127, 0, 0, 1},
      port: 6881,
      left: 0,
      event: nil,
      numwant: nil
    }

    reg = fn id, epoch, event ->
      {:ok, _} =
        Tracker.register({ns, swarm}, %{peer | peer_id: <<id::160>>, event: event}, %{
          "iss" => ctx.issuer,
          "namespace" => ctx.ns,
          "sub" => to_string(id),
          "source" => to_string(id),
          "resource" => "blake3:" <> Base.encode16(hash, case: :lower),
          "epoch" => epoch,
          "permanent" => true
        })
    end

    for id <- [1, 2], do: reg.(id, 0, "started")
    sources = Tracker.peers([swarm])
    for source <- sources, do: assert(:ok == Probe.record(hash, source, true))
    assert Probe.healthy_people(hash) == 2
    reg.(1, 0, nil)
    assert Probe.healthy_people(hash) == 2
    reg.(1, 0, "stopped")
    assert Probe.healthy_people(hash) == 1
    assert :protected == Store.release_copy(hash, {:healthy, ctx.now})
    :ok = Tracker.revoke(ns, "2", 1)
    assert Probe.healthy_people(hash) == 0
    reg.(1, 0, "started")
    reg.(2, 1, "started")
    for source <- sources, do: assert(:stale == Probe.record(hash, source, true))
    assert :protected == Store.release_copy(hash, {:pressure, ctx.now})
    Retention.run()
    assert on_node?(ctx, ctx.ns, hash)
    for source <- Tracker.peers([swarm]), do: assert(:ok == Probe.record(hash, source, true))
    assert :ok == Store.release_copy(hash, {:healthy, ctx.now})
    assert Replication.target(hash) == nil
    reg.(2, 1, "stopped")
    assert {^ns, 300_000, :verified} = Replication.target(hash)
  end

  test "only uninterrupted full announcements preserve probes, ignoring historical rows", ctx do
    alias Kitsunebi.Probe
    {_, hash} = held(ctx, ctx.ns, data(300_000), ctx.now - 10)
    ns = Index.ns_key(ctx.issuer, ctx.ns)
    {:ok, %{v1: swarm}} = Torrent.info(ns, hash, "file.bin")

    p = %{
      peer_id: <<1::160>>,
      person: {ctx.issuer, "1"},
      ip: {127, 0, 0, 1},
      port: 6881,
      left: 0,
      event: nil,
      numwant: nil
    }

    Index.query("INSERT INTO probes(hash,person,at,ok) VALUES(?,?,?,1)", [
      {:blob, hash},
      "1",
      ctx.now
    ])

    for change <- [
          %{port: 6882},
          %{ip: {127, 0, 0, 2}},
          %{left: 1},
          %{epoch: 1},
          %{ttl: 0},
          %{event: "started"},
          %{person: {ctx.issuer, "2"}}
        ] do
      Tracker.announce({ns, swarm}, p)
      [source] = Tracker.peers([swarm])
      assert :ok == Probe.record(hash, source, true)
      assert Probe.healthy_people(hash) == 1
      Tracker.announce({ns, swarm}, Map.merge(p, change))
      assert Probe.healthy_people(hash) == 0
      Tracker.announce({ns, swarm}, p)
      assert :stale == Probe.record(hash, source, true)
      assert Probe.healthy_people(hash) == 0
    end

    assert :protected == Store.release_copy(hash, {:healthy, ctx.now})
  end

  test "restarting the tracker invalidates outstanding probes and requires new evidence", ctx do
    alias Kitsunebi.Probe
    {_, hash} = held(ctx, ctx.ns, data(300_000), ctx.now - 10)
    seeders(ctx, ctx.ns, hash, 2)
    assert Probe.healthy_people(hash) == 2
    [source | _] = Tracker.peers(Torrent.swarms(hash))
    :ok = Supervisor.terminate_child(Kitsunebi.Supervisor, Tracker)
    {:ok, _} = Supervisor.restart_child(Kitsunebi.Supervisor, Tracker)
    assert Probe.healthy_people(hash) == 0
    assert :protected == Store.release_copy(hash, {:healthy, ctx.now})
    seeders(ctx, ctx.ns, hash, 2)
    assert :stale == Probe.record(hash, source, false)
    assert Probe.healthy_people(hash) == 2
  end

  test "torrent counts use the normalized name without disclosing other spaces or minting torrents",
       ctx do
    bytes = data(300_000)
    {hex, hash} = held(ctx, ctx.ns, bytes, ctx.now + 100)
    held(ctx, ctx.other, bytes, ctx.now + 100)
    seeders(ctx, ctx.ns, hash, 2)
    seeders(ctx, ctx.other, hash, 3)
    token = ctx.sign.(ctx.ns, %{"action" => "cas:download", "resource" => "blake3:" <> hex})

    status = fn name ->
      response =
        call(:get, "/v1/ns/#{ctx.ns}/blob/#{hex}/swarm", [
          {"kitsunebi-passport", token},
          {"kitsunebi-torrent-name", URI.encode_www_form(name) |> String.replace("+", "%20")}
        ])

      assert response.status == 200
      Jason.decode!(response.resp_body)
    end

    assert %{"seeders" => 2, "torrent" => %{"seeders" => 2}} = status.(" file.bin ")

    assert %{"seeders" => 2, "torrent" => %{"seeders" => 0, "leechers" => 0}} =
             status.("А + Б.bin")

    assert [{"file.bin", _}] = Torrent.named_swarms(hash)
  end
end

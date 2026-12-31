# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.FakePeer do
  @moduledoc false
  # Поддельный пир узла: файлы сбора и итог проб — из агента `:fake_peer`, запросы он помнит.
  use Plug.Router

  plug(:authorize)
  plug(:match)
  plug(Plug.Parsers, parsers: [:json], json_decoder: Jason)
  plug(:dispatch)

  defp note(entry), do: Agent.update(:fake_peer, &%{&1 | calls: [entry | &1.calls]})
  defp state, do: Agent.get(:fake_peer, & &1)

  # Как настоящий пир: без верного токена — 401.
  defp authorize(conn, _) do
    if get_req_header(conn, "kitsunebi-peer-token") == ["secret"],
      do: conn,
      else: conn |> send_resp(401, "") |> halt()
  end

  defp json(conn, body),
    do: conn |> put_resp_content_type("application/json") |> send_resp(200, Jason.encode!(body))

  # Как настоящий пир: сбора нет — `nil`, маршрут отвечает `404`.
  defp status_of(hex) do
    s = state()

    with {:ok, bytes} <- Map.fetch(s.files, hex) do
      done = MapSet.member?(s.done, hex)

      %{
        swarm: Map.get(s.swarms, hex),
        progress: if(done, do: 1.0, else: 0.5),
        done: done,
        peers: 1,
        seeds: s.seeds,
        size: byte_size(bytes)
      }
    else
      :error -> nil
    end
  end

  defp reply_status(conn, nil),
    do:
      conn
      |> put_resp_content_type("application/json")
      |> send_resp(404, ~s({"error":"not_found"}))

  defp reply_status(conn, status), do: json(conn, status)

  post "/recall" do
    Agent.update(
      :fake_peer,
      &Map.put(
        &1,
        :limits,
        {conn.body_params["background_down"], conn.body_params["background_up"]}
      )
    )

    note({:recall, conn.body_params["hash"], conn.body_params["peers"]})

    if conn.body_params["swarm"] == Map.get(state(), :rejected) and
         not is_nil(conn.body_params["swarm"]) do
      send_resp(conn, 400, "")
    else
      Agent.update(
        :fake_peer,
        &put_in(&1, [:swarms, conn.body_params["hash"]], conn.body_params["swarm"])
      )

      reply_status(conn, status_of(conn.body_params["hash"]))
    end
  end

  get "/recall/:hex" do
    reply_status(conn, status_of(hex))
  end

  get "/recall/:hex/stream" do
    ["bytes=" <> spec] = get_req_header(conn, "range")
    {offset, "-"} = Integer.parse(spec)

    case Map.fetch(state().files, hex) do
      {:ok, bytes} ->
        rest = binary_part(bytes, offset, byte_size(bytes) - offset)
        half = div(byte_size(rest), 2)
        conn = send_chunked(conn, if(offset > 0, do: 206, else: 200))
        {:ok, conn} = chunk(conn, binary_part(rest, 0, half))
        {:ok, conn} = chunk(conn, binary_part(rest, half, byte_size(rest) - half))
        conn

      :error ->
        reply_status(conn, nil)
    end
  end

  delete "/recall/:hex" do
    note({:forget, hex})
    json(conn, %{ok: true})
  end

  post "/probe" do
    note({:probe, conn.body_params["ip"], conn.body_params["port"]})
    Process.sleep(Map.get(state(), :delay, 0))
    ok = conn.body_params["ip"] in state().reachable
    json(conn, %{ok: ok, reason: if(ok, do: "piece_verified", else: "unreachable")})
  end
end

defmodule Kitsunebi.RecallTest do
  use ExUnit.Case, async: false
  import Plug.Test
  import Plug.Conn

  alias Kitsunebi.{Index, Passport, Peer, Probe, Recall, Retention, Store, Torrent, Tracker}
  alias Kitsunebi.HTTP.Router

  setup do
    {public, private} = :crypto.generate_key(:eddsa, :ed25519)
    issuer = Passport.issuer(public)
    Application.put_env(:kitsunebi, :trusted_issuers, [issuer])

    {:ok, _} =
      Agent.start_link(
        fn ->
          %{calls: [], swarms: %{}, files: %{}, done: MapSet.new(), seeds: 1, reachable: []}
        end,
        name: :fake_peer
      )

    {:ok, server} = Bandit.start_link(plug: Kitsunebi.FakePeer, port: 0, startup_log: false)
    {:ok, {_, port}} = ThousandIsland.listener_info(server)

    recall_dir =
      Path.join(System.tmp_dir!(), "kitsunebi-recall-#{System.unique_integer([:positive])}")

    for {key, value} <- [
          peer_url: "http://127.0.0.1:#{port}",
          peer_token: "secret",
          peer_address: "127.0.0.9:6881",
          recall_dir: recall_dir
        ],
        do: Application.put_env(:kitsunebi, key, value)

    on_exit(fn ->
      for key <- [:peer_url, :peer_token, :peer_address, :recall_dir],
          do: Application.delete_env(:kitsunebi, key)

      File.rm_rf(recall_dir)
    end)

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
      recall_dir: recall_dir,
      issuer: issuer
    }
  end

  defp call(method, path, headers \\ [], body \\ "") do
    Enum.reduce(headers, conn(method, path, body), fn {k, v}, conn ->
      put_req_header(conn, k, v)
    end)
    |> Router.call(Router.init([]))
  end

  # Большой файл после срока, скачанный торрентом под именем `file.bin`, копию которого узел отпустил.
  defp released(ctx, ns, bytes) do
    token = ctx.sign.(ns, %{"action" => "cas:upload", "max_bytes" => byte_size(bytes)})
    up = call(:put, "/v1/ns/#{ns}/blob", [{"authorization", "Bearer " <> token}], bytes)
    hex = Jason.decode!(up.resp_body)["blake3"]
    hash = Base.decode16!(hex, case: :lower)
    ns_key = Index.ns_key(ctx.issuer, ns)
    {:ok, _} = Store.ref(ns_key, hash)
    {:ok, _} = Store.hold(ns_key, hash, {:until, ctx.now - 10})
    {:ok, %{v1: swarm}} = Torrent.info(ns_key, hash, "file.bin")
    :ok = Store.release_copy(hash)
    Agent.update(:fake_peer, &%{&1 | files: Map.put(&1.files, hex, bytes)})
    {hex, hash, swarm}
  end

  defp seed(ns_key, swarm, n, left \\ 0) do
    Tracker.announce({ns_key, swarm}, %{
      peer_id: String.pad_leading("s#{n}", 20, "p"),
      person: "person-#{n}",
      ip: {127, 0, 0, n},
      port: 6881,
      left: left,
      event: nil,
      numwant: nil
    })
  end

  defp download(ctx, ns, hex, headers \\ []) do
    pass = ctx.sign.(ns, %{"action" => "cas:download", "resource" => "*"})
    call(:get, "/v1/ns/#{ns}/blob/#{hex}?passport=#{pass}", headers)
  end

  defp on_node?(ctx, ns, hash),
    do: match?({:ok, %{on_node: true}}, Store.stat(Index.ns_key(ctx.issuer, ns), hash))

  defp eventually(fun, tries \\ 50) do
    cond do
      fun.() -> true
      tries == 0 -> false
      true -> Process.sleep(100) && eventually(fun, tries - 1)
    end
  end

  test "a released copy streams from the swarm, then lies on the node again, kept a day", ctx do
    bytes = :crypto.strong_rand_bytes(600_000)
    {hex, hash, swarm} = released(ctx, ctx.ns, bytes)
    seed(Index.ns_key(ctx.issuer, ctx.ns), swarm, 1)

    streamed = download(ctx, ctx.ns, hex)
    assert {streamed.status, streamed.resp_body} == {200, bytes}

    assert [{:recall, ^hex, [["127.0.0.1", 6881]]} | _] =
             Enum.reverse(Agent.get(:fake_peer, & &1.calls))

    ranged = download(ctx, ctx.ns, hex, [{"range", "bytes=1000-"}])

    assert {ranged.status, ranged.resp_body} ==
             {206, binary_part(bytes, 1000, byte_size(bytes) - 1000)}

    assert get_resp_header(ranged, "content-range") == ["bytes 1000-599999/600000"]

    # Пока идёт сбор, раздающие получают адрес пира узла, а анонсы — чаще.
    pass =
      ctx.sign.(ctx.ns, %{
        "action" => "cas:swarm4",
        "serial" => 1,
        "epoch" => 0,
        "resource" => "blake3:" <> hex
      })

    assert Recall.active_swarm?(swarm)
    assert %{progress: 0.5} = Recall.progress(hash)

    # Пир собрал файл — узел кладёт его к себе и держит сутки (Р243).
    path = Path.join([ctx.recall_dir, hex, "file.bin"])
    File.mkdir_p!(Path.dirname(path))
    File.write!(path, bytes)
    Agent.update(:fake_peer, &%{&1 | done: MapSet.put(&1.done, hex)})
    assert eventually(fn -> on_node?(ctx, ctx.ns, hash) end)
    {:ok, info} = Store.stat(Index.ns_key(ctx.issuer, ctx.ns), hash)
    assert info.hold_until >= ctx.now + 86_000
    assert eventually(fn -> {:forget, hex} in Agent.get(:fake_peer, & &1.calls) end)
    refute Recall.active_swarm?(swarm)

    again = download(ctx, ctx.ns, hex)
    assert {again.status, again.resp_body} == {200, bytes}
    _ = pass
  end

  test "the tracker gives the node's peer address and a shorter interval while a copy is gathered",
       ctx do
    {hex, hash, swarm} = released(ctx, ctx.ns, :crypto.strong_rand_bytes(300_000))
    seed(Index.ns_key(ctx.issuer, ctx.ns), swarm, 2)
    assert {:stream, _} = Recall.serve(hash)

    pass =
      ctx.sign.(ctx.ns, %{
        "action" => "cas:swarm4",
        "serial" => 1,
        "epoch" => 0,
        "resource" => "blake3:" <> hex
      })

    {:ok, %{v1: v1}} = Torrent.info(Index.ns_key(ctx.issuer, ctx.ns), hash, "file.bin")

    query =
      URI.encode_query(%{
        "info_hash" => v1,
        "peer_id" => String.duplicate("x", 20),
        "port" => "7000",
        "left" => "0"
      })

    reply = call(:get, "/v1/ns/#{ctx.ns}/swarm/#{pass}/announce?#{query}")
    {:ok, decoded} = Kitsunebi.Bencode.decode(reply.resp_body)
    assert decoded["interval"] == 600
    assert binary_part(decoded["peers"], 0, 6) == <<127, 0, 0, 9, 6881::16>>
    _ = hex
  end

  test "without seeders a download waits with 503; without the node's peer it is gone", ctx do
    {hex, _hash, _swarm} = released(ctx, ctx.ns, :crypto.strong_rand_bytes(300_000))
    Agent.update(:fake_peer, &%{&1 | seeds: 0})

    waiting = download(ctx, ctx.ns, hex)
    assert waiting.status == 503
    assert get_resp_header(waiting, "retry-after") == ["600"]
    assert get_resp_header(waiting, "kitsunebi-error") == ["waiting_for_seeders"]

    Application.delete_env(:kitsunebi, :peer_url)
    gone = download(ctx, ctx.ns, hex)
    assert {gone.status, get_resp_header(gone, "kitsunebi-error")} == {410, ["swarm_only"]}
  end

  test "without its own token the node reads the one the peer writes on start (Р306)", _ctx do
    hex = String.duplicate("ab", 32)
    Agent.update(:fake_peer, &%{&1 | files: Map.put(&1.files, hex, "bytes")})

    file =
      Path.join(System.tmp_dir!(), "kitsunebi-peer-token-#{System.unique_integer([:positive])}")

    Application.delete_env(:kitsunebi, :peer_token)
    Application.put_env(:kitsunebi, :peer_token_file, file)

    on_exit(fn ->
      Application.delete_env(:kitsunebi, :peer_token_file)
      File.rm(file)
    end)

    # Пир ещё не запустился — токена нет, к пиру не ходим.
    assert {:error, :no_token} = Peer.status(hex)
    assert {:error, :no_token} = Peer.stream(hex, 0, fn _ -> :cont end)

    File.write!(file, "secret\n")
    assert {:ok, %{"size" => 5}} = Peer.status(hex)
    assert :ok = Peer.stream(hex, 0, fn _ -> :cont end)

    # Пир перезапустился с новым токеном — узел берёт его со следующего обращения.
    File.write!(file, "renewed")
    assert {:error, {:status, 401}} = Peer.status(hex)
    assert {:error, {:status, 401}} = Peer.stream(hex, 0, fn _ -> :cont end)
  end

  test "a verified range of a released copy starts gathering it and asks to come back", ctx do
    bytes = :crypto.strong_rand_bytes(300_000)
    {hex, hash, swarm} = released(ctx, ctx.ns, bytes)
    seed(Index.ns_key(ctx.issuer, ctx.ns), swarm, 1)
    pass = ctx.sign.(ctx.ns, %{"action" => "cas:download", "resource" => "*"})

    conn = call(:get, "/v1/ns/#{ctx.ns}/blob/#{hex}/verified", [{"kitsunebi-passport", pass}])
    assert {conn.status, get_resp_header(conn, "kitsunebi-error")} == {503, ["recalling"]}
    assert get_resp_header(conn, "retry-after") == ["5"]
    assert {:recall, hex, [["127.0.0.1", 6881]]} in Agent.get(:fake_peer, & &1.calls)

    # Собрал — проверяемая отдача работает.
    path = Path.join([ctx.recall_dir, hex, "file.bin"])
    File.mkdir_p!(Path.dirname(path))
    File.write!(path, bytes)
    Agent.update(:fake_peer, &%{&1 | done: MapSet.put(&1.done, hex)})
    assert eventually(fn -> on_node?(ctx, ctx.ns, hash) end)

    conn = call(:get, "/v1/ns/#{ctx.ns}/blob/#{hex}/verified", [{"kitsunebi-passport", pass}])
    assert conn.status == 200
    assert {:ok, ^bytes} = Kitsunebi.Native.tree_decode(hash, 300_000, 0, 300_000, conn.resp_body)
  end

  test "100 delayed probes cannot hold up retention or exceed the worker budget", ctx do
    bytes = :crypto.strong_rand_bytes(300_000)
    token = ctx.sign.(ctx.ns, %{"action" => "cas:upload", "max_bytes" => byte_size(bytes)})
    up = call(:put, "/v1/ns/#{ctx.ns}/blob", [{"authorization", "Bearer " <> token}], bytes)
    hash = up.resp_body |> Jason.decode!() |> Map.fetch!("blake3") |> Base.decode16!(case: :lower)
    ns_key = Index.ns_key(ctx.issuer, ctx.ns)
    {:ok, _} = Store.ref(ns_key, hash)
    {:ok, _} = Store.hold(ns_key, hash, {:until, ctx.now - 10})
    {:ok, %{v1: swarm}} = Torrent.info(Index.ns_key(ctx.issuer, ctx.ns), hash, "file.bin")

    for n <- 1..100, do: seed(ns_key, swarm, n)
    Agent.update(:fake_peer, &Map.put(&1, :delay, 25))
    started = System.monotonic_time(:millisecond)

    worker =
      Task.async(fn -> Kitsunebi.Probe.Scheduler.bounded(fn -> Probe.run([hash]) end, 500) end)

    assert eventually(fn -> length(Agent.get(:fake_peer, & &1.calls)) > 0 end)
    {us, _} = :timer.tc(fn -> Retention.run() end)
    assert Task.await(worker, 2000) == :timeout
    elapsed = System.monotonic_time(:millisecond) - started
    count = Enum.count(Agent.get(:fake_peer, & &1.calls), &match?({:probe, _, _}, &1))
    IO.inspect({elapsed, count, us}, label: "K10.3.4 elapsed_ms, probes_started, retention_us")
    assert count in 1..30
    assert Probe.healthy_people(hash) == 0
    assert on_node?(ctx, ctx.ns, hash)
  end

  test "probes: only people the node's peer reached count, each once a day", ctx do
    bytes = :crypto.strong_rand_bytes(300_000)
    token = ctx.sign.(ctx.ns, %{"action" => "cas:upload", "max_bytes" => byte_size(bytes)})
    up = call(:put, "/v1/ns/#{ctx.ns}/blob", [{"authorization", "Bearer " <> token}], bytes)
    hash = up.resp_body |> Jason.decode!() |> Map.fetch!("blake3") |> Base.decode16!(case: :lower)
    ns_key = Index.ns_key(ctx.issuer, ctx.ns)
    {:ok, _} = Store.ref(ns_key, hash)
    {:ok, _} = Store.hold(ns_key, hash, {:until, ctx.now - 10})
    {:ok, %{v1: swarm}} = Torrent.info(Index.ns_key(ctx.issuer, ctx.ns), hash, "file.bin")

    for n <- 1..3, do: seed(Index.ns_key(ctx.issuer, ctx.ns), swarm, n)
    seed(Index.ns_key(ctx.issuer, ctx.ns), swarm, 4, 1000)
    Agent.update(:fake_peer, &%{&1 | reachable: ["127.0.0.1", "127.0.0.2"]})

    assert Probe.run([hash]) == 3
    assert Probe.healthy_people(hash) == 2

    # Качающих не пробуют; повтор в те же сутки — тоже нет.
    assert Probe.run([hash]) == 0
    probed = for {:probe, ip, _} <- Agent.get(:fake_peer, & &1.calls), do: ip
    assert Enum.sort(probed) == ["127.0.0.1", "127.0.0.2", "127.0.0.3"]

    Retention.run()
    refute on_node?(ctx, ctx.ns, hash)
  end

  test "a gathered file that is not the right content does not come back", ctx do
    {hex, hash, _swarm} = released(ctx, ctx.ns, :crypto.strong_rand_bytes(300_000))
    path = Path.join([ctx.recall_dir, hex, "wrong.bin"])
    File.mkdir_p!(Path.dirname(path))
    File.write!(path, :crypto.strong_rand_bytes(300_000))
    assert {:error, :mismatch} = Store.restore(hash, path)
    refute on_node?(ctx, ctx.ns, hash)
  end

  test "stricter policy restores from a peer without a download, respecting space, probes and quota",
       ctx do
    alias Kitsunebi.{Replication, Replenish, Quota, Settings}
    bytes = :crypto.strong_rand_bytes(300_000)
    {hex, hash, swarm} = released(ctx, ctx.ns, bytes)
    ns = Index.ns_key(ctx.issuer, ctx.ns)
    seed(ns, swarm, 1)
    path = Path.join([ctx.recall_dir, hex, "file.bin"])
    File.mkdir_p!(Path.dirname(path))
    File.write!(path, bytes)

    on_exit(fn ->
      Settings.put_max_bytes(nil)
      Replication.configure(ctx.issuer, "standard", nil)
    end)

    seed(ns, swarm, 2)
    for source <- Tracker.peers([swarm]), do: assert(:ok == Probe.record(hash, source, true))
    :ok = Replication.configure(ctx.issuer, "verified", 2)
    assert Replication.target(hash) == nil
    Quota.configure(ctx.issuer, 100, [])
    :ok = Replication.configure(ctx.issuer, "keep", nil)
    assert Replication.target(hash) == nil
    Settings.put_max_bytes(1)
    Quota.configure(ctx.issuer, byte_size(bytes), [])
    assert Replication.target(hash) == {ns, byte_size(bytes), :keep}
    refute Replenish.ready?(hash, :start)
    :sys.get_state(Replenish)
    refute Enum.any?(Agent.get(:fake_peer, & &1.calls), &match?({:recall, ^hex, _}, &1))
    Settings.put_max_bytes(nil)
    :ok = Replication.configure(ctx.issuer, "verified", 3)
    assert eventually(fn -> Recall.progress(hash) != nil end)
    assert Recall.replenishing?()
    Replenish.wake()
    :sys.get_state(Replenish)
    assert Enum.count(Agent.get(:fake_peer, & &1.calls), &match?({:recall, ^hex, _}, &1)) == 1
    Agent.update(:fake_peer, &%{&1 | done: MapSet.put(&1.done, hex)})
    assert eventually(fn -> on_node?(ctx, ctx.ns, hash) end)
    assert Replication.report(ctx.issuer).missing_files == 0
    assert Quota.get(ctx.issuer).used_bytes == byte_size(bytes)
    assert eventually(fn -> not Recall.replenishing?() end)
  end

  test "keep rechecks quota after the peer has started and retries when capacity returns", ctx do
    alias Kitsunebi.{Replication, Replenish, Quota}
    bytes = :crypto.strong_rand_bytes(300_000)
    {hex, hash, swarm} = released(ctx, ctx.ns, bytes)
    seed(Index.ns_key(ctx.issuer, ctx.ns), swarm, 1)
    path = Path.join([ctx.recall_dir, hex, "file.bin"])
    File.mkdir_p!(Path.dirname(path))
    File.write!(path, bytes)
    :ok = Replication.configure(ctx.issuer, "keep", nil)
    assert eventually(fn -> Recall.progress(hash) != nil end)
    Quota.configure(ctx.issuer, 0, [])
    Agent.update(:fake_peer, &%{&1 | done: MapSet.put(&1.done, hex)})
    assert eventually(fn -> Recall.progress(hash) == nil end)
    refute on_node?(ctx, ctx.ns, hash)
    Quota.configure(ctx.issuer, nil, [])
    Replenish.wake()
    assert eventually(fn -> on_node?(ctx, ctx.ns, hash) end)
  end

  test "a successful renewed probe avoids a full background transfer", ctx do
    {hex, hash, swarm} = released(ctx, ctx.ns, :crypto.strong_rand_bytes(300_000))
    seed(Index.ns_key(ctx.issuer, ctx.ns), swarm, 1)
    Probe.record(hash, hd(Tracker.peers([swarm])), true, ctx.now - 86401)
    Agent.update(:fake_peer, &%{&1 | reachable: ["127.0.0.1"]})
    :ok = Kitsunebi.Replication.configure(ctx.issuer, "verified", 1)
    assert eventually(fn -> Probe.healthy_people(hash) == 1 end)
    :sys.get_state(Kitsunebi.Replenish)
    :sys.get_state(Recall)
    refute Enum.any?(Agent.get(:fake_peer, & &1.calls), &match?({:recall, ^hex, _}, &1))
    refute on_node?(ctx, ctx.ns, hash)
  end

  test "a refused first background job does not block the next hash", ctx do
    alias Kitsunebi.Replication
    on_exit(fn -> Replication.configure(ctx.issuer, "standard", nil) end)

    [{bad, _, _}, {good, hash, bytes}] =
      for _ <- 1..2 do
        bytes = :crypto.strong_rand_bytes(300_000)
        {hex, h, swarm} = released(ctx, ctx.ns, bytes)
        seed(Index.ns_key(ctx.issuer, ctx.ns), swarm, 1)
        {hex, h, bytes}
      end
      |> Enum.sort()

    path = Path.join([ctx.recall_dir, good, "file.bin"])
    File.mkdir_p!(Path.dirname(path))
    File.write!(path, bytes)

    Agent.update(
      :fake_peer,
      &%{&1 | files: Map.delete(&1.files, bad), done: MapSet.put(&1.done, good)}
    )

    :ok = Replication.configure(ctx.issuer, "keep", nil)
    assert eventually(fn -> on_node?(ctx, ctx.ns, hash) end)

    assert [^bad, ^good | _] =
             for(
               {:recall, hex, _} <- Enum.reverse(Agent.get(:fake_peer, & &1.calls)),
               hex in [bad, good],
               do: hex
             )
  end

  test "a verified source outranks more unverified announcements under a different name", ctx do
    {_, hash, first} = released(ctx, ctx.ns, :crypto.strong_rand_bytes(300_000))
    ns = Index.ns_key(ctx.issuer, ctx.ns)
    {:ok, %{v1: other}} = Torrent.info(ns, hash, "second.bin")
    for n <- [1, 2], do: seed(ns, first, n)
    seed(ns, other, 3)
    [source] = Tracker.peers([other])
    :ok = Probe.record(hash, source, true)
    assert {:stream, _} = Recall.serve(hash)
    assert Recall.active_swarm?(other)
    refute Recall.active_swarm?(first)
  end

  test "stalled recall tries a new name, keeps one job and restores the original content", ctx do
    bytes = :crypto.strong_rand_bytes(300_000)
    {hex, hash, first} = released(ctx, ctx.ns, bytes)
    ns = Index.ns_key(ctx.issuer, ctx.ns)
    for n <- [1, 2], do: seed(ns, first, n)
    assert {:stream, _} = Recall.serve(hash)
    assert Recall.active_swarm?(first)
    {:ok, %{v1: other}} = Torrent.info(ns, hash, "second.bin")
    seed(ns, other, 3)
    {:ok, %{v1: rejected}} = Torrent.info(ns, hash, "rejected.bin")
    for n <- [4, 5], do: seed(ns, rejected, n)
    Agent.update(:fake_peer, &Map.put(&1, :rejected, Base.encode16(rejected, case: :lower)))
    Application.put_env(:kitsunebi, :recall_switch_after, 0)
    on_exit(fn -> Application.delete_env(:kitsunebi, :recall_switch_after) end)
    assert eventually(fn -> Recall.active_swarm?(other) end)
    Application.delete_env(:kitsunebi, :recall_switch_after)
    refute Recall.active_swarm?(first)

    assert Enum.any?(Agent.get(:fake_peer, & &1.calls), fn
             {:recall, ^hex, peers} -> ["127.0.0.4", 6881] in peers
             _ -> false
           end)

    refute Recall.active_swarm?(rejected)
    assert {:recall, hex, [["127.0.0.3", 6881]]} in Agent.get(:fake_peer, & &1.calls)
    path = Path.join([ctx.recall_dir, hex, "second.bin"])
    File.mkdir_p!(Path.dirname(path))
    File.write!(path, bytes)
    Agent.update(:fake_peer, &%{&1 | done: MapSet.put(&1.done, hex)})
    assert eventually(fn -> on_node?(ctx, ctx.ns, hash) end)
    assert download(ctx, ctx.ns, hex).resp_body == bytes
    refute Recall.active_swarm?(other)
  end

  test "background repair uses a paced worker and restores verified data", ctx do
    alias Kitsunebi.Resources
    on_exit(fn -> Resources.configure(nil) end)
    {:ok, _} = Resources.configure(%{"profile" => "cdn", "write_bps" => 524_288})
    bytes = :crypto.strong_rand_bytes(300_000)
    {hex, hash, swarm} = released(ctx, ctx.ns, bytes)
    seed(Index.ns_key(ctx.issuer, ctx.ns), swarm, 1)
    path = Path.join([ctx.recall_dir, hex, "file.bin"])
    File.mkdir_p!(Path.dirname(path))
    File.write!(path, bytes)
    assert {:stream, _} = Recall.serve(hash, :repair)
    assert Agent.get(:fake_peer, & &1.limits) == {2_097_152, 1_048_576}
    Agent.update(:fake_peer, &%{&1 | done: MapSet.put(&1.done, hex)})
    assert eventually(fn -> on_node?(ctx, ctx.ns, hash) end)
    assert Resources.report().granted_bytes["write_bps"] == byte_size(bytes)
  end

  test "an interactive request promotes a running repair", ctx do
    alias Kitsunebi.Resources
    on_exit(fn -> Resources.configure(nil) end)
    {:ok, _} = Resources.configure(%{"profile" => "cdn"})
    bytes = :crypto.strong_rand_bytes(300_000)
    {hex, hash, swarm} = released(ctx, ctx.ns, bytes)
    seed(Index.ns_key(ctx.issuer, ctx.ns), swarm, 1)
    path = Path.join([ctx.recall_dir, hex, "file.bin"])
    File.mkdir_p!(Path.dirname(path))
    File.write!(path, bytes)
    assert {:stream, _} = Recall.serve(hash, :repair)
    assert Agent.get(:fake_peer, & &1.limits) == {2_097_152, 1_048_576}
    assert {:stream, _} = Recall.serve(hash)
    assert Agent.get(:fake_peer, & &1.limits) == {0, 0}
    Agent.update(:fake_peer, &%{&1 | done: MapSet.put(&1.done, hex)})
    assert eventually(fn -> on_node?(ctx, ctx.ns, hash) end)
    assert Resources.report().granted_bytes == %{}
  end
end

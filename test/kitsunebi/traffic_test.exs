# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.TrafficTest do
  use ExUnit.Case, async: false
  import Plug.Test
  import Plug.Conn
  alias Kitsunebi.{HTTP.Router, Passport, Store, Native, Index, Traffic}

  setup do
    [a, b, admin, observer] =
      for _ <- 1..4 do
        {pub, key} = :crypto.generate_key(:eddsa, :ed25519)
        %{issuer: Passport.issuer(pub), key: key}
      end

    for {k, list} <- [
          trusted_issuers: [a.issuer, b.issuer],
          admin_issuers: [admin.issuer],
          stats_issuers: [observer.issuer]
        ] do
      old = Application.fetch_env(:kitsunebi, k)
      Application.put_env(:kitsunebi, k, list)

      on_exit(fn ->
        case old do
          {:ok, v} -> Application.put_env(:kitsunebi, k, v)
          :error -> Application.delete_env(:kitsunebi, k)
        end
      end)
    end

    %{a: a, b: b, admin: admin, observer: observer}
  end

  defp token(who, action) do
    now = System.system_time(:second)

    fields =
      case action do
        "cas:upload" -> %{"namespace" => "demo", "max_bytes" => 2_000_000}
        "cas:download" -> %{"namespace" => "demo", "resource" => "*"}
        _ -> %{}
      end

    Passport.sign(
      Map.merge(fields, %{
        "iss" => who.issuer,
        "iat" => now,
        "exp" => now + 60,
        "action" => action
      }),
      who.key
    )
  end

  defp req(method, path, token, body \\ "", headers \\ []) do
    conn = conn(method, path, body)
    conn = if token, do: put_req_header(conn, "authorization", "Bearer " <> token), else: conn

    Enum.reduce(headers, conn, fn {name, value}, c -> put_req_header(c, name, value) end)
    |> Router.call(Router.init([]))
  end

  defp usage(who) do
    resp = req(:get, "/v1/node/traffic", token(who, "node:usage"))
    assert resp.status == 200
    Jason.decode!(resp.resp_body)
  end

  @blob "/v1/ns/demo/blob"

  test "retries, rejected bytes, partial files and read scope", %{
    a: a,
    b: b,
    observer: observer,
    admin: admin
  } do
    put = token(a, "cas:upload")
    get = token(a, "cas:download")
    data = :crypto.strong_rand_bytes(1_100_000)
    assert req(:put, @blob, "invalid", data).status == 401

    receipts =
      for _ <- 1..2 do
        resp = req(:put, @blob, put, data)
        assert resp.status == 201
        byte_size(resp.resp_body)
      end

    path = @blob <> "/" <> Base.encode16(Native.blake3_hash(data), case: :lower)
    assert req(:head, path, get).status == 200
    assert req(:get, path, get, "", [{"range", "bytes=100-199"}]).status == 206
    assert req(:get, path, get, "", [{"range", "bytes=2200000-"}]).status == 416
    full = req(:get, path, get)
    assert full.resp_body == data

    assert req(:get, path, get, "", [{"if-none-match", hd(get_resp_header(full, "etag"))}]).status ==
             304

    Kitsunebi.Quota.configure(a.issuer, 0, [])
    over = req(:put, @blob, put, "over")
    assert over.status == 507
    result = usage(a)
    assert result["incoming_bytes"] == 2_200_004
    assert result["outgoing_bytes"] == 1_100_100 + Enum.sum(receipts) + byte_size(over.resp_body)
    assert Enum.sum(Enum.map(result["daily"], & &1["incoming_bytes"])) == 2_200_004
    assert usage(a) == result
    assert usage(b)["incoming_bytes"] == 0
    assert req(:get, "/v1/node/traffic/all", token(a, "node:stats")).status == 403

    for user <- [admin, observer] do
      resp = req(:get, "/v1/node/traffic/all", token(user, "node:stats"))
      assert resp.status == 200
      assert result in Jason.decode!(resp.resp_body)["publishers"]
    end
  end

  test "count complete KNB1 frames in both directions and proof bytes", %{a: a} do
    hash = Native.blake3_hash("hello")
    headers = [{"content-type", "application/octet-stream"}]
    up = <<"KNB1", 1::16, hash::binary, 5::32, "hello">>
    down = <<"KNB1", 1::16, hash::binary>>
    first = req(:post, "/v1/ns/demo/batch/upload", token(a, "cas:upload"), up, headers)
    second = req(:post, "/v1/ns/demo/batch/download", token(a, "cas:download"), down, headers)
    path = @blob <> "/" <> Base.encode16(hash, case: :lower) <> "/size-proof"
    proof = req(:get, path, token(a, "cas:download"))
    assert [first.status, second.status, proof.status] == [200, 200, 200]
    assert usage(a)["incoming_bytes"] == byte_size(up) + byte_size(down)

    assert usage(a)["outgoing_bytes"] ==
             byte_size(first.resp_body) + byte_size(second.resp_body) + byte_size(proof.resp_body)
  end

  test "PATCH uses original publisher and ignores replay without reading", %{a: a} do
    first = req(:put, @blob, token(a, "cas:upload"), "ab", [{"upload-complete", "?0"}])
    path = URI.parse(hd(get_resp_header(first, "location"))).path

    patch = fn offset ->
      req(:patch, path, nil, "xyz", [
        {"content-type", "application/partial-upload"},
        {"upload-offset", offset},
        {"upload-complete", "?1"}
      ])
    end

    replies = Enum.map(["0", "2", "5"], patch)
    assert Enum.map(replies, & &1.status) == [409, 201, 201]
    assert usage(a)["outgoing_bytes"] == Enum.sum(Enum.map(replies, &byte_size(&1.resp_body)))
    assert usage(a)["incoming_bytes"] == 5
  end

  test "public data with two publishers goes once into shared traffic", %{a: a, b: b} do
    data = :crypto.strong_rand_bytes(32)
    hash = Native.blake3_hash(data)

    publish = fn who ->
      ns = Index.ns_key(who.issuer, "demo")
      {:ok, _} = Store.put_batch(ns, [{hash, data}])
      :ok = Store.set_public(ns, who.issuer, "demo", true)
      {:ok, _} = Store.ref(ns, hash)
    end

    path = "/v1/public/" <> Base.encode16(hash, case: :lower)
    before = Traffic.report(:all)
    publish.(a)
    assert req(:get, path, nil).resp_body == data
    publish.(b)
    assert req(:get, path, nil).resp_body == data
    assert usage(a)["outgoing_bytes"] == 32
    assert usage(b)["outgoing_bytes"] == 0
    report = Traffic.report(:all)
    assert report.shared.outgoing_bytes == before.shared.outgoing_bytes + 32
    assert report.total.outgoing_bytes == before.total.outgoing_bytes + 64
  end

  defmodule Interrupt do
    def read_req_body(:ok, _opts), do: {:more, "prefix", :closed}
    def read_req_body(:closed, _opts), do: {:error, :closed}
    def chunk(:ok, _data), do: {:ok, nil, :closed}
    def chunk(:closed, _data), do: {:error, :closed}
  end

  test "only bytes accepted by the HTTP adapter survive interruption", %{a: a} do
    conn = Traffic.attach(conn(:put, "/"), a.issuer)
    conn = %{conn | adapter: {Interrupt, :ok}}
    assert {:more, "prefix", next} = Traffic.read_body(conn, [])
    assert {:error, :closed} = Traffic.read_body(next, [])
    assert {:ok, part} = Traffic.chunk(%{conn | state: :chunked}, ["ab", "c"])
    assert {:error, :closed} = Traffic.chunk(part, "unsent")
    assert %{"incoming_bytes" => 6, "outgoing_bytes" => 3} = usage(a)
  end

  @tag :tmp_dir
  test "90 UTC days, totals, shutdown flush and retry after lock", %{a: a, tmp_dir: dir} do
    alias Exqlite.Sqlite3
    day = div(System.system_time(:second), 86400)
    {:ok, pid} = GenServer.start_link(Traffic, dir)
    GenServer.cast(pid, {a.issuer, day - 90, 10, 20})
    GenServer.cast(pid, {a.issuer, day - 89, 30, 40})
    GenServer.cast(pid, {a.issuer, day, 50, 60})
    GenServer.stop(pid)
    {:ok, pid} = GenServer.start_link(Traffic, dir)
    get = fn -> GenServer.call(pid, {:report, a.issuer}, 10_000) end
    assert %{incoming_bytes: 90, outgoing_bytes: 120, daily: [recent, old]} = get.()
    assert recent.date == Date.utc_today()
    assert old.date == Date.add(recent.date, -89)
    assert old.outgoing_bytes == 40
    {:ok, db} = Sqlite3.open(Path.join(dir, "traffic.sqlite3"))
    :ok = Sqlite3.execute(db, "BEGIN IMMEDIATE")
    GenServer.cast(pid, {a.issuer, day, 7, 9})
    assert get.() == :unavailable
    :ok = Sqlite3.execute(db, "ROLLBACK")
    :ok = Sqlite3.close(db)
    assert %{incoming_bytes: 97, outgoing_bytes: 129} = get.()
    assert %{incoming_bytes: 97, outgoing_bytes: 129} = get.()
    GenServer.stop(pid)
  end

  test "verified range and outboard include all proof bytes", %{a: a} do
    data = :crypto.strong_rand_bytes(200_000)
    hash = Native.blake3_hash(data)
    {:ok, _} = Store.put_batch(Index.ns_key(a.issuer, "demo"), [{hash, data}])
    base = @blob <> "/" <> Base.encode16(hash, case: :lower)

    verified =
      req(:get, base <> "/verified", token(a, "cas:download"), "", [
        {"range", "bytes=20000-70000"}
      ])

    tree = req(:get, base <> "/outboard", token(a, "cas:download"))
    assert verified.status == 200 and tree.status == 200
    assert byte_size(verified.resp_body) > 50_001 and byte_size(tree.resp_body) > 0
    assert usage(a)["outgoing_bytes"] == byte_size(verified.resp_body) + byte_size(tree.resp_body)
    assert usage(a)["incoming_bytes"] == 0
  end
end

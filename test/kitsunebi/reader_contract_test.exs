# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.ReaderContractTest do
  use ExUnit.Case, async: false
  alias Kitsunebi.{HTTP.Router, Index, Native, Passport, ReaderProbe, Snapshots, Store}

  setup do
    ns = "reader:#{System.unique_integer([:positive])}"

    [a, b] =
      for _ <- 1..2 do
        {pub, key} = :crypto.generate_key(:eddsa, :ed25519)
        issuer = Passport.issuer(pub)
        %{issuer: issuer, key: key, ns: ns, id: Index.ns_key(issuer, ns)}
      end

    old = Application.get_env(:kitsunebi, :trusted_issuers, [])
    Application.put_env(:kitsunebi, :trusted_issuers, [a.issuer, b.issuer])
    on_exit(fn -> Application.put_env(:kitsunebi, :trusted_issuers, old) end)
    path = Path.join(Application.fetch_env!(:kitsunebi, :data_dir), "index.sqlite3")

    reader =
      start_supervised!(%{id: :wal, start: {GenServer, :start_link, [Index, {:reader, path}]}})

    :ets.new(ReaderProbe, [:named_table, :public])

    urls =
      for plug <- [Router, {ReaderProbe, readers: [reader]}] do
        server = start_supervised!({Bandit, plug: plug, ip: {127, 0, 0, 1}, port: 0}, id: plug)
        {:ok, {_, port}} = ThousandIsland.listener_info(server)
        "http://127.0.0.1:#{port}/v1"
      end

    %{a: a, b: b, urls: urls}
  end

  defp put(a, data) do
    {:ok, upload} = Store.feed(Store.upload(a.id, 1_000_000), data)
    {:ok, %{hash: hash}} = Store.finish(upload)
    {hash, Base.encode16(hash, case: :lower)}
  end

  defp auth(a, fields \\ %{}) do
    now = System.system_time(:second)

    token =
      Passport.sign(
        Map.merge(
          %{
            "iss" => a.issuer,
            "namespace" => a.ns,
            "action" => "cas:download",
            "resource" => "*",
            "iat" => now,
            "exp" => now + 120
          },
          fields
        ),
        a.key
      )

    [{"authorization", "Bearer " <> token}]
  end

  defp fetch(url, method, headers) do
    Req.request!(
      method: method,
      url: url,
      headers: [{"x-sample", "0:contract"} | headers],
      decode_body: false,
      retry: false,
      redirect: false
    )
  end

  test "HTTP sees the last committed permissions without waiting for the writer", %{
    a: a,
    urls: [base | _]
  } do
    {hash, hex} = put(a, "abcdef")
    {:ok, _} = Store.ref(a.id, hash)
    :ok = Store.set_public(a.id, a.issuer, a.ns, true)
    public = base <> "/public/" <> hex
    private = base <> "/ns/#{a.ns}/blob/" <> hex
    parent = self()

    writer =
      Task.async(fn ->
        Index.transaction(fn q ->
          q.("DELETE FROM public_namespaces WHERE ns = ?1", [a.id])
          send(parent, {:pending, self()})

          receive do
            :commit -> :ok
          after
            3000 -> :timeout
          end
        end)
      end)

    assert_receive {:pending, pid}, 1000

    try do
      assert fetch(public, :get, [{"range", "bytes=2-4"}]).body == "cde"
      assert fetch(private, :head, auth(a)).status == 200
      assert fetch(private, :get, auth(a)).body == "abcdef"
    after
      send(pid, :commit)
    end

    assert Task.await(writer) == :ok
    assert fetch(public, :get, []).status == 404
  end

  test "four read-only WAL connections recover after rejected SQL" do
    assert Supervisor.count_children(Kitsunebi.ReadPool).active == 4

    for _ <- 1..8 do
      assert [[1]] == Kitsunebi.ReadPool.read(fn q -> q.("PRAGMA query_only", []) end)

      assert :reader_unavailable ==
               Kitsunebi.ReadPool.read(fn q -> q.("DELETE FROM objects WHERE 0", []) end)
    end

    assert [[1]] == Kitsunebi.ReadPool.read(fn q -> q.("SELECT 1", []) end)
  end

  test "public and private HTTP ranges, cross-chunk reads, cold metadata and revocation", %{
    a: a,
    urls: urls
  } do
    data = :crypto.strong_rand_bytes(600_000)
    {hash, hex} = put(a, data)
    [boundary | _] = Native.fastcdc_cut(data, true)
    :ok = Store.set_public(a.id, a.issuer, a.ns, true)
    for url <- urls, do: assert(fetch(url <> "/public/" <> hex, :get, []).status == 404)
    {:ok, _} = Store.ref(a.id, hash)
    tag = ~s("#{hex}")

    for base <- urls,
        {path, headers, scope} <- [
          {"/public/" <> hex, [], "public"},
          {"/ns/#{a.ns}/blob/" <> hex, auth(a), "private"}
        ] do
      url = base <> path

      for method <- [:get, :head],
          {range, first, last, status} <- [
            {nil, 0, 599_999, 200},
            {"0-0", 0, 0, 206},
            {"-4", 599_996, 599_999, 206},
            {"599997-", 599_997, 599_999, 206},
            {"599998-600002", 599_998, 599_999, 206},
            {"#{boundary - 1}-#{boundary}", boundary - 1, boundary, 206}
          ] do
        h = if range, do: [{"range", "bytes=" <> range}], else: []
        r = fetch(url, method, h ++ headers)
        assert r.status == status
        assert r.headers["etag"] == [tag]
        assert r.headers["accept-ranges"] == ["bytes"]
        assert r.headers["cache-control"] == ["#{scope}, max-age=31536000, immutable"]
        assert r.headers["content-length"] == [to_string(last - first + 1)]
        assert r.headers["x-content-type-options"] == ["nosniff"]
        if range, do: assert(r.headers["content-range"] == ["bytes #{first}-#{last}/600000"])

        assert r.body ==
                 if(method == :head, do: "", else: binary_part(data, first, last - first + 1))
      end

      assert fetch(url, :get, [{"if-none-match", tag}, {"range", "bytes=0-1"} | headers]).status ==
               304

      for spec <- ["600000-", "4-2", "-0", "0-2,4-6"] do
        r = fetch(url, :get, [{"range", "bytes=" <> spec} | headers])
        assert r.status == 416
        assert r.headers["content-range"] == ["bytes */600000"]
      end
    end

    :ok = Store.set_public(a.id, a.issuer, a.ns, false)

    for url <- urls,
        do: assert(fetch(url <> "/public/" <> hex, :get, [{"if-none-match", tag}]).status == 404)
  end

  test "issuer isolation, branch grants, missing and expired credentials", %{
    a: a,
    b: b,
    urls: urls
  } do
    {_, hex} = put(a, "private")
    put(b, "different")

    {_, root} =
      put(
        a,
        Jason.encode!(%{
          format: "kitsunebi-release/1",
          name: "demo",
          version: "1",
          files: [%{path: "file", size: 7, blake3: hex}]
        })
      )

    {:created, _} =
      Snapshots.publish(a.id, "main", %{"sub" => "owner", "resource" => "blake3:" <> root}, %{
        "operation" => "first",
        "expected" => 0,
        "manifest" => root
      })

    snapshot = fn branch ->
      auth(a, %{"action" => "snapshot:read", "branch" => branch, "resource" => nil})
    end

    for base <- urls do
      url = base <> "/ns/#{a.ns}/blob/" <> hex
      assert fetch(url, :get, auth(a, %{"resource" => "blake3:" <> hex})).body == "private"

      assert fetch(url, :head, auth(a, %{"action" => "cas:upload", "resource" => nil})).status ==
               204

      for method <- [:get, :head] do
        assert fetch(url, method, []).status == 401
        assert fetch(url, method, auth(b)).status == 404

        assert fetch(url, method, auth(a, %{"exp" => System.system_time(:second) - 60})).status ==
                 401

        assert fetch(url, method, auth(a, %{"resource" => "blake3:" <> root})).status == 403
        assert fetch(url, method, snapshot.("draft")).status == 403
        ok = fetch(url, method, snapshot.("main"))
        assert ok.status == 200
        assert ok.headers["cache-control"] == ["private, no-store"]
      end
    end
  end

  test "empty object has no satisfiable byte ranges", %{a: a, urls: urls} do
    {_, hex} = put(a, "")

    for base <- urls, method <- [:get, :head] do
      url = base <> "/ns/#{a.ns}/blob/" <> hex
      response = fetch(url, method, auth(a))
      assert response.status == 200
      assert response.headers["content-length"] == ["0"]

      for spec <- ["0-", "-1", "0-0"] do
        r = fetch(url, method, [{"range", "bytes=" <> spec} | auth(a)])
        assert r.status == 416
        assert r.headers["content-range"] == ["bytes */0"]
      end
    end
  end
end

# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.SnapshotsTest do
  use ExUnit.Case, async: false
  alias Kitsunebi.{Index, Passport, Store}
  alias Kitsunebi.SnapshotClient, as: Client

  setup do
    {pub, key} = :crypto.generate_key(:eddsa, :ed25519)
    issuer = Passport.issuer(pub)
    ns = "pagucha:#{System.unique_integer([:positive])}"
    old = Application.get_env(:kitsunebi, :trusted_issuers, [])
    Application.put_env(:kitsunebi, :trusted_issuers, [issuer])
    on_exit(fn -> Application.put_env(:kitsunebi, :trusted_issuers, old) end)
    old_interval = Application.get_env(:kitsunebi, :snapshot_heartbeat_ms)
    Application.put_env(:kitsunebi, :snapshot_heartbeat_ms, 100)

    on_exit(fn ->
      if old_interval,
        do: Application.put_env(:kitsunebi, :snapshot_heartbeat_ms, old_interval),
        else: Application.delete_env(:kitsunebi, :snapshot_heartbeat_ms)
    end)

    pid = start_supervised!({Bandit, plug: Kitsunebi.HTTP.Router, ip: {127, 0, 0, 1}, port: 0})
    {:ok, {_, port}} = ThousandIsland.listener_info(pid)
    %{key: key, issuer: issuer, ns: ns, base: "http://127.0.0.1:#{port}/v1/ns/#{ns}"}
  end

  defp sign(c, action, fields \\ %{}) do
    now = System.system_time(:second)

    Passport.sign(
      Map.merge(
        %{
          "iss" => c.issuer,
          "namespace" => c.ns,
          "action" => action,
          "iat" => now,
          "exp" => now + 60
        },
        fields
      ),
      c.key
    )
  end

  defp read(c, branch \\ "main"), do: sign(c, "snapshot:read", %{"branch" => branch})

  defp write(c, branch, author, root) do
    resource = if is_integer(root), do: "revision:#{root}", else: "blake3:" <> root
    sign(c, "snapshot:write", %{"sub" => author, "branch" => branch, "resource" => resource})
  end

  defp call(c, path, token, method \\ :get, body \\ nil) do
    headers = if token, do: [{"authorization", "Bearer " <> token}], else: []

    Req.request!(
      url: c.base <> path,
      method: method,
      body: body,
      headers: headers,
      retry: false,
      redirect: false,
      decode_body: false
    )
  end

  defp json(response), do: Jason.decode!(response.body)

  defp upload(c, data) do
    r = call(c, "/blob", sign(c, "cas:upload", %{"max_bytes" => 1_000_000}), :put, data)
    assert r.status == 201
    json(r)["blake3"]
  end

  defp manifest(c, files \\ [], includes \\ []) do
    upload(
      c,
      Jason.encode!(%{
        format: "kitsunebi-release/1",
        name: "demo",
        version: "1",
        files: files,
        includes: includes
      })
    )
  end

  defp package(c, data) do
    h = upload(c, data)
    child = manifest(c, [%{path: "demo.txt", size: byte_size(data), blake3: h}])
    {manifest(c, [], [child]), child, h}
  end

  defp post(c, branch, target, expected, op, author \\ "a") do
    field = if is_integer(target), do: :restore, else: :manifest
    body = Jason.encode!(Map.put(%{operation: op, expected: expected}, field, target))
    call(c, "/snapshots/" <> branch, write(c, branch, author, target), :post, body)
  end

  test "a split publication body preserves the next request on the same connection", c do
    root = manifest(c)
    body = Jason.encode!(%{operation: "split", expected: 0, manifest: root})
    %{port: port, path: path} = URI.parse(c.base)

    {:ok, socket} =
      :gen_tcp.connect({127, 0, 0, 1}, port, [:binary, active: false, nodelay: true])

    url = "#{path}/snapshots/main"

    headers =
      "POST #{url} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer #{write(c, "main", "a", root)}\r\nContent-Length: #{byte_size(body)}\r\n\r\n"

    :ok = :gen_tcp.send(socket, headers)
    # Give Bandit time to start reading the body separately from the headers.
    Process.sleep(50)
    :ok = :gen_tcp.send(socket, body)
    {:ok, first} = :gen_tcp.recv(socket, 12, 2000)
    assert first =~ "HTTP/1.1 201"

    :ok =
      :gen_tcp.send(
        socket,
        "GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nX-Padding: #{String.duplicate("x", 200)}\r\n\r\n"
      )

    rest =
      Stream.repeatedly(fn -> :gen_tcp.recv(socket, 0, 2000) end)
      |> Enum.take_while(&match?({:ok, _}, &1))
      |> Enum.map_join(&elem(&1, 1))

    :gen_tcp.close(socket)
    assert rest =~ "HTTP/1.1 200"
  end

  test "two HTTP authors, conflicting writes, replay after rollback and history", c do
    {a, _, _} = package(c, "alpha")
    {b, _, _} = package(c, "beta")
    assert post(c, "main", a, 0, "create").status == 201

    tasks =
      for {id, root} <- [{"a", a}, {"b", b}] do
        Task.async(fn ->
          receive do
            :go -> {id, root, post(c, "main", root, 1, id, id)}
          end
        end)
      end

    Enum.each(tasks, &send(&1.pid, :go))

    [{author, root, ok}, {_, _, conflict}] =
      Task.await_many(tasks) |> Enum.sort_by(fn {_, _, r} -> r.status end)

    assert ok.status == 201
    assert conflict.status == 409
    assert json(conflict) == %{"error" => "revision_conflict", "current" => 2}
    assert json(ok)["author"] == author
    assert json(call(c, "/snapshots/main", read(c))) == json(ok)
    assert post(c, "main", root, 2, author, author).status == 409
    assert post(c, "main", 99, 2, "absent").status == 404
    restored = post(c, "main", 1, 2, "restore")
    assert restored.status == 201
    assert %{"revision" => 3, "restored_from" => 1, "manifest" => ^a} = json(restored)
    assert post(c, "main", 1, 2, "restore").status == 200
    replay = post(c, "main", root, 1, author, author)
    assert replay.status == 200 and json(replay) == json(ok)
    assert json(call(c, "/snapshots/main/2", read(c))) == json(ok)
    history = call(c, "/snapshots/main/history", read(c))
    assert Enum.map(json(history)["items"], & &1["revision"]) == [3, 2, 1]
    assert json(call(c, "/snapshots/main/history?before=2", read(c)))["items"] |> length() == 1
    assert call(c, "/snapshots/main/0", read(c)).status == 400
  end

  test "branch and issuer isolation for metadata, ordinary bytes and Bao", c do
    {a, child, file} = package(c, "private")
    {b, _, other} = package(c, "other")
    assert post(c, "main", a, 0, "create").status == 201
    assert post(c, "draft", b, 0, "create").status == 201
    assert call(c, "/snapshots/main", nil).status == 401
    assert call(c, "/snapshots/main?passport=" <> read(c), nil).status == 401

    for token <- [
          read(c, "draft"),
          read(c, nil),
          write(c, "main", "a", a),
          sign(c, "cas:download", %{"resource" => "*"})
        ] do
      assert call(c, "/snapshots/main", token).status == 403
    end

    payload = Jason.encode!(%{operation: "x", expected: 1, manifest: a})

    for token <- [read(c), write(c, "draft", "a", a), write(c, "main", "a", b)] do
      assert call(c, "/snapshots/main", token, :post, payload).status == 403
    end

    assert [%{"branch" => "main"}] = json(call(c, "/snapshots", read(c)))["items"]
    assert length(json(call(c, "/snapshots", read(c, "*")))["items"]) == 2

    for h <- [a, child, file] do
      assert call(c, "/blob/" <> h, read(c)).status == 200
      assert call(c, "/blob/" <> h, read(c, "draft")).status == 403
    end

    assert call(c, "/blob/" <> other, read(c, "*")).body == "other"
    assert call(c, "/blob/#{other}/verified", read(c)).status == 403
    assert call(c, "/blob/#{file}/verified", read(c)).body == <<7::little-64, "private">>
    assert call(c, "/blob/#{file}?passport=" <> read(c), nil).status == 403
    assert call(c, "/blob/#{file}", read(c)).headers["cache-control"] == ["private, no-store"]
    assert call(c, "/snapshots/main", read(c)).headers["cache-control"] == ["private, no-store"]
    {pub, key} = :crypto.generate_key(:eddsa, :ed25519)
    stranger = %{c | key: key, issuer: Passport.issuer(pub)}
    Application.put_env(:kitsunebi, :trusted_issuers, [stranger.issuer, c.issuer])
    assert call(stranger, "/snapshots/main", read(stranger)).status == 404
    assert post(stranger, "main", a, 0, "reuse").status == 422
  end

  test "all history survives collection, unref and eviction; public access excluded", c do
    {a, child, file} = package(c, "history")
    b = manifest(c)
    assert post(c, "main", a, 0, "first").status == 201
    assert post(c, "main", b, 1, "second").status == 201
    assert call(c, "/public", sign(c, "ns:public"), :put, ~s({"public":true})).status == 409
    ns = Index.ns_key(c.issuer, c.ns)

    for hex <- [a, child, file, b] do
      hash = Base.decode16!(hex, case: :lower)
      Store.unref(ns, hash)
      assert Store.release_copy(hash) == :protected
      assert Store.public_ns(hash) == :not_found
    end

    Store.collect(0)
    assert call(c, "/blob/" <> file, read(c)).body == "history"
    assert post(c, "main", 1, 2, "back").status == 201
    assert post(c, "fork", a, 0, "fork").status == 201
    assert call(c, "/blob/" <> file, read(c, "fork")).body == "history"
  end

  test "invalid or incomplete snapshots never advance the branch", c do
    file = upload(c, "abc")
    missing = String.duplicate("0", 64)

    for root <- [
          file,
          manifest(c, [], [missing]),
          manifest(c, [%{path: "../x", size: 3, blake3: file}]),
          manifest(c, [%{path: "x", size: 2, blake3: file}]),
          manifest(c, [%{path: "x", size: 3, blake3: missing}])
        ] do
      assert post(c, "main", root, 0, "create").status == 422
    end

    assert call(c, "/snapshots/main", read(c)).status == 404
    assert call(c, "/public", sign(c, "ns:public"), :put, ~s({"public":true})).status == 200
    assert post(c, "main", manifest(c), 0, "create").status == 409
  end

  test "concurrent retry creates one revision, history pages do not overlap", c do
    root = manifest(c)

    results =
      1..4
      |> Task.async_stream(fn _ -> post(c, "main", root, 0, "same").status end)
      |> Enum.to_list()

    assert Enum.sort(results) == [ok: 200, ok: 200, ok: 200, ok: 201]

    for n <- 1..100 do
      assert post(c, "main", root, n, "op#{n}").status == 201
    end

    page = json(call(c, "/snapshots/main/history", read(c)))
    assert page["next"] == 2
    assert length(page["items"]) == 100

    assert %{"items" => [%{"revision" => 1}], "next" => nil} =
             json(call(c, "/snapshots/main/history?before=2", read(c)))

    assert post(c, "main", root, 0, "same", "b").status == 409
  end

  test "declared sizes and missing nested files are checked before changing the head", c do
    {root, _, _} = package(c, "one")
    assert post(c, "main", root, 0, "first").status == 201
    h = upload(c, "abc")
    bad = manifest(c, [%{path: "bad", size: 5, blake3: h}])
    top = manifest(c, [], [bad])
    assert post(c, "main", top, 1, "bad").status == 422
    assert json(call(c, "/snapshots/main", read(c)))["manifest"] == root
    assert call(c, "/blob/" <> h, read(c)).status == 403

    assert call(
             c,
             "/snapshots/main",
             sign(c, "snapshot:read", %{"branch" => "main", "iat" => 1, "exp" => 2})
           ).status == 401

    assert call(
             c,
             "/snapshots/main",
             write(c, "*", "a", root),
             :post,
             Jason.encode!(%{manifest: root, operation: "all", expected: 1})
           ).status == 201

    assert call(c, "/snapshots/main", read(c), :post, "{}").status == 403
  end

  defp many_files(c) do
    ns = Index.ns_key(c.issuer, c.ns)

    objects =
      for i <- 1..512 do
        bytes = <<ns::signed-64, i::32>>
        {Kitsunebi.Native.blake3_hash(bytes), bytes}
      end

    for batch <- Enum.chunk_every(objects, 128) do
      {:ok, _} = Store.put_batch(ns, batch)
    end

    files =
      objects
      |> Enum.sort()
      |> Enum.with_index(fn {hash, data}, i ->
        %{path: "f#{i}", size: byte_size(data), blake3: Base.encode16(hash, case: :lower)}
      end)

    {ns, files}
  end

  defp held(ns), do: Index.query("SELECT count(*) FROM snapshot_objects WHERE ns=?1", [ns])

  test "full groups, last short group, competing heads, repeats and restoration", c do
    {ns, files} = many_files(c)
    a = manifest(c, Enum.take(files, 511))
    b = manifest(c, files)

    tasks =
      for root <- [a, b] do
        Task.async(fn -> {root, post(c, "main", root, 0, root)} end)
      end

    [{winner, ok}, {loser, conflict}] =
      Task.await_many(tasks) |> Enum.sort_by(fn {_, r} -> r.status end)

    assert ok.status == 201
    assert conflict.status == 409
    assert json(conflict)["current"] == 1
    assert held(ns) == if(winner == a, do: [[512]], else: [[513]])
    assert post(c, "main", loser, 1, "second").status == 201
    assert post(c, "main", winner, 0, winner).status == 200
    assert held(ns) == [[514]]
    assert json(post(c, "main", 1, 2, "restore"))["manifest"] == winner
    assert held(ns) == [[514]]

    for root <- [a, b, List.last(files).blake3] do
      assert call(c, "/blob/" <> root, read(c)).status == 200
    end
  end

  test "reject missing, offline and wrong-size objects across group boundaries without partial access",
       c do
    {ns, files} = many_files(c)

    for {idx, size} <- [{0, 0}, {300, 13}, {511, 18_446_744_073_709_551_615}] do
      bad = manifest(c, List.update_at(files, idx, &%{&1 | size: size}))
      assert post(c, "main", bad, 0, "create").status == 422
      assert held(ns) == [[0]]
    end

    missing =
      manifest(c, files ++ [%{path: "absent", size: 12, blake3: String.duplicate("f", 64)}])

    assert post(c, "main", missing, 0, "create").status == 422
    root = manifest(c, files)
    hash = Base.decode16!(Enum.at(files, 300).blake3, case: :lower)

    set_local = fn value ->
      Index.query("UPDATE objects SET on_node=?1 WHERE ns=?2 AND hash=?3", [
        value,
        ns,
        {:blob, hash}
      ])
    end

    try do
      set_local.(0)
      assert post(c, "main", root, 0, "create").status == 422
      assert held(ns) == [[0]]
    after
      set_local.(1)
    end

    assert post(c, "main", root, 0, "create").status == 201
    assert held(ns) == [[513]]
  end

  test "a late SQL failure rolls back every group and releases prepared statements", c do
    {ns, files} = many_files(c)
    root = manifest(c, files)

    Index.query("""
      CREATE TEMP TRIGGER fail_head BEFORE INSERT ON snapshot_revisions
      WHEN NEW.ns = #{ns} BEGIN SELECT RAISE(ABORT,'test rollback'); END
    """)

    try do
      assert post(c, "main", root, 0, "create").status == 500
      assert held(ns) == [[0]]
      assert call(c, "/snapshots/main", read(c)).status == 404
    after
      Index.query("DROP TRIGGER fail_head")
    end

    assert post(c, "main", root, 0, "create").status == 201
    assert held(ns) == [[513]]
  end

  defp watch(c, cursor, token \\ nil) do
    Client.connect(c.base <> "/snapshots/main", token || read(c)) |> Client.stream(cursor)
  end

  test "SSE follows commits, not conflicts or replays, and resumes in order", c do
    root = manifest(c)
    stream = watch(c, nil)
    assert {"cache-control", "private, no-store, no-transform"} in stream.headers
    assert {"x-accel-buffering", "no"} in stream.headers
    assert {"content-type", "text/event-stream; charset=utf-8"} in stream.headers
    assert post(c, "draft", root, 0, "other").status == 201
    first = post(c, "main", root, 0, "one")
    {{"snapshot", one}, stream} = Client.event(stream)
    assert one == json(first)
    assert post(c, "main", root, 0, "one").status == 200
    assert post(c, "main", root, 0, "stale").status == 409
    assert post(c, "main", root, 1, "two").status == 201
    {{"snapshot", %{"revision" => 2}}, stream} = Client.event(stream)
    Client.close(stream)
    assert post(c, "main", 1, 2, "restore").status == 201
    assert post(c, "main", root, 3, "four").status == 201
    resumed = watch(c, 2, read(c, "*"))
    {{"snapshot", %{"revision" => 3, "restored_from" => 1}}, resumed} = Client.event(resumed)
    {{"snapshot", %{"revision" => 4}}, resumed} = Client.event(resumed)
    Client.close(resumed)
    {{"snapshot", %{"revision" => 4}}, latest} = Client.event(watch(c, nil))
    Client.close(latest)
  end

  test "SSE resets a stale or future cursor and the head can be recovered", c do
    root = manifest(c)

    for n <- 1..101 do
      assert post(c, "main", root, n - 1, "pub#{n}").status == 201
    end

    for cursor <- [0, 102] do
      {{"reset", item}, stream} = Client.event(watch(c, cursor))
      assert item == json(call(c, "/snapshots/main", read(c)))
      assert item["manifest"] == root
      assert call(c, "/blob/" <> root, read(c)).status == 200
      Client.close(stream)
    end

    stream =
      Enum.reduce(2..101, watch(c, 1), fn n, stream ->
        {{"snapshot", %{"revision" => ^n}}, next} = Client.event(stream)
        next
      end)

    assert post(c, "main", root, 101, "next").status == 201
    {{"snapshot", %{"revision" => 102}}, stream} = Client.event(stream)
    Client.close(stream)
  end

  test "SSE rejects other branches, URL credentials, expired grants and bad cursors", c do
    path = "/snapshots/main/events"
    assert call(c, path, read(c, "draft")).status == 403
    assert call(c, path <> "?passport=" <> read(c), nil).status == 401
    assert call(c, path, sign(c, "cas:download", %{"resource" => "*"})).status == 403

    expired =
      sign(c, "snapshot:read", %{"branch" => "main", "exp" => System.system_time(:second) - 1})

    assert call(c, path, expired).status == 401

    for value <- ["-1", "00", "9223372036854775808", "oops"] do
      assert call(c, path <> "?after=" <> value, read(c)).status == 400
    end

    r =
      Req.get!(c.base <> path,
        headers: [{"authorization", "Bearer " <> read(c)}, {"last-event-id", "-1"}],
        retry: false
      )

    assert r.status == 400
  end

  test "SSE reconciles a committed revision without a wake and stops on issuer removal", c do
    assert post(c, "main", manifest(c), 0, "one").status == 201
    {{"snapshot", %{"revision" => 1}}, stream} = Client.event(watch(c, nil))

    # Имитируем остановку издателя между COMMIT и отправкой сигнала.
    Index.query(
      """
      INSERT INTO snapshot_revisions (ns,branch,revision,manifest,author,created_at,operation)
      SELECT ns,branch,2,manifest,author,created_at,'silent'
      FROM snapshot_revisions WHERE ns=?1 AND branch='main' AND revision=1
      """,
      [Index.ns_key(c.issuer, c.ns)]
    )

    {{"snapshot", %{"revision" => 2}}, stream} = Client.event(stream)
    Application.put_env(:kitsunebi, :trusted_issuers, [])
    assert {:done, _} = Client.event(stream)
    Client.close(stream)
  end

  test "SSE closes at exp even without a new publication", c do
    token =
      sign(c, "snapshot:read", %{"branch" => "main", "exp" => System.system_time(:second) + 2})

    stream = watch(c, 0, token)
    assert {:done, _} = Client.event(stream)
    Client.close(stream)
    assert Registry.lookup(Kitsunebi.SnapshotEvents, {Index.ns_key(c.issuer, c.ns), "main"}) == []
  end

  defp preview(c, policy) do
    token = sign(c, "snapshot:preview", %{"branch" => "main"})
    resp = call(c, "/snapshots/main/preview", token, :post, Jason.encode!(policy))
    assert resp.status == 200, inspect(resp.body)
    assert Req.Response.get_header(resp, "cache-control") == ["private, no-store"]
    json(resp)
  end

  test "preview uses a distinct branch grant and never binds an empty namespace", c do
    ns = Index.ns_key(c.issuer, c.ns)
    assert %{"head" => 0, "candidates" => [], "quota_bytes" => 0} = preview(c, %{})
    assert Index.query("SELECT issuer FROM publisher_namespaces WHERE ns=?1", [ns]) == []
    path = "/snapshots/main/preview"
    token = sign(c, "snapshot:preview", %{"branch" => "main"})

    for wrong <- [
          nil,
          read(c),
          sign(c, "snapshot:preview", %{"branch" => "other"}),
          sign(c, "snapshot:preview", %{"branch" => "main", "resource" => "*"})
        ] do
      assert call(c, path, wrong, :post, "{}").status in [401, 403]
    end

    for invalid <- ["[]", "{", ~s({"keep_last":-1}), ~s({"protected":[1]}), ~s({"apply":true})] do
      assert call(c, path, token, :post, invalid).status == 400
    end

    assert call(c, path, token, :post, String.duplicate(" ", 65537)).status == 413
    assert call(c, "/snapshots/main", token).status in [401, 403]
  end

  test "nested snapshots, restore, protected revisions, other branches and holds", c do
    {root, child, _data} = package(c, "old")
    latest = manifest(c)
    assert post(c, "main", root, 0, "one").status == 201
    assert post(c, "main", latest, 1, "two").status == 201
    assert post(c, "main", 1, 2, "three").status == 201
    assert post(c, "main", latest, 3, "four").status == 201
    assert %{"candidates" => [], "retained_objects" => 4} = preview(c, %{})

    assert %{"candidates" => [3, 2], "detached_objects" => 0} =
             preview(c, %{keep_last: 1, protected: [1]})

    policy = %{"keep_last" => 1}

    assert %{"candidates" => [3, 2, 1], "detached_objects" => 3, "blocked_objects" => 0} =
             preview(c, policy)

    assert post(c, "other", child, 0, "another").status == 201
    assert preview(c, policy)["blocked_objects"] == 2
    ns = Index.ns_key(c.issuer, c.ns)
    hash = Base.decode16!(root, case: :lower)
    Store.hold(ns, hash, {:pin, true})
    assert preview(c, policy)["blocked_objects"] == 3
    Store.hold(ns, hash, {:pin, false})
    Store.hold(ns, hash, {:until, System.system_time(:second) + 60})
    assert preview(c, policy)["blocked_objects"] == 3
    Store.ref(ns, hash)

    assert {:ok, %{blocked_objects: 3}} =
             Kitsunebi.SnapshotPreview.run(
               ns,
               "main",
               policy,
               :publisher,
               System.system_time(:second) + 90000
             )
  end

  test "only an administrator with a publisher grant sees physical savings, including proofs",
       c do
    {pub, key} = :crypto.generate_key(:eddsa, :ed25519)
    admin = Passport.issuer(pub)
    old = Application.get_env(:kitsunebi, :admin_issuers, [])
    Application.put_env(:kitsunebi, :admin_issuers, [admin])
    on_exit(fn -> Application.put_env(:kitsunebi, :admin_issuers, old) end)
    ns = Index.ns_key(c.issuer, c.ns)
    now = System.system_time(:second)

    bytes = fn ->
      [[n]] = Index.query("SELECT coalesce(sum(size),0) FROM chunks", [])
      n
    end

    latest = manifest(c)
    before = bytes.()
    {root, child, data} = package(c, :crypto.strong_rand_bytes(100_000))
    delta = bytes.() - before
    assert post(c, "main", root, 0, "first").status == 201
    assert post(c, "main", latest, 1, "last").status == 201

    size = fn hex ->
      [[n]] =
        Index.query("SELECT size FROM objects WHERE ns=?1 AND hash=?2", [
          ns,
          {:blob, Base.decode16!(hex, case: :lower)}
        ])

      n
    end

    manifests = size.(root) + size.(child)
    logical = manifests + size.(data)
    policy = %{"keep_last" => 1}
    token = sign(c, "snapshot:preview", %{"branch" => "main"})

    admin_token =
      Passport.sign(
        %{"iss" => admin, "action" => "node:settings", "iat" => now, "exp" => now + 60},
        key
      )

    request = fn auth, grant ->
      Req.post!(String.replace(c.base, "/v1/ns/", "/v1/node/snapshots/") <> "/main/preview",
        headers: [{"authorization", "Bearer " <> auth}, {"kitsunebi-snapshot-passport", grant}],
        json: policy,
        decode_body: false,
        retry: false
      )
    end

    assert request.(token, token).status in [401, 403]
    assert request.(admin_token, read(c)).status in [401, 403]

    state = fn ->
      for t <-
            ~w(snapshot_revisions snapshot_objects objects object_chunks outboard_chunks chunks publisher_namespaces),
          do: Index.query("SELECT * FROM " <> t, [])
    end

    initial = state.()
    report = preview(c, policy)
    refute Map.has_key?(report, "unique_chunk_bytes")
    refute Map.has_key?(report, "unique_chunks")
    assert report["quota_bytes"] == 0
    assert report["grace_bytes"] == logical
    assert report["quota_bytes_after_grace"] == logical

    assert {:ok, %{quota_bytes: ^logical, grace_bytes: 0}} =
             Kitsunebi.SnapshotPreview.run(ns, "main", policy, :publisher, now + 90000)

    assert %{"unique_chunk_bytes" => ^delta} = json(request.(admin_token, token))
    assert initial == state.()
    assert :ok = Store.copy(ns, Index.ns_key(admin, c.ns), Base.decode16!(data, case: :lower))

    assert %{"unique_chunk_bytes" => ^manifests, "quota_bytes_after_grace" => ^logical} =
             json(request.(admin_token, token))

    assert Map.delete(report, "as_of") == Map.delete(preview(c, policy), "as_of")
  end

  test "a retained manifest may still depend on the entire previous revision", c do
    {root, _, _} = package(c, "base")
    latest = manifest(c, [], [root])
    assert post(c, "main", root, 0, "base").status == 201
    assert post(c, "main", latest, 1, "delta").status == 201

    assert %{
             "candidates" => [1],
             "detached_objects" => 0,
             "retained_objects" => 4,
             "quota_bytes_after_grace" => 0
           } = preview(c, %{keep_last: 1})
  end

  defp backup(c, dir) do
    live = Application.fetch_env!(:kitsunebi, :data_dir)
    File.mkdir_p!(dir)
    Index.query("VACUUM INTO ?1", [Path.join(dir, "index.sqlite3")])
    File.cp!(Path.join(live, "node_key"), Path.join(dir, "node_key"))
    File.cp_r!(Path.join(live, "shards"), Path.join(dir, "shards"))
    Kitsunebi.Recovery.snapshot_receipt!(dir, c.issuer, c.ns, "main")
  end

  defp pin(c, n, flag) do
    resource = if flag, do: "pin:#{n}", else: "unpin:#{n}"
    grant = sign(c, "snapshot:pin", %{"branch" => "main", "resource" => resource})
    call(c, "/snapshots/main/pin", grant, :post, Jason.encode!(%{revision: n, pinned: flag}))
  end

  defp prune(c, report, receipt, policy) do
    grant =
      sign(c, "snapshot:prune", %{"branch" => "main", "resource" => "prune:" <> report["plan"]})

    body =
      Jason.encode!(%{
        plan: report["plan"],
        as_of: report["as_of"],
        policy: policy,
        backup: receipt
      })

    call(c, "/snapshots/main/prune", grant, :post, body)
  end

  @tag :tmp_dir
  test "confirmed pruning, shared objects, gaps, retry and offline recovery", c do
    ns = Index.ns_key(c.issuer, c.ns)
    {root, child, data} = package(c, :crypto.strong_rand_bytes(70000))
    {other, _, _} = package(c, "retained")
    assert post(c, "main", other, 0, "first").status == 201
    assert post(c, "main", root, 1, "second").status == 201
    assert post(c, "main", 1, 2, "restore").status == 201
    assert post(c, "other", child, 0, "shared").status == 201
    policy = %{"keep_last" => 1}
    report = preview(c, policy)
    receipt = backup(c, c.tmp_dir)
    assert prune(c, report, String.duplicate("0", 64), policy).status == 403
    assert prune(c, report, receipt, %{"keep_last" => 2}).status == 409
    assert pin(c, 99, true).status == 404
    assert pin(c, 1, true).status == 200
    assert %{"pinned" => [1], "candidates" => [2]} = preview(c, policy)
    assert prune(c, report, receipt, policy).status == 409
    assert pin(c, 1, false).status == 200
    assert prune(c, report, receipt, policy).status == 409
    report = preview(c, policy)
    assert %{"removed" => 2, "replay" => false} = json(prune(c, report, receipt, policy))
    assert %{"removed" => 2, "replay" => true} = json(prune(c, report, receipt, policy))
    assert call(c, "/snapshots/main/1", read(c)).status == 404
    assert %{"restored_from" => 1, "revision" => 3} = json(call(c, "/snapshots/main", read(c)))
    assert [{:reset, %{revision: 3}}] = Kitsunebi.Snapshots.events(ns, "main", 2)
    assert post(c, "main", root, 1, "second").status == 410
    assert post(c, "main", 2, 3, "gone").status == 404
    assert call(c, "/blob/#{data}/verified", read(c)).status == 403
    assert call(c, "/blob/#{data}/verified", read(c, "other")).status == 200
    Store.collect(-1)
    assert :not_found = Store.stat(ns, Base.decode16!(root, case: :lower))
    assert call(c, "/blob/#{data}/verified", read(c, "other")).status == 200
    assert post(c, "main", 3, 3, "next").status == 201
    assert ^receipt = Kitsunebi.Recovery.snapshot_receipt!(c.tmp_dir, c.issuer, c.ns, "main")
  end

  @tag :tmp_dir
  test "rollback on interrupted union replacement, pinned revision and stale backup", c do
    ns = Index.ns_key(c.issuer, c.ns)
    {old, _, _} = package(c, "keep")
    {root, _, _} = package(c, "remove")
    latest = manifest(c)
    assert post(c, "main", old, 0, "old").status == 201
    assert pin(c, 1, true).status == 200
    assert post(c, "main", root, 1, "to-remove").status == 201
    assert post(c, "main", latest, 2, "recent").status == 201
    receipt = backup(c, c.tmp_dir)
    policy = %{"keep_last" => 1}
    report = preview(c, policy)

    Index.query(
      "CREATE TEMP TRIGGER fail_union BEFORE DELETE ON snapshot_objects BEGIN SELECT RAISE(ABORT,'test'); END"
    )

    try do
      assert prune(c, report, receipt, policy).status == 500
    after
      Index.query("DROP TRIGGER fail_union")
    end

    assert call(c, "/snapshots/main/2", read(c)).status == 200
    assert Kitsunebi.Snapshots.contains?(ns, "main", Base.decode16!(root, case: :lower))
    assert post(c, "main", latest, 3, "race").status == 201
    assert prune(c, report, receipt, policy).status == 409
    assert prune(c, preview(c, policy), receipt, policy).status == 403
    receipt = backup(c, Path.join(c.tmp_dir, "fresh"))
    assert %{"removed" => 2} = json(prune(c, preview(c, policy), receipt, policy))
    assert post(c, "main", 1, 4, "restored-pin").status == 201
    assert preview(c, policy)["pinned"] == [1]
    reopened = Path.join(c.tmp_dir, "reopened")
    after_receipt = backup(c, reopened)
    {:ok, db} = Index.init(path: Path.join(reopened, "index.sqlite3"))

    try do
      for {table, expected} <- [
            {"snapshot_pins", 1},
            {"snapshot_removed", 2},
            {"snapshot_prunes", 1}
          ] do
        {:ok, stmt} =
          Exqlite.Sqlite3.prepare(
            db,
            "SELECT count(*) FROM " <> table <> " WHERE ns=?1 AND branch='main'"
          )

        :ok = Exqlite.Sqlite3.bind(stmt, [ns])
        assert {:ok, [[^expected]]} = Exqlite.Sqlite3.fetch_all(db, stmt)
        Exqlite.Sqlite3.release(db, stmt)
      end
    after
      Exqlite.Sqlite3.close(db)
    end

    assert ^after_receipt = Kitsunebi.Recovery.snapshot_receipt!(reopened, c.issuer, c.ns, "main")
    assert call(c, "/snapshots/main/pin", read(c), :post, "{}").status == 403

    assert call(
             c,
             "/snapshots/main/prune",
             sign(c, "snapshot:preview", %{"branch" => "main"}),
             :post,
             "{}"
           ).status == 403

    for path <- Path.wildcard(Path.join(c.tmp_dir, "shards/*.shard")), do: File.write!(path, "")

    assert_raise RuntimeError, fn ->
      Kitsunebi.Recovery.snapshot_receipt!(c.tmp_dir, c.issuer, c.ns, "main")
    end
  end

  test "collection honors explicit file pins and unexpired holds", c do
    ns = Index.ns_key(c.issuer, c.ns)
    hash = Base.decode16!(upload(c, "pinned data"), case: :lower)
    timed = Base.decode16!(upload(c, "held data"), case: :lower)
    Store.hold(ns, hash, {:pin, true})
    Store.hold(ns, timed, {:until, System.system_time(:second) + 600})
    Store.collect(-1)
    assert {:ok, _} = Store.stat(ns, hash)
    assert {:ok, _} = Store.stat(ns, timed)
    Store.hold(ns, hash, {:pin, false})
    Store.collect(-1)
    assert :not_found = Store.stat(ns, hash)
  end

  @tag :tmp_dir
  test "SQLite full at receipt insertion rolls back the entire prune and allows retry", c do
    {old, _, data} = package(c, "retained on failure")
    assert post(c, "main", old, 0, "old").status == 201
    assert post(c, "main", manifest(c), 1, "new").status == 201
    policy = %{"keep_last" => 1}
    receipt = backup(c, c.tmp_dir)
    report = preview(c, policy)
    pid = Process.whereis(Index)
    # Force the final write past SQLite's page limit, even with free pages.
    Index.query("CREATE TABLE prune_fill(bytes BLOB)")
    [[max_pages]] = Index.query("PRAGMA max_page_count")
    [[pages]] = Index.query("PRAGMA page_count")
    [[free]] = Index.query("PRAGMA freelist_count")
    [[size]] = Index.query("PRAGMA page_size")

    try do
      limit = pages + 128
      [[^limit]] = Index.query("PRAGMA max_page_count=#{limit}")

      Index.query(
        "CREATE TEMP TRIGGER fill_disk BEFORE INSERT ON snapshot_prunes BEGIN INSERT INTO prune_fill VALUES(zeroblob(#{(free + 512) * size})); END"
      )

      response = prune(c, report, receipt, policy)
      assert response.status == 507
      assert json(response)["error"] == "storage_full"
      assert Process.whereis(Index) == pid
      assert call(c, "/snapshots/main/1", read(c)).status == 200
      assert call(c, "/blob/" <> data, read(c)).body == "retained on failure"
      assert post(c, "main", old, 0, "old").status == 200
    after
      Index.query("PRAGMA max_page_count=#{max_pages}")
      Index.query("DROP TRIGGER IF EXISTS fill_disk")
      Index.query("DROP TABLE prune_fill")
    end

    assert %{"removed" => 1, "replay" => false} = json(prune(c, report, receipt, policy))
    assert call(c, "/snapshots/main/1", read(c)).status == 404
  end

  @tag :tmp_dir
  test "sparse pruning leaves retained rows untouched and reserves only removed operations", c do
    {removed, _, _} = package(c, "removed")
    {kept, _, _} = package(c, "kept")

    for {h, i} <- Enum.with_index([removed, kept, removed, kept], 1) do
      assert post(c, "main", h, i - 1, "publish-#{i}").status == 201
    end

    policy = %{"keep_last" => 1, "protected" => [2]}
    report = preview(c, policy)
    assert report["candidates"] == [3, 1]
    receipt = backup(c, c.tmp_dir)

    Index.query(
      "CREATE TEMP TRIGGER no_reinsert BEFORE INSERT ON snapshot_objects BEGIN SELECT RAISE(ABORT,'unexpected insert'); END"
    )

    Index.query(
      "CREATE TEMP TRIGGER keep_root BEFORE DELETE ON snapshot_objects WHEN OLD.hash=x'#{kept}' BEGIN SELECT RAISE(ABORT,'retained root'); END"
    )

    try do
      assert %{"removed" => 2} = json(prune(c, report, receipt, policy))
      assert post(c, "main", kept, 1, "publish-2").status == 200
      assert post(c, "main", removed, 2, "publish-3").status == 410
      assert call(c, "/blob/" <> kept, read(c)).status == 200
      assert call(c, "/blob/" <> removed, read(c)).status == 403
      # Gaps from the first prune, and no change at all to the object union.
      second = %{"keep_last" => 1}
      plan = preview(c, second)
      assert plan["detached_objects"] == 0
      copy = backup(c, Path.join(c.tmp_dir, "second"))
      assert %{"removed" => 1} = json(prune(c, plan, copy, second))
    after
      Index.query("DROP TRIGGER no_reinsert")
      Index.query("DROP TRIGGER keep_root")
    end
  end

  @tag :tmp_dir
  test "a reference acquired while prune waits for the writer invalidates the plan", c do
    ns = Index.ns_key(c.issuer, c.ns)
    {root, _, data} = package(c, "racing file")
    assert post(c, "main", root, 0, "old").status == 201
    assert post(c, "main", manifest(c), 1, "new").status == 201
    policy = %{"keep_last" => 1}
    plan = preview(c, policy)
    receipt = backup(c, c.tmp_dir)
    approval = {plan["plan"], receipt, plan["as_of"], plan["as_of"] + 60}

    task =
      Task.async(fn ->
        receive do
          :start ->
            Kitsunebi.SnapshotPreview.calculate(
              ns,
              "main",
              policy,
              :publisher,
              plan["as_of"],
              approval
            )
        end
      end)

    # Читатели уже прошли подготовку, когда запрос транзакции попал в очередь Index.
    assert :ok ==
             Index.transaction(fn q ->
               send(task.pid, :start)

               if queued?(task.pid, 400),
                 do: Store.ref_in(q, ns, Base.decode16!(data, case: :lower)),
                 else: :timeout
             end)

    assert Task.await(task) == {:error, :history_changed}
    assert call(c, "/snapshots/main/1", read(c)).status == 200
    assert preview(c, policy)["blocked_objects"] == 1
  end

  defp queued?(_, 0), do: false

  defp queued?(pid, attempts) do
    {:messages, messages} = Process.info(self(), :messages)

    if Enum.any?(messages, &match?({:"$gen_call", {^pid, _}, {:transaction, _, _}}, &1)) do
      true
    else
      Process.sleep(5)
      queued?(pid, attempts - 1)
    end
  end

  describe "retention settings" do
    setup c do
      {pub, key} = :crypto.generate_key(:eddsa, :ed25519)
      previous = Application.get_env(:kitsunebi, :retention_apply)
      Application.delete_env(:kitsunebi, :retention_apply)

      on_exit(fn ->
        if previous,
          do: Application.put_env(:kitsunebi, :retention_apply, previous),
          else: Application.delete_env(:kitsunebi, :retention_apply)
      end)

      admin = Passport.issuer(pub)
      old = Application.get_env(:kitsunebi, :admin_issuers, [])
      Application.put_env(:kitsunebi, :admin_issuers, [admin])
      on_exit(fn -> Application.put_env(:kitsunebi, :admin_issuers, old) end)
      now = System.system_time(:second)

      token =
        Passport.sign(
          %{"iss" => admin, "action" => "node:settings", "iat" => now, "exp" => now + 60},
          key
        )

      base = String.replace(c.base, "/v1/ns/", "/v1/node/retention/#{c.issuer}/")

      %{
        node: %{c | base: base},
        admin: token,
        report: %{"mode" => "report", "policy" => %{"keep_last" => 1}}
      }
    end

    alias Kitsunebi.{SnapshotRules, SnapshotRuns, SnapshotScheduler}

    defp trial_fixture(c) do
      ns = Index.ns_key(c.issuer, c.ns)
      on_exit(fn -> Index.query("DELETE FROM snapshot_policies WHERE ns=?1", [ns]) end)
      {root, _, _} = package(c, "retained by newer root")
      {other, _, _} = package(c, "old unique data")
      assert post(c, "main", root, 0, "first").status == 201
      assert post(c, "main", other, 1, "second").status == 201
      now = System.system_time(:second)
      time = DateTime.from_unix!(now - 120) |> Calendar.strftime("%H:%M")

      rule =
        Map.merge(c.report, %{
          "schedule" => %{"period" => "daily", "at_utc" => time, "window_minutes" => 60},
          "guard" => %{"max_remove" => 2, "max_percent" => 50}
        })

      assert configure(c, "/default", rule, :create).status == 200
      Index.query("UPDATE snapshot_policies SET updated_at=0 WHERE ns=?1", [ns])
      :ok = SnapshotScheduler.tick()
      {:ok, %{runs: [job]}} = SnapshotRuns.list(ns, "main", "")
      legacy = backup(c, c.tmp_dir)

      receipt =
        Kitsunebi.Recovery.snapshot_trial_receipt!(
          c.tmp_dir,
          c.issuer,
          c.ns,
          "main",
          job.id,
          "restic-001",
          now
        )

      path = "/branches/main/runs/#{job.id}/trial"
      %{ns: ns, root: root, receipt: receipt, legacy: legacy, path: path, job: job}
    end

    defp trial(c, fixture, proof) do
      call(c.node, fixture.path, c.admin, :post, Jason.encode!(proof))
    end

    @tag :tmp_dir
    test "trial keeps every post-archive revision and its graph without changing live data", c do
      f = trial_fixture(c)
      assert post(c, "main", manifest(c, [], [f.root]), 2, "new-base").status == 201
      assert post(c, "main", manifest(c), 3, "latest").status == 201
      assert %{"candidates" => [3, 2, 1]} = preview(c, c.report["policy"])
      expected = preview(c, %{keep_last: 1, protected: [3]})

      snapshot = fn ->
        for table <-
              ~w(snapshot_revisions snapshot_objects snapshot_removed snapshot_prunes snapshot_pins snapshot_runs snapshot_windows snapshot_policies objects object_chunks),
            do: Index.query("SELECT * FROM #{table} WHERE ns=?1", [f.ns])
      end

      before = snapshot.()
      result = trial(c, f, f.receipt)
      assert result.status == 200

      assert %{
               "status" => "reported",
               "candidates" => 2,
               "removed" => 0,
               "archive_head" => 2,
               "newer" => 2,
               "kept_by_archive_boundary" => 1,
               "detached_objects" => 3,
               "head" => 4
             } = body = json(result)

      assert body["quota_bytes_after_grace"] == expected["quota_bytes_after_grace"]
      assert body["retained_objects"] == expected["retained_objects"]
      assert body["expires_at"] <= f.job.deadline
      assert String.starts_with?(body["trial_id"], "trial-")

      for key <- ~w(plan kept unique_chunk_bytes digest archive),
          do: refute(Map.has_key?(body, key))

      assert trial(c, f, f.receipt).status == 200
      assert snapshot.() == before
      assert pin(c, 1, true).status == 200
      assert %{"candidates" => 1} = json(trial(c, f, f.receipt))
      assert pin(c, 2, true).status == 200
      assert %{"status" => "no_changes", "candidates" => 0} = json(trial(c, f, f.receipt))
    end

    @tag :tmp_dir
    test "trial rejects different scopes, revoked authority, modified fields and stale settings",
         c do
      f = trial_fixture(c)

      for key <- Map.keys(f.receipt) do
        assert trial(c, f, Map.put(f.receipt, key, "changed")).status == 403
      end

      assert trial(c, f, f.legacy).status == 400
      assert trial(c, f, Map.put(f.receipt, "apply", true)).status == 403

      assert trial(c, %{f | path: String.replace(f.path, "/main/", "/other/")}, f.receipt).status ==
               403

      assert trial(
               c,
               %{f | path: String.replace(f.path, f.job.id, String.duplicate("x", 22))},
               f.receipt
             ).status == 403

      token = sign(c, "retention:read", %{"branch" => "main"})
      assert call(c, "/retention" <> f.path, token, :post, Jason.encode!(f.receipt)).status == 403
      assert call(c.node, f.path, token, :post, Jason.encode!(f.receipt)).status == 403

      assert {:error, :passport_forbidden} =
               Kitsunebi.SnapshotTrial.run(f.ns, "main", f.job.id, f.receipt, fn -> false end)

      assert configure(c, "/branches/main/pause", nil, :create).status == 200
      assert %{"error" => "rule_changed"} = json(trial(c, f, f.receipt))
    end

    @tag :tmp_dir
    test "trial rejects stale backup even when count and head match and enforces the time window",
         c do
      f = trial_fixture(c)

      issue = fn time ->
        Kitsunebi.Recovery.snapshot_trial_receipt!(
          c.tmp_dir,
          c.issuer,
          c.ns,
          "main",
          f.job.id,
          "copy",
          time
        )
      end

      assert_raise RuntimeError, ~r/archive_time/, fn -> issue.(f.job.window - 1) end
      assert_raise RuntimeError, ~r/archive_time/, fn -> issue.(f.job.deadline) end

      assert_raise RuntimeError, ~r/archive_run/, fn ->
        Kitsunebi.Recovery.snapshot_trial_receipt!(
          c.tmp_dir,
          c.issuer,
          c.ns,
          "main",
          String.duplicate("y", 22),
          "copy",
          f.job.window
        )
      end

      alias Exqlite.Sqlite3
      {:ok, db} = Sqlite3.open(Path.join(c.tmp_dir, "index.sqlite3"))

      :ok =
        Sqlite3.execute(
          db,
          "UPDATE snapshot_revisions SET author='different' WHERE ns=#{f.ns} AND revision=1"
        )

      :ok = Sqlite3.close(db)
      stale = issue.(f.job.window)
      assert stale["head"] == f.receipt["head"] and stale["count"] == f.receipt["count"]
      assert %{"error" => "backup_stale"} = json(trial(c, f, stale))
      assert trial(c, f, f.receipt).status == 200

      fields =
        f.receipt |> Map.delete("mac") |> Map.put("expires_at", System.system_time(:second) - 1)

      secret = File.read!(Path.join(c.tmp_dir, "node_key"))
      expired = Map.put(fields, "mac", Kitsunebi.NodeKey.trial_mac(secret, f.ns, "main", fields))
      assert %{"error" => "backup_expired"} = json(trial(c, f, expired))
    end

    @tag :tmp_dir
    test "trial stops when the restored history omits a middle revision", c do
      root = manifest(c)
      assert post(c, "main", root, 0, "a").status == 201
      assert post(c, "main", root, 1, "b").status == 201
      assert post(c, "main", root, 2, "c").status == 201
      ns = Index.ns_key(c.issuer, c.ns)
      on_exit(fn -> Index.query("DELETE FROM snapshot_policies WHERE ns=?1", [ns]) end)
      assert configure(c, "/default", c.report, :create).status == 200
      now = System.system_time(:second)
      :ok = SnapshotRuns.enqueue(ns, SnapshotRules.get(ns, "main"), now - 10, now + 600)
      :ok = SnapshotScheduler.tick()
      {:ok, %{runs: [job]}} = SnapshotRuns.list(ns, "main", "")
      backup(c, c.tmp_dir)
      alias Exqlite.Sqlite3
      {:ok, db} = Sqlite3.open(Path.join(c.tmp_dir, "index.sqlite3"))

      :ok =
        Sqlite3.execute(
          db,
          "DELETE FROM snapshot_revisions WHERE ns=#{ns} AND branch='main' AND revision=2"
        )

      :ok = Sqlite3.close(db)

      proof =
        Kitsunebi.Recovery.snapshot_trial_receipt!(
          c.tmp_dir,
          c.issuer,
          c.ns,
          "main",
          job.id,
          "copy",
          now
        )

      assert proof["count"] == 2

      assert {:error, :backup_stale} =
               Kitsunebi.SnapshotTrial.run(ns, "main", job.id, proof, fn -> true end)
    end

    test "trial retries one append, but never changes its mind about a pin", c do
      ns = Index.ns_key(c.issuer, c.ns)
      root = manifest(c)
      assert post(c, "main", root, 0, "one").status == 201

      prepare = fn rows ->
        if length(rows) == 1 do
          assert post(c, "main", root, 1, "two").status == 201
        end

        {:ok, %{}}
      end

      finish = fn _, report, _ -> {:ok, report.head} end

      assert {:ok, 2} =
               Kitsunebi.SnapshotPreview.trial(
                 ns,
                 "main",
                 System.system_time(:second),
                 prepare,
                 finish
               )

      change = fn _ ->
        assert pin(c, 1, true).status == 200
        {:ok, %{}}
      end

      assert {:error, :history_changed} =
               Kitsunebi.SnapshotPreview.trial(
                 ns,
                 "main",
                 System.system_time(:second),
                 change,
                 finish
               )
    end

    defp host_limit(n \\ 1000, p \\ 100) do
      Application.put_env(:kitsunebi, :retention_apply, {String.duplicate("a", 32), n, p})
    end

    defp activate(c, f, delegate \\ false) do
      tag = json(call(c.node, "/default", c.admin))["etag"]

      Req.post!(c.node.base <> "/default/enable",
        headers: [{"authorization", "Bearer " <> c.admin}, {"if-match", tag}],
        json: %{run: f.job.id, include_future: true, delegate: delegate},
        retry: false
      )
    end

    defp confirm(c, f, delegate \\ false) do
      host_limit()
      assert activate(c, f, delegate).status == 200
      plan = trial(c, %{f | path: String.replace(f.path, "/trial", "/plan")}, f.receipt)
      assert plan.status == 200
      Map.take(json(plan), ["plan", "as_of"]) |> Map.put("receipt", f.receipt)
    end

    defp execute(c, f, body) do
      trial(c, %{f | path: String.replace(f.path, "/trial", "/apply")}, body)
    end

    @tag :tmp_dir
    test "explicit activation, immutable plan, old history protected by newer graphs, replay after journal expiry",
         c do
      f = trial_fixture(c)
      assert activate(c, f).status == 403
      assert post(c, "main", manifest(c, [], [f.root]), 2, "new-base").status == 201
      assert post(c, "main", manifest(c), 3, "latest").status == 201
      plan = confirm(c, f)
      assert json(call(c.node, "/branches/new", c.admin))["activation"]["enabled"]

      assert execute(c, f, Map.put(plan, "plan", "apply-" <> String.duplicate("0", 64))).status ==
               409

      assert execute(c, f, Map.put(plan, "receipt", %{})).status == 403
      assert execute(c, f, Map.put(plan, "as_of", plan["as_of"] + 3600)).status == 409
      assert %{"removed" => 2, "replay" => false} = json(execute(c, f, plan))

      assert [[3], [4]] ==
               Index.query(
                 "SELECT revision FROM snapshot_revisions WHERE ns=?1 ORDER BY revision",
                 [f.ns]
               )

      assert call(c, "/blob/" <> f.root, read(c)).status == 200
      assert {:ok, %{runs: [%{status: "applied"}]}} = SnapshotRuns.list(f.ns, "", "")
      SnapshotRuns.cleanup(System.system_time(:second) + 91 * 86400)
      assert %{"removed" => 2, "replay" => true} = json(execute(c, f, plan))
      assert execute(c, f, Map.put(plan, "as_of", 0)).status == 409
    end

    @tag :tmp_dir
    test "delegation needs exact plan and explicit permission, revocation invalidates uncommitted requests",
         c do
      f = trial_fixture(c)

      delegate = fn plan, resource ->
        token = sign(c, "retention:apply", %{"branch" => "main", "resource" => resource})

        call(
          c,
          "/retention" <> String.replace(f.path, "/trial", "/apply"),
          token,
          :post,
          Jason.encode!(plan)
        )
      end

      plan = confirm(c, f)
      assert delegate.(plan, plan["plan"]).status == 403
      next = confirm(c, f, true)
      assert delegate.(next, plan["plan"]).status == 403
      assert delegate.(plan, plan["plan"]).status == 409
      assert activate(c, f, false).status == 200
      assert delegate.(next, next["plan"]).status == 403
      accepted = confirm(c, f, true)
      assert %{"removed" => 1, "replay" => false} = json(delegate.(accepted, accepted["plan"]))
      assert %{"removed" => 1, "replay" => true} = json(delegate.(accepted, accepted["plan"]))
      assert configure(c, "/branches/main/pause", nil, :create).status == 200
      assert delegate.(accepted, accepted["plan"]).status == 403
    end

    @tag :tmp_dir
    test "new head, changed pins, tightened host limits, restore and pause invalidate approval",
         c do
      f = trial_fixture(c)
      plan = confirm(c, f)
      host_limit(1000, 10)
      assert json(execute(c, f, plan))["error"] == "review_required"
      host_limit()
      assert pin(c, 1, true).status == 200
      assert pin(c, 1, false).status == 200
      assert execute(c, f, plan).status == 409
      plan = confirm(c, f)
      assert post(c, "main", manifest(c), 2, "post").status == 201
      assert execute(c, f, plan).status == 409
      Application.put_env(:kitsunebi, :retention_apply, {String.duplicate("b", 32), 1000, 100})
      assert execute(c, f, plan).status == 403
      host_limit()
      assert configure(c, "/branches/main/pause", nil, :create).status == 200
      assert execute(c, f, plan).status == 409
      assert [[3]] == Index.query("SELECT count(*) FROM snapshot_revisions WHERE ns=?1", [f.ns])
    end

    @tag :tmp_dir
    test "rollback after deletion on last authorization check or full receipt write, then retry",
         c do
      f = trial_fixture(c)
      plan = confirm(c, f)

      snapshot = fn ->
        for t <-
              ~w(snapshot_revisions snapshot_objects snapshot_removed snapshot_prunes snapshot_runs snapshot_run_receipts),
            do: Index.query("SELECT * FROM #{t} WHERE ns=?1", [f.ns])
      end

      before = snapshot.()
      checks = :atomics.new(1, [])
      auth = fn -> :atomics.add_get(checks, 1, 1) < 4 end

      assert {:error, :passport_forbidden} =
               Kitsunebi.SnapshotApply.execute(
                 f.ns,
                 "main",
                 f.job.id,
                 plan,
                 {:admin, "test"},
                 auth
               )

      assert :atomics.get(checks, 1) == 4
      assert snapshot.() == before
      Index.query("CREATE TABLE scheduled_fill(bytes BLOB)")
      [[max_pages]] = Index.query("PRAGMA max_page_count")
      [[pages]] = Index.query("PRAGMA page_count")
      [[free]] = Index.query("PRAGMA freelist_count")
      [[size]] = Index.query("PRAGMA page_size")

      try do
        Index.query("PRAGMA max_page_count=#{pages + 128}")

        Index.query(
          "CREATE TEMP TRIGGER fail_receipt BEFORE INSERT ON snapshot_run_receipts BEGIN INSERT INTO scheduled_fill VALUES(zeroblob(#{(free + 512) * size})); END"
        )

        assert execute(c, f, plan).status == 507
        assert snapshot.() == before
        assert [["ok"]] == Index.query("PRAGMA integrity_check")
      after
        Index.query("PRAGMA max_page_count=#{max_pages}")
        Index.query("DROP TRIGGER IF EXISTS fail_receipt")
        Index.query("DROP TABLE scheduled_fill")
      end

      assert %{"removed" => 1, "replay" => false} = json(execute(c, f, plan))
    end

    @tag :tmp_dir
    test "pause while waiting for the writer prevents the commit, even if authorization succeeded",
         c do
      f = trial_fixture(c)
      plan = confirm(c, f)
      # Pause after both the policy and the archive have been validated.
      counter = :atomics.new(1, [])

      authorize = fn ->
        if :atomics.add_get(counter, 1, 1) == 2 do
          assert configure(c, "/branches/main/pause", nil, :create).status == 200
        end

        true
      end

      assert {:error, :rule_changed} =
               Kitsunebi.SnapshotApply.execute(
                 f.ns,
                 "main",
                 f.job.id,
                 plan,
                 {:admin, "test"},
                 authorize
               )

      assert [[2]] = Index.query("SELECT count(*) FROM snapshot_revisions WHERE ns=?1", [f.ns])
      assert [] == Index.query("SELECT id FROM snapshot_run_receipts WHERE ns=?1", [f.ns])
    end

    @tag :tmp_dir
    test "confirmation expires and the host can revoke activation without touching the rules",
         c do
      f = trial_fixture(c)
      plan = confirm(c, f)

      fields =
        f.receipt |> Map.delete("mac") |> Map.put("expires_at", System.system_time(:second) - 1)

      secret = File.read!(Path.join(c.tmp_dir, "node_key"))
      expired = Map.put(fields, "mac", Kitsunebi.NodeKey.trial_mac(secret, f.ns, "main", fields))
      assert json(execute(c, f, Map.put(plan, "receipt", expired)))["error"] == "backup_expired"
      Application.delete_env(:kitsunebi, :retention_apply)
      assert json(execute(c, f, plan))["error"] == "retention_disabled"
      assert call(c, "/snapshots/main/1", read(c)).status == 200
    end

    defp scheduled(c) do
      ns = Index.ns_key(c.issuer, c.ns)

      rule =
        Map.put(c.report, "schedule", %{period: "daily", at_utc: "00:00", window_minutes: 60})

      assert configure(c, "/default", rule, :create).status == 200
      now = (div(System.system_time(:second), 86400) + 1) * 86400
      on_exit(fn -> Index.query("DELETE FROM snapshot_policies WHERE ns=?1", [ns]) end)
      {ns, now}
    end

    test "UTC daily and weekly windows cross midnight but never catch up" do
      schedule = %{
        "period" => "weekly",
        "weekday" => 7,
        "at_utc" => "23:55",
        "window_minutes" => 10
      }

      monday = DateTime.to_unix(~U[2026-12-21 00:00:00Z])
      assert SnapshotScheduler.window(schedule, monday) == {monday - 300, monday + 300}
      assert SnapshotScheduler.window(schedule, monday + 300) == nil
      assert SnapshotScheduler.window(schedule, monday + 86400) == nil
      daily = Map.put(schedule, "period", "daily")
      assert SnapshotScheduler.window(daily, monday + 86400) == {monday + 86100, monday + 86700}
    end

    test "scheduled summary survives restart, scopes history and expires without replay", c do
      {ns, now} = scheduled(c)
      {root, _, _} = package(c, "scheduled")
      assert post(c, "main", root, 0, "old").status == 201
      assert post(c, "main", manifest(c), 1, "new").status == 201
      assert post(c, "other", root, 0, "dev").status == 201
      assert configure(c, "/branches/other", %{mode: "off"}, :create).status == 200
      before = Index.query("SELECT * FROM snapshot_revisions WHERE ns=?1", [ns])

      for time <- [now, now + 30, now - 30, now] do
        assert Task.await(Task.async(fn -> SnapshotScheduler.tick(fn -> time end) end)) == :ok
      end

      token = sign(c, "retention:read", %{"branch" => "main"})
      path = "/retention/branches/main/runs"
      assert %{"runs" => [run], "next" => nil} = json(call(c, path, token))
      assert run["status"] == "reported"
      assert run["attempts"] == 1
      assert run["summary"]["candidates"] == 1
      refute Map.has_key?(run["summary"], "plan")
      assert json(call(c.node, "/default/runs", c.admin))["runs"] == [run]
      assert call(c, "/retention/default/runs", token).status == 403
      assert call(c, "/retention/branches/other/runs", token).status == 403
      assert call(c, path <> "?after=bad", token).status == 400
      assert json(call(c, path <> "?after=" <> run["id"], token))["runs"] == []
      assert Enum.any?(SnapshotRuns.metrics(now), &(&1.status == "reported"))
      assert before == Index.query("SELECT * FROM snapshot_revisions WHERE ns=?1", [ns])
      SnapshotRuns.cleanup(now + 91 * 86400)
      SnapshotScheduler.tick(fn -> now end)
      assert json(call(c, path, token))["runs"] == []
    end

    test "a lost worker cannot overwrite the next attempt and pauses stop queued work", c do
      {ns, now} = scheduled(c)
      root = manifest(c)

      for name <- ["a", "b"] do
        assert post(c, name, root, 0, name).status == 201
        :ok = SnapshotRuns.enqueue(ns, SnapshotRules.get(ns, name), now, now + 3600)
      end

      [job, paused] = Enum.filter(SnapshotRuns.pending(now), &(&1.ns == ns))
      assert SnapshotRuns.claim(job, now)
      refute SnapshotRuns.claim(job, now)
      assert configure(c, "/branches/" <> paused.branch <> "/pause", nil, :create).status == 200
      SnapshotScheduler.tick(fn -> now + 1 end)
      assert {:ok, %{runs: [%{status: "running"}]}} = SnapshotRuns.list(ns, job.branch, "")

      assert {:ok, %{runs: [%{status: "skipped", reason: "rule_changed"}]}} =
               SnapshotRuns.list(ns, paused.branch, "")

      SnapshotScheduler.tick(fn -> now + 300 end)
      SnapshotRuns.finish(job, now + 301, 0, {"failed", "late", nil})

      assert {:ok, %{runs: [%{status: "no_changes", attempts: 2}]}} =
               SnapshotRuns.list(ns, job.branch, "")
    end

    test "busy preview backs off, concurrent ticks do not double count", c do
      {ns, now} = scheduled(c)
      assert post(c, "main", manifest(c), 0, "x").status == 201
      lock = {Kitsunebi.SnapshotPreview, self()}
      assert :global.set_lock(lock, [node()], 0)

      try do
        tasks = for _ <- 1..4, do: Task.async(fn -> SnapshotScheduler.tick(fn -> now end) end)
        assert :ok in Task.await_many(tasks)
        SnapshotScheduler.tick(fn -> now + 14 end)

        assert {:ok, %{runs: [%{status: "retry", reason: "busy", attempts: 1}]}} =
                 SnapshotRuns.list(ns, "", "")
      after
        :global.del_lock(lock, [node()])
      end

      SnapshotScheduler.tick(fn -> now + 15 end)

      assert {:ok, %{runs: [%{status: "no_changes", attempts: 2}]}} =
               SnapshotRuns.list(ns, "", "")
    end

    test "supervised scheduler starts immediately and restart keeps one journal entry", c do
      ns = Index.ns_key(c.issuer, c.ns)
      on_exit(fn -> Index.query("DELETE FROM snapshot_policies WHERE ns=?1", [ns]) end)
      assert post(c, "main", manifest(c), 0, "x").status == 201
      time = DateTime.utc_now() |> DateTime.add(-60, :second) |> Calendar.strftime("%H:%M")

      scheduled =
        Map.put(c.report, "schedule", %{period: "daily", at_utc: time, window_minutes: 60})

      assert configure(c, "/default", scheduled, :create).status == 200
      assert is_integer(json(call(c.node, "/default", c.admin))["next_window"])
      Index.query("UPDATE snapshot_policies SET updated_at=0 WHERE ns=?1", [ns])

      for pass <- 1..2 do
        pid = start_supervised!(SnapshotScheduler)
        :sys.get_state(pid)

        assert {:ok, %{runs: [%{status: "no_changes", attempts: 1}]}} =
                 SnapshotRuns.list(ns, "", "")

        if pass == 1 do
          assert %{transactions: count, busy_us: busy} = SnapshotRuns.writer_metrics()
          assert count >= 3 and busy > 0
        end

        stop_supervised!(SnapshotScheduler)
      end
    end

    test "two publishers share the queue in rounds and see only their own pages", c do
      {pub, key} = :crypto.generate_key(:eddsa, :ed25519)
      other = %{c | issuer: Passport.issuer(pub), key: key}
      Application.put_env(:kitsunebi, :trusted_issuers, [c.issuer, other.issuer])
      now = (div(System.system_time(:second), 86400) + 1) * 86400

      keys =
        for owner <- [c, other] do
          ns = Index.ns_key(owner.issuer, owner.ns)
          on_exit(fn -> Index.query("DELETE FROM snapshot_policies WHERE ns=?1", [ns]) end)
          root = manifest(owner)

          rule =
            Map.put(c.report, "schedule", %{
              "period" => "daily",
              "at_utc" => "00:00",
              "window_minutes" => 60
            })

          assert {:ok, _} = SnapshotRules.change(ns, "", "admin", :create, rule)

          for i <- 1..51 do
            name = "branch#{i}"
            assert post(owner, name, root, 0, "publish#{i}").status == 201
            assert :ok = SnapshotRuns.enqueue(ns, SnapshotRules.get(ns, name), now, now + 3600)
          end

          ns
        end

      jobs = SnapshotRuns.pending(now) |> Enum.filter(&(&1.ns in keys))
      assert length(jobs) == 102
      assert Enum.all?(Enum.chunk_every(jobs, 2), fn [a, b] -> a.issuer != b.issuer end)
      {elapsed, :ok} = :timer.tc(fn -> SnapshotScheduler.tick(fn -> now end) end)

      if System.get_env("KITSUNEBI_REPORT_BENCH") == "1",
        do: IO.puts("102 reports in #{elapsed} us")

      [one, two] = keys
      assert {:ok, %{runs: page, next: cursor}} = SnapshotRuns.list(one, "", "")
      assert length(page) == 50
      assert Enum.all?(page, &(&1.status == "no_changes"))
      assert {:ok, %{runs: [last], next: nil}} = SnapshotRuns.list(one, "", cursor)
      refute Enum.any?(page, &(&1.id == last.id))
      assert {:error, :bad_request} = SnapshotRuns.list(two, "", cursor)
      metrics = Kitsunebi.Stats.get().snapshot_reports
      refute Jason.encode!(metrics) =~ c.issuer
      refute Jason.encode!(metrics) =~ "branch1"
    end

    test "default, explicit exception, resume and return to inheritance", c do
      assert json(call(c.node, "/default", c.admin))["rule"] == %{"mode" => "off"}
      path = "/branches/main"
      initial = json(call(c.node, path, c.admin))
      assert initial["effective"] == %{"mode" => "off"}
      assert initial["rule"] == %{"mode" => "inherit"}
      assert call(c.node, path, c.admin, :put, Jason.encode!(c.report)).status == 428
      template = configure(c, "/default", c.report, :create)
      assert template.status == 200
      assert configure(c, "/default", c.report, :create).status == 412
      assert configure(c, path, %{mode: "off"}, initial["etag"]).status == 412
      assert json(call(c.node, path, c.admin))["effective"] == c.report
      exception = configure(c, path, %{mode: "off"}, :create)
      assert exception.status == 200
      paused = configure(c, "/default/pause", nil, json(template)["etag"])
      assert json(call(c.node, path, c.admin))["paused"]
      local = configure(c, path <> "/pause", nil, json(call(c.node, path, c.admin))["etag"])
      assert json(local)["local_paused"]
      assert configure(c, "/default/resume", nil, json(paused)["etag"]).status == 200
      current = json(call(c.node, path, c.admin))
      assert current["paused"]
      assert current["effective"] == %{"mode" => "off"}
      resumed = configure(c, path <> "/resume", nil, current["etag"])
      restored = configure(c, path, %{mode: "inherit"}, json(resumed)["etag"])
      refute json(restored)["paused"]
      assert json(restored)["effective"] == c.report
      assert json(restored)["version"] == 4
    end

    test "only one concurrent write wins and invalid settings never replace it", c do
      schedule = %{
        "period" => "weekly",
        "weekday" => 7,
        "at_utc" => "03:00",
        "window_minutes" => 60
      }

      rule = Map.put(c.report, "schedule", schedule)
      first = configure(c, "/default", rule, :create)
      assert json(first)["effective"] == rule
      [tag] = Req.Response.get_header(first, "etag")

      for bad <- [
            %{mode: "auto"},
            %{mode: "inherit"},
            %{mode: "off", extra: true},
            %{mode: "report", policy: %{protected: []}},
            %{mode: "report", policy: %{keep_last: -1}},
            Map.put(rule, "guard", %{max_remove: 1, max_percent: 101}),
            Map.put(rule, "schedule", %{schedule | "weekday" => 8}),
            Map.put(rule, "schedule", %{schedule | "at_utc" => "24:00"})
          ] do
        assert configure(c, "/default", bad, tag).status == 400
      end

      assert call(c.node, "/default/enable", c.admin, :post, "").status == 428

      tasks =
        for n <- [2, 3],
            do:
              Task.async(fn ->
                configure(c, "/default", %{mode: "report", policy: %{keep_last: n}}, tag).status
              end)

      assert Enum.sort(Task.await_many(tasks)) == [200, 412]
      assert json(call(c.node, "/default", c.admin))["version"] == 2
    end

    test "two publishers with the same namespace and scoped read grants", c do
      {pub, key} = :crypto.generate_key(:eddsa, :ed25519)
      other = %{c | issuer: Passport.issuer(pub), key: key}
      Application.put_env(:kitsunebi, :trusted_issuers, [c.issuer, other.issuer])
      assert configure(c, "/default", c.report, :create).status == 200
      path = "/retention/branches/main"
      token = sign(c, "retention:read", %{"branch" => "main"})
      assert json(call(c, path, token))["effective"] == c.report

      assert json(call(c, path, sign(other, "retention:read", %{"branch" => "main"})))[
               "effective"
             ] == %{"mode" => "off"}

      assert call(c, "/retention/default", token).status == 403
      assert call(c, "/retention/branches/dev", token).status == 403
      assert call(c, path, read(c)).status == 403
      assert call(c, path, token, :put, "{}").status == 403
      assert call(c.node, "/default", token).status == 403

      assert call(c, "/retention/default", sign(c, "retention:read", %{"branch" => "*"})).status ==
               200
    end

    test "template pages use a stable branch cursor and skip paused branches", c do
      root = manifest(c)

      names =
        for i <- 101..121 do
          name = "branch#{i}"
          assert post(c, name, root, 0, "publish#{i}").status == 201
          name
        end

      assert configure(c, "/default", c.report, :create).status == 200
      assert configure(c, "/branches/branch101/pause", nil, :create).status == 200
      first = json(call(c.node, "/default/preview", c.admin, :post, ""))
      assert first["next"] == "branch120"
      assert hd(first["branches"])["status"] == "paused"
      last = json(call(c.node, "/default/preview?after=branch120", c.admin, :post, ""))
      assert last["next"] == nil
      assert Enum.map(first["branches"] ++ last["branches"], & &1["branch"]) == names
    end

    test "new branches inherit, preview only reports logical savings and does not mutate history",
         c do
      rule = Map.put(c.report, "guard", %{max_remove: 1, max_percent: 10})
      assert configure(c, "/default", rule, :create).status == 200
      assert json(call(c.node, "/default/preview", c.admin, :post, ""))["branches"] == []
      {root, _, _} = package(c, "retention")
      assert post(c, "main", root, 0, "old").status == 201
      assert post(c, "main", manifest(c), 1, "new").status == 201
      assert post(c, "dev", root, 0, "dev").status == 201
      assert configure(c, "/branches/dev", %{mode: "off"}, :create).status == 200
      ns = Index.ns_key(c.issuer, c.ns)

      snapshot = fn ->
        for table <-
              ~w(snapshot_revisions snapshot_objects snapshot_pins snapshot_prunes snapshot_removed objects snapshot_policies),
            do: Index.query("SELECT * FROM #{table} WHERE ns=?1", [ns])
      end

      before = snapshot.()
      summary = json(call(c.node, "/default/preview", c.admin, :post, ""))

      assert [
               %{"branch" => "dev", "status" => "excluded"},
               %{"branch" => "main", "candidates" => 1, "status" => "review_required"} = row
             ] = summary["branches"]

      refute Map.has_key?(row, "plan")
      refute Map.has_key?(row, "unique_chunk_bytes")
      assert row["quota_bytes"] == preview(c, %{keep_last: 1})["quota_bytes"]
      token = sign(c, "retention:read", %{"branch" => "main"})

      assert json(call(c, "/retention/branches/main/preview", token, :post, ""))["branches"] == [
               row
             ]

      assert snapshot.() == before
    end
  end

  defp configure(c, path, rule, condition) do
    header = if condition == :create, do: {"if-none-match", "*"}, else: {"if-match", condition}

    Req.request!(
      url: c.node.base <> path,
      method: if(rule, do: :put, else: :post),
      headers: [{"authorization", "Bearer " <> c.admin}, header],
      body: Jason.encode!(rule),
      retry: false,
      decode_body: false
    )
  end

  defp knf(name, data) do
    size = byte_size(name)
    off = 62 + size

    <<"KNF1", 1::32, 16::32, off::32, size::16, name::binary, off::64, byte_size(data)::32,
      Kitsunebi.Native.blake3_hash(data)::binary, data::binary>>
  end

  defp unpack(c, body, limit, root \\ nil) do
    root = root || Base.encode16(Kitsunebi.Native.blake3_hash(body), case: :lower)
    token = sign(c, "cas:upload", %{"max_bytes" => limit})

    Req.put!(c.base <> "/packs/" <> root <> "/unpack",
      body: body,
      headers: [
        {"authorization", "Bearer " <> token},
        {"content-type", "application/octet-stream"}
      ],
      retry: false,
      decode_body: false
    )
  end

  test "unpack verifies before storage and publication switches a whole directory", c do
    data = <<255, 0, 13, 10, 9>>
    pack = knf("dir/мой.txt", data)
    key = Index.ns_key(c.issuer, c.ns)
    path = "/mounts/main/dir/" <> URI.encode("мой.txt")
    assert unpack(c, pack, byte_size(pack) - 1).status == 413
    assert unpack(c, pack, byte_size(pack)).status == 413
    assert unpack(c, pack, 1000, String.duplicate("0", 64)).status == 422
    assert unpack(c, knf("../x", data), 1000).status == 422
    assert unpack(c, binary_part(pack, 0, byte_size(pack) - 1) <> "x", 1000).status == 422
    assert Store.stat(key, Kitsunebi.Native.blake3_hash(data)) == :not_found
    res = unpack(c, pack, 1000)
    assert res.status == 201
    root = json(res)["manifest"]
    assert Store.stat(key, Kitsunebi.Native.blake3_hash(pack)) == :not_found
    assert call(c, path, read(c)).status == 404
    assert post(c, "main", root, 0, "create").status == 201
    assert call(c, path, nil).status in [401, 403]
    assert call(c, path, read(c, "other")).status in [401, 403]
    assert call(c, path, read(c)).body == data
    assert call(c, path, read(c), :head).headers["content-length"] == ["5"]

    range =
      Req.get!(c.base <> path,
        headers: [{"authorization", "Bearer " <> read(c)}, {"range", "bytes=1-2"}],
        decode_body: false
      )

    assert {range.status, range.body} == {206, <<0, 13>>}
    next = json(unpack(c, knf("dir/мой.txt", "new"), 1000))["manifest"]
    assert post(c, "main", next, 0, "stale").status == 409
    assert post(c, "main", next, 1, "switch").status == 201
    assert call(c, path, read(c)).body == "new"
    assert call(c, path <> "?revision=1", read(c)).body == data
    assert post(c, "main", 1, 2, "restore").status == 201
    assert call(c, path, read(c)).body == data
  end

  test "public mounted KNF follows a signed live pointer", c do
    pack = knf("dir/file", "original")
    h = upload(c, pack)

    root =
      upload(
        c,
        Jason.encode!(%{
          format: "kitsunebi-release/1",
          name: "knf-mount",
          version: h,
          files: [%{path: "mount.knf", size: byte_size(pack), blake3: h}]
        })
      )

    ns = Index.ns_key(c.issuer, c.ns)
    Store.set_public(ns, c.issuer, c.ns, true)
    for hex <- [root, h], do: Store.ref(ns, Base.decode16!(hex, case: :lower))

    point = fn seq, target ->
      Passport.sign(
        %{
          "iss" => c.issuer,
          "namespace" => c.ns,
          "name" => "assets",
          "seq" => seq,
          "manifest" => target,
          "withdrawn" => is_nil(target),
          "iat" => System.system_time(:second)
        },
        c.key,
        "kitsunebi-release"
      )
      |> Kitsunebi.Release.put()
    end

    url =
      String.replace_suffix(
        c.base,
        "/ns/" <> c.ns,
        "/public/mounts/" <> c.issuer <> "/" <> c.ns <> "/assets/dir/file"
      )

    assert Req.get!(url).status == 404
    point.(1, root)
    assert Req.get!(url).body == "original"
    point.(2, nil)
    assert Req.get!(url).status == 404
  end
end

# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.SnapshotsTest do
  use ExUnit.Case, async: false
  alias Kitsunebi.{Index, Passport, Store}

  setup do
    {pub, key} = :crypto.generate_key(:eddsa, :ed25519)
    issuer = Passport.issuer(pub)
    ns = "pagucha:#{System.unique_integer([:positive])}"
    old = Application.get_env(:kitsunebi, :trusted_issuers, [])
    Application.put_env(:kitsunebi, :trusted_issuers, [issuer])
    on_exit(fn -> Application.put_env(:kitsunebi, :trusted_issuers, old) end)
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
end

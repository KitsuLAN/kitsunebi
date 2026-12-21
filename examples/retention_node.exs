# SPDX-License-Identifier: AGPL-3.0-or-later
# One fresh BEAM per stage. Only use the private fixture from retention_test.py.
unless Mix.env() == :test and
         not Enum.any?(System.get_env(), fn {k, _} -> String.starts_with?(k, "KITSUNEBI_") end),
       do: raise("isolated test only")

Code.require_file("scheduled_prune.exs", __DIR__)

defmodule RetentionTrial do
  alias Kitsunebi.{Index, Native, Passport, Quota, Recovery, SnapshotPreview, Store}
  def digest(data), do: Base.encode16(Native.blake3_hash(data), case: :lower)
  def ns(u), do: Index.ns_key(u.issuer, "demo")

  def user(seed) do
    {pub, secret} = :crypto.generate_key(:eddsa, :ed25519, Base.decode64!(seed))
    %{issuer: Passport.issuer(pub), secret: secret}
  end

  def request(u, branch, action, path, body, status, fields \\ %{}) do
    now = System.system_time(:second)

    claims =
      Map.merge(
        %{
          "iss" => u.issuer,
          "namespace" => "demo",
          "action" => action,
          "branch" => branch,
          "iat" => now,
          "exp" => now + 120
        },
        fields
      )

    token = Passport.sign(claims, u.secret)

    resp =
      Req.request!(
        url: u.base <> path,
        method: if(body, do: :post, else: :get),
        headers: [{"authorization", "Bearer " <> token}],
        body: if(body, do: Jason.encode!(body)),
        decode_body: false,
        retry: false,
        redirect: false
      )

    if resp.status != status, do: raise("#{action} expected #{status}, got #{resp.status}")
    resp.body
  end

  def upload(u, bytes) do
    {:ok, up} = Store.feed(Store.upload(ns(u), byte_size(bytes)), bytes)
    {:ok, %{hash: hash}} = Store.finish(up)
    true = hash == Native.blake3_hash(bytes)
    %{size: byte_size(bytes), blake3: digest(bytes)}
  end

  def publish(u, branch, n, files) do
    items = for {name, file} <- files, do: Map.put(file, :path, Atom.to_string(name))

    root =
      upload(
        u,
        Jason.encode!(%{
          format: "kitsunebi-release/1",
          name: "trial",
          version: to_string(n),
          files: items
        })
      )

    request(
      u,
      branch,
      "snapshot:write",
      "/snapshots/" <> branch,
      %{expected: n - 1, operation: "rev-#{n}", manifest: root.blake3},
      201,
      %{"resource" => "blake3:" <> root.blake3, "sub" => "author"}
    )

    root
  end

  def seed(a, b) do
    # Shared bytes are charged once per publisher, and stored once on disk.
    for {u, limit} <- [{a, 12_000_000}, {b, 2_500_000}],
        do: Quota.configure(u.issuer, limit, ["demo"])

    :rand.seed(:exsss, {6, 3, 3})
    shared = :rand.bytes(1_200_000)
    both = upload(a, shared)
    draft = upload(a, :rand.bytes(350_000))
    old = upload(a, :rand.bytes(8_000_000))
    root = publish(a, "main", 1, old: old, shared: both, draft: draft)
    draft_root = publish(a, "draft", 1, draft: draft)
    current = upload(a, :rand.bytes(2_000_000))
    head = publish(a, "main", 2, current: current)
    ^both = upload(b, shared)
    private = upload(b, :rand.bytes(900_000))
    other = publish(b, "main", 1, shared: both, private: private)

    %{
      old: old,
      root: root,
      shared: both,
      draft: draft,
      draft_root: draft_root,
      head: head,
      current: current,
      private: private,
      other: other
    }
  end

  def fetch(u, branch, h, status) do
    data = request(u, branch, "snapshot:read", "/blob/" <> h, nil, status)
    if status == 200, do: ^h = digest(data)
    data
  end

  def verify(a, b, f, pruned) do
    for name <- ~w(current head), do: fetch(a, "main", f[name]["blake3"], 200)
    for name <- ~w(draft draft_root), do: fetch(a, "draft", f[name]["blake3"], 200)
    for name <- ~w(shared other private), do: fetch(b, "main", f[name]["blake3"], 200)
    for name <- ~w(old current draft root), do: fetch(b, "main", f[name]["blake3"], 403)
    fetch(a, "main", f["private"]["blake3"], 403)

    for name <- ~w(old root shared draft),
        do: fetch(a, "main", f[name]["blake3"], if(pruned, do: 403, else: 200))

    request(a, "main", "snapshot:read", "/snapshots/main/1", nil, if(pruned, do: 404, else: 200))

    %{"revision" => 2, "manifest" => h} =
      request(a, "main", "snapshot:read", "/snapshots/main", nil, 200) |> Jason.decode!()

    true = h == f["head"]["blake3"]
  end

  def usage(u, f, names, limit) do
    expected = Enum.sum(for name <- names, do: f[name]["size"])

    %{used_bytes: ^expected, files: count, max_bytes: ^limit, remaining_bytes: free} =
      Quota.get(u.issuer)

    true = count == length(names) and free == limit - expected
    expected
  end

  def measure(a, b, f, freed) do
    files = ~w(draft draft_root current head) ++ if(freed, do: [], else: ~w(old root shared))
    [[bytes]] = Index.query("SELECT sum(size) FROM chunks")

    %{
      a: usage(a, f, files, 12_000_000),
      b: usage(b, f, ~w(shared private other), 2_500_000),
      chunks: bytes
    }
  end

  def quota_probe(u, expected) do
    now = System.system_time(:second)
    bytes = :binary.copy("probe!", 100_000)

    token =
      Passport.sign(
        %{
          "iss" => u.issuer,
          "namespace" => "demo",
          "action" => "cas:upload",
          "iat" => now,
          "exp" => now + 60,
          "max_bytes" => byte_size(bytes)
        },
        u.secret
      )

    resp =
      Req.put!(u.base <> "/blob",
        headers: [{"authorization", "Bearer " <> token}],
        body: bytes,
        retry: false,
        redirect: false,
        decode_body: false
      )

    ^expected = resp.status

    if expected == 507 do
      ["publisher_quota_exceeded"] = Req.Response.get_header(resp, "kitsunebi-error")
    else
      true = Jason.decode!(resp.body)["blake3"] == digest(bytes)
    end
  end

  def clean(a, b, f, receipt) do
    policy = %{"keep_last" => 1}
    {:ok, report} = SnapshotPreview.run(ns(a), "main", policy, :admin)
    [1] = report.candidates
    1 = report.blocked_objects
    before = measure(a, b, f, false)

    if receipt == :archive_service do
      [[id, tag]] = Index.query("SELECT id,etag FROM snapshot_runs WHERE ns=?1", [ns(a)])
      now = System.system_time(:second)

      token =
        Passport.sign(
          %{
            "iss" => a.issuer,
            "action" => "node:retention",
            "publisher" => a.issuer,
            "namespace" => "demo",
            "branch" => "main",
            "etag" => tag,
            "iat" => now,
            "exp" => now + 600
          },
          a.secret
        )

      origin = String.replace_suffix(a.base, "/v1/ns/demo", "")
      IO.puts("READY " <> Jason.encode!(%{origin: origin, passports: %{test: token}}))
      "done" = IO.read(:stdio, :line) |> String.trim()
      [[1]] = Index.query("SELECT removed FROM snapshot_run_receipts WHERE id=?1", [id])
    else
      if is_map(receipt) do
        run =
          ScheduledPrune.request(
            String.replace_suffix(a.base, "/v1/ns/demo", ""),
            a.issuer,
            a.secret,
            "demo",
            receipt
          )

        %{status: 200, body: %{"removed" => 1, "replay" => false}} = run.()
        %{status: 200, body: %{"removed" => 1, "replay" => true}} = run.()
      else
        result =
          request(
            a,
            "main",
            "snapshot:prune",
            "/snapshots/main/prune",
            %{as_of: report.as_of, plan: report.plan, policy: policy, backup: receipt},
            200,
            %{"resource" => "prune:" <> report.plan}
          )

        %{"removed" => 1} = Jason.decode!(result)
      end
    end

    verify(a, b, f, true)
    ^before = measure(a, b, f, false)
    quota_probe(a, 507)
    quota_probe(b, 507)
    Store.collect(0)
    after_gc = measure(a, b, f, true)
    true = before.a - after_gc.a == report.quota_bytes_after_grace
    true = before.chunks - after_gc.chunks == report.unique_chunk_bytes
    verify(a, b, f, true)
    %{before: before, after_gc: after_gc, forecast: report.unique_chunk_bytes}
  end

  def run(dir, phase, [a, b], state) do
    marker = Path.join(dir, ".retention-trial")

    if phase == "seed" do
      File.mkdir!(dir)
      File.write!(marker, state["trial"], [:exclusive])
    end

    true = File.read!(marker) == state["trial"]

    if phase == "receipt" do
      Recovery.verify!(dir)

      if state["scheduled"],
        do: ScheduledPrune.receipt(dir, a.issuer, "demo", state["files"]["job"]),
        else: Recovery.snapshot_receipt!(dir, a.issuer, "demo", "main")
    else
      # Only the disposable Garage test can start with remote shards.
      # Offline restore always verifies all files before starting the server.
      if s3 = state["garage"] do
        true = phase in ["seed", "clean", "live", "serve", "compact"]
        port = s3["port"]
        true = is_integer(port) and port in 1024..65535

        Application.put_env(:kitsunebi, :s3,
          endpoint: "http://127.0.0.1:#{port}",
          bucket: "shards",
          region: "garage",
          access_key_id: s3["id"],
          secret_access_key: s3["secret"],
          prefix: "trial"
        )
      end

      cond do
        phase == "seed" -> false = File.exists?(Path.join(dir, "index.sqlite3"))
        is_nil(state["garage"]) -> Recovery.verify!(dir)
        true -> true = File.regular?(Path.join(dir, "index.sqlite3"))
      end

      Application.put_env(:kitsunebi, :data_dir, dir)
      Application.put_env(:kitsunebi, :shard_layout, :packed)
      Application.put_env(:kitsunebi, :trusted_issuers, [a.issuer, b.issuer])
      if state["scheduled"], do: ScheduledPrune.configure(a.issuer, state["trial"])
      {:ok, _} = Application.ensure_all_started(:kitsunebi)
      {:ok, pid} = Bandit.start_link(plug: Kitsunebi.HTTP.Router, ip: {127, 0, 0, 1}, port: 0)
      {:ok, {_, port}} = ThousandIsland.listener_info(pid)
      [a, b] = for u <- [a, b], do: Map.put(u, :base, "http://127.0.0.1:#{port}/v1/ns/demo")
      f = state["files"]

      result =
        case phase do
          "seed" ->
            files = seed(a, b)

            if state["scheduled"],
              do: Map.put(files, :job, ScheduledPrune.seed(ns(a), a.issuer, 1)),
              else: files

          fault when fault in ["plan", "before_commit", "after_commit", "replay", "wal_full"] ->
            ScheduledPrune.fault(fault, a.issuer, ns(a), dir, state["receipt"], state["approved"])

          "serve" ->
            clean(a, b, f, :archive_service)

          "clean" ->
            clean(a, b, f, state["receipt"])

          "compact" ->
            moved = Store.compact(0.5, 0)
            true = moved != []
            verify(a, b, f, true)
            %{retired: length(moved), usage: measure(a, b, f, true)}

          "reuse" ->
            before = measure(a, b, f, true)
            quota_probe(b, 507)
            quota_probe(a, 201)
            true = Quota.get(a.issuer).used_bytes == before.a + 600_000
            true = Quota.get(b.issuer).used_bytes == before.b
            600_000

          "live" ->
            verify(a, b, f, true)
            measure(a, b, f, true)

          "restore" ->
            verify(a, b, f, false)

            %{"manifest" => root} =
              request(a, "main", "snapshot:read", "/snapshots/main/1", nil, 200)
              |> Jason.decode!()

            true = root == f["root"]["blake3"]
            manifest = fetch(a, "main", root, 200)
            out = Path.join(Path.dirname(dir), "revision-1")
            File.mkdir!(out)
            File.write!(Path.join(out, "manifest.json"), manifest)

            for %{"path" => name, "blake3" => hash} <- Jason.decode!(manifest)["files"] do
              true = name in ~w(old draft shared)
              data = fetch(a, "main", hash, 200)
              File.write!(Path.join(out, name), data)
              ^hash = digest(File.read!(Path.join(out, name)))
            end

            measure(a, b, f, false)
        end

      :ok = Application.stop(:kitsunebi)
      result
    end
  end
end

[phase, dir] = System.argv()
state = Jason.decode!(IO.read(:stdio, :line))
result = RetentionTrial.run(dir, phase, Enum.map(state["keys"], &RetentionTrial.user/1), state)
IO.puts("K633 " <> Jason.encode!(result))

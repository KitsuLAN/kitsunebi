# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.NodeTest do
  @moduledoc "Р299: статистика и настройки узла для панели администратора KitsuLAN."
  use ExUnit.Case, async: false
  import Plug.Test
  import Plug.Conn

  alias Kitsunebi.{Collector, Passport, Retention, Settings, Stats}
  alias Kitsunebi.HTTP.Router

  setup do
    {public, private} = :crypto.generate_key(:eddsa, :ed25519)
    {_, stranger} = :crypto.generate_key(:eddsa, :ed25519)
    issuer = Passport.issuer(public)

    for key <- [
          :updates,
          :trusted_issuers,
          :admin_issuers,
          :stats_issuers,
          :trusted_issuers_file,
          :admin_issuers_file,
          :stats_issuers_file,
          :follow
        ] do
      original = Application.fetch_env(:kitsunebi, key)
      Application.delete_env(:kitsunebi, key)

      on_exit(fn ->
        case original do
          {:ok, value} -> Application.put_env(:kitsunebi, key, value)
          :error -> Application.delete_env(:kitsunebi, key)
        end
      end)
    end

    Application.put_env(:kitsunebi, :trusted_issuers, [issuer])
    Application.put_env(:kitsunebi, :admin_issuers, [issuer])
    on_exit(fn -> Settings.put_max_bytes(nil) end)
    Stats.forget()
    now = System.system_time(:second)

    sign = fn claims, key ->
      %{"iss" => issuer, "sub" => "core", "iat" => now, "exp" => now + 60}
      |> Map.merge(claims)
      |> Passport.sign(key || private)
    end

    %{
      issuer: issuer,
      sign: sign,
      stranger: stranger,
      ns: "kitsulan:guild:#{System.unique_integer([:positive])}"
    }
  end

  defp call(method, path, token, body \\ "") do
    conn = conn(method, path, body)
    conn = if token, do: put_req_header(conn, "authorization", "Bearer " <> token), else: conn
    Router.call(conn, Router.init([]))
  end

  defp node(ctx, action), do: ctx.sign.(%{"action" => action}, nil)
  defp body(conn), do: Jason.decode!(conn.resp_body)

  defp upload(ctx, data) do
    token =
      ctx.sign.(
        %{"action" => "cas:upload", "namespace" => ctx.ns, "max_bytes" => 10_000_000},
        nil
      )

    conn = call(:put, "/v1/ns/#{ctx.ns}/blob", token, data)
    assert conn.status == 201
  end

  defp another(ctx) do
    {public, private} = :crypto.generate_key(:eddsa, :ed25519)
    issuer = Passport.issuer(public)

    %{
      ctx
      | issuer: issuer,
        sign: fn claims, _ -> ctx.sign.(Map.put(claims, "iss", issuer), private) end
    }
  end

  defp no_settings(ctx, status) do
    token = node(ctx, "node:settings")
    assert call(:get, "/v1/node/settings", token).status == status
    assert call(:put, "/v1/node/settings", token, ~s({"max_bytes":123})).status == status
    assert call(:get, "/v1/node/knd1", token).status == status
    assert call(:put, "/v1/node/knd1", token, ~s({"automatic":true})).status == status
    assert Settings.max_bytes() == nil
  end

  test "release queue administration requires settings grant and rejects unknown actions", ctx do
    url = "/v1/node/knd1/releases"
    token = node(ctx, "node:settings")
    assert call(:get, url, nil).status == 401
    assert call(:get, url, node(ctx, "node:stats")).status == 403
    assert %{"releases" => rows} = body(call(:get, url <> "?after=0", token))
    assert is_list(rows)
    assert call(:get, url <> "?after=-1", token).status == 400
    assert call(:post, url <> "/1/unknown", token).status == 400
    assert call(:post, url <> "/0/generate", token).status == 400
    assert call(:post, url <> "/1/retry", node(ctx, "node:stats")).status == 403
    assert call(:post, url <> "/1/generate", token).status == 409
  end

  test "automatic release patches require a worker, source mode and node admin", ctx do
    path = "/v1/node/knd1"
    token = node(ctx, "node:settings")
    put = fn value -> call(:put, path, token, Jason.encode!(%{automatic: value})) end
    on_exit(fn -> Kitsunebi.Index.query("DELETE FROM settings WHERE name='automatic_knd1'") end)
    assert body(call(:get, path, token))["mode"] == "unavailable"
    assert put.(true).status == 409
    worker = System.find_executable("elixir") || System.find_executable("sh")
    Application.put_env(:kitsunebi, :updates, worker: worker, generate: false)
    assert body(call(:get, path, token))["mode"] == "apply-only"
    assert put.(true).status == 409
    Application.put_env(:kitsunebi, :updates, worker: worker, automatic: false)
    assert %{"mode" => "source", "automatic" => false} = body(call(:get, path, token))
    assert call(:put, path, node(ctx, "node:stats"), ~s({"automatic":true})).status == 403
    for bad <- [nil, 1, "true"], do: assert(put.(bad).status == 400)
    assert call(:put, path, token, ~s({"automatic":true,"worker":"foo"})).status == 400
    assert %{"previous" => false, "automatic" => true} = body(put.(true))

    assert [["true"]] =
             Kitsunebi.Index.query("SELECT value FROM settings WHERE name='automatic_knd1'")

    assert body(call(:get, path, token))["automatic"]
    assert %{"previous" => true, "automatic" => false} = body(put.(false))
    refute body(call(:get, path, token))["automatic"]
  end

  test "same namespace, separate usage and settings", ctx do
    publisher = another(ctx)
    Application.put_env(:kitsunebi, :trusted_issuers, [ctx.issuer, publisher.issuer])
    upload(ctx, "first")
    upload(publisher, "second")
    request = Jason.encode!(%{namespaces: [ctx.ns], issuer: ctx.issuer})

    for action <- ["node:usage", "node:stats"] do
      token = node(publisher, action)
      assert call(:get, "/v1/node/stats", token).status == 403
      assert body(call(:post, "/v1/node/usage", token, request))[ctx.ns]["bytes"] == 6
    end

    assert call(:get, "/v1/node/stats", node(ctx, "node:usage")).status == 403
    no_settings(publisher, 403)
    assert call(:get, "/v1/node/settings", node(ctx, "node:settings")).status == 200
  end

  test "following a public issuer grants no passport rights", ctx do
    mirror = another(ctx)
    Application.put_env(:kitsunebi, :follow, [mirror.issuer <> "@https://example.org"])
    assert mirror.issuer in Kitsunebi.Follow.issuers()
    no_settings(mirror, 401)
    assert call(:get, "/v1/node/stats", node(mirror, "node:stats")).status == 401
    denied_upload(mirror)
  end

  defp denied_upload(ctx) do
    token = ctx.sign.(%{"action" => "cas:upload", "namespace" => ctx.ns, "max_bytes" => 100}, nil)
    assert call(:put, "/v1/ns/#{ctx.ns}/blob", token, "private").status == 401
  end

  @tag :tmp_dir
  test "roles are explicit and a file revocation takes effect on the next request", ctx do
    path = Path.join(ctx.tmp_dir, "admins")
    Application.delete_env(:kitsunebi, :admin_issuers)
    no_settings(ctx, 403)
    Application.put_env(:kitsunebi, :admin_issuers_file, path)
    no_settings(ctx, 403)
    assert call(:get, "/v1/node/stats", node(ctx, "node:stats")).status == 403
    File.write!(path, ctx.issuer <> "\n")
    token = node(ctx, "node:settings")
    assert call(:get, "/v1/node/settings", token).status == 200
    File.write!(path, another(ctx).issuer)
    assert call(:get, "/v1/node/settings", token).status == 403
    File.write!(path, ctx.issuer)
    assert call(:get, "/v1/node/settings", token).status == 200
    File.rm!(path)
    no_settings(ctx, 403)
  end

  test "administration and observation alone grant no file or usage rights", ctx do
    observer = another(ctx)
    Application.put_env(:kitsunebi, :trusted_issuers, [])
    Application.put_env(:kitsunebi, :stats_issuers, [observer.issuer])
    no_settings(observer, 403)
    assert call(:get, "/v1/node/settings", node(ctx, "node:settings")).status == 200

    for signer <- [ctx, observer] do
      denied_upload(signer)
      token = node(signer, "node:stats")
      assert call(:get, "/v1/node/stats", token).status == 200
      assert call(:post, "/v1/node/usage", token, ~s({"namespaces":[]})).status == 403
    end
  end

  test "statistics: space, files, swarm, maintenance and build; counted at most once a minute",
       ctx do
    conn = call(:get, "/v1/node/stats", node(ctx, "node:stats"))
    assert conn.status == 200
    assert get_resp_header(conn, "cache-control") == ["no-store"]
    stats = body(conn)

    assert %{"used_bytes" => used, "budget_bytes" => budget, "garbage_bytes" => _} =
             stats["space"]

    assert is_integer(used) and is_integer(budget)
    assert %{"files" => files, "images" => %{"files" => _}} = stats["files"]
    assert %{"pinned" => _, "held" => _, "past_term" => _, "released" => _} = stats["large"]
    assert %{"swarms" => _, "seeders" => _, "peer" => "off", "probes_ok" => _} = stats["swarm"]
    assert %{"last" => _, "next_at" => next_at, "backup_hold" => false} = stats["maintenance"]
    assert is_integer(next_at)
    assert %{"commit" => _, "built_at" => _, "core_version" => "0.4.0"} = stats["version"]
    assert stats["version"]["version"] == Mix.Project.config()[:version]
    assert stats["version"]["display_version"] =~ "0.5.0."
    assert stats["version"]["display_version"] =~ " · Alpha 3 · "

    assert %{"trusted_issuers" => 1, "peer" => false, "cors_origins" => _, "public_url" => _} =
             stats["config"]

    refute stats["config"] |> Map.keys() |> Enum.any?(&String.contains?(&1, "token"))

    # Новый файл виден не сразу: итог держится минуту.
    upload(ctx, :crypto.strong_rand_bytes(70_000))
    assert body(call(:get, "/v1/node/stats", node(ctx, "node:stats")))["files"]["files"] == files
    Stats.forget()

    assert body(call(:get, "/v1/node/stats", node(ctx, "node:stats")))["files"]["files"] ==
             files + 1
  end

  test "the collector remembers its last pass", ctx do
    send(Collector, :collect)
    :sys.get_state(Collector)
    Stats.forget()

    assert %{"at" => at, "collected" => _, "released" => _, "compacted" => _} =
             body(call(:get, "/v1/node/stats", node(ctx, "node:stats")))["maintenance"]["last"]

    assert at >= System.system_time(:second) - 5
  end

  test "usage of namespaces by name; unknown namespaces are zeros", ctx do
    upload(ctx, :crypto.strong_rand_bytes(50_000))
    other = "kitsulan:direct:#{System.unique_integer([:positive])}"
    request = Jason.encode!(%{namespaces: [ctx.ns, other, ctx.ns]})
    conn = call(:post, "/v1/node/usage", node(ctx, "node:stats"), request)
    assert conn.status == 200

    assert body(conn) == %{
             ctx.ns => %{"files" => 1, "bytes" => 50_000, "node_bytes" => 50_000},
             other => %{"files" => 0, "bytes" => 0, "node_bytes" => 0}
           }

    too_many = Jason.encode!(%{namespaces: for(i <- 1..1001, do: "kitsulan:guild:#{i}")})
    assert call(:post, "/v1/node/usage", node(ctx, "node:stats"), too_many).status == 400

    assert call(:post, "/v1/node/usage", node(ctx, "node:stats"), ~s({"namespaces":[1]})).status ==
             400
  end

  test "settings: the budget is stored in the index and used at once; null — 90 % of the disk",
       ctx do
    default = Retention.budget()
    conn = call(:get, "/v1/node/settings", node(ctx, "node:settings"))
    assert %{"max_bytes" => nil, "budget_bytes" => ^default, "disk_total_bytes" => _} = body(conn)

    conn =
      call(:put, "/v1/node/settings", node(ctx, "node:settings"), ~s({"max_bytes":123456789}))

    assert %{"max_bytes" => 123_456_789, "budget_bytes" => 123_456_789} = body(conn)
    assert Retention.budget() == 123_456_789

    assert [["123456789"]] =
             Kitsunebi.Index.query("SELECT value FROM settings WHERE name = 'max_bytes'")

    assert body(call(:get, "/v1/node/stats", node(ctx, "node:stats")))["space"]["max_bytes"] ==
             123_456_789

    for bad <- [~s({"max_bytes":0}), ~s({"max_bytes":-1}), ~s({"max_bytes":"1"}), ~s({})] do
      assert call(:put, "/v1/node/settings", node(ctx, "node:settings"), bad).status == 400
    end

    conn = call(:put, "/v1/node/settings", node(ctx, "node:settings"), ~s({"max_bytes":null}))
    assert %{"max_bytes" => nil, "budget_bytes" => ^default} = body(conn)
    assert Retention.budget() == default
  end

  test "only a node passport of the right action from a trusted signer", ctx do
    assert call(:get, "/v1/node/stats", nil).status == 401
    assert call(:get, "/v1/node/stats", node(ctx, "node:settings")).status == 403

    assert call(:put, "/v1/node/settings", node(ctx, "node:stats"), ~s({"max_bytes":1})).status ==
             403

    # Паспорт неймспейса — не паспорт узла.
    scoped = ctx.sign.(%{"action" => "node:stats", "namespace" => ctx.ns}, nil)
    assert call(:get, "/v1/node/stats", scoped).status == 403

    scoped_file = ctx.sign.(%{"action" => "node:settings", "resource" => "*"}, nil)
    assert call(:get, "/v1/node/settings", scoped_file).status == 403

    download =
      ctx.sign.(%{"action" => "cas:download", "namespace" => ctx.ns, "resource" => "*"}, nil)

    assert call(:get, "/v1/node/stats", download).status == 403

    stranger = ctx.sign.(%{"action" => "node:stats"}, ctx.stranger)
    assert call(:get, "/v1/node/stats", stranger).status == 401

    expired =
      ctx.sign.(%{"action" => "node:stats", "iat" => 1, "exp" => 2}, nil)

    conn = call(:get, "/v1/node/stats", expired)
    assert {conn.status, get_resp_header(conn, "kitsunebi-error")} == {401, ["passport_expired"]}

    # В строке запроса паспорт узла не принимается: он попал бы в журналы.
    assert call(:get, "/v1/node/stats?passport=#{node(ctx, "node:stats")}", nil).status == 401
    assert Settings.max_bytes() == nil
  end

  alias Kitsunebi.{Index, Native, Quota, Store}

  defp limit(admin, publisher, max, names \\ []) do
    call(
      :put,
      "/v1/node/quotas",
      node(admin, "node:settings"),
      Jason.encode!(%{issuer: publisher.issuer, max_bytes: max, namespaces: names})
    )
  end

  defp upload_token(ctx) do
    ctx.sign.(%{"action" => "cas:upload", "namespace" => ctx.ns, "max_bytes" => 10_000_000}, nil)
  end

  defp send_file(ctx, data), do: call(:put, "/v1/ns/#{ctx.ns}/blob", upload_token(ctx), data)

  test "publisher quota is private, editable only by admins and can be removed", ctx do
    pub = another(ctx)
    Application.put_env(:kitsunebi, :trusted_issuers, [ctx.issuer, pub.issuer])
    Application.put_env(:kitsunebi, :stats_issuers, [pub.issuer])
    assert limit(pub, ctx, 1).status == 403
    assert call(:get, "/v1/node/quotas", node(pub, "node:stats")).status == 403
    assert limit(ctx, another(ctx), 1).status == 400

    for bad <- [-1, "1", 1.5, 9_223_372_036_854_775_808] do
      assert limit(ctx, pub, bad).status == 400
    end

    assert limit(ctx, pub, 3).status == 200
    upload(pub, "abc")
    upload(pub, "abc")

    assert %{"used_bytes" => 3, "max_bytes" => 3, "remaining_bytes" => 0, "files" => 1} =
             body(call(:get, "/v1/node/quota", node(pub, "node:usage")))

    assert limit(ctx, pub, 0).status == 200
    upload(pub, "abc")
    denied = send_file(pub, "b")
    assert denied.status == 507
    assert get_resp_header(denied, "kitsunebi-error") == ["publisher_quota_exceeded"]
    upload(ctx, "abc")
    upload(ctx, "independent")
    assert Quota.get(ctx.issuer).used_bytes == 14
    hex = Base.encode16(Native.blake3_hash("abc"), case: :lower)
    read = pub.sign.(%{"action" => "cas:download", "namespace" => pub.ns, "resource" => "*"}, nil)
    assert call(:get, "/v1/ns/#{pub.ns}/blob/#{hex}", read).resp_body == "abc"
    report = body(call(:get, "/v1/node/quotas", node(ctx, "node:settings")))

    assert Enum.any?(
             report["publishers"],
             &(&1["issuer"] == pub.issuer and &1["used_bytes"] == 3)
           )

    assert limit(ctx, pub, nil).status == 200
    upload(pub, "b")
    assert %{used_bytes: 4, max_bytes: nil} = Quota.get(pub.issuer)
  end

  test "legacy binding accounts once and cannot take over another publisher", ctx do
    other = another(ctx)
    Application.put_env(:kitsunebi, :trusted_issuers, [ctx.issuer, other.issuer])
    ns = Index.ns_key(ctx.issuer, ctx.ns)
    hash = Native.blake3_hash("old")
    {:ok, _} = Store.put_batch(ns, [{hash, "old"}])
    assert Quota.report().unassigned_bytes >= 3
    assert body(limit(ctx, other, 1, [ctx.ns]))["used_bytes"] == 0
    assert body(limit(ctx, ctx, 2, [ctx.ns, ctx.ns]))["used_bytes"] == 3
    assert send_file(ctx, "x").status == 507
    assert body(limit(ctx, ctx, 3, [ctx.ns]))["used_bytes"] == 3
    unbound = %{ctx | ns: ctx.ns <> "old"}
    {:ok, _} = Store.put_batch(Index.ns_key(ctx.issuer, unbound.ns), [{hash, "old"}])
    assert send_file(unbound, "x").status == 507
    assert Quota.get(ctx.issuer).used_bytes == 6
  end

  test "concurrent uploads across namespaces cannot overspend", ctx do
    assert limit(ctx, ctx, 8).status == 200

    codes =
      1..16
      |> Task.async_stream(
        fn i ->
          send_file(%{ctx | ns: ctx.ns <> to_string(i)}, <<i::32>>).status
        end,
        max_concurrency: 16
      )
      |> Enum.map(fn {:ok, code} -> code end)

    assert Enum.frequencies(codes) == %{201 => 2, 507 => 14}
    assert %{used_bytes: 8, files: 2} = Quota.get(ctx.issuer)
  end

  test "batch skips only excess items and counts duplicates once", ctx do
    limit(ctx, ctx, 3)

    entries =
      for data <- ["ab", "cd", "ab", "e"] do
        <<Native.blake3_hash(data)::binary, byte_size(data)::32, data::binary>>
      end

    request =
      conn(
        :post,
        "/v1/ns/#{ctx.ns}/batch/upload",
        IO.iodata_to_binary([<<"KNB1", 4::16>> | entries])
      )
      |> put_req_header("authorization", "Bearer " <> upload_token(ctx))
      |> put_req_header("content-type", "application/octet-stream")

    assert Router.call(request, Router.init([])).status == 507
    assert Quota.get(ctx.issuer).used_bytes == 0

    resp =
      request |> put_req_header("kitsunebi-batch-quota", "items") |> Router.call(Router.init([]))

    assert resp.status == 200
    assert <<"KNB1", 4::16, rows::binary>> = resp.resp_body
    assert for(<<_::256, status::16, 0::32 <- rows>>, do: status) == [201, 507, 201, 201]
    assert Quota.get(ctx.issuer).used_bytes == 3
  end

  test "copy to a second namespace consumes quota and rollback leaves no copy", ctx do
    upload(ctx, "data")
    limit(ctx, ctx, 7)
    target = ctx.ns <> "copy"
    hash = Native.blake3_hash("data")
    hex = Base.encode16(hash, case: :lower)

    token =
      ctx.sign.(
        %{
          "action" => "cas:copy",
          "from" => ctx.ns,
          "namespace" => target,
          "resource" => "blake3:" <> hex
        },
        nil
      )

    path = "/v1/ns/#{target}/blob/#{hex}/copy"
    assert call(:post, path, token).status == 507
    assert Store.stat(Index.ns_key(ctx.issuer, target), hash) == :not_found
    limit(ctx, ctx, 8)
    assert call(:post, path, token).status == 200
    assert call(:post, path, token).status == 200
    assert Quota.get(ctx.issuer).used_bytes == 8
  end

  test "resumable upload rechecks a reduced quota and rejects new large data before append",
       ctx do
    created =
      conn(:put, "/v1/ns/#{ctx.ns}/blob", "ab")
      |> put_req_header("authorization", "Bearer " <> upload_token(ctx))
      |> put_req_header("upload-complete", "?0")
      |> Router.call(Router.init([]))

    [location] = get_resp_header(created, "location")
    limit(ctx, ctx, 2)

    result =
      conn(:patch, URI.parse(location).path, "c")
      |> put_req_header("content-type", "application/partial-upload")
      |> put_req_header("upload-offset", "2")
      |> put_req_header("upload-complete", "?1")
      |> Router.call(Router.init([]))

    assert result.status == 507
    before = Index.query("SELECT sum(length) FROM shards")
    assert send_file(ctx, :crypto.strong_rand_bytes(700_000)).status == 507
    assert Index.query("SELECT sum(length) FROM shards") == before
    assert Quota.get(ctx.issuer).used_bytes == 0
  end

  @tag :tmp_dir
  test "shared release, selective recall and garbage collection update usage", ctx do
    other = another(ctx)
    Application.put_env(:kitsunebi, :trusted_issuers, [ctx.issuer, other.issuer])
    data = :crypto.strong_rand_bytes(128)
    hash = Native.blake3_hash(data)
    upload(ctx, data)
    upload(other, data)
    assert :ok = Store.release_copy(hash)
    assert Quota.get(ctx.issuer).used_bytes == 0
    assert Quota.get(other.issuer).used_bytes == 0
    limit(ctx, ctx, 0)
    path = Path.join(ctx.tmp_dir, "copy")
    File.write!(path, data)
    assert :ok = Store.restore(hash, path)
    assert Quota.get(ctx.issuer).used_bytes == 0
    assert Quota.get(other.issuer).used_bytes == 128
    Store.collect(0)
    assert Quota.get(other.issuer).used_bytes == 0
    assert Quota.get(ctx.issuer).used_bytes == 0
  end

  test "a rejected transaction rolls back every byte and manifest in the batch", ctx do
    limit(ctx, ctx, 3, [ctx.ns])
    ns = Index.ns_key(ctx.issuer, ctx.ns)
    items = for n <- [1, 2], do: {Native.blake3_hash(<<n::16>>), <<n::16>>}
    assert {:error, :quota} = Store.put_batch(ns, items)
    assert %{used_bytes: 0, files: 0} = Quota.get(ctx.issuer)
    for {hash, _} <- items, do: assert(Store.stat(ns, hash) == :not_found)
  end

  test "publisher usage synchronises already populated private namespaces without names in SQLite",
       ctx do
    names = [ctx.ns, ctx.ns <> "other"]

    for name <- names do
      ns = Index.ns_key(ctx.issuer, name)
      {:ok, _} = Store.put_batch(ns, [{Native.blake3_hash("old"), "old"}])
    end

    for _ <- 1..2 do
      assert call(
               :post,
               "/v1/node/usage",
               node(ctx, "node:usage"),
               Jason.encode!(%{namespaces: names})
             ).status == 200

      assert %{used_bytes: 6, files: 2} = Quota.get(ctx.issuer)
    end
  end

  test "only administrators change replication and publishers see only their own rule", ctx do
    other = another(ctx)
    Application.put_env(:kitsunebi, :trusted_issuers, [ctx.issuer, other.issuer])
    Application.put_env(:kitsunebi, :stats_issuers, [other.issuer])
    path = "/v1/node/replication"
    all = path <> "/all"

    set = fn user, params ->
      call(:put, all, node(user, "node:settings"), Jason.encode!(params))
    end

    config = %{issuer: other.issuer, mode: "verified", min_seeders: 4}
    assert call(:get, path, nil).status == 401
    assert call(:get, all, node(other, "node:settings")).status == 403
    assert set.(other, config).status == 403

    for bad <- [
          %{config | issuer: "unknown"},
          %{config | mode: "bad"},
          %{config | min_seeders: 11},
          %{config | min_seeders: 0},
          Map.put(config, :extra, 1),
          Map.delete(config, :mode)
        ] do
      assert set.(ctx, bad).status == 400
    end

    assert %{"mode" => "verified", "min_seeders" => 4} = body(set.(ctx, config))
    mine = body(call(:get, path, node(other, "node:usage")))
    assert mine["issuer"] == other.issuer and mine["mode"] == "verified"
    assert body(call(:get, path, node(ctx, "node:usage")))["mode"] == "standard"
    assert mine in body(call(:get, all, node(ctx, "node:settings")))["publishers"]

    assert %{"mode" => "standard", "min_seeders" => nil} =
             body(set.(ctx, %{config | mode: "standard", min_seeders: nil}))
  end

  test "archive passport binds the publisher, namespace, branch and policy", ctx do
    fields = %{
      "action" => "node:retention",
      "publisher" => ctx.issuer,
      "namespace" => ctx.ns,
      "branch" => "main",
      "etag" => "version"
    }

    token = ctx.sign.(fields, nil)
    path = "/v1/node/retention/#{ctx.issuer}/#{ctx.ns}/branches/main"
    run = path <> "/runs/" <> String.duplicate("x", 22)
    assert {:ok, _} = Passport.verify_retention(token, ctx.issuer, ctx.ns, "main")

    for args <- [
          ["other", ctx.ns, "main"],
          [ctx.issuer, "other", "main"],
          [ctx.issuer, ctx.ns, "draft"]
        ] do
      assert {:error, :forbidden} = apply(Passport, :verify_retention, [token | args])
    end

    assert call(:get, "/v1/node/settings", token).status == 403
    assert call(:get, path, token).status == 403
    assert call(:post, run <> "/trial", token, "{}").status == 403

    for {op, body} <- [{"plan", %{etag: "other"}}, {"apply", %{receipt: %{etag: "other"}}}] do
      assert call(:post, run <> "/" <> op, token, Jason.encode!(body)).status == 403
    end

    Application.put_env(:kitsunebi, :admin_issuers, [])
    assert {:error, :forbidden} = Passport.verify_retention(token, ctx.issuer, ctx.ns, "main")
  end

  test "resource policies require node settings and reject partial invalid writes", ctx do
    path = "/v1/node/resources"
    admin = node(ctx, "node:settings")
    on_exit(fn -> Kitsunebi.Resources.configure(nil) end)
    assert call(:get, path, nil).status == 401
    assert call(:put, path, node(ctx, "node:stats"), ~s({"profile":"cdn"})).status == 403
    assert call(:post, path <> "/reload", nil).status == 401
    assert call(:put, path, admin, ~s({"profile":"cdn","read_bps":123456})).status == 200

    for invalid <- [
          ~s({"profile":"bad"}),
          ~s({"profile":"off","read_bps":123456}),
          ~s({"profile":"cdn","unknown":1}),
          ~s({"profile":"cdn","target_ms":0}),
          ~s({"profile":"cdn","mirror_bps":1.5}),
          "false",
          String.duplicate("x", 4097)
        ] do
      assert call(:put, path, admin, invalid).status == 400
    end

    assert body(call(:get, path, admin))["effective"]["read_bps"] == 123_456
    assert body(call(:put, path, admin, "null"))["config"]["profile"] == "off"
  end

  @tag :tmp_dir
  test "file reload is atomic and overrides API settings", ctx do
    path = "/v1/node/resources"
    admin = node(ctx, "node:settings")
    file = Path.join(ctx.tmp_dir, "kitsunebi.conf")
    Application.put_env(:kitsunebi, :resources_file, file)

    on_exit(fn ->
      Application.delete_env(:kitsunebi, :resources_file)
      Kitsunebi.Resources.configure(nil)
    end)

    File.write!(file, "resources {profile cdn; mirror 512KiB/s; # hi\n hold 1m;}")
    assert body(call(:post, path <> "/reload", admin))["effective"]["mirror_bps"] == 524_288
    assert call(:put, path, admin, "null").status == 409

    for invalid <- [
          "resources {profile cdn}",
          "resources { profile off; profile balanced; }",
          "resources {profile cdn; floor 101%;}",
          "resources {profile cdn; mirror 1MB/s;}",
          "resources {profile cdn;} garbage",
          "resources {profile cdn; typo 5;}",
          "",
          <<255>>,
          String.duplicate(" ", 65537)
        ] do
      File.write!(file, invalid)
      assert call(:post, path <> "/reload", admin).status == 400
      assert body(call(:get, path, admin))["effective"]["mirror_bps"] == 524_288
    end

    File.write!(file, "server {listen = 5555;} resources {profile = archive;}")
    assert body(call(:post, path <> "/reload", admin))["detail"] =~ "restart required"
    assert body(call(:get, path, admin))["effective"]["mirror_bps"] == 524_288

    File.cp!("examples/kitsunebi.conf", file)
    assert body(call(:post, path <> "/reload", admin))["effective"]["mirror_bps"] == 4_194_304
    Application.delete_env(:kitsunebi, :resources_file)
    assert body(call(:put, path, admin, "null"))["config"]["profile"] == "off"
  end
end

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
    Application.put_env(:kitsunebi, :trusted_issuers, [issuer])
    on_exit(fn -> Settings.put_max_bytes(nil) end)
    Stats.forget()
    now = System.system_time(:second)

    sign = fn claims, key ->
      %{"iss" => issuer, "sub" => "core", "iat" => now, "exp" => now + 60}
      |> Map.merge(claims)
      |> Passport.sign(key || private)
    end

    %{sign: sign, stranger: stranger, ns: "kitsulan:guild:#{System.unique_integer([:positive])}"}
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
    assert %{"commit" => _, "built_at" => _, "core_version" => "0.3.0"} = stats["version"]
    assert stats["version"]["version"] == Mix.Project.config()[:version]
    assert stats["version"]["display_version"] =~ "0.5.0."
    assert stats["version"]["display_version"] =~ " · Alpha 2 · "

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
end

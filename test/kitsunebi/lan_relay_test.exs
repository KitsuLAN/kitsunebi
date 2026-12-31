# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.LanRelayTest do
  use ExUnit.Case, async: false
  alias Kitsunebi.{Index, Native, Store}
  alias Kitsunebi.Lan.{Public, Relay}
  import Plug.Test

  @moduletag :tmp_dir
  setup %{tmp_dir: dir} do
    reserve = Application.get_env(:kitsunebi, :disk_reserve_bytes)
    Application.put_env(:kitsunebi, :disk_reserve_bytes, 2_147_483_648)
    data = :crypto.strong_rand_bytes(16_384 + 731)
    hash = Native.blake3_hash(data)
    path = Path.join(dir, "stage")
    File.write!(path, data)

    on_exit(fn ->
      Relay.withdraw(hash)
      Application.put_env(:kitsunebi, :disk_reserve_bytes, reserve)
    end)

    %{
      path: path,
      hash: hash,
      size: byte_size(data),
      url: "/v1/public/#{Base.encode16(hash, case: :lower)}/verified"
    }
  end

  test "only dedicated HTTPS grants access, repeated import pins once, local withdrawal", c do
    for _ <- 1..2, do: assert(:ok == Relay.keep(c.path, c.hash, c.size, 3600, c.size))
    assert {:ok, ns} = Relay.lookup(c.hash)
    assert {:ok, %{pins: 1}} = Store.stat(ns, c.hash)
    assert :not_found = Store.public_ns(c.hash)
    assert Kitsunebi.HTTP.Router.call(conn(:get, c.url), []).status == 404
    response = Public.call(conn(:get, c.url), [])
    assert response.status == 200
    assert Plug.Conn.get_resp_header(response, "cache-control") == ["private, no-store"]
    assert :ok = Relay.withdraw(c.hash)
    assert :ok = Relay.withdraw(c.hash)
    assert {:ok, %{pins: 0}} = Store.stat(ns, c.hash)
    assert Public.call(conn(:get, c.url), []).status == 404
  end

  test "expired grants stop immediately, cleanup releases pin", c do
    :ok = Relay.keep(c.path, c.hash, c.size, 60, c.size)
    {:ok, ns} = Relay.lookup(c.hash)
    Index.query("UPDATE lan_replicas SET expires=0 WHERE hash=?1", [{:blob, c.hash}])
    assert Public.call(conn(:get, c.url), []).status == 404
    assert :ok = Relay.expire()
    assert {:ok, %{pins: 0}} = Store.stat(ns, c.hash)
  end

  test "aggregate budget, bad content and stale size fail closed", c do
    assert {:error, :size} = Relay.keep(c.path, c.hash, c.size + 1, 60, c.size + 1)
    assert {:error, :invalid} = Relay.keep(c.path, c.hash, c.size, 0, c.size)
    assert {:error, :budget} = Relay.keep(c.path, c.hash, c.size, 60, c.size - 1)
    wrong = Native.blake3_hash("other")
    assert {:error, :mismatch} = Relay.keep(c.path, wrong, c.size, 60, c.size)
    assert :not_found = Relay.lookup(wrong)
    :ok = Relay.keep(c.path, c.hash, c.size, 60, c.size)
    File.write!(c.path, "other")
    assert {:error, :budget} = Relay.keep(c.path, wrong, 5, 60, c.size + 4)
    assert :not_found = Relay.lookup(wrong)
    assert {:ok, _} = Relay.lookup(c.hash)
  end
end

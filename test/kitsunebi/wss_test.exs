# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.WSSTest do
  use ExUnit.Case, async: false
  alias Kitsunebi.{Passport, Quota, Store}
  alias Kitsunebi.HTTP.WSS
  import Plug.Test
  import Plug.Conn

  test "opt in, no browser origin or bearer credentials" do
    old = Application.get_env(:kitsunebi, :wss, false)
    on_exit(fn -> Application.put_env(:kitsunebi, :wss, old) end)
    c = conn(:get, "/v1/public/ws")
    Application.put_env(:kitsunebi, :wss, false)
    assert WSS.upgrade(c).status == 404
    Application.put_env(:kitsunebi, :wss, true)
    assert WSS.upgrade(c).status == 426

    for h <- ["origin", "authorization", "kitsunebi-passport"] do
      assert WSS.upgrade(put_req_header(c, h, "test")).status == 403
    end
  end

  defp request(state, id, hash, offset, len),
    do:
      WSS.handle_in(
        {<<"KNW1", 1, id::64, hash::binary, offset::64, len::32>>, opcode: :binary},
        state
      )

  defp result(s, id) do
    {%Task{ref: ref}, _} = s.jobs[id]
    assert_receive {^ref, _} = msg, 3000

    assert {:push, {:binary, <<"KNW1", 3, ^id::64, status::16, body::binary>>}, s} =
             WSS.handle_info(msg, s)

    {status, body, s}
  end

  test "checks public visibility on every read including a short tail" do
    {pub, _} = :crypto.generate_key(:eddsa, :ed25519)
    issuer = Passport.issuer(pub)
    name = "test:wss"
    ns = Quota.bind(issuer, name)
    bytes = :crypto.strong_rand_bytes(16384 + 731)
    {:ok, u} = Store.feed(Store.upload(ns, byte_size(bytes)), bytes)
    {:ok, %{hash: hash}} = Store.finish(u)
    {:ok, _} = Store.ref(ns, hash)
    {:ok, s} = WSS.init(fn -> :ok end)
    {:ok, s} = request(s, 1, hash, 16384, 731)
    {404, "", s} = result(s, 1)
    :ok = Store.set_public(ns, issuer, name, true)
    {:ok, s} = request(s, 2, hash, 16384, 731)
    {200, <<17115::little-64, _pair::binary-size(64), tail::binary>>, s} = result(s, 2)
    assert tail == binary_part(bytes, 16384, 731)
    {:ok, s} = request(s, 3, hash, 16384, 732)
    {416, "", s} = result(s, 3)
    :ok = Store.set_public(ns, issuer, name, false)
    {:ok, s} = request(s, 4, hash, 0, 1)
    {404, "", _} = result(s, 4)
  end

  test "bounded concurrency, malformed frames, cancellation and disconnect" do
    {:ok, s} = WSS.init(fn -> Process.sleep(:infinity) end)
    hash = <<0::256>>
    assert {:stop, :normal, 1002, _} = WSS.handle_in({"bad", opcode: :binary}, s)

    assert {:push, {:binary, <<"KNW1", 3, 1::64, 416::16>>}, s} =
             request(s, 1, hash, 0, 4_194_305)

    assert {:stop, :normal, 1002, _} = request(s, 1, hash, 0, 1)

    s =
      Enum.reduce(2..9, s, fn id, s ->
        {:ok, s} = request(s, id, hash, 0, 1)
        s
      end)

    assert {:push, {:binary, <<"KNW1", 3, 10::64, 429::16>>}, s} = request(s, 10, hash, 0, 1)
    {a, _} = s.jobs[2]
    {b, _} = s.jobs[3]
    {:ok, s} = WSS.handle_in({<<"KNW1", 2, 2::64>>, opcode: :binary}, s)
    assert map_size(s.jobs) == 7
    assert not Map.has_key?(s.jobs, 2)
    refute Process.alive?(a.pid)
    assert Process.alive?(b.pid)

    assert {:push, {:binary, <<"KNW1", 3, 3::64, 504::16>>}, s} =
             WSS.handle_info({:expired, 3}, s)

    WSS.terminate(:normal, s)
    for {_, {task, _}} <- s.jobs, do: refute(Process.alive?(task.pid))
  end
end

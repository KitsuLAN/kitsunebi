# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.ResourcesTest do
  use ExUnit.Case, async: false
  alias Kitsunebi.Resources

  setup do
    on_exit(fn -> Resources.configure(nil) end)
    :ok
  end

  test "slow responses reduce all rates, idle windows restore them" do
    {:ok, normal} =
      Resources.configure(%{"profile" => "cdn", "hold_seconds" => 2, "target_ms" => 1})

    for _ <- 1..20 do
      conn =
        Plug.Test.conn(:get, "/v1/public/" <> String.duplicate("a", 64) <> "/verified")
        |> Resources.call([])

      Process.sleep(2)
      Plug.Conn.send_resp(conn, 206, "")
    end

    assert Enum.any?(1..15, fn _ ->
             Process.sleep(100)
             Resources.busy?()
           end)

    slow = Resources.report()
    assert slow.slow >= 8
    for {key, rate} <- normal.effective, do: assert(slow.effective[key] == div(rate, 4))

    assert Enum.any?(1..30, fn _ ->
             Process.sleep(100)
             not Resources.busy?()
           end)

    assert Resources.report().effective == normal.effective
  end

  test "concurrent callers cannot each spend a whole window" do
    {:ok, _} = Resources.configure(%{"profile" => "cdn", "mirror_bps" => 65536})

    {us, _} =
      :timer.tc(fn ->
        1..4
        |> Enum.map(fn _ -> Task.async(fn -> Resources.take("mirror_bps", 8192) end) end)
        |> Enum.each(&Task.await/1)
      end)

    assert us >= 440_000
    assert Resources.report().granted_bytes["mirror_bps"] == 32768
  end
end

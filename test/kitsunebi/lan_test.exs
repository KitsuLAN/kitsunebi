# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.LanTest do
  use ExUnit.Case, async: false
  alias Kitsunebi.Lan

  defp settings(worker),
    do: [worker: worker, host: "test.local", port: 8443, interfaces: ["lo0", "en0"]]

  test "opt-in and explicit interfaces" do
    assert Lan.children() == []

    assert {:stop, :invalid_mdns_configuration} =
             Lan.init(Keyword.put(settings("/bin/false"), :interfaces, []))

    assert {:stop, :invalid_mdns_configuration} =
             Lan.init(Keyword.put(settings("/bin/false"), :host, "test.local/path"))
  end

  defp wait(path, n \\ 100)
  defp wait(path, 0), do: flunk("missing marker #{path}")

  defp wait(path, n) do
    unless File.exists?(path) do
      Process.sleep(20)
      wait(path, n - 1)
    end
  end

  @tag :tmp_dir
  test "helper receives explicit arguments only and EOF on stop", %{tmp_dir: dir} do
    path = Path.join(dir, "worker")

    File.write!(path, """
    #!/bin/sh
    printf '%s\\n' "$@" > "$0.args"
    if test -n "$KITSUNEBI_TEST_PRIVATE"; then exit 1; fi
    : > "$0.started"
    read -r line
    : > "$0.stopped"
    """)

    File.chmod!(path, 0o700)
    System.put_env("KITSUNEBI_TEST_PRIVATE", "marker")
    on_exit(fn -> System.delete_env("KITSUNEBI_TEST_PRIVATE") end)
    pid = start_supervised!({Lan, settings(Path.expand(path))})
    assert is_port(:sys.get_state(pid).port)
    wait(path <> ".started", 500)
    assert String.split(File.read!(path <> ".args")) == ~w(announce test.local 8443 lo0 en0)
    stop_supervised!(Lan)
    wait(path <> ".stopped")
  end

  test "dedicated endpoint denies control, private and websocket paths" do
    for {method, path} <- [
          put: "/v1/public/releases",
          get: "/v1/public/ws",
          get: "/v1/ns/demo/blob/1/verified",
          get: "/v1/public/namespaces",
          post: "/v1/public/releases/ranges"
        ] do
      assert Lan.Public.call(Plug.Test.conn(method, path), []).status == 404
    end

    assert Lan.Public.call(Plug.Test.conn(:get, "/v1/features/ranges"), []).status == 200
    assert_raise ArgumentError, fn -> Lan.listener([ip: {0, 0, 0, 0}], 8443) end
  end
end

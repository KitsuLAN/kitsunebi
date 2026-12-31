# SPDX-License-Identifier: AGPL-3.0-or-later
# Explicit loopback-only integration with two kn-lan processes.
defmodule Kitsunebi.LanIntegrationTest do
  use ExUnit.Case, async: false

  test "OTP starts DNS-SD publication and sends goodbye on stop" do
    bin = Path.expand(System.fetch_env!("KN_LAN_TEST_BIN"))
    interface = if match?({:unix, :darwin}, :os.type()), do: "lo0", else: "lo"

    browser =
      Port.open({:spawn_executable, bin}, [:binary, :exit_status, {:args, ["browse", interface]}])

    host = "kn58-" <> Base.encode16(:crypto.strong_rand_bytes(5), case: :lower) <> ".local"

    start_supervised!(
      {Kitsunebi.Lan, [worker: bin, host: host, port: 8443, interfaces: [interface]]}
    )

    await(browser, "https://#{host}:8443", "")
    stop_supervised!(Kitsunebi.Lan)
    await(browser, "0 candidates", "")
    Port.close(browser)
  end

  defp await(browser, expected, acc) do
    receive do
      {^browser, {:data, bytes}} ->
        unless String.contains?(acc <> bytes, expected),
          do: await(browser, expected, acc <> bytes)

      {^browser, {:exit_status, status}} ->
        flunk("browser exit #{status}")
    after
      8000 -> flunk("no notification for #{expected}")
    end
  end
end

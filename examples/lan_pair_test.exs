# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.LanPairTest do
  use ExUnit.Case, async: false
  alias Kitsunebi.{Store, Passport, Quota, Lan}

  defp identity(dir, host) do
    {pin, 0} = System.cmd("sh", ["tools/lan-init.sh", dir, host])
    [Path.join(dir, "card.der"), String.trim(pin)]
  end

  @tag :tmp_dir
  test "offline discovery, restart, IP change and certificate substitution", %{tmp_dir: tmp} do
    bin = Path.expand(System.fetch_env!("KN_LAN_TEST_BIN"))
    interface = if match?({:unix, :darwin}, :os.type()), do: "lo0", else: "lo"
    host = "kn-" <> Base.encode16(:crypto.strong_rand_bytes(5), case: :lower) <> ".local"
    dir = Path.expand(tmp)
    original = Path.join(dir, "original")
    replacement = Path.join(dir, "replacement")
    [card, pin] = identity(original, host)
    alternate = identity(replacement, host)

    assert {_, status} =
             System.cmd("sh", ["tools/lan-init.sh", original, host], stderr_to_stdout: true)

    assert status != 0
    {pub, _} = :crypto.generate_key(:eddsa, :ed25519)
    issuer = Passport.issuer(pub)
    name = "bench:" <> host
    ns = Quota.bind(issuer, name)
    :ok = Store.set_public(ns, issuer, name, true)
    data = :binary.copy(<<47>>, 2_097_851) <> pub
    {:ok, u} = Store.feed(Store.upload(ns, byte_size(data)), data)
    {:ok, %{hash: hash}} = Store.finish(u)
    {:ok, _} = Store.ref(ns, hash)

    v4 = {127, 0, 0, 1}
    pid = start_supervised!(Lan.listener([dir: original, ip: v4], 0))
    {:ok, {_, port}} = ThousandIsland.listener_info(pid)
    opts = [ip: v4, worker: bin, host: host, port: port, interfaces: [interface]]
    start_supervised!({Lan, opts})
    args = [dir, host, to_string(port)]
    run = fn cmd -> System.cmd(bin, cmd, stderr_to_stdout: true) end
    assert {_, 1} = run.(["pair" | args] ++ [card, String.duplicate("0", 64)])
    assert {_, 0} = run.(["pair" | args] ++ [card, pin])
    assert {_, 1} = run.(["pair" | args] ++ alternate)
    dest = Path.join(dir, "download")

    fetch = fn ip, interface ->
      run.(
        ["fetch" | args] ++
          [ip, Base.encode16(hash, case: :lower), to_string(byte_size(data)), dest, interface]
      )
    end

    assert {"verified 2097883\n", 0} = fetch.("127.0.0.1", interface)
    assert File.read!(dest) == data
    stop_supervised!(Lan)
    stop_supervised!(Lan.Public)
    File.write!(dest, "keep")
    start_supervised!(Lan.listener([dir: replacement, ip: v4], port))
    start_supervised!({Lan, opts})
    assert {error, 1} = fetch.("127.0.0.1", interface)
    assert error =~ "Transport"
    assert File.read!(dest) == "keep"
    stop_supervised!(Lan)
    stop_supervised!(Lan.Public)
    start_supervised!(Lan.listener([dir: original, ip: {0, 0, 0, 0, 0, 0, 0, 1}], port))
    assert {"verified 2097883\n", 0} = fetch.("::1", "--direct")
    assert File.read!(dest) == data
    :ok = Store.set_public(ns, issuer, name, false)
    File.write!(dest, "keep")
    assert {error, 1} = fetch.("::1", "--direct")
    assert error =~ "404"
    assert File.read!(dest) == "keep"
  end
end

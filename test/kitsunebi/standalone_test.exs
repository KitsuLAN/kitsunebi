# SPDX-License-Identifier: AGPL-3.0-or-later
Code.require_file("../../examples/public_release.exs", __DIR__)

defmodule Kitsunebi.StandaloneTest do
  use ExUnit.Case, async: false
  alias Kitsunebi.{Passport, Release, Native, NodeKey}
  @vector Path.expand("../../docs/contracts/v1.json", __DIR__)

  setup do
    old = Application.fetch_env!(:kitsunebi, :trusted_issuers)
    on_exit(fn -> Application.put_env(:kitsunebi, :trusted_issuers, old) end)
  end

  test "публичный релиз без KitsuLAN по HTTP" do
    {public, private} = :crypto.generate_key(:eddsa, :ed25519)
    issuer = Passport.issuer(public)
    Application.put_env(:kitsunebi, :trusted_issuers, [issuer])
    pid = start_supervised!({Bandit, plug: Kitsunebi.HTTP.Router, ip: {127, 0, 0, 1}, port: 0})
    {:ok, {_, port}} = ThousandIsland.listener_info(pid)
    bundle = Kitsunebi.Example.PublicRelease.run("http://127.0.0.1:#{port}", public, private)
    assert bundle.issuer == issuer

    if path = System.get_env("KITSUNEBI_EXAMPLE_OUTPUT") do
      File.write!(path, Jason.encode!(bundle), [:exclusive])
      IO.puts("issuer=#{issuer}")
    end
  end

  test "вектор v1, ограничение файла, срока, типа и издателя" do
    v = File.read!(@vector) |> Jason.decode!()
    ns = v["namespace"]
    hash = Native.blake3_hash(v["file"])
    now = 1_796_083_200
    Application.put_env(:kitsunebi, :trusted_issuers, [v["issuer"]])
    assert {:ok, claims} = Passport.verify(v["passport"], "cas:download", ns, hash, now)
    assert {:ok, key} = NodeKey.mint(claims)
    assert {:ok, _} = NodeKey.verify(key, "cas:download", ns, hash, now)
    assert {:error, _} = NodeKey.verify(key, "cas:download", "other", hash, now)

    assert {:error, :expired} =
             Passport.verify(v["passport"], "cas:download", ns, hash, now + 331)

    assert {:error, :forbidden} =
             Passport.verify(v["passport"], "cas:download", ns, <<0::256>>, now)

    assert {:ok, p} = Release.verify(v["pointer"])
    assert p.manifest == Native.blake3_hash(v["manifest"])
    assert p.issuer == v["issuer"] and p.namespace == ns and p.name == v["name"] and p.seq == 1
    assert {:ok, %{manifest: nil, seq: 2}} = Release.verify(v["withdrawal"])
    assert {:ok, %{namespace: ^ns, seq: 1}} = Release.verify_sources(v["sources"])
    assert {:error, :invalid} = Release.verify(v["sources"])
    Application.put_env(:kitsunebi, :trusted_issuers, [])
    assert {:error, :invalid} = Release.verify(v["pointer"])
    assert {:error, _} = NodeKey.verify(key, "cas:download", ns, hash, now)
  end
end

# SPDX-License-Identifier: AGPL-3.0-or-later
unless Mix.env() == :test and
         not Enum.any?(System.get_env(), fn {k, _} -> String.starts_with?(k, "KITSUNEBI_") end),
       do: raise("isolated test only")

alias Kitsunebi.{Passport, Quota, Store}
[data] = System.argv()
File.mkdir!(data)
{public, _} = :crypto.generate_key(:eddsa, :ed25519)
issuer = Passport.issuer(public)
Application.put_env(:kitsunebi, :data_dir, data)
Application.put_env(:kitsunebi, :trusted_issuers, [issuer])
Application.put_env(:kitsunebi, :shard_max_bytes, 128 * 1024 * 1024)
{:ok, _} = Application.ensure_all_started(:kitsunebi)
ns = Quota.bind(issuer, "bench")
:ok = Store.set_public(ns, issuer, "bench", true)
:rand.seed(:exsss, {4, 6, 1})
size = 32 * 1024 * 1024 + 777
{:ok, up} = Store.feed(Store.upload(ns, size), :rand.bytes(size))
{:ok, %{hash: hash}} = Store.finish(up)
{:ok, _} = Store.ref(ns, hash)
{:ok, pid} = Bandit.start_link(plug: Kitsunebi.HTTP.Router, ip: {127, 0, 0, 1}, port: 0)
{:ok, {_, port}} = ThousandIsland.listener_info(pid)

IO.puts(
  "K46 " <> Jason.encode!(%{port: port, size: size, hash: Base.encode16(hash, case: :lower)})
)

IO.read(:stdio, :line)
:ok = Application.stop(:kitsunebi)

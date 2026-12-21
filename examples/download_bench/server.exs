# SPDX-License-Identifier: AGPL-3.0-or-later
unless Mix.env() == :test and
         not Enum.any?(System.get_env(), fn {k, _} -> String.starts_with?(k, "KITSUNEBI_") end),
       do: raise("isolated test only")

defmodule BenchPlug do
  def init(opts), do: opts

  def call(conn, counters) do
    :atomics.add(counters, 1, 1)
    delay = :atomics.get(counters, 2)
    if delay > 0, do: Process.sleep(delay)
    Kitsunebi.HTTP.Router.call(conn, Kitsunebi.HTTP.Router.init([]))
  end
end

alias Kitsunebi.{Passport, Quota, Store}
[bin, work, suite] = System.argv()

{modes, columns} =
  case suite do
    "scheduler" -> {~w(sdk sdk4 lan1 lan4), ~w(us)}
    "stream" -> {~w(sdk sdk4 stream1 stream4), ~w(us first_us peak_kib)}
  end

data = Path.join(work, "node")
File.mkdir!(data)
{public, _} = :crypto.generate_key(:eddsa, :ed25519)
issuer = Passport.issuer(public)
Application.put_env(:kitsunebi, :data_dir, data)
Application.put_env(:kitsunebi, :trusted_issuers, [issuer])
Application.put_env(:kitsunebi, :shard_max_bytes, 128 * 1024 * 1024)
{:ok, _} = Application.ensure_all_started(:kitsunebi)
ns = Quota.bind(issuer, "bench")
:ok = Store.set_public(ns, issuer, "bench", true)
counters = :atomics.new(2, [])
{:ok, pid} = Bandit.start_link(plug: {BenchPlug, counters}, ip: {127, 0, 0, 1}, port: 0)
{:ok, {_, port}} = ThousandIsland.listener_info(pid)
:rand.seed(:exsss, {4, 4, 1})
IO.puts("bytes,delay_ms,round,mode,requests," <> Enum.join(columns, ","))

for size <- [262_144, 33_554_432] do
  {:ok, up} = Store.feed(Store.upload(ns, size), :rand.bytes(size))
  {:ok, %{hash: hash}} = Store.finish(up)
  {:ok, _} = Store.ref(ns, hash)

  for delay <- [0, 25], n <- 0..8, i <- 0..3 do
    mode = Enum.at(modes, rem(i + n, 4))
    :atomics.put(counters, 1, 0)
    :atomics.put(counters, 2, delay)

    {out, 0} =
      System.cmd(bin, [
        "http://127.0.0.1:#{port}",
        Base.encode16(hash, case: :lower),
        to_string(size),
        to_string(mode)
      ])

    values = String.trim(out) |> String.split(",") |> Enum.map(&String.to_integer/1)
    true = length(values) == length(columns)
    IO.puts(Enum.join([size, delay, n, mode, :atomics.get(counters, 1) | values], ","))
  end
end

:ok = Application.stop(:kitsunebi)

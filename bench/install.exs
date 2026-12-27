# SPDX-License-Identifier: AGPL-3.0-or-later
unless Mix.env() == :test && is_nil(Process.whereis(Kitsunebi.Supervisor)),
  do: raise("use MIX_ENV=test mix run --no-start")

[exe] = System.argv()
dir = Path.join(System.tmp_dir!(), "kn-install-" <> Base.encode16(:crypto.strong_rand_bytes(12)))
File.mkdir!(dir)

for key <- [:s3, :peer_url, :peer_token, :peer_token_file, :peer_address] do
  Application.delete_env(:kitsunebi, key)
end

for {key, value} <- [
      data_dir: dir,
      traffic_dir: dir,
      port: nil,
      snapshot_scheduler: false,
      mirror_interval_ms: :infinity
    ] do
  Application.put_env(:kitsunebi, key, value)
end

{:ok, _} = Application.ensure_all_started(:kitsunebi)
alias Kitsunebi.{Store, Native, Passport, Quota, Release}

defmodule InstallProxy do
  def init(opts), do: opts

  def call(conn, delay) do
    Process.put(:install_bench, true)
    :ets.update_counter(:install_bench, :requests, 1)
    if delay > 0, do: Process.sleep(delay)

    try do
      Kitsunebi.HTTP.Router.call(conn, [])
    after
      Process.delete(:install_bench)
    end
  end
end

:ets.new(:install_bench, [:named_table, :public])
{pub, key} = :crypto.generate_key(:eddsa, :ed25519)
issuer = Passport.issuer(pub)
Application.put_env(:kitsunebi, :trusted_issuers, [issuer])
name = "bench:install"
ns = Quota.bind(issuer, name)
:ok = Store.set_public(ns, issuer, name, true)
hex = fn hash -> Base.encode16(hash, case: :lower) end

put = fn data ->
  {:ok, u} = Store.feed(Store.upload(ns, byte_size(data)), data)
  {:ok, %{hash: hash}} = Store.finish(u)
  {:ok, _} = Store.ref(ns, hash)
  hex.(hash)
end

# Seed 12340, one constant byte per group, disjoint containers.
containers =
  for id <- 0..16 do
    data = for i <- 0..127, into: <<>>, do: :binary.copy(<<rem(12340 + id + i, 256)>>, 16384)
    put.(data <> :binary.copy(<<7>>, 731))
  end

tiny = for i <- 0..399, do: :binary.copy(<<12340::16, i::16>>, 256)

for group <- Enum.chunk_every(tiny, 100) do
  {:ok, _} = Store.put_batch(ns, for(b <- group, do: {Native.blake3_hash(b), b}))
end

hashes = Enum.map(tiny, &hex.(Native.blake3_hash(&1)))
# A real logical 4 GiB + 731 byte upload, bounded and deduplicated.
size = 4_294_967_296 + 731
chunk = :binary.copy(<<0>>, 524_288)

up =
  Enum.reduce(1..8192, Store.upload(ns, size), fn _, u ->
    {:ok, next} = Store.feed(u, chunk)
    next
  end)

{:ok, u} = Store.feed(up, :binary.copy(<<0>>, 731))
{:ok, %{hash: large}} = Store.finish(u)
{:ok, _} = Store.ref(ns, large)
# Deterministic sparse startup profile with synthetic positions and bytes.
route =
  for id <- 0..15 do
    groups = if id < 6, do: 65377, else: 65376
    tail = if id == 15, do: 8936, else: 8935
    n = groups * 16384
    start = Store.upload(ns, n + tail)

    up =
      Enum.reduce(1..div(n, byte_size(chunk)), start, fn _, u ->
        {:ok, next} = Store.feed(u, chunk)
        next
      end)

    {:ok, u} =
      Store.feed(
        up,
        :binary.copy(<<0>>, rem(n, byte_size(chunk))) <> :binary.copy(<<id + 1>>, tail)
      )

    {:ok, %{hash: hash}} = Store.finish(u)
    {:ok, _} = Store.ref(ns, hash)
    hex.(hash)
  end

IO.puts("fixtures ready")
now = System.system_time(:second)

ticket =
  Passport.sign(
    %{
      "iss" => issuer,
      "namespace" => name,
      "sub" => "bench",
      "action" => "cas:download",
      "resource" => "*",
      "iat" => now,
      "exp" => now + 900
    },
    key
  )

# Immutable components. Retain every file, leaf manifest and root with ref.
manifest = fn n, v, files, includes ->
  put.(
    Jason.encode!(%{
      format: "kitsunebi-release/1",
      name: n,
      version: v,
      files: files,
      includes: includes
    })
  )
end

part = fn n ->
  data = "fixture-12340-" <> n
  %{path: n, size: byte_size(data), blake3: put.(data)}
end

common = part.("common")

includes =
  for n <- ~w(mac-arm64 linux-x64 text-en text-ru voice-en voice-ru highres) do
    manifest.(n, "1", [common, part.(n)], [])
  end

roots = for v <- ~w(A B), do: manifest.("suite", v, [common, part.("build-" <> v)], includes)

publish = fn seq, root ->
  signed =
    Passport.sign(
      %{
        "iss" => issuer,
        "namespace" => name,
        "name" => "suite",
        "seq" => seq,
        "iat" => now,
        "manifest" => root,
        "withdrawn" => is_nil(root)
      },
      key,
      "kitsunebi-release"
    )

  {:ok, ^seq} = Release.put(signed)
end

publish.(1, hd(roots))

env = [
  {"KN_ROUTE", Enum.join(route, ",")},
  {"KN_ROOTS", Enum.join(containers, ",")},
  {"KN_SMALL", Enum.join(hashes, ",")},
  {"KN_BIG", hex.(large)},
  {"KN_TOKEN", ticket},
  {"KN_ISSUER", issuer},
  {"KN_DIR", dir},
  {"KN_EMPTY", put.("")}
]

run = fn mode, base ->
  :ets.insert(:install_bench, [{:reads, 0, 0}, {:requests, 0}])
  {out, status} = System.cmd(exe, [base, mode], env: env, stderr_to_stdout: true)
  if status != 0, do: raise("client failed: " <> out)
  [{:reads, reads, bytes}] = :ets.lookup(:install_bench, :reads)

  IO.puts(
    "#{mode} #{String.trim(out)} requests=#{:ets.lookup_element(:install_bench, :requests, 2)} pread=#{reads} storage=#{bytes}"
  )

  if mode == "probe48", do: 49 = :ets.lookup_element(:install_bench, :requests, 2)
  0 = Registry.count(Kitsunebi.HTTP.Ranges)
end

for delay <- [0, 20] do
  {:ok, pid} = Bandit.start_link(plug: {InstallProxy, delay}, ip: {127, 0, 0, 1}, port: 0)
  {:ok, {_, port}} = ThousandIsland.listener_info(pid)
  base = "http://127.0.0.1:#{port}"
  IO.puts("delay_ms=#{delay}")

  if delay == 0 do
    run.("pin", base)
    publish.(2, List.last(roots))
    run.("components", base)
    publish.(3, nil)
    run.("withdrawn", base)
  end

  for mode <-
        ~w(route-auto route-full split probe48 diagnose resume big big-auto dense dense-auto big-read big-batch verified batch private cancel containers objects queue urgent series-read series-batch),
      do: run.(mode, base)

  Supervisor.stop(pid)
end

Application.stop(:kitsunebi)
File.rm_rf!(dir)

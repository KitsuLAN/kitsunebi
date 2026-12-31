# SPDX-License-Identifier: AGPL-3.0-or-later
unless Mix.env() == :test and is_nil(Process.whereis(Kitsunebi.Supervisor)),
  do: raise("isolated test only")

[role, dir, host, bin, interface, port] = System.argv()
alias Kitsunebi.{Store, Passport, Quota, Lan}

for key <- [:s3, :peer_url, :peer_token, :peer_token_file, :peer_address, :mdns, :lan_tls],
    do: Application.delete_env(:kitsunebi, key)

for {key, value} <- [
      data_dir: dir,
      traffic_dir: dir,
      port: nil,
      snapshot_scheduler: false,
      mirror_interval_ms: :infinity,
      disk_reserve_bytes: 2_147_483_648
    ],
    do: Application.put_env(:kitsunebi, key, value)

{:ok, _} = Application.ensure_all_started(:kitsunebi)
ip = {127, 0, 0, 1}

{:ok, supervisor} =
  Supervisor.start_link(
    [Lan.listener([dir: Path.join(dir, "id"), ip: ip], String.to_integer(port))],
    strategy: :one_for_one
  )

[{_, pid, _, _}] = Supervisor.which_children(supervisor)
{:ok, {_, actual}} = ThousandIsland.listener_info(pid)

{:ok, _} =
  Supervisor.start_child(
    supervisor,
    {Lan, [worker: bin, ip: ip, host: host, port: actual, interfaces: [interface]]}
  )

size = 2_097_883

if role == "a" do
  {pub, _} = :crypto.generate_key(:eddsa, :ed25519)
  issuer = Passport.issuer(pub)
  name = "demo:chain"
  ns = Quota.bind(issuer, name)
  :ok = Store.set_public(ns, issuer, name, true)
  data = :binary.copy(<<47>>, size)
  {:ok, u} = Store.feed(Store.upload(ns, size), data)
  {:ok, %{hash: hash}} = Store.finish(u)
  {:ok, _} = Store.ref(ns, hash)
  IO.puts("ROOT " <> Base.encode16(hash, case: :lower))
end

IO.puts("READY #{actual}")

for line <- IO.stream(:stdio, :line), reduce: :ok do
  :ok ->
    case String.split(line) do
      ["export", hex] when role == "a" ->
        hash = Base.decode16!(hex, case: :lower)
        {:ok, ns} = Store.public_ns(hash)

        Store.stream(ns, hash, 0, size - 1)
        |> Stream.into(File.stream!(Path.join(dir, "source")))
        |> Stream.run()

      ["keep", hex] ->
        :ok =
          Lan.Relay.keep(
            Path.join(dir, "stage"),
            Base.decode16!(hex, case: :lower),
            size,
            600,
            size
          )

      ["withdraw", hex] ->
        :ok = Lan.Relay.withdraw(Base.decode16!(hex, case: :lower))
    end

    IO.puts("DONE")
end

Supervisor.stop(supervisor)

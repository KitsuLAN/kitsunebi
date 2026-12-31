# SPDX-License-Identifier: AGPL-3.0-or-later
unless Mix.env() == :test and is_nil(Process.whereis(Kitsunebi.Supervisor)),
  do: raise("use MIX_ENV=test mix run --no-start")

defmodule Survival do
  alias Kitsunebi.{Mirror, Passport, Quota, Release, Store}
  @name "bench:survival"

  def reply(value), do: IO.puts("DRILL " <> Jason.encode!(value))

  defp put(ns, data) do
    {:ok, u} = Store.feed(Store.upload(ns, byte_size(data)), data)
    {:ok, %{hash: hash}} = Store.finish(u)
    {:ok, _} = Store.ref(ns, hash)
    Base.encode16(hash, case: :lower)
  end

  defp local!("http://127.0.0.1:" <> port = url) do
    true = String.to_integer(port) in 1..65535
    url
  end

  def command(%{"publish" => seq, "urls" => urls}, issuer, key) when is_binary(key) do
    ns = Quota.bind(issuer, @name)
    :ok = Store.set_public(ns, issuer, @name, true)
    data = for i <- 0..(2 * 1024 * 1024 + 730), into: <<>>, do: <<rem(i + seq, 251)>>
    file = %{path: "fixture", size: byte_size(data), blake3: put(ns, data)}

    manifest =
      Jason.encode!(%{
        format: "kitsunebi-release/1",
        name: "suite",
        version: to_string(seq),
        files: [file],
        includes: []
      })

    claims = %{
      "iss" => issuer,
      "namespace" => @name,
      "seq" => seq,
      "iat" => System.system_time(:second)
    }

    sources = Map.put(claims, "sources", Enum.map(urls, &local!/1))
    {:ok, ^seq} = Release.put_sources(Passport.sign(sources, key, "kitsunebi-sources"))

    pointer =
      Map.merge(claims, %{
        "name" => "suite",
        "manifest" => put(ns, manifest),
        "withdrawn" => false
      })

    {:ok, ^seq} = Release.put(Passport.sign(pointer, key, "kitsunebi-release"))
    seq
  end

  def command(%{"sync" => url}, issuer, nil) do
    Application.put_env(:kitsunebi, :follow, [issuer <> "@" <> local!(url)])
    :ok = Mirror.sync(issuer, [url])
    Release.seq(Quota.bind(issuer, @name), "suite")
  end
end

[dir, role] = System.argv()

{issuer, key} =
  if role == "origin" do
    {pub, key} = :crypto.generate_key(:eddsa, :ed25519)
    {Kitsunebi.Passport.issuer(pub), key}
  else
    {role, nil}
  end

File.mkdir_p!(dir)

for {k, v} <- [
      data_dir: dir,
      traffic_dir: dir,
      port: nil,
      probe_scheduler: false,
      snapshot_scheduler: false,
      mirror_interval_ms: :infinity,
      trusted_issuers: if(key, do: [issuer], else: [])
    ] do
  Application.put_env(:kitsunebi, k, v)
end

{:ok, _} = Application.ensure_all_started(:kitsunebi)

{:ok, server} =
  Bandit.start_link(plug: Kitsunebi.HTTP.Router, ip: {127, 0, 0, 1}, port: 0, startup_log: false)

{:ok, {_, port}} = ThousandIsland.listener_info(server)
Survival.reply(%{issuer: issuer, url: "http://127.0.0.1:#{port}"})

for line <- IO.stream(:stdio, :line) do
  case Jason.decode!(line) do
    %{"lan_only" => identity} ->
      :ok = Supervisor.stop(server)

      %{start: {module, fun, args}} =
        Kitsunebi.Lan.listener([dir: identity, ip: {127, 0, 0, 1}], 0)

      {:ok, lan} = apply(module, fun, args)
      {:ok, {_, tls_port}} = ThousandIsland.listener_info(lan)
      Survival.reply(tls_port)

    request ->
      Survival.reply(Survival.command(request, issuer, key))
  end
end

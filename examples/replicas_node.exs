# SPDX-License-Identifier: AGPL-3.0-or-later
# Local child of replicas_test.py, one real BEAM and SQLite index per node.
unless Mix.env() == :test and
         not Enum.any?(System.get_env(), fn {k, _} -> String.starts_with?(k, "KITSUNEBI_") end),
       do: raise("isolated test only")

defmodule FaultRouter do
  def init(opts), do: opts

  def call(conn, _) do
    if conn.request_path == Application.get_env(:kitsunebi, :trial_fault) do
      :ets.update_counter(:faults, :count, 1)
      Plug.Conn.send_resp(conn, 200, "wrong bytes")
    else
      conn
      |> Plug.Conn.register_before_send(fn sent ->
        if sent.method == "GET" and sent.request_path =~ ~r|^/v1/public/[0-9a-f]{64}$| do
          for size <- Plug.Conn.get_resp_header(sent, "content-length") do
            sec = System.monotonic_time(:second)

            :ets.update_counter(
              :faults,
              {:bytes, sec},
              String.to_integer(size),
              {{:bytes, sec}, 0}
            )
          end
        end

        sent
      end)
      |> Kitsunebi.HTTP.Router.call([])
    end
  end
end

:ets.new(:faults, [:named_table, :public])
:ets.insert(:faults, {:count, 0})

alias Kitsunebi.{Mirror, Passport, Quota, Release, Store}
dir = System.fetch_env!("TRIAL_DATA")
url = System.fetch_env!("TRIAL_URL")
origin = System.fetch_env!("TRIAL_ORIGIN")
Application.put_env(:kitsunebi, :data_dir, dir)
Application.put_env(:kitsunebi, :public_url, url)
{pub, priv} = :crypto.generate_key(:eddsa, :ed25519)
key = System.get_env("TRIAL_ISSUER", Passport.issuer(pub))
if origin == url, do: Application.put_env(:kitsunebi, :trusted_issuers, [key])
mirrors = String.split(System.fetch_env!("TRIAL_MIRRORS"), ",")

Application.put_env(:kitsunebi, :release_groups, %{
  key => %{"origin" => origin, "mirrors" => mirrors, "copies" => 2}
})

{:ok, _} = Application.ensure_all_started(:kitsunebi)

{:ok, _} =
  Bandit.start_link(plug: FaultRouter, ip: {127, 0, 0, 1}, port: URI.parse(url).port)

reply = fn obj -> IO.puts("K941 " <> Jason.encode!(obj)) end
reply.(key)
ns = Quota.bind(key, "trial")

put = fn data ->
  {:ok, up} = Store.feed(Store.upload(ns, byte_size(data)), data)
  {:ok, %{hash: hash}} = Store.finish(up)
  {:ok, _} = Store.ref(ns, hash)
  Base.encode16(hash, case: :lower)
end

for line <- IO.stream(:stdio, :line) do
  result =
    case Jason.decode!(line) do
      ["sync"] ->
        Mirror.sync_all()

      ["auto"] ->
        Application.put_env(:kitsunebi, :mirror_interval_ms, 500)
        send(Mirror, :sync)
        :ok

      ["names", count] ->
        Stream.iterate(0, &(&1 + 1))
        |> Stream.map(&("release-" <> to_string(&1)))
        |> Stream.filter(fn name ->
          hd(Kitsunebi.ReleaseGroup.rank(mirrors, %{issuer: key, namespace: "trial", name: name})) ==
            hd(mirrors)
        end)
        |> Enum.take(count)

      ["fault", hash] ->
        Application.put_env(:kitsunebi, :trial_fault, if(hash, do: "/v1/public/" <> hash))

      ["faults"] ->
        :ets.lookup_element(:faults, :count, 2)

      ["peak"] ->
        Enum.max(for({{:bytes, _}, n} <- :ets.tab2list(:faults), do: n), fn -> 0 end)

      ["report"] ->
        Kitsunebi.ReleaseGroup.report()

      ["usage"] ->
        Quota.get(key)

      ["limit", size] ->
        Quota.configure(key, size, [])

      ["publish", name, seq, size] when origin == url ->
        :ok = Store.set_public(ns, key, "trial", true)

        sources =
          Passport.sign(
            %{
              "iss" => key,
              "namespace" => "trial",
              "sources" => [origin | mirrors],
              "seq" => 1,
              "iat" => 1
            },
            priv,
            "kitsunebi-sources"
          )

        {:ok, 1} = Release.put_sources(sources)
        hash = if size > 0, do: put.(:crypto.strong_rand_bytes(size))

        manifest =
          if hash do
            child =
              put.(
                Jason.encode!(%{
                  format: "kitsunebi-release/1",
                  name: "dep",
                  version: "1",
                  files: [%{path: "demo", blake3: hash, size: size}]
                })
              )

            put.(
              Jason.encode!(%{
                format: "kitsunebi-release/1",
                name: name,
                version: to_string(seq),
                includes: [child],
                files: [%{path: "marker", size: 1, blake3: put.("x")}]
              })
            )
          end

        token =
          Passport.sign(
            %{
              "iss" => key,
              "namespace" => "trial",
              "name" => name,
              "seq" => seq,
              "manifest" => manifest,
              "withdrawn" => is_nil(hash),
              "iat" => System.system_time(:second)
            },
            priv,
            "kitsunebi-release"
          )

        {:ok, ^seq} = Release.put(token)
        %{token: token, hash: hash}
    end

  reply.(result)
end

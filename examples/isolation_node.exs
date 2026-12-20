# SPDX-License-Identifier: AGPL-3.0-or-later
unless Mix.env() == :test and
         not Enum.any?(System.get_env(), fn {k, _} -> String.starts_with?(k, "KITSUNEBI_") end),
       do: raise("isolated test only")

alias Kitsunebi.{Passport, Quota, Replication, Bandwidth, Index}
dir = System.fetch_env!("ISOLATION_DIR")
Application.put_env(:kitsunebi, :data_dir, dir)
Application.put_env(:kitsunebi, :shard_layout, :packed)
reply = fn obj -> IO.puts("K95 " <> Jason.encode!(obj)) end
keys = Jason.decode!(IO.read(:stdio, :line))

users =
  if keys == [] do
    false = File.exists?(Path.join(dir, "index.sqlite3"))

    for _ <- 1..2 do
      {pub, secret} = :crypto.generate_key(:eddsa, :ed25519)
      issuer = Passport.issuer(pub)
      now = System.system_time(:second)

      tokens =
        for {action, fields} <- [
              {"cas:upload", %{"namespace" => "demo", "max_bytes" => 2_000_000}},
              {"cas:download", %{"namespace" => "demo", "resource" => "*"}},
              {"node:usage", %{}},
              {"node:settings", %{}},
              {"node:stats", %{}}
            ],
            into: %{} do
          {action,
           Passport.sign(
             Map.merge(fields, %{
               "iss" => issuer,
               "action" => action,
               "iat" => now,
               "exp" => now + 600
             }),
             secret
           )}
        end

      Map.put(tokens, "issuer", issuer)
    end
  else
    []
  end

issuers = if keys == [], do: Enum.map(users, & &1["issuer"]), else: keys
Application.put_env(:kitsunebi, :trusted_issuers, issuers)
{:ok, _} = Application.ensure_all_started(:kitsunebi)

if keys == [] do
  for {key, i} <- Enum.with_index(issuers, 1) do
    Quota.configure(key, i * 2_000_000, [])
    Replication.configure(key, if(i == 1, do: "keep", else: "standard"), nil)

    Bandwidth.set(key, %{
      weight: i + 1,
      incoming_bytes_per_second: nil,
      outgoing_bytes_per_second: i * 10_000_000
    })
  end
end

{:ok, pid} = Bandit.start_link(plug: Kitsunebi.HTTP.Router, ip: {127, 0, 0, 1}, port: 0)
{:ok, {_, port}} = ThousandIsland.listener_info(pid)
reply.([port, users])

case IO.read(:stdio, :line) do
  "pause\n" ->
    Index.transaction(fn q ->
      q.("UPDATE publisher_quotas SET max_bytes=0 WHERE issuer=?1", [hd(issuers)])
      reply.("paused")
      Process.sleep(:infinity)
    end)

  "stop\n" ->
    :ok = Application.stop(:kitsunebi)
end

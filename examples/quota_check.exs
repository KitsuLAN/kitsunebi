# SPDX-License-Identifier: AGPL-3.0-or-later
unless Mix.env() == :test and
         not Enum.any?(System.get_env(), fn {name, _} ->
           String.starts_with?(name, "KITSUNEBI_")
         end),
       do: raise("isolated MIX_ENV=test required")

alias Kitsunebi.{Index, Passport, Store}
false = File.exists?(Application.fetch_env!(:kitsunebi, :data_dir))

[admin, a, b] =
  for _ <- 1..3 do
    {pub, private} = :crypto.generate_key(:eddsa, :ed25519)
    %{issuer: Passport.issuer(pub), key: private}
  end

Application.put_env(:kitsunebi, :admin_issuers, [admin.issuer])
Application.put_env(:kitsunebi, :trusted_issuers, [a.issuer, b.issuer])
Mix.Task.run("app.start")

for round <- 1..2 do
  {:ok, pid} = Bandit.start_link(plug: Kitsunebi.HTTP.Router, ip: {127, 0, 0, 1}, port: 0)
  {:ok, {_, port}} = ThousandIsland.listener_info(pid)

  request = fn who, action, method, path, fields, body ->
    now = System.system_time(:second)

    token =
      Passport.sign(
        Map.merge(
          %{"iss" => who.issuer, "action" => action, "iat" => now, "exp" => now + 60},
          fields
        ),
        who.key
      )

    Req.request!(
      method: method,
      url: "http://127.0.0.1:#{port}/v1/" <> path,
      body: body,
      headers: [{"authorization", "Bearer " <> token}],
      retry: false,
      redirect: false,
      decode_body: false
    )
  end

  upload = fn who, data ->
    request.(
      who,
      "cas:upload",
      :put,
      "ns/test/blob",
      %{"namespace" => "test", "max_bytes" => 1_000_000},
      data
    )
  end

  if round == 1 do
    %{status: 200} =
      request.(
        admin,
        "node:settings",
        :put,
        "node/quotas",
        %{},
        Jason.encode!(%{issuer: a.issuer, max_bytes: 8})
      )

    %{status: 201} = upload.(a, "same")
    %{status: 201} = upload.(b, "same")
    4 = Store.live_bytes()

    %{201 => 1, 507 => 15} =
      1..16
      |> Task.async_stream(fn i -> upload.(a, <<i::32>>).status end, max_concurrency: 16)
      |> Enum.map(fn {:ok, code} -> code end)
      |> Enum.frequencies()

    %{status: 201} = upload.(b, "other")
  end

  %{status: 507} = upload.(a, "extra")
  %{status: 201} = upload.(a, "same")

  for {owner, bytes} <- [{a, 8}, {b, 9}] do
    %{status: 200, body: json} = request.(owner, "node:usage", :get, "node/quota", %{}, "")
    %{"used_bytes" => ^bytes, "files" => 2} = Jason.decode!(json)

    [[^bytes]] =
      Index.query("SELECT sum(size) FROM objects WHERE on_node=1 AND ns=?1", [
        Index.ns_key(owner.issuer, "test")
      ])
  end

  [["ok"]] = Index.query("PRAGMA integrity_check")
  IO.puts("round #{round}: HTTP and SQLite OK")
  GenServer.stop(pid)

  if round == 1 do
    :ok = Application.stop(:kitsunebi)
    {:ok, _} = Application.ensure_all_started(:kitsunebi)
  end
end

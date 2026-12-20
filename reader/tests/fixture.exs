# SPDX-License-Identifier: AGPL-3.0-or-later
unless Mix.env() == :test and
         not Enum.any?(System.get_env(), fn {name, _} ->
           String.starts_with?(name, "KITSUNEBI_")
         end),
       do: raise("isolated MIX_ENV=test required")

dir = System.fetch_env!("READER_FIXTURE")
false = File.exists?(Path.join(dir, "index.sqlite3"))
Application.put_env(:kitsunebi, :data_dir, dir)
packed = System.get_env("READER_PACKED") == "1"
if packed, do: Application.put_env(:kitsunebi, :shard_layout, :packed)
s3 = System.get_env("READER_TEST_S3")

if s3 do
  %{"endpoint" => endpoint, "id" => id, "secret" => secret} = Jason.decode!(s3)
  true = String.starts_with?(endpoint, "http://127.0.0.1:")

  Application.put_env(:kitsunebi, :s3,
    endpoint: endpoint,
    access_key_id: id,
    secret_access_key: secret,
    region: "garage",
    bucket: "fixture",
    prefix: "node"
  )
end

Mix.Task.run("app.start")

alias Kitsunebi.{Index, Passport, Store, Snapshots}
ns = "fixture:project"

[a, b] =
  for _ <- 1..2 do
    {pub, key} = :crypto.generate_key(:eddsa, :ed25519)
    issuer = Passport.issuer(pub)
    %{issuer: issuer, key: key, id: Index.ns_key(issuer, ns)}
  end

Application.put_env(:kitsunebi, :trusted_issuers, [a.issuer, b.issuer])
Application.put_env(:kitsunebi, :admin_issuers, [a.issuer])
File.write!(Path.join(dir, "issuers"), "#{a.issuer}\n#{b.issuer}\n")
now = System.system_time(:second)

sign = fn owner, fields ->
  Passport.sign(
    Map.merge(
      %{
        "iss" => owner.issuer,
        "namespace" => ns,
        "iat" => now - 120,
        "exp" => now + 600,
        "action" => "cas:download",
        "resource" => "*"
      },
      fields
    ),
    owner.key
  )
end

put = fn id, bytes ->
  {:ok, up} = Store.feed(Store.upload(id, 5_000_000), bytes)
  {:ok, %{hash: hash}} = Store.finish(up)
  {hash, Base.encode16(hash, case: :lower)}
end

data = :crypto.strong_rand_bytes(3_000_000)
{hash, hex} = put.(a.id, data)
{_, empty} = put.(a.id, "")

small =
  if packed do
    entries = for bytes <- ["prefix", "small"], do: {Kitsunebi.Native.blake3_hash(bytes), bytes}
    {:ok, [_, %{hash: tiny}]} = Store.put_batch(a.id, entries)
    [[6]] = Index.query("SELECT offset % 4096 FROM chunks WHERE hash=?1", [{:blob, tiny}])
    Base.encode16(tiny, case: :lower)
  else
    elem(put.(a.id, "small"), 1)
  end

{_, other} = put.(b.id, binary_part(data, 0, 2_000_000) <> "different")

{_, manifest} =
  put.(
    a.id,
    Jason.encode!(%{
      format: "kitsunebi-release/1",
      name: "reader",
      version: "1",
      files: [%{path: "demo", size: byte_size(data), blake3: hex}]
    })
  )

{:created, _} =
  Snapshots.publish(a.id, "main", %{"sub" => "owner", "resource" => "blake3:" <> manifest}, %{
    "operation" => "first",
    "expected" => 0,
    "manifest" => manifest
  })

:ok = Store.set_public(b.id, b.issuer, ns, true)
{:ok, _} = Store.ref(b.id, Base.decode16!(other, case: :lower))

[[boundary]] =
  Index.query("SELECT start FROM object_chunks WHERE ns=?1 AND object=?2 AND idx=1", [
    a.id,
    {:blob, hash}
  ])

{:ok, pid} = Bandit.start_link(plug: Kitsunebi.HTTP.Router, ip: {127, 0, 0, 1}, port: 0)
{:ok, {_, port}} = ThousandIsland.listener_info(pid)

File.write!(
  Path.join(dir, "fixture.json"),
  Jason.encode!(%{
    port: port,
    ns: ns,
    hex: hex,
    other: other,
    shared: Base.encode16(Kitsunebi.Native.blake3_hash("public-only"), case: :lower),
    empty: empty,
    small: small,
    boundary: boundary,
    read: sign.(a, %{}),
    foreign: sign.(b, %{}),
    settings: sign.(a, %{"namespace" => nil, "resource" => nil, "action" => "node:settings"}),
    usage: sign.(a, %{"namespace" => nil, "resource" => nil, "action" => "node:usage"}),
    upload: sign.(a, %{"action" => "cas:upload", "resource" => nil}),
    scoped: sign.(a, %{"resource" => "blake3:" <> hex}),
    expired: sign.(a, %{"exp" => now - 90}),
    main: sign.(a, %{"action" => "snapshot:read", "branch" => "main", "resource" => nil}),
    draft: sign.(a, %{"action" => "snapshot:read", "branch" => "draft", "resource" => nil})
  })
)

cond do
  s3 ->
    alias Kitsunebi.{S3, Shards}
    old = for [id] <- Index.query("SELECT DISTINCT shard FROM chunks"), do: id
    true = old != []
    true = Enum.all?(old, &(not File.exists?(Shards.path(&1))))
    IO.puts("FIXTURE READY")
    "cold\n" = IO.gets("")
    Enum.each(old, &Shards.Cache.drop/1)
    0 = Shards.Cache.bytes()
    planned = Kitsunebi.ReadPool.read(fn q -> Store.stream(a.id, hash, 0, 4095, q) end)
    IO.puts("COLD")
    "move\n" = IO.gets("")
    0 = Shards.Cache.bytes()
    moved = Store.compact(1.01, 600)
    true = Enum.all?(old, &(&1 in moved and S3.exists?(S3.shard_key(&1))))
    IO.puts("RETAINED")
    "delete\n" = IO.gets("")
    Store.compact(0, 0)
    true = Enum.all?(old, &(S3.get_range(S3.shard_key(&1), 0, 1) == {:error, :not_found}))
    true = Enum.join(planned) == binary_part(data, 0, 4096)
    IO.puts("RETIRED")
    "stop\n" = IO.gets("")
    :ok = Application.stop(:kitsunebi)
    IO.puts("STOPPED")

  System.get_env("READER_TRAFFIC") == "1" ->
    shared = Index.ns_key(a.issuer, "fixture:public")
    :ok = Store.set_public(shared, a.issuer, "fixture:public", true)
    {common, _} = put.(shared, "public-only")
    {:ok, _} = Store.ref(shared, common)
    :ok = Store.copy(shared, b.id, common)
    {:ok, _} = Store.ref(b.id, common)
    IO.puts("FIXTURE READY")
    "stop\n" = IO.gets("")
    :ok = Application.stop(:kitsunebi)

  System.get_env("READER_FAULT") ->
    Code.require_file("faults.exs", __DIR__)
    ReaderFaults.run(dir, a.id)

  true ->
    # Only a sentinel in the isolated fixture directory, never a live shard.
    sentinel = 999_999_999
    File.write!(Kitsunebi.Shards.path(sentinel), "fixture", [:exclusive])
    IO.puts("FIXTURE READY")
    "locked\n" = IO.gets("")
    {:error, :retire_deferred} = Kitsunebi.Shards.delete(sentinel)
    IO.puts("DEFERRED")
    "unlocked\n" = IO.gets("")
    :ok = Kitsunebi.Shards.delete(sentinel)
    IO.puts("RETIRED")
    "stop\n" = IO.gets("")
    :ok = Application.stop(:kitsunebi)
end

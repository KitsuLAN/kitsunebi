# SPDX-License-Identifier: AGPL-3.0-or-later
unless Mix.env() == :test and
         not Enum.any?(System.get_env(), fn {k, _} -> String.starts_with?(k, "KITSUNEBI_") end),
       do: raise("use MIX_ENV=test without KITSUNEBI_* overrides")

defmodule PackBench do
  alias Kitsunebi.{Passport, Native}
  def init(opts), do: opts

  def call(conn, counters) do
    if conn.method in ["PUT", "POST"] do
      :atomics.add(counters, 1, 1)
      [size] = Plug.Conn.get_req_header(conn, "content-length")
      :atomics.add(counters, 2, String.to_integer(size))
    end

    Kitsunebi.HTTP.Router.call(conn, Kitsunebi.HTTP.Router.init([]))
  end

  def run do
    bin = Path.expand("../kitsunebi-core/http/target/release/kn-pack")
    true = File.regular?(bin)

    root =
      Path.join(System.tmp_dir!(), "kn-pack-" <> Base.encode16(:crypto.strong_rand_bytes(12)))

    File.mkdir!(root)

    try do
      Application.put_env(:kitsunebi, :data_dir, Path.join(root, "node"))
      Application.put_env(:kitsunebi, :disk_reserve_bytes, 8 * 1024 * 1024 * 1024)
      Application.put_env(:kitsunebi, :shard_layout, :packed)
      Mix.Task.run("app.start")
      {pub, key} = :crypto.generate_key(:eddsa, :ed25519)
      issuer = Passport.issuer(pub)
      Application.put_env(:kitsunebi, :trusted_issuers, [issuer])
      ns = "bench:pack"
      now = System.system_time(:second)

      sign = fn fields ->
        Passport.sign(
          Map.merge(
            %{"iss" => issuer, "namespace" => ns, "iat" => now, "exp" => now + 1800},
            fields
          ),
          key
        )
      end

      up = sign.(%{"action" => "cas:upload", "max_bytes" => 16 * 1024 * 1024})
      read = sign.(%{"action" => "cas:download", "resource" => "*"})
      counts = :atomics.new(2, [])
      {:ok, pid} = Bandit.start_link(plug: {__MODULE__, counts}, ip: {127, 0, 0, 1}, port: 0)
      {:ok, {_, port}} = ThousandIsland.listener_info(pid)
      base = "http://127.0.0.1:#{port}"
      tree = Path.join(root, "tree")
      File.mkdir!(tree)
      for i <- 1..10000, do: File.write!(Path.join(tree, "k#{i}"), <<i::64, 0::1984>>)
      File.write!(Path.join(tree, "duplicate"), <<1::64, 0::1984>>)
      File.write!(Path.join(tree, "empty"), "")
      file = Path.join(root, "demo.knf")
      {output, 0} = System.cmd(bin, ["create", tree, file])
      hash = String.trim(output)
      {<<1::64, 0::1984>>, 0} = System.cmd(bin, ["cat", file, hash, "duplicate"])

      send_pack = fn args, credentials ->
        :atomics.put(counts, 1, 0)
        :atomics.put(counts, 2, 0)

        {us, result} =
          :timer.tc(fn ->
            child = Port.open({:spawn_executable, bin}, [:binary, :exit_status, args: args])
            true = Port.command(child, credentials)
            collect(child, "")
          end)

        IO.puts(
          Jason.encode!(%{
            mode: hd(args),
            requests: :atomics.get(counts, 1),
            request_bytes: :atomics.get(counts, 2),
            us: us,
            result: result
          })
        )

        result
      end

      ^hash = send_pack.(["upload", file, hash, base, ns], [up, "\n"])
      1 = :atomics.get(counts, 1)
      data = File.read!(file)
      true = Native.blake3_hash(data) == Base.decode16!(hash, case: :lower)

      %{status: 200, body: ^data} =
        Req.get!(base <> "/v1/ns/" <> ns <> "/blob/" <> hash,
          headers: [{"authorization", "Bearer " <> read}],
          decode_body: false,
          retry: false,
          redirect: false
        )

      for {name, expected} <- [
            {"duplicate", <<1::64, 0::1984>>},
            {"empty", ""},
            {"k2", <<2::64, 0::1984>>},
            {"k9999", <<9999::64, 0::1984>>}
          ] do
        %{status: 200, body: ^expected} =
          Req.get!(base <> "/v1/ns/" <> ns <> "/blob/" <> hash <> "/files/" <> name,
            headers: [{"authorization", "Bearer " <> read}],
            decode_body: false,
            retry: false,
            redirect: false
          )
      end

      ns2 = "bench:translations"
      key2 = Kitsunebi.Index.ns_key(issuer, ns2)

      up2 =
        sign.(%{"namespace" => ns2, "action" => "cas:upload", "max_bytes" => 16 * 1024 * 1024})

      manifest = send_pack.(["unpack", file, hash, base, ns2], [up2, "\n"])
      1 = :atomics.get(counts, 1)
      :not_found = Kitsunebi.Store.stat(key2, Native.blake3_hash(data))
      [[10002]] = Kitsunebi.Index.query("SELECT COUNT(*) FROM objects WHERE ns=?", [key2])

      write =
        sign.(%{
          "namespace" => ns2,
          "action" => "snapshot:write",
          "branch" => "main",
          "sub" => "bench",
          "resource" => "blake3:" <> manifest
        })

      view = sign.(%{"namespace" => ns2, "action" => "snapshot:read", "branch" => "main"})
      prefix = base <> "/v1/ns/" <> ns2

      %{status: 201} =
        Req.post!(prefix <> "/snapshots/main",
          auth: {:bearer, write},
          json: %{expected: 0, operation: "create", manifest: manifest},
          retry: false,
          receive_timeout: 60000
        )

      for name <- ["duplicate", "empty", "k1", "k10000"] do
        original = File.read!(Path.join(tree, name))

        %{status: 200, body: ^original} =
          Req.get!(prefix <> "/mounts/main/" <> name,
            auth: {:bearer, view},
            decode_body: false,
            retry: false
          )
      end

      import_files = fn f, h ->
        send_pack.(["import", f, h, base, ns, "2097152", "--check"], [up, "\n", read, "\n"])
        |> Jason.decode!()
      end

      %{"files" => 10002, "unique" => 10001, "uploaded" => 10001, "uploaded_bytes" => 2_560_000} =
        import_files.(file, hash)

      %{"present" => 10001, "uploaded" => 0} = import_files.(file, hash)
      3 = :atomics.get(counts, 1)
      File.write!(Path.join(tree, "k2"), "new")
      next = file <> ".v2"
      {h, 0} = System.cmd(bin, ["create", tree, next])

      %{"present" => 10000, "uploaded" => 1, "uploaded_bytes" => 3} =
        import_files.(next, String.trim(h))

      mounted = send_pack.(["mount", next, String.trim(h), base, ns2], [up2, "\n"])
      2 = :atomics.get(counts, 1)

      switch =
        sign.(%{
          "namespace" => ns2,
          "action" => "snapshot:write",
          "branch" => "main",
          "sub" => "bench",
          "resource" => "blake3:" <> mounted
        })

      %{status: 201} =
        Req.post!(prefix <> "/snapshots/main",
          auth: {:bearer, switch},
          json: %{expected: 1, operation: "switch", manifest: mounted},
          retry: false
        )

      for {suffix, original} <- [{"", "new"}, {"?revision=1", <<2::64, 0::1984>>}] do
        %{status: 200, body: ^original} =
          Req.get!(prefix <> "/mounts/main/k2" <> suffix,
            auth: {:bearer, view},
            decode_body: false,
            retry: false
          )
      end
    after
      Application.stop(:kitsunebi)
      File.rm_rf!(root)
    end
  end

  defp collect(child, acc) do
    receive do
      {^child, {:data, bytes}} -> collect(child, acc <> bytes)
      {^child, {:exit_status, 0}} -> String.trim(acc)
      {^child, {:exit_status, status}} -> raise "kn-pack failed #{status}"
    after
      120_000 -> raise "timeout"
    end
  end
end

PackBench.run()

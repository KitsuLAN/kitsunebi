# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.UpdatesTest do
  use ExUnit.Case, async: false
  import Plug.Test
  import Plug.Conn
  alias Kitsunebi.{Index, Passport, Store, Updates}
  alias Kitsunebi.HTTP.Router

  defp get(url, token \\ nil) do
    c = conn(:get, url)
    c = if token, do: put_req_header(c, "authorization", "Bearer " <> token), else: c
    Router.call(c, Router.init([]))
  end

  defp save(ns, data) do
    {:ok, u} = Store.feed(Store.upload(ns, byte_size(data)), data)
    {:ok, %{hash: hash}} = Store.finish(u)
    {:ok, _} = Store.ref(ns, hash)
    hash
  end

  setup %{test: test} do
    old = Application.get_env(:kitsunebi, :updates, [])
    issuers = Application.get_env(:kitsunebi, :trusted_issuers, [])

    on_exit(fn ->
      Application.put_env(:kitsunebi, :updates, old)
      Application.put_env(:kitsunebi, :trusted_issuers, issuers)
    end)

    {pub, key} = :crypto.generate_key(:eddsa, :ed25519)
    issuer = Passport.issuer(pub)
    Application.put_env(:kitsunebi, :trusted_issuers, [issuer])
    name = "update:#{System.unique_integer([:positive])}"
    ns = Index.ns_key(issuer, name)
    seed = Atom.to_string(test)
    a = for i <- 1..32768, into: <<>>, do: :crypto.hash(:sha256, [seed, <<i::32>>])
    <<first, rest::binary>> = a
    b = rest <> <<first>>
    %{ns: ns, name: name, issuer: issuer, key: key, a: save(ns, a), b: save(ns, b)}
  end

  test "disabled queue and catalog", c do
    Application.put_env(:kitsunebi, :updates, [])
    assert get("/v1/features/updates").status == 404
    assert {:error, :disabled} = Updates.enqueue(c.ns, c.a, c.b)
  end

  defp manifest(ns, files, children, size \\ 1_048_576) do
    save(
      ns,
      Jason.encode!(%{
        format: "kitsunebi-release/1",
        name: "demo",
        version: "1",
        files:
          Enum.map(files, fn {path, hash} ->
            %{path: path, size: size, blake3: Base.encode16(hash, case: :lower)}
          end),
        includes: Enum.map(children, &Base.encode16(&1, case: :lower))
      })
    )
  end

  test "pinned graphs deduplicate shared and renamed files and reject ambiguous paths", c do
    leaf = manifest(c.ns, [{"original", c.a}], [])
    old = manifest(c.ns, [], [leaf])
    changed = manifest(c.ns, [{"original", c.b}, {"second", c.b}, {"moved", c.a}], [])
    new = manifest(c.ns, [], [manifest(c.ns, [], [changed]), changed])

    assert {:ok,
            %{paths: 3, unique: 2, full_bytes: 2_097_152, data_bytes: 1_048_576, entries: entries}} =
             Kitsunebi.UpdatePlan.compare(c.ns, old, new)

    assert %{source: {previous, _}} = Enum.find(entries, &(&1.route == :full))
    assert previous == c.a
    bad = manifest(c.ns, [], [leaf, changed])
    assert {:error, :conflicting_path} = Kitsunebi.UpdatePlan.compare(c.ns, old, bad)
    missing = manifest(c.ns, [], [:crypto.strong_rand_bytes(32)])
    assert {:error, :missing_object} = Kitsunebi.UpdatePlan.compare(c.ns, old, missing)
  end

  @tag :tmp_dir
  test "tar hints follow reordered regular members without extracting them", %{tmp_dir: dir} do
    a = Path.join(dir, "a.tar")
    b = Path.join(dir, "b.tar")
    items = [{~c"one", "a"}, {~c"two", :binary.copy("b", 513)}]
    :ok = :erl_tar.create(String.to_charlist(a), items, [])
    :ok = :erl_tar.create(String.to_charlist(b), Enum.reverse(items), [])
    assert [{1536, 512, 513}, {512, 2048, 1}] == Kitsunebi.UpdateAnalyzer.Tar.spans(a, b)
    File.write!(a, "truncated")
    assert :skip == Kitsunebi.UpdateAnalyzer.Tar.spans(a, b)
  end

  if worker = System.get_env("KN_TEST_WORKER") do
    @worker worker
    alias Kitsunebi.Release
    defp hex(b), do: Base.encode16(b, case: :lower)

    defp wait(0), do: flunk("queue timeout")

    defp wait(n) do
      case Updates.status() do
        %{running: false, queued: 0, last: result} ->
          result

        _ ->
          Process.sleep(15)
          wait(n - 1)
      end
    end

    defp enable(options \\ []) do
      Application.put_env(:kitsunebi, :updates, [worker: @worker] ++ options)
    end

    defp publish(c, hash, seq) do
      data =
        Jason.encode!(%{
          format: "kitsunebi-release/1",
          name: "demo",
          version: to_string(seq),
          files: [%{path: "file", size: 1_048_576, blake3: hex(hash)}]
        })

      publish_manifest(c, save(c.ns, data), seq)
    end

    defp publish_manifest(c, manifest, seq) do
      token =
        Passport.sign(
          %{
            "iss" => c.issuer,
            "namespace" => c.name,
            "name" => "demo",
            "seq" => seq,
            "manifest" => manifest && hex(manifest),
            "withdrawn" => is_nil(manifest),
            "iat" => System.system_time(:second)
          },
          c.key,
          "kitsunebi-release"
        )

      assert {:ok, ^seq} = Release.put(token)
    end

    defmodule InvalidAnalyzer do
      @behaviour Kitsunebi.UpdateAnalyzer
      def spans(_, _), do: [{0, 0, 20}, {0, 10, 20}]
    end

    defmodule Rotate do
      @behaviour Kitsunebi.UpdateAnalyzer
      def spans(a, b) do
        size = File.stat!(a).size
        ^size = File.stat!(b).size
        [{1, 0, size - 1}, {0, size - 1, 1}]
      end
    end

    test "format hints are optional and only win when smaller", c do
      enable()
      old = Application.get_env(:kitsunebi, :update_analyzers, [])
      on_exit(fn -> Application.put_env(:kitsunebi, :update_analyzers, old) end)

      build = fn modules ->
        Application.put_env(:kitsunebi, :update_analyzers, modules)
        :ok = Updates.enqueue(c.ns, c.a, c.b)
        assert :ok == wait(600)
        {:ok, _, doc} = Updates.lookup(c.ns, c.a, c.b)
        doc.artifacts["knd1"].size
      end

      generic = build.([])
      assert generic == build.([InvalidAnalyzer])
      assert 118 == build.([InvalidAnalyzer, Rotate])
      assert generic > 118
    end

    test "rolling signatures cover short tails independently of the A/B catalog", c do
      enable()
      :ok = Store.set_public(c.ns, c.issuer, c.name, true)
      b = save(c.ns, :binary.copy("r", 16_384 + 731))
      :ok = Updates.rolling(c.ns, b)
      assert :ok == wait(600)
      url = "/v1/public/#{hex(b)}/updates/#{hex(b)}/rolling"
      assert :not_found = Updates.lookup(c.ns, b, b)
      reply = get(url)
      assert reply.status == 200
      artifact = Jason.decode!(reply.resp_body)["artifacts"]["rolling"]
      assert artifact["size"] == 76
      path = url <> "/" <> artifact["blake3"] <> "/verified"
      assert get(path).status == 200
      assert get(url <> "/" <> hex(c.a) <> "/verified").status == 404
      Store.unref(c.ns, b)
      assert get(path).status == 404
    end

    test "bootstrap and short tail are scoped, independent of the legacy catalog", c do
      enable()
      :ok = Store.set_public(c.ns, c.issuer, c.name, true)
      a = save(c.ns, :binary.copy("a", 16_384 + 731))
      b = save(c.ns, :binary.copy("b", 16_384 + 731))
      :ok = Updates.bootstrap(c.ns, b)
      assert :ok == wait(600)
      :ok = Updates.range(c.ns, a, b, 16_384, 731)
      assert :ok == wait(600)
      assert {:error, :invalid} = Updates.range(c.ns, a, b, 1, 731)
      assert {:error, :invalid} = Updates.range(c.ns, a, b, 0, 2_097_153)
      assert :not_found = Updates.lookup(c.ns, a, b)
      assert :not_found = Updates.lookup(c.ns, b, b)
      base = "/v1/public/#{hex(b)}/updates/"
      path = base <> hex(a) <> "/range-16384-731"
      boot = base <> hex(b) <> "/bootstrap"
      assert get(path).status == 200
      index = boot <> "-index"
      reply = get(index)
      assert reply.status == 200
      artifact = Jason.decode!(reply.resp_body)["artifacts"]["bootstrap-index"]
      assert artifact["size"] == 100
      url = index <> "/" <> artifact["blake3"] <> "/verified"
      assert get(url).status == 200
      assert get(boot).status == 200
      Store.unref(c.ns, a)
      assert get(path).status == 404
      assert get(boot).status == 200
      [[used]] = Index.query("SELECT sum(size) FROM update_artifacts")
      enable(cache_bytes: used - 1)
      :ok = Updates.bootstrap(c.ns, b)
      assert :ok == wait(600)
      assert get(boot).status == 200
      assert get(index).status == 404
      enable()
      :ok = Updates.bootstrap(c.ns, b)
      assert :ok == wait(600)
      assert get(index).status == 200
      Store.unref(c.ns, b)
      assert get(boot).status == 404
      assert get(index).status == 404
      assert get(url).status == 404
      :ok = Updates.bootstrap(c.ns, c.a)
      assert :not_useful == wait(600)
    end

    defp transition(c) do
      Enum.find(Updates.Queue.releases(0), &(&1.namespace == c.name))
    end

    defp command(c, id, action, scope \\ "node:settings") do
      now = System.system_time(:second)

      token =
        Passport.sign(
          %{"iss" => c.issuer, "action" => scope, "iat" => now, "exp" => now + 60},
          c.key
        )

      conn(:post, "/v1/node/knd1/releases/#{id}/#{action}")
      |> put_req_header("authorization", "Bearer " <> token)
      |> Router.call(Router.init([]))
    end

    test "admin backfill, retry, cancellation and superseded IDs", c do
      original = Application.get_env(:kitsunebi, :admin_issuers, [])
      Application.put_env(:kitsunebi, :admin_issuers, [c.issuer])
      on_exit(fn -> Application.put_env(:kitsunebi, :admin_issuers, original) end)
      enable(automatic: false, cache_bytes: 0)
      :ok = Store.set_public(c.ns, c.issuer, c.name, true)
      publish(c, c.a, 1)
      publish(c, c.b, 2)
      assert %{id: id, state: "available"} = transition(c)
      assert command(c, id, "generate", "node:stats").status == 403
      assert command(c, id, "generate").status == 202
      assert {:error, :budget} = wait(600)
      assert %{state: "failed", failed: 1} = transition(c)
      enable(automatic: false, generate: false)
      assert command(c, id, "retry").status == 409
      enable(automatic: false)
      assert command(c, id, "retry").status == 202
      assert :ok = wait(600)
      assert %{state: "done", completed: 1, failed: 0} = transition(c)
      assert command(c, id, "retry").status == 409
      assert {:ok, _, %{artifacts: %{"knd1" => _}}} = Updates.lookup(c.ns, c.a, c.b)

      assert %{
               statistics: %{
                 patches: n,
                 potential_bytes: saved,
                 results: %{"budget" => %{count: failures}}
               }
             } = Updates.configuration()

      assert n > 0 and saved > 0 and failures > 0
      publish(c, c.a, 3)
      assert command(c, id, "generate").status == 409
      id = transition(c).id
      # Stop dispatch while testing queue transitions independently of worker speed.
      :ok = Supervisor.terminate_child(Kitsunebi.Supervisor, Updates)

      try do
        assert :ok = Updates.Queue.command(id, "generate")
        assert {:error, :busy} = Updates.Queue.command(id, "generate")
        assert :ok = Updates.Queue.command(id, "cancel")
      after
        {:ok, _} = Supervisor.restart_child(Kitsunebi.Supervisor, Updates)
      end

      assert %{state: "cancelled"} = transition(c)
      publish_manifest(c, nil, 4)
      assert is_nil(transition(c))
      assert command(c, id, "generate").status == 409
      assert %{running: false, queued: 0} = Updates.status()
    end

    test "priority, partial failure and retry preserve successful progress", c do
      enable(automatic: false)
      :ok = Store.set_public(c.ns, c.issuer, c.name, true)
      publish(c, c.a, 1)
      publish(c, c.b, 2)
      %{id: id} = transition(c)
      alias Kitsunebi.Updates.Queue
      :ok = Supervisor.terminate_child(Kitsunebi.Supervisor, Updates)

      try do
        assert :ok = Queue.command(id, "generate")
        smaller = save(c.ns, :binary.copy("s", 512))
        small = save(c.ns, :binary.copy("x", 512))
        {^id, job} = Queue.next()

        assert :planned =
                 Queue.stage(id, c.ns, [
                   %{source: {small, 512}, target: {smaller, 512}, route: :full},
                   %{source: {c.a, 1_048_576}, target: {c.b, 1_048_576}, route: :full}
                 ])

        :ok = Queue.finish(id, job, :planned, 1)
        {^id, first} = Queue.next()
        assert first == {c.ns, c.a, c.b, :auto_delta}
        :ok = Queue.finish(id, first, :ok, 2)
        {^id, other} = Queue.next()
        :ok = Queue.finish(id, other, {:error, :worker}, 3)
        assert %{state: "failed", completed: 1, failed: 1} = transition(c)
        :ok = Queue.command(id, "retry")
        assert {^id, ^other} = Queue.next()
        assert %{remaining: 1, completed: 1} = transition(c)
        :ok = Queue.command(id, "cancel")
      after
        {:ok, _} = Supervisor.restart_child(Kitsunebi.Supervisor, Updates)
      end
    end

    @tag timeout: 120_000
    test "400 distinct targets survive restart, no truncation at queue size two", c do
      enable(queue: 2)
      :ok = Store.set_public(c.ns, c.issuer, c.name, true)
      base = for i <- 1..256, into: <<>>, do: :crypto.hash(:sha256, <<"fixture", i::32>>)
      old = save(c.ns, base)

      files =
        for i <- 1..400 do
          <<_::16, rest::binary>> = base
          {Integer.to_string(i), save(c.ns, <<i::16, rest::binary>>)}
        end

      a = manifest(c.ns, Enum.map(files, fn {path, _} -> {path, old} end), [], byte_size(base))
      b = manifest(c.ns, files, [], byte_size(base))
      started = System.monotonic_time(:millisecond)
      publish_manifest(c, a, 1)
      publish_manifest(c, b, 2)
      assert wait_for_progress(c.ns, 500)
      :ok = Supervisor.terminate_child(Kitsunebi.Supervisor, Updates)
      enable(generate: false)
      {:ok, _} = Supervisor.restart_child(Kitsunebi.Supervisor, Updates)
      assert %{running: false, queued: n} = Updates.status()
      assert n > 0 and n < 400
      enable(automatic: false, queue: 2)
      :ok = Supervisor.terminate_child(Kitsunebi.Supervisor, Updates)
      {:ok, _} = Supervisor.restart_child(Kitsunebi.Supervisor, Updates)
      assert wait(5000) in [:ok, :cached]

      [[count, bytes]] =
        Index.query(
          "SELECT count(*),sum(size) FROM update_artifacts WHERE ns=? AND kind='knd1'",
          [c.ns]
        )

      assert count == 400
      assert %{state: "done", completed: 400, remaining: 0, failed: 0} = transition(c)

      IO.puts(
        "KND1 targets=#{count} remaining_at_restart=#{n} bytes=#{bytes} elapsed_ms=#{System.monotonic_time(:millisecond) - started}"
      )
    end

    defp wait_for_progress(_, 0), do: false

    defp wait_for_progress(ns, n) do
      case Index.query("SELECT completed FROM update_jobs WHERE ns=? AND planned=1", [ns]) do
        [[count]] when count >= 5 ->
          true

        _ ->
          Process.sleep(5)
          wait_for_progress(ns, n - 1)
      end
    end

    test "bundled worker waits for opt-in, disabling keeps existing patches", c do
      enable(automatic: false)
      on_exit(fn -> Index.query("DELETE FROM settings WHERE name='automatic_knd1'") end)
      :ok = Store.set_public(c.ns, c.issuer, c.name, true)
      old = manifest(c.ns, [{"file", c.a}], [])
      new = manifest(c.ns, [{"file", c.b}], [])
      Updates.published(c.ns, old, new)
      assert %{running: false, queued: 0} = Updates.status()
      assert :not_found = Updates.lookup(c.ns, c.a, c.b)
      assert {:ok, %{automatic: true}} = Updates.set_automatic(true)
      Updates.published(c.ns, old, new)
      assert :ok == wait(600)
      assert {:ok, %{automatic: false}} = Updates.set_automatic(false)
      assert {:ok, _, %{artifacts: %{"knd1" => _}}} = Updates.lookup(c.ns, c.a, c.b)
    end

    test "public release skips automatic artifacts after base unref", c do
      enable()
      :ok = Store.set_public(c.ns, c.issuer, c.name, true)
      old = manifest(c.ns, [{"file", c.a}], [])
      new = manifest(c.ns, [{"file", c.b}], [])
      Store.unref(c.ns, c.a)
      Updates.published(c.ns, old, new)
      assert :unreferenced == wait(600)
      assert :not_found = Updates.lookup(c.ns, c.a, c.b)
    end

    test "nested releases and mirror replication with verified patch or full fallback", c do
      enable(mirror: true)
      :ok = Store.set_public(c.ns, c.issuer, c.name, true)
      old = manifest(c.ns, [], [manifest(c.ns, [{"file", c.a}], [])])
      new = manifest(c.ns, [], [manifest(c.ns, [{"file", c.b}], [])])
      Updates.published(c.ns, old, new)
      assert :ok == wait(600)

      assert {:ok, %{entries: [%{route: :delta}], data_bytes: bytes}} =
               Kitsunebi.UpdatePlan.compare(c.ns, old, new)

      assert bytes < 1_048_576
      wrong = "not a patch"

      assert :skip =
               Updates.restore(
                 c.ns,
                 {c.a, 1_048_576},
                 {c.b, 1_048_576},
                 {Kitsunebi.Native.blake3_hash(wrong), wrong}
               )

      path = "/v1/public/" <> hex(c.b)

      enable(mirror: true, generate: false)
      assert {:error, :disabled} = Updates.enqueue(c.ns, c.a, c.b)
      assert {:error, :disabled} = Updates.bootstrap(c.ns, c.b)
      assert {:error, :disabled} = Updates.rolling(c.ns, c.b)
      assert {:error, :disabled} = Updates.range(c.ns, c.a, c.b, 0, 16384)

      for mode <- [:valid, :corrupt, :legacy] do
        name = c.name <> Atom.to_string(mode)
        ns = Index.ns_key(c.issuer, name)
        caller = self()

        plug = fn conn, _ ->
          send(caller, {mode, conn.request_path})
          if String.ends_with?(conn.request_path, "/verified"), do: send(caller, {mode, :proof})

          cond do
            mode == :legacy and conn.request_path == "/v1/features/updates" ->
              send_resp(conn, 404, "")

            mode == :corrupt and String.ends_with?(conn.request_path, "/verified") ->
              reply = get(conn.request_path)
              <<head::binary-size(8), b, rest::binary>> = reply.resp_body
              send_resp(conn, 200, head <> <<Bitwise.bxor(b, 1)>> <> rest)

            true ->
              Router.call(conn, Router.init([]))
          end
        end

        {:ok, pid} =
          Bandit.start_link(plug: plug, ip: {127, 0, 0, 1}, port: 0, startup_log: false)

        {:ok, {_, port}} = ThousandIsland.listener_info(pid)

        for {root, seq} <- [{old, 1}, {new, 2}] do
          token =
            Passport.sign(
              %{
                "iss" => c.issuer,
                "namespace" => name,
                "name" => "demo",
                "seq" => seq,
                "manifest" => hex(root),
                "withdrawn" => false,
                "iat" => System.system_time(:second)
              },
              c.key,
              "kitsunebi-release"
            )

          {:ok, pointer} = Release.verify(token)

          assert :ok =
                   Kitsunebi.Mirror.replicate(pointer, token, ["http://127.0.0.1:#{port}"], nil)
        end

        assert_receive {^mode, "/v1/features/updates"}

        if mode == :legacy,
          do: refute_received({^mode, :proof}),
          else: assert_received({^mode, :proof})

        if mode == :valid do
          refute_received {^mode, ^path}
        else
          assert_received {^mode, ^path}
        end

        assert {:ok, %{size: 1_048_576, on_node: true}} = Store.stat(ns, c.b)
        assert :ok == wait(600)
        assert :not_found = Updates.lookup(ns, c.a, c.b)
        Supervisor.stop(pid)
      end
    end

    defp changed(c, n) do
      data = Store.stream(c.ns, c.b, 0, 1_048_575) |> Enum.join()
      save(c.ns, :binary.copy(<<0>>, n) <> binary_part(data, n, 1_048_576 - n))
    end

    test "direct patch across two skipped releases restores the pinned target and withdrawal clears bases",
         c do
      :ok = Store.set_public(c.ns, c.issuer, c.name, true)
      enable(bases: 3, automatic: false)
      third = changed(c, 10)
      fourth = changed(c, 20)
      publish(c, c.a, 1)
      publish(c, c.b, 2)
      publish(c, third, 3)
      enable(bases: 3)
      publish(c, fourth, 4)
      assert :ok == wait(600)
      assert %{completed: 3, failed: 0} = transition(c)
      assert {:ok, _, %{artifacts: %{"knd1" => patch}}} = Updates.lookup(c.ns, c.a, fourth)
      hash = Base.decode16!(patch.blake3, case: :lower)
      bytes = Store.stream(Updates.storage(c.ns), hash, 0, patch.size - 1) |> Enum.join()
      assert :ok = Updates.restore(c.ns, {c.a, 1_048_576}, {fourth, 1_048_576}, {hash, bytes})
      publish_manifest(c, nil, 5)
      assert [] == Index.query("SELECT root FROM update_bases WHERE ns=?", [c.ns])
    end

    test "history is bounded and repeated file pairs are scheduled once", c do
      enable(bases: 2, automatic: false)
      :ok = Store.set_public(c.ns, c.issuer, c.name, true)
      first = changed(c, 100)
      publish(c, first, 1)
      publish(c, c.a, 2)
      publish(c, c.a, 3)
      enable(bases: 2)
      publish(c, c.b, 4)
      assert :ok == wait(600)
      assert %{completed: 1, failed: 0} = transition(c)
      assert :not_found == Updates.lookup(c.ns, first, c.b)
      assert [[2]] == Index.query("SELECT count(*) FROM update_bases WHERE ns=?", [c.ns])
    end

    test "generation price can skip a release before running the worker", c do
      :ok = Store.set_public(c.ns, c.issuer, c.name, true)
      enable(bytes_per_ms: 2_000_000)
      publish(c, c.a, 1)
      publish(c, c.b, 2)
      assert :not_useful == wait(600)
      assert :not_found == Updates.lookup(c.ns, c.a, c.b)
    end

    test "managed cache replaces a less efficient patch and preserves its map", c do
      :ok = Store.set_public(c.ns, c.issuer, c.name, true)
      enable()
      data = Store.stream(c.ns, c.b, 0, 1_048_575) |> Enum.join()
      noise = for i <- 1..2048, into: <<>>, do: :crypto.hash(:sha256, <<i::32>>)
      second = save(c.ns, noise <> binary_part(data, 65536, 1_048_576 - 65536))

      third =
        save(
          c.ns,
          <<1, 2>> <> binary_part(noise, 2, 65534) <> binary_part(data, 65536, 1_048_576 - 65536)
        )

      publish(c, c.a, 1)
      publish(c, second, 2)
      assert :ok == wait(600)
      assert {:ok, _, %{artifacts: %{"knd1" => old}}} = Updates.lookup(c.ns, c.a, second)
      used = Updates.configuration().statistics.cache_bytes
      enable(evict: true, cache_bytes: used - old.size + 80)
      publish(c, third, 3)
      assert {:error, :budget} == wait(600)
      assert {:ok, _, %{artifacts: %{"knd1" => ^old}}} = Updates.lookup(c.ns, c.a, second)
      assert Updates.configuration().statistics.cache_bytes == used
      enable(evict: true, cache_bytes: used)
      assert :ok == Updates.command(transition(c).id, "retry")
      assert :ok == wait(600)
      assert {:ok, _, %{artifacts: %{"knd1" => new}}} = Updates.lookup(c.ns, second, third)
      assert new.size < old.size
      assert {:ok, _, %{artifacts: left}} = Updates.lookup(c.ns, c.a, second)
      assert Map.keys(left) == ["knm1"]
      assert Updates.configuration().statistics.cache_bytes <= used

      assert {:ok, %{refs: 0}} =
               Store.stat(Updates.storage(c.ns), Base.decode16!(old.blake3, case: :lower))
    end

    test "signed releases generate isolated artifacts, verify and expire", c do
      enable()
      assert get("/v1/features/updates").resp_body == "KNU1"
      :ok = Store.set_public(c.ns, c.issuer, c.name, true)
      publish(c, c.a, 1)
      publish(c, c.b, 2)
      assert :ok == wait(600)
      path = "/v1/public/#{hex(c.b)}/updates/#{hex(c.a)}"
      before_usage = Updates.configuration().statistics.usage
      response = get(path)
      assert response.status == 200
      %{"artifacts" => %{"knm1" => map, "knd1" => patch}} = Jason.decode!(response.resp_body)

      for {kind, artifact} <- [{"knm1", map}, {"knd1", patch}] do
        digest = artifact["blake3"]
        assert :not_found = Store.public_ns(Base.decode16!(digest, case: :lower))
        assert get("/v1/public/#{digest}/verified").status == 404
        reply = get(path <> "/#{kind}/#{digest}/verified")
        assert reply.status == 200
        assert get_resp_header(reply, "cache-control") == ["private, no-store"]
        <<size::little-64, _::binary>> = reply.resp_body
        assert size == artifact["size"]
      end

      url = path <> "/knd1/#{patch["blake3"]}/verified"

      assert 200 ==
               (conn(:get, url)
                |> put_req_header("range", "bytes=0-1")
                |> Router.call(Router.init([]))).status

      usage = Updates.configuration().statistics.usage
      assert usage.downloads == before_usage.downloads + 1
      assert Updates.Policy.demand(c.ns, c.a) == 2

      assert usage.saved_payload_bytes ==
               before_usage.saved_payload_bytes + 1_048_576 - patch["size"]

      Store.unref(c.ns, c.a)
      assert get(path).status == 404
      assert get(path <> "/knd1/#{patch["blake3"]}/verified").status == 404
      future = System.system_time(:second) + 8 * 86400
      assert Updates.prune(future) >= 2
      # Earlier cases can leave more than one batch of artifacts.
      Stream.repeatedly(fn -> Updates.prune(future) end) |> Enum.take_while(&(&1 == 256))

      assert {:ok, %{refs: 0}} =
               Store.stat(Updates.storage(c.ns), Base.decode16!(patch["blake3"], case: :lower))
    end

    test "map only, dual resource check and expiry of access", c do
      enable(work_bytes: 96 * 1024 * 1024)
      assert :ok = Updates.enqueue(c.ns, c.a, c.b)
      assert :duplicate = Updates.enqueue(c.ns, c.a, c.b)
      assert :ok == wait(600)
      assert :ok = Updates.enqueue(c.ns, c.a, c.b, :map)
      assert :ok == wait(600)
      now = System.system_time(:second)

      token = fn resource, exp ->
        Passport.sign(
          %{
            "iss" => c.issuer,
            "namespace" => c.name,
            "sub" => "1",
            "action" => "cas:download",
            "resource" => resource,
            "iat" => now - 600,
            "exp" => exp
          },
          c.key
        )
      end

      url = "/v1/ns/#{c.name}/blob/#{hex(c.b)}/updates/#{hex(c.a)}"
      assert get("/v1/public/#{hex(c.b)}/updates/#{hex(c.a)}").status == 404
      enable()
      :ok = Updates.range(c.ns, c.a, c.b, 0, 1_048_576)
      assert :ok == wait(600)
      :ok = Updates.rolling(c.ns, c.b)
      assert :ok == wait(600)
      rolling = "/v1/ns/#{c.name}/blob/#{hex(c.b)}/updates/#{hex(c.b)}/rolling"
      assert get(rolling).status == 401
      assert get(rolling, token.("blake3:" <> hex(c.a), now + 300)).status == 403
      doc = get(rolling, token.("blake3:" <> hex(c.b), now + 300))
      assert doc.status == 200
      digest = Jason.decode!(doc.resp_body)["artifacts"]["rolling"]["blake3"]
      proof = rolling <> "/" <> digest <> "/verified"
      assert get(proof, token.("*", now - 100)).status == 401

      assert get_resp_header(get(proof, token.("*", now + 300)), "cache-control") == [
               "private, no-store"
             ]

      range_url = url <> "/range-0-1048576"
      assert get(range_url, token.("blake3:" <> hex(c.b), now + 300)).status == 403
      assert get(range_url, token.("*", now + 300)).status == 200
      assert get(range_url, token.("*", now - 100)).status == 401
      assert get(url).status == 401
      assert get(url, token.("blake3:" <> hex(c.b), now + 300)).status == 403
      doc = get(url, token.("*", now + 300))
      assert doc.status == 200
      artifacts = Jason.decode!(doc.resp_body)["artifacts"]
      assert Map.keys(artifacts) == ["knm1"]
      file = url <> "/knm1/#{artifacts["knm1"]["blake3"]}/verified"
      assert get(file, token.("*", now + 300)).status == 200
      assert get(file, token.("*", now - 100)).status == 401
      assert get(file, token.("blake3:" <> hex(c.a), now + 300)).status == 403
    end

    test "cancel, timeout, budget", c do
      enable()
      :ok = Updates.enqueue(c.ns, c.a, c.b)
      :ok = Updates.cancel(c.ns, c.a, c.b)
      assert {:error, :cancelled} == wait(600)
      enable(timeout_ms: 0)
      :ok = Updates.enqueue(c.ns, c.a, c.b)
      assert {:error, :timeout} == wait(600)
      enable(cache_bytes: 0)
      :ok = Updates.enqueue(c.ns, c.a, c.b)
      assert {:error, :budget} == wait(600)
      assert :not_found = Updates.lookup(c.ns, c.a, c.b)
    end
  end
end

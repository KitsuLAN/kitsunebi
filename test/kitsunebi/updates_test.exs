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

  setup do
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
    a = for i <- 1..32768, into: <<>>, do: :crypto.hash(:sha256, <<i::32>>)
    <<first, rest::binary>> = a
    b = rest <> <<first>>
    %{ns: ns, name: name, issuer: issuer, key: key, a: save(ns, a), b: save(ns, b)}
  end

  test "disabled queue and catalog", c do
    Application.put_env(:kitsunebi, :updates, [])
    assert get("/v1/features/updates").status == 404
    assert {:error, :disabled} = Updates.enqueue(c.ns, c.a, c.b)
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

      manifest = save(c.ns, data)

      token =
        Passport.sign(
          %{
            "iss" => c.issuer,
            "namespace" => c.name,
            "name" => "demo",
            "seq" => seq,
            "manifest" => hex(manifest),
            "withdrawn" => false,
            "iat" => System.system_time(:second)
          },
          c.key,
          "kitsunebi-release"
        )

      assert {:ok, ^seq} = Release.put(token)
    end

    test "signed releases generate isolated artifacts, verify and expire", c do
      enable()
      assert get("/v1/features/updates").resp_body == "KNU1"
      :ok = Store.set_public(c.ns, c.issuer, c.name, true)
      publish(c, c.a, 1)
      publish(c, c.b, 2)
      assert :ok == wait(600)
      path = "/v1/public/#{hex(c.b)}/updates/#{hex(c.a)}"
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

      Store.unref(c.ns, c.a)
      assert get(path).status == 404
      assert get(path <> "/knd1/#{patch["blake3"]}/verified").status == 404
      assert Updates.prune(System.system_time(:second) + 8 * 86400) >= 2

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

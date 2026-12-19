# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.BatchTest do
  use ExUnit.Case, async: false
  alias Kitsunebi.{Index, Native, Passport, Settings, Store}

  setup do
    {pub, key} = :crypto.generate_key(:eddsa, :ed25519)
    issuer = Passport.issuer(pub)
    ns = "batch:#{System.unique_integer([:positive])}"
    old = Application.get_env(:kitsunebi, :trusted_issuers, [])
    Application.put_env(:kitsunebi, :trusted_issuers, [issuer])
    on_exit(fn -> Application.put_env(:kitsunebi, :trusted_issuers, old) end)
    pid = start_supervised!({Bandit, plug: Kitsunebi.HTTP.Router, ip: {127, 0, 0, 1}, port: 0})
    {:ok, {_, port}} = ThousandIsland.listener_info(pid)
    now = System.system_time(:second)

    sign = fn fields ->
      Passport.sign(
        Map.merge(
          %{"namespace" => ns, "iss" => issuer, "iat" => now, "exp" => now + 300},
          fields
        ),
        key
      )
    end

    %{
      ns: Index.ns_key(issuer, ns),
      base: "http://127.0.0.1:#{port}/v1/ns/#{ns}",
      sign: sign,
      up: sign.(%{"action" => "cas:upload", "max_bytes" => 2_097_152}),
      read: sign.(%{"action" => "cas:download", "resource" => "*"})
    }
  end

  defp hash(data), do: Native.blake3_hash(data)
  defp hex(data), do: Base.encode16(hash(data), case: :lower)
  defp frame(items), do: IO.iodata_to_binary([<<"KNB1", length(items)::16>>, items])
  defp put(data), do: <<hash(data)::binary, byte_size(data)::32, data::binary>>

  defp result(data, status, body \\ ""),
    do: <<hash(data)::binary, status::16, byte_size(body)::32, body::binary>>

  defp request(c, path, token, body, method \\ :post, type \\ "application/octet-stream") do
    headers = if token, do: [{"authorization", "Bearer " <> token}], else: []

    Req.request!(
      url: c.base <> path,
      method: method,
      body: body,
      headers: [{"content-type", type} | headers],
      retry: false,
      redirect: false,
      decode_body: false
    )
  end

  defp batch(c, op, token, items) do
    response = request(c, "/batch/" <> op, token, frame(items))
    assert response.status == 200
    assert response.headers["cache-control"] == ["private, no-store"]
    response.body
  end

  test "mixed upload, selective retry, duplicate keys and single object interchange", c do
    a = <<0, 255, 1>>
    b = "good"
    bad = <<hash(b)::binary, 3::32, "bad">>
    large = :binary.copy("L", 65_537)

    assert batch(c, "upload", c.up, [put(a), bad, put(a), put(""), put(large)]) ==
             frame([
               result(a, 201),
               result(b, 422),
               result(a, 201),
               result("", 201),
               result(large, 413)
             ])

    assert Store.stat(c.ns, hash(b)) == :not_found
    assert Store.stat(c.ns, hash("bad")) == :not_found
    assert Store.stat(c.ns, hash(large)) == :not_found

    for _ <- 1..2 do
      assert batch(c, "upload", c.up, [put(b)]) == frame([result(b, 201)])
    end

    assert [[3]] = Index.query("SELECT COUNT(*) FROM objects WHERE ns=?1", [c.ns])
    assert request(c, "/blob/" <> hex(a), c.read, nil, :get).body == a
    assert request(c, "/blob", c.up, "single", :put).status == 201

    assert batch(c, "download", c.read, Enum.map([a, "missing", b, "", "single", a], &hash/1)) ==
             frame([
               result(a, 200, a),
               result("missing", 404),
               result(b, 200, b),
               result("", 200),
               result("single", 200, "single"),
               result(a, 200, a)
             ])
  end

  test "single resource and snapshot grants filter each address before looking it up", c do
    manifest =
      Jason.encode!(%{
        format: "kitsunebi-release/1",
        name: "demo",
        version: "1",
        files: [%{path: "a", blake3: hex("a"), size: 1}],
        includes: []
      })

    batch(c, "upload", c.up, Enum.map(["a", "b", manifest], &put/1))

    write =
      c.sign.(%{
        "action" => "snapshot:write",
        "branch" => "main",
        "resource" => "blake3:" <> hex(manifest),
        "sub" => "author"
      })

    assert request(
             c,
             "/snapshots/main",
             write,
             Jason.encode!(%{operation: "a", expected: 0, manifest: hex(manifest)})
           ).status == 201

    single = c.sign.(%{"action" => "cas:download", "resource" => "blake3:" <> hex("a")})
    main = c.sign.(%{"action" => "snapshot:read", "branch" => "main"})

    for token <- [single, main] do
      assert batch(c, "download", token, Enum.map(["b", "a", "absent"], &hash/1)) ==
               frame([result("b", 403), result("a", 200, "a"), result("absent", 403)])
    end

    other = c.sign.(%{"action" => "snapshot:read", "branch" => "draft"})
    assert batch(c, "download", other, [hash("a")]) == frame([result("a", 403)])
    assert request(c, "/batch/download", write, frame([hash("a")])).status == 403
    assert request(c, "/batch/upload", main, frame([put("x")])).status == 403
    assert request(c, "/batch/download?passport=" <> main, nil, frame([hash("a")])).status == 401
  end

  test "malformed envelopes and invalid grants never store a prefix", c do
    path = "/batch/upload"
    item = put("abc")

    for body <- [
          "",
          frame([]),
          frame([item]) <> "x",
          frame([item, <<1>>]),
          frame(List.duplicate(item, 129)),
          <<"KNB1", 1::16, 0::256, 0xFFFFFFFF::32>>
        ] do
      assert request(c, path, c.up, body).status == 400
    end

    for claims <- [%{}, %{"max_bytes" => -1}, %{"namespace" => "other", "max_bytes" => 100}] do
      token = c.sign.(Map.put(claims, "action", "cas:upload"))
      assert request(c, path, token, frame([item])).status == 403
    end

    token = c.sign.(%{"action" => "cas:upload", "max_bytes" => 5})
    assert request(c, path, token, frame([item, item])).status == 413
    assert request(c, path, c.up, frame([item]), :post, "text/plain").status == 415
    assert request(c, path, nil, frame([item])).status == 401
    assert request(c, "/batch/download", c.read, frame([item])).status == 400
    assert Store.stat(c.ns, hash("abc")) == :not_found
  end

  test "request and response limits, including repeated addresses", c do
    data = :binary.copy("z", 65536)
    items = List.duplicate(put(data), 32)
    assert request(c, "/batch/upload", c.up, frame(items ++ [put("1")])).status == 413
    assert request(c, "/batch/upload", c.up, frame(items ++ [put(data)])).status == 413
    assert batch(c, "upload", c.up, items) == frame(List.duplicate(result(data, 201), 32))

    assert batch(c, "download", c.read, List.duplicate(hash(data), 33)) ==
             frame(List.duplicate(result(data, 200, data), 32) ++ [result(data, 429)])

    assert batch(c, "download", c.read, [hash(data)]) == frame([result(data, 200, data)])
    big = data <> "x"
    assert request(c, "/blob", c.up, big, :put).status == 201
    assert batch(c, "download", c.read, [hash(big)]) == frame([result(big, 413)])
  end

  test "wrong object mapping fails closed without affecting other reads", c do
    batch(c, "upload", c.up, [put("first"), put("other")])
    # Simulate a bad index entry while the underlying chunk still verifies.
    [[chunk]] =
      Index.query("SELECT chunk FROM object_chunks WHERE ns=?1 AND object=?2", [
        c.ns,
        {:blob, hash("other")}
      ])

    [[original]] =
      Index.query("SELECT chunk FROM object_chunks WHERE ns=?1 AND object=?2", [
        c.ns,
        {:blob, hash("first")}
      ])

    replace = fn id ->
      Index.query("UPDATE object_chunks SET chunk=?1 WHERE ns=?2 AND object=?3", [
        {:blob, id},
        c.ns,
        {:blob, hash("first")}
      ])
    end

    try do
      replace.(chunk)

      assert batch(c, "download", c.read, [hash("first"), hash("other")]) ==
               frame([result("first", 503), result("other", 200, "other")])
    after
      replace.(original)
    end
  end

  test "expired and foreign passports cannot read a batch", c do
    body = frame([hash("x")])

    for {extra, status} <- [{%{"namespace" => "other"}, 403}, {%{"iat" => 1, "exp" => 2}, 401}] do
      token = c.sign.(Map.merge(%{"action" => "cas:download", "resource" => "*"}, extra))
      assert request(c, "/batch/download", token, body).status == status
    end
  end

  test "shared disk budget is checked before accepting new bytes", c do
    old = Settings.max_bytes()
    on_exit(fn -> Settings.put_max_bytes(old) end)
    Settings.put_max_bytes(1)
    assert request(c, "/batch/upload", c.up, frame([put("ab")])).status == 507
    assert Store.stat(c.ns, hash("ab")) == :not_found
  end
end

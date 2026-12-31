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
      issuer: issuer,
      name: ns,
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

  defp single_pack(name, data) do
    size = byte_size(name)
    off = 16 + 46 + size

    <<"KNF1", 1::32, 16::32, off::32, size::16, name::binary, off::64, byte_size(data)::32,
      hash(data)::binary, data::binary>>
  end

  test "KNF1 file URLs inherit access and range semantics from the container", c do
    data = "hello, world!"
    packed = single_pack("dir/мой файл", data)
    root = hex(packed)
    batch(c, "upload", c.up, [put(packed)])
    path = "/blob/" <> root <> "/files/dir/" <> URI.encode("мой файл")
    scoped = c.sign.(%{"action" => "cas:download", "resource" => "blake3:" <> root})
    other = c.sign.(%{"action" => "cas:download", "resource" => "blake3:" <> hex(data)})
    url = c.base <> path

    get = fn method, headers ->
      Req.request!(
        url: url,
        method: method,
        headers: [{"authorization", "Bearer " <> scoped} | headers],
        decode_body: false,
        retry: false,
        redirect: false
      )
    end

    assert request(c, path, nil, "", :get).status == 401
    assert request(c, path, other, "", :get).status == 403
    assert request(c, path <> "/bad", other, "", :get).status == 403
    assert request(c, path <> "x", scoped, "", :get).status == 404
    assert request(c, "/blob/" <> root <> "/files/%2E%2E/test", scoped, "", :get).status == 404
    resp = get.(:get, [])
    assert resp.status == 200 and resp.body == data
    assert resp.headers["content-length"] == ["13"]
    [etag] = resp.headers["etag"]
    assert etag == "\"" <> hex(data) <> "\""
    assert get.(:get, [{"if-none-match", etag}]).status == 304
    head = get.(:head, [])
    assert head.status == 200 and head.body == "" and head.headers["content-length"] == ["13"]
    partial = get.(:get, [{"range", "bytes=7-11"}])
    assert partial.status == 206 and partial.body == "world"
    assert partial.headers["content-range"] == ["bytes 7-11/13"]
    assert get.(:get, [{"range", "bytes=-3"}]).body == "ld!"
    assert get.(:get, [{"range", "bytes=13-"}]).status == 416
    public = String.replace(url, "/v1/ns/" <> c.name <> "/blob/", "/v1/public/")
    read = fn -> Req.get!(public, decode_body: false, retry: false) end
    assert read.().status == 404
    :ok = Store.set_public(c.ns, c.issuer, c.name, true)
    assert read.().status == 404
    Store.ref(c.ns, hash(packed))
    assert read.().body == data
    Store.unref(c.ns, hash(packed))
    assert read.().status == 404
  end

  test "KNF1 rejects malformed references and mismatched payloads before serving", c do
    empty = single_pack("x", "")
    good = single_pack("x", "ok")
    malformed = <<"KNF1", 1::32, 16::32, 99_999_999::32>>

    aliased =
      <<"KNF1", 1::32, 16::32, 63::32, 1::16, "x", 0::64, 4::32, hash("KNF1")::binary, "data">>

    corrupt = binary_part(good, 0, byte_size(good) - 2) <> "no"

    for {packed, code} <- [{empty, 200}, {malformed, 404}, {aliased, 404}, {corrupt, 503}] do
      batch(c, "upload", c.up, [put(packed)])
      result = request(c, "/blob/" <> hex(packed) <> "/files/x", c.read, "", :get)
      assert result.status == code
      assert result.body == ""
    end
  end

  test "KNH1 checks both grants and every hash, excludes damage and preserves positions", c do
    file = :crypto.strong_rand_bytes(256)
    hashes = [hash(file), hash("absent"), hash(file), hash("")]
    body = IO.iodata_to_binary(["KNH1", <<4::16>>, hashes])
    prefix = <<"KNH1", 4::16, hash(body)::binary>>

    post = fn read, upload, data ->
      Req.post!(c.base <> "/batch/present",
        headers: [
          {"authorization", "Bearer " <> read},
          {"kitsunebi-passport", upload},
          {"content-type", "application/octet-stream"}
        ],
        body: data,
        retry: false,
        redirect: false,
        decode_body: false
      )
    end

    assert request(c, "/batch/present", c.up, body).status == 401
    {pub, key} = :crypto.generate_key(:eddsa, :ed25519)
    issuer = Passport.issuer(pub)
    Application.put_env(:kitsunebi, :trusted_issuers, [issuer, c.issuer])
    now = System.system_time(:second)

    foreign =
      Passport.sign(
        %{
          "iss" => issuer,
          "namespace" => c.name,
          "action" => "cas:upload",
          "max_bytes" => 1,
          "iat" => now,
          "exp" => now + 120
        },
        key
      )

    assert post.(c.read, foreign, body).status == 403
    assert post.(c.up, c.up, body).status == 403
    assert post.(c.read, c.read, body).status == 403
    scoped = c.sign.(%{"action" => "cas:download", "resource" => "blake3:" <> hex(file)})
    assert post.(scoped, c.up, body).status == 403
    assert post.(c.read, c.up, body).body == prefix <> <<0>>
    batch(c, "upload", c.up, [put(file), put("")])
    response = post.(c.read, c.up, body)
    assert response.headers["cache-control"] == ["private, no-store"]
    assert response.body == prefix <> <<0xB0>>
    assert post.(scoped, c.up, body).status == 403

    for bad <- [<<"KNH1", 0::16>>, body <> <<0>>, <<"KNH1", 5::16>>] do
      assert post.(c.read, c.up, bad).status == 400
    end

    full = <<"KNH1", 4096::16, :binary.copy(hash(file), 4096)::binary>>

    assert post.(c.read, c.up, full).body ==
             <<"KNH1", 4096::16, hash(full)::binary, :binary.copy(<<255>>, 512)::binary>>

    assert post.(c.read, c.up, full <> hash(file)).status == 413

    Index.query(
      "INSERT INTO damaged(chunk,found_at) SELECT chunk,1 FROM object_chunks WHERE ns=? AND object=?",
      [c.ns, {:blob, hash(file)}]
    )

    try do
      assert post.(c.read, c.up, body).body == prefix <> <<0x10>>
    after
      Index.query(
        "DELETE FROM damaged WHERE chunk IN (SELECT chunk FROM object_chunks WHERE ns=? AND object=?)",
        [c.ns, {:blob, hash(file)}]
      )
    end

    Index.query("UPDATE objects SET on_node=0 WHERE ns=? AND hash=?", [c.ns, {:blob, hash(file)}])
    assert post.(c.read, c.up, body).body == prefix <> <<0x10>>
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

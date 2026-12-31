# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.VerifiedTest do
  @moduledoc "Р301: дерево BLAKE3 файла и проверяемая отдача диапазонов."
  use ExUnit.Case, async: false
  import Plug.Test
  import Plug.Conn

  alias Kitsunebi.{Index, Native, Passport, Store}
  alias Kitsunebi.HTTP.Router

  @group 16 * 1024

  setup do
    {public, private} = :crypto.generate_key(:eddsa, :ed25519)
    issuer = Passport.issuer(public)
    Application.put_env(:kitsunebi, :trusted_issuers, [issuer])
    now = System.system_time(:second)

    sign = fn ns, claims ->
      %{"iss" => issuer, "sub" => "1", "namespace" => ns, "iat" => now, "exp" => now + 300}
      |> Map.merge(claims)
      |> Passport.sign(private)
    end

    %{ns: "kitsulan:guild:#{System.unique_integer([:positive])}", sign: sign, issuer: issuer}
  end

  defp call(method, path, headers, body \\ "") do
    Enum.reduce(headers, conn(method, path, body), fn {k, v}, conn ->
      put_req_header(conn, k, v)
    end)
    |> Router.call(Router.init([]))
  end

  defp upload(ctx, ns, data) do
    token = ctx.sign.(ns, %{"action" => "cas:upload", "max_bytes" => 10_000_000})
    conn = call(:put, "/v1/ns/#{ns}/blob", [{"authorization", "Bearer " <> token}], data)
    assert conn.status == 201
    Jason.decode!(conn.resp_body)["blake3"]
  end

  defp get(ctx, hex, what, headers \\ []) do
    token = ctx.sign.(ctx.ns, %{"action" => "cas:download", "resource" => "*"})
    call(:get, "/v1/ns/#{ctx.ns}/blob/#{hex}/#{what}", [{"kitsunebi-passport", token} | headers])
  end

  defp tree_of(data) do
    builder = Native.tree_new()

    pairs =
      for <<part::binary-size(10_000) <- data>>, into: <<>>, do: Native.tree_update(builder, part)

    rest = binary_part(data, div(byte_size(data), 10_000) * 10_000, rem(byte_size(data), 10_000))
    pairs = pairs <> Native.tree_update(builder, rest)
    {root, tail} = Native.tree_finish(builder)
    {root, pairs <> tail}
  end

  test "the tree comes with the upload; verified ranges check by the file's address", ctx do
    data = :crypto.strong_rand_bytes(200_000)
    hex = upload(ctx, ctx.ns, data)
    hash = Base.decode16!(hex, case: :lower)
    {root, outboard} = tree_of(data)
    assert root == hash

    # 13 групп — 12 пар по 64 байта.
    conn = get(ctx, hex, "outboard")
    assert conn.status == 200
    assert conn.resp_body == outboard
    assert byte_size(outboard) == 12 * 64
    assert get_resp_header(conn, "kitsunebi-blob-size") == ["200000"]

    conn = get(ctx, hex, "verified", [{"range", "bytes=20000-70000"}])
    assert conn.status == 200
    assert get_resp_header(conn, "kitsunebi-verified-range") == ["bytes 16384-81919/200000"]
    body = conn.resp_body
    assert {:ok, part} = Native.tree_decode(hash, 200_000, 16_384, 81_920, body)
    assert part == binary_part(data, 16_384, 65_536)

    # Подменённый байт — проверка не проходит.
    last = byte_size(body) - 1
    <<head::binary-size(^last), byte>> = body

    assert {:error, _} =
             Native.tree_decode(hash, 200_000, 16_384, 81_920, head <> <<Bitwise.bxor(byte, 1)>>)

    # Без Range — весь файл.
    conn = get(ctx, hex, "verified")
    assert get_resp_header(conn, "kitsunebi-verified-range") == ["bytes 0-199999/200000"]
    assert {:ok, ^data} = Native.tree_decode(hash, 200_000, 0, 200_000, conn.resp_body)

    assert get(ctx, hex, "verified", [{"range", "bytes=300000-"}]).status == 416
  end

  test "a range across many chunks of the store is read once and still checks", ctx do
    # Куски хранилища (FastCDC) не совпадают с группами по 16 КиБ: группы режутся из одного потока.
    size = 3 * 1024 * 1024 + 777
    data = :crypto.strong_rand_bytes(size)
    hex = upload(ctx, ctx.ns, data)
    hash = Base.decode16!(hex, case: :lower)

    [[chunks]] =
      Index.query("SELECT count(*) FROM object_chunks WHERE ns = ?1 AND object = ?2", [
        Index.ns_key(ctx.issuer, ctx.ns),
        {:blob, hash}
      ])

    assert chunks > 1

    for {first, last} <- [{0, size - 1}, {1_000_000, 2_500_000}, {size - 1, size - 1}] do
      conn = get(ctx, hex, "verified", [{"range", "bytes=#{first}-#{last}"}])
      assert conn.status == 200
      ["bytes " <> span] = get_resp_header(conn, "kitsunebi-verified-range")

      [from, to] =
        span |> String.split("/") |> hd() |> String.split("-") |> Enum.map(&String.to_integer/1)

      assert byte_size(conn.resp_body) ==
               String.to_integer(hd(get_resp_header(conn, "content-length")))

      assert {:ok, part} = Native.tree_decode(hash, size, from, to + 1, conn.resp_body)
      assert part == binary_part(data, from, to - from + 1), "#{first}..#{last}"
    end
  end

  test "the grouped stream matches the previous wire bytes and stops at the first run", ctx do
    size = 2 * 1024 * 1024 + 731
    data = :crypto.strong_rand_bytes(size)
    root = upload(ctx, ctx.ns, data) |> Base.decode16!(case: :lower)
    ns = Index.ns_key(ctx.issuer, ctx.ns)

    [[count]] =
      Index.query(
        "SELECT count(*) FROM object_chunks WHERE ns=?1 AND object=?2",
        [ns, {:blob, root}]
      )

    for {first, last} <- [{0, size - 1}, {16377, 1_356_777}, {size - 731, size - 1}] do
      {:ok, reply} = Kitsunebi.Verified.encode(ns, root, size, first, last)
      Process.put(:verified_reference, true)

      {:ok, old} =
        try do
          Kitsunebi.Verified.encode(ns, root, size, first, last)
        after
          Process.delete(:verified_reference)
        end

      parts = Enum.to_list(reply.body)
      assert Enum.all?(parts, &(IO.iodata_length(&1) > 0))
      assert IO.iodata_length(parts) == reply.length
      assert IO.iodata_to_binary(parts) == IO.iodata_to_binary(Enum.to_list(old.body))

      if first == 0 do
        assert length(parts) == count + 1
        :ets.new(:install_bench, [:named_table])
        :ets.insert(:install_bench, {:reads, 0, 0})
        Process.put(:install_bench, true)

        try do
          assert [<<^size::little-64>>] = Enum.take(reply.body, 1)
          assert [{:reads, 0, 0}] = :ets.lookup(:install_bench, :reads)
          assert [_, _] = Enum.take(reply.body, 2)
          assert [{:reads, 1, n}] = :ets.lookup(:install_bench, :reads)
          assert n > 0 and n < size
        after
          Process.delete(:install_bench)
          :ets.delete(:install_bench)
        end
      end
    end
  end

  test "the size proof proves the true size by the address alone", ctx do
    for size <- [0, 1, 1025, @group, @group + 1, 300_000] do
      data = :crypto.strong_rand_bytes(size)
      hex = upload(ctx, ctx.ns, data)
      hash = Base.decode16!(hex, case: :lower)

      conn = get(ctx, hex, "size-proof")
      assert conn.status == 200
      proof = conn.resp_body
      assert byte_size(proof) <= 1024 + 64 * 54
      assert Native.size_verify(hash, size, proof), "размер #{size}"
      refute Native.size_verify(hash, size + 1, proof), "размер #{size} + 1"
    end
  end

  test "a file of one group has no tree: its address checks it", ctx do
    data = :crypto.strong_rand_bytes(@group)
    hex = upload(ctx, ctx.ns, data)
    hash = Base.decode16!(hex, case: :lower)

    conn = get(ctx, hex, "outboard")
    assert {conn.status, conn.resp_body} == {200, ""}

    conn = get(ctx, hex, "verified")
    assert conn.resp_body == <<@group::little-64>> <> data
    assert {:ok, ^data} = Native.tree_decode(hash, @group, 0, @group, conn.resp_body)
  end

  test "the tree is per content: one for two namespaces, gone with the last object", ctx do
    data = :crypto.strong_rand_bytes(100_000)
    other = "kitsulan:direct:#{System.unique_integer([:positive])}"
    hex = upload(ctx, ctx.ns, data)
    ^hex = upload(ctx, other, data)
    hash = Base.decode16!(hex, case: :lower)

    assert [[1]] = Index.query("SELECT COUNT(*) FROM outboards WHERE hash = ?1", [{:blob, hash}])
    assert Store.outboard(hash) == {:ok, 6 * 64}

    # Ни одной ссылки ядра — сборщик убирает оба объекта, а с ними и дерево.
    Store.collect(-1)
    assert :not_found = Store.outboard(hash)

    assert [[0]] =
             Index.query("SELECT COUNT(*) FROM outboard_chunks WHERE hash = ?1", [{:blob, hash}])

    assert [[0]] = Index.query("SELECT COUNT(*) FROM chunks WHERE refs < 0")
  end

  test "a released copy keeps its tree; verified data is then only in the swarm", ctx do
    data = :crypto.strong_rand_bytes(60_000)
    hex = upload(ctx, ctx.ns, data)
    hash = Base.decode16!(hex, case: :lower)
    {:ok, _} = Store.ref(Index.ns_key(ctx.issuer, ctx.ns), hash)
    :ok = Store.release_copy(hash)

    assert get(ctx, hex, "outboard").status == 200
    conn = get(ctx, hex, "verified")
    assert {conn.status, get_resp_header(conn, "kitsunebi-error")} == {410, ["swarm_only"]}
  end

  test "another instance's passport sees no tree of ours", ctx do
    hex = upload(ctx, ctx.ns, :crypto.strong_rand_bytes(40_000))
    {public, private} = :crypto.generate_key(:eddsa, :ed25519)
    other = Passport.issuer(public)
    Application.put_env(:kitsunebi, :trusted_issuers, [ctx.issuer, other])
    now = System.system_time(:second)

    token =
      %{
        "iss" => other,
        "namespace" => ctx.ns,
        "action" => "cas:download",
        "resource" => "*",
        "iat" => now,
        "exp" => now + 60
      }
      |> Passport.sign(private)

    conn = call(:get, "/v1/ns/#{ctx.ns}/blob/#{hex}/outboard", [{"kitsunebi-passport", token}])
    assert conn.status == 404
  end

  test "KNR1 sorts, rounds, coalesces, bounds and verifies independently", ctx do
    size = 128 * @group + 731
    data = :binary.copy(<<42>>, size)
    hex = upload(ctx, ctx.ns, data)
    root = Base.decode16!(hex, case: :lower)
    token = ctx.sign.(ctx.ns, %{"action" => "cas:download", "resource" => "*"})
    url = "/v1/ns/#{ctx.ns}/blob/#{hex}/ranges"

    post = fn pairs, pass ->
      body = for {a, b} <- pairs, into: <<"KNR1", length(pairs)::16>>, do: <<a::64, b::64>>

      call(
        :post,
        url,
        [{"authorization", "Bearer " <> pass}, {"content-type", "application/octet-stream"}],
        body
      )
    end

    assert call(:get, "/v1/features/ranges", []).resp_body == "KNR1"

    input = [
      {64 * @group, 65 * @group},
      {@group, @group + 1},
      {@group, 2 * @group},
      {size - 1, size}
    ]

    r = post.(input, token)
    assert r.status == 200
    assert get_resp_header(r, "cache-control") == ["private, no-store"]
    assert <<"KNR1", ^root::binary-size(32), 3::16, frames::binary>> = r.resp_body

    {rest, count} =
      Enum.reduce(
        [{@group, 2 * @group}, {64 * @group, 65 * @group}, {128 * @group, size}],
        {frames, 0},
        fn {a, b}, {buf, n} ->
          <<^a::64, ^b::64, len::64, proof::binary-size(len), tail::binary>> = buf
          assert {:ok, bytes} = Native.tree_decode(root, size, a, b, proof)
          assert bytes == binary_part(data, a, b - a)
          {tail, n + byte_size(bytes)}
        end
      )

    assert {rest, count} == {"", 33499}
    assert post.([{0, 0}], token).status == 416
    assert post.([{0, size + 1}], token).status == 416
    assert post.(List.duplicate({0, 1}, 65), token).status == 413
    assert post.(input, "bad").status in [401, 403]

    for i <- 1..8 do
      {:ok, _} = Registry.register(Kitsunebi.HTTP.Ranges, i, nil)
    end

    assert post.(input, token).status == 429
    for i <- 1..8, do: Registry.unregister(Kitsunebi.HTTP.Ranges, i)
    Application.put_env(:kitsunebi, :trusted_issuers, [])
    assert post.(input, token).status in [401, 403]
    assert Registry.count(Kitsunebi.HTTP.Ranges) == 0
  end

  test "KNP1 returns only sorted requested pairs with fresh authorization", ctx do
    data = :binary.copy(<<42>>, 128 * @group + 731)
    hex = upload(ctx, ctx.ns, data)
    root = Base.decode16!(hex, case: :lower)
    token = ctx.sign.(ctx.ns, %{"action" => "cas:download", "resource" => "*"})
    url = "/v1/ns/#{ctx.ns}/blob/#{hex}/pairs"

    post = fn ids ->
      body = for i <- ids, into: <<"KNP1", length(ids)::16>>, do: <<i::32>>

      call(
        :post,
        url,
        [{"authorization", "Bearer " <> token}, {"content-type", "application/octet-stream"}],
        body
      )
    end

    assert call(:get, "/v1/features/pairs", []).resp_body == "KNP1"
    all = Store.outboard_stream(root, 0, 8191) |> Enum.join()
    r = post.([0, 5, 127])
    assert r.status == 200
    assert get_resp_header(r, "cache-control") == ["private, no-store"]
    assert <<"KNP1", ^root::binary-size(32), 3::16, bytes::binary>> = r.resp_body
    assert bytes == Enum.map_join([0, 5, 127], &binary_part(all, &1 * 64, 64))
    assert post.([]).status == 400
    assert post.([1, 1]).status == 400
    assert post.([1, 0]).status == 400
    assert post.([128]).status == 416
    assert post.(Enum.to_list(0..4096)).status == 413
    Application.put_env(:kitsunebi, :trusted_issuers, [])
    assert post.([0]).status in [401, 403]
    assert Registry.count(Kitsunebi.HTTP.Ranges) == 0
  end
end

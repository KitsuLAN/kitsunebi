# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.IntegrityTest do
  @moduledoc "Р301: узел сверяет куски при чтении и проверяет диск; загрузка того же файла чинит кусок."
  use ExUnit.Case, async: false
  import Plug.Test
  import Plug.Conn

  alias Kitsunebi.{Index, Passport, Scrub, Shards, Store}
  alias Kitsunebi.HTTP.Router

  setup do
    {public, private} = :crypto.generate_key(:eddsa, :ed25519)
    issuer = Passport.issuer(public)
    Application.put_env(:kitsunebi, :trusted_issuers, [issuer])
    on_exit(fn -> Index.query("DELETE FROM damaged") end)
    now = System.system_time(:second)
    ns = "kitsulan:guild:#{System.unique_integer([:positive])}"

    sign = fn claims ->
      %{"iss" => issuer, "sub" => "1", "namespace" => ns, "iat" => now, "exp" => now + 300}
      |> Map.merge(claims)
      |> Passport.sign(private)
    end

    %{ns: ns, key: Index.ns_key(issuer, ns), sign: sign}
  end

  defp upload(ctx, data) do
    token = ctx.sign.(%{"action" => "cas:upload", "max_bytes" => 10_000_000})

    conn =
      conn(:put, "/v1/ns/#{ctx.ns}/blob", data)
      |> put_req_header("authorization", "Bearer " <> token)
      |> Router.call(Router.init([]))

    assert conn.status == 201
    conn.resp_body |> Jason.decode!() |> Map.fetch!("blake3")
  end

  defp download(ctx, hex) do
    token = ctx.sign.(%{"action" => "cas:download", "resource" => "*"})

    conn(:get, "/v1/ns/#{ctx.ns}/blob/#{hex}?passport=#{token}")
    |> Router.call(Router.init([]))
  end

  # Испортить байт второго куска файла прямо в шарде.
  defp spoil(ctx, hex) do
    [[chunk, shard, offset]] =
      Index.query(
        """
        SELECT c.hash, c.shard, c.offset FROM object_chunks m JOIN chunks c ON c.hash = m.chunk
        WHERE m.ns = ?1 AND m.object = ?2 AND m.idx = 1
        """,
        [ctx.key, {:blob, Base.decode16!(hex, case: :lower)}]
      )

    {:ok, io} = :file.open(Shards.path(shard), [:read, :write, :raw, :binary])
    {:ok, <<byte>>} = :file.pread(io, offset + 10, 1)
    :ok = :file.pwrite(io, offset + 10, <<Bitwise.bxor(byte, 0xFF)>>)
    :ok = :file.close(io)
    chunk
  end

  defp damaged?(chunk),
    do: Index.query("SELECT 1 FROM damaged WHERE chunk = ?1", [{:blob, chunk}]) == [[1]]

  test "a spoiled chunk stops the answer and is recorded; the same file uploaded again repairs it",
       ctx do
    data = :crypto.strong_rand_bytes(600_000)
    hex = upload(ctx, data)
    chunk = spoil(ctx, hex)

    assert_raise Plug.Conn.WrapperError, ~r/damaged/, fn -> download(ctx, hex) end
    assert damaged?(chunk)
    assert %{damaged_chunks: chunks, damaged_files: files} = Scrub.info()
    assert chunks >= 1 and files >= 1

    ^hex = upload(ctx, data)
    refute damaged?(chunk)
    conn = download(ctx, hex)
    assert {conn.status, conn.resp_body} == {200, data}
  end

  test "the disk check finds a spoiled chunk and finishes its round", ctx do
    hex = upload(ctx, :crypto.strong_rand_bytes(500_000))
    chunk = spoil(ctx, hex)

    found = Scrub.run(1_000_000_000_000)
    assert chunk in found
    assert damaged?(chunk)
    assert %{round_done_at: at, checked_bytes: 0} = Scrub.info()
    assert at >= System.system_time(:second) - 5

    # Роя нет — копия остаётся: целые куски по-прежнему читаются.
    assert {:ok, %{on_node: true}} = Store.stat(ctx.key, Base.decode16!(hex, case: :lower))
  end

  test "the disk check clears the mark of a chunk that matches again; a spoiled one stays marked",
       ctx do
    intact = upload(ctx, :crypto.strong_rand_bytes(500_000))
    spoiled = upload(ctx, :crypto.strong_rand_bytes(500_000))

    # Отметка без порчи — как от сбоя чтения (чужая копия шарда в кеше, Р346).
    [[chunk]] =
      Index.query(
        "SELECT chunk FROM object_chunks WHERE ns = ?1 AND object = ?2 AND idx = 1",
        [ctx.key, {:blob, Base.decode16!(intact, case: :lower)}]
      )

    :ok = Store.damaged(chunk)
    broken = spoil(ctx, spoiled)

    # Круг мог начаться не с начала: второй проход — целиком.
    Scrub.run(1_000_000_000_000)
    found = Scrub.run(1_000_000_000_000)

    refute damaged?(chunk)
    refute chunk in found
    assert damaged?(broken)
    assert broken in found
  end

  test "a corrupt miss is never admitted and full reads still detect damage after a hit", ctx do
    ChunkCacheFixture.start!(2_000_000)
    data = :crypto.strong_rand_bytes(600_000)
    hex = upload(ctx, data)

    [[at]] =
      Index.query(
        "SELECT start FROM object_chunks WHERE ns=?1 AND object=?2 AND idx=1",
        [ctx.key, {:blob, Base.decode16!(hex, case: :lower)}]
      )

    read = fn ->
      token = ctx.sign.(%{"action" => "cas:download", "resource" => "*"})

      conn(:get, "/v1/ns/#{ctx.ns}/blob/#{hex}?passport=#{token}")
      |> put_req_header("range", "bytes=#{at + 10}-#{at + 10}")
      |> Router.call(Router.init([]))
    end

    chunk = spoil(ctx, hex)
    assert_raise Plug.Conn.WrapperError, ~r/damaged/, read
    assert damaged?(chunk)
    assert %{bytes: 0, entries: 0} = Kitsunebi.ChunkCache.stats()
    ^hex = upload(ctx, data)
    assert read.().resp_body == binary_part(data, at + 10, 1)
    ^chunk = spoil(ctx, hex)
    assert read.().resp_body == binary_part(data, at + 10, 1)
    assert_raise Plug.Conn.WrapperError, ~r/damaged/, fn -> download(ctx, hex) end
    assert damaged?(chunk)
    ^hex = upload(ctx, data)
  end
end

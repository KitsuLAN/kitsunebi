# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.ReaderBench do
  @moduledoc false
  alias Kitsunebi.{ReaderProbe, Index}

  @clients 8
  @samples 48
  def run(c, root, data, next, publish) do
    path = Path.join(Application.fetch_env!(:kitsunebi, :data_dir), "index.sqlite3")
    true = byte_size(data) >= 32768
    :ets.new(ReaderProbe, [:named_table, :public, :set])

    # Materialize both sets of history references before comparing reader pools.
    {first_delta, _} = :timer.tc(fn -> publish.(next, 2) end)
    IO.puts(Jason.encode!(%{first_delta_us: first_delta, clients: @clients}))

    for {n, i} <- Enum.with_index([0, 1, 2, 4, 8, 8, 4, 2, 1, 0, 2, 8, 0, 4, 1]) do
      readers =
        if n == 0 do
          [Index]
        else
          for _ <- 1..n do
            {:ok, pid} = GenServer.start_link(Index, {:reader, path})
            pid
          end
        end

      {:ok, server} =
        Bandit.start_link(plug: {ReaderProbe, readers: readers}, ip: {127, 0, 0, 1}, port: 0)

      {:ok, {_, port}} = ThousandIsland.listener_info(server)
      url = "http://127.0.0.1:#{port}/v1/ns/bench:project/blob/" <> root

      targets =
        for j <- 0..(@clients - 1) do
          offset = div((byte_size(data) - 16384) * j, @clients - 1)
          {j, url, offset, binary_part(data, offset, 16384)}
        end

      try do
        for target <- targets, do: read(c, target)
        if i < 5, do: measure(c, targets, path, n, i, :idle, fn -> :ok end)
        rev = i + 3
        hex = if rem(rev, 2) == 0, do: next, else: root
        measure(c, targets, path, n, i, :publish, fn -> publish.(hex, rev) end)
      after
        Supervisor.stop(server)
        if n > 0, do: Enum.each(readers, &GenServer.stop/1)
      end
    end

    :ets.delete(ReaderProbe)
  end

  defp measure(c, targets, path, n, i, phase, write) do
    [[0, 0, 0]] = Index.query("PRAGMA wal_checkpoint(TRUNCATE)")
    :ets.delete_all_objects(ReaderProbe)
    parent = self()

    tasks =
      for target <- targets do
        Task.async(fn ->
          send(parent, :ready)

          receive do
            :start -> :ok
          end

          for _ <- 1..@samples do
            result = read(c, target)
            Process.sleep(10)
            result
          end
        end)
      end

    for _ <- tasks do
      receive do
        :ready -> :ok
      end
    end

    start = System.monotonic_time(:microsecond)
    Enum.each(tasks, &send(&1.pid, :start))
    Process.sleep(30)
    {writer, _} = :timer.tc(write)
    responses = Enum.flat_map(tasks, &Task.await(&1, 120_000))
    wall = System.monotonic_time(:microsecond) - start
    # Plug can return just after the client gets the last byte.
    rows =
      Enum.map(responses, fn {id, elapsed} ->
        [{^id, t}] = :ets.lookup(ReaderProbe, id)
        true = t.queries >= 3 and t.shard >= 0

        Map.merge(t, %{
          http: elapsed,
          other: t.server - t.queue - t.sql - t.reply - t.shard - t.send
        })
      end)

    fields =
      for k <- Map.keys(hd(rows)), into: %{} do
        xs = Enum.sort(Enum.map(rows, &Map.fetch!(&1, k)))

        {k,
         [
           Enum.at(xs, ceil(length(xs) * 0.5) - 1),
           Enum.at(xs, ceil(length(xs) * 0.99) - 1),
           List.last(xs)
         ]}
      end

    wal = File.stat!(path <> "-wal").size

    IO.puts(
      Jason.encode!(%{
        readers: n,
        run: i,
        phase: phase,
        requests: length(rows),
        wall_us: wall,
        post_us: writer,
        wal_bytes: wal,
        timings: fields
      })
    )
  end

  defp read(c, {j, url, offset, expected}) do
    id = "#{j}:" <> Integer.to_string(System.unique_integer([:positive]))

    {elapsed, r} =
      :timer.tc(fn ->
        Req.get!(url,
          headers: [
            {"authorization", "Bearer " <> c.read},
            {"x-sample", id},
            {"range", "bytes=#{offset}-#{offset + 16383}"}
          ],
          retry: false,
          redirect: false,
          decode_body: false,
          receive_timeout: 60_000
        )
      end)

    206 = r.status
    ^expected = r.body
    {id, elapsed}
  end
end

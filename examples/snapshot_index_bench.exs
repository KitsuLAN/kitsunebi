# SPDX-License-Identifier: AGPL-3.0-or-later
# MIX_ENV=test mix run --no-start examples/snapshot_index_bench.exs
unless Mix.env() == :test and is_nil(Process.whereis(Kitsunebi.Index)) and
         not Enum.any?(System.get_env(), fn {key, _} -> String.starts_with?(key, "KITSUNEBI_") end),
       do: raise("use MIX_ENV=test mix run --no-start without KITSUNEBI_* overrides")

{:ok, _} = Application.ensure_all_started(:exqlite)

defmodule IndexBench do
  alias Kitsunebi.{Index, ManifestGraph, SnapshotObjects}
  @select "SELECT size FROM objects WHERE ns=?1 AND hash=?2 AND on_node=1"
  @insert "INSERT OR IGNORE INTO snapshot_objects (ns,branch,hash) VALUES (?1,?2,?3)"
  @seed "INSERT INTO objects(ns,hash,size,mime,created_at) VALUES (1,?1,256,'application/octet-stream',0)"
  @count 100_001
  @branch "main"

  def run do
    dir = Application.fetch_env!(:kitsunebi, :data_dir)
    File.mkdir_p!(dir)
    IO.puts(:stderr, "Index benchmark directory: #{dir}")
    first = Map.new(1..@count, fn n -> {:crypto.hash(:sha256, <<n::64>>), 256} end)
    changed = Map.new(1001..(@count + 1000), fn n -> {:crypto.hash(:sha256, <<n::64>>), 256} end)

    for mode <- [:single, :prepared, :prepared_sorted, :bulk, :bulk_prepared] do
      path = Path.join(dir, "#{mode}.sqlite3")
      false = File.exists?(path)
      {:ok, pid} = Index.start_link(path: path)

      :ok =
        Index.transaction(
          fn q ->
            Enum.each(Map.keys(Map.merge(first, changed)), fn hash ->
              q.(@seed, [{:blob, hash}])
            end)
          end,
          [@seed]
        )

      measure(mode, first, @count)
      measure(mode, changed, @count + 1000)
      GenServer.stop(pid)
    end
  end

  defp measure(mode, objects, total) do
    bulk = mode in [:bulk, :bulk_prepared]

    {prep, plan} =
      :timer.tc(fn ->
        cond do
          bulk -> SnapshotObjects.plan(objects)
          mode == :prepared_sorted -> Enum.sort(objects)
          true -> objects
        end
      end)

    statements =
      case mode do
        m when m in [:prepared, :prepared_sorted] -> [@select, @insert]
        :bulk_prepared -> SnapshotObjects.prepared(plan)
        _ -> []
      end

    {elapsed, {check, hold}} =
      :timer.tc(fn ->
        Index.transaction(
          fn q ->
            {check, true} =
              :timer.tc(fn ->
                if bulk,
                  do: SnapshotObjects.present?(q, 1, plan),
                  else: ManifestGraph.present?(q, 1, plan)
              end)

            {hold, :ok} =
              :timer.tc(fn ->
                if bulk do
                  SnapshotObjects.hold(q, 1, @branch, plan)
                else
                  Enum.each(plan, fn {hash, _} -> q.(@insert, [1, @branch, {:blob, hash}]) end)
                end
              end)

            {check, hold}
          end,
          statements
        )
      end)

    [[^total]] = Index.query("SELECT COUNT(*) FROM snapshot_objects")

    IO.puts(
      Jason.encode!(%{
        mode: mode,
        retained: total,
        plan_us: prep,
        transaction_us: elapsed,
        check_us: check,
        hold_us: hold
      })
    )
  end
end

IndexBench.run()

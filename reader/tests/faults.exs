# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule ReaderFaults do
  alias Exqlite.Sqlite3
  alias Kitsunebi.{Store, Index, Native, Shards}

  def run(dir, ns) do
    IO.puts("FIXTURE READY")

    case IO.gets("") do
      "compact\n" ->
        # Force relocation even for nearly full shards, with no grace period.
        IO.puts("COMPACTING")

        moved =
          for _ <- 1..6 do
            ids = Store.compact(1.01, 0)
            true = ids != []
            length(ids)
          end

        IO.puts("MOVED #{Enum.sum(moved)}")
        "drain\n" = IO.gets("")
        Store.compact(0, 0)
        [[0]] = Index.query("SELECT COUNT(*) FROM shards WHERE retired_at IS NOT NULL")
        IO.puts("DRAINED")
        "stop\n" = IO.gets("")
        :ok = Application.stop(:kitsunebi)

      "tail\n" ->
        data = :crypto.strong_rand_bytes(800_000)
        save(dir, [Native.blake3_hash(data)])
        {:ok, up} = Store.feed(Store.upload(ns, byte_size(data)), data)
        true = up.fresh != []
        [[id, length]] = Index.query("SELECT id,length FROM shards WHERE sealed=0")
        tail = File.stat!(Shards.path(id)).size - length
        true = tail > 0
        pause("TAIL #{id} #{length} #{tail}")

      "transaction\n" ->
        # On the actual writer, pause after SQLite has inserted part of a real batch.
        entries =
          for n <- 1..512 do
            bytes = :binary.copy(<<n::64, 0xF00D::64>>, 16)
            {Native.blake3_hash(bytes), bytes}
          end

        save(dir, Enum.map(entries, &elem(&1, 0)))
        [[base]] = Index.query("SELECT COUNT(*) FROM objects")
        writer = Process.whereis(Index)
        db = :sys.get_state(writer)
        :ok = Sqlite3.execute(db, "PRAGMA cache_size=8")
        :ok = Sqlite3.set_update_hook(db, self())
        Task.async(fn -> Store.put_batch(ns, entries) end)

        for _ <- 1..128 do
          receive do
            {:insert, "main", "objects", _} -> :ok
          after
            10_000 -> raise "no SQLite insert"
          end
        end

        true = :erlang.suspend_process(writer)
        {:ok, stmt} = Sqlite3.prepare(db, "SELECT COUNT(*) FROM objects")
        {:row, [count]} = Sqlite3.step(db, stmt)
        :ok = Sqlite3.release(db, stmt)
        true = count > base and count < base + length(entries)
        pause("TRANSACTION #{count - base}")
    end
  end

  defp save(dir, hashes) do
    File.write!(
      Path.join(dir, "pending"),
      Enum.map_join(hashes, "\n", &Base.encode16(&1, case: :lower))
    )
  end

  defp pause(msg) do
    IO.puts(msg)
    # The supervisor kills only this isolated VM. EOF also stops it if the harness exits.
    IO.gets("")
    System.halt(1)
  end
end

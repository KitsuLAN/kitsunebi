# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run against a separate, compiled schema 14 checkout. No production data."""
import json
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from contextlib import closing
from pathlib import Path

from compare import ENV, ROOT, compare, matrix, reader

TABLES = ("object_chunks", "outboards", "snapshot_objects", "snapshot_revisions")
MIX = ["mix", "run", "--no-start"]
OPEN = """
{:ok, db} = Kitsunebi.Index.init(path: Path.join(dir, "index.sqlite3"))
:ok = Exqlite.Sqlite3.close(db)
"""
ROLLBACK = "Kitsunebi.Index.Migration.rollback!()"
COMPACT = "Kitsunebi.Index.Migration.compact!()"
PAUSE = """
Process.put({Kitsunebi.Index.Migration, :rebuilt}, fn
  "outboards" -> IO.puts("PARTIAL"); Process.sleep(:infinity)
  _ -> :ok
end)
"""
START = """
Application.put_env(:kitsunebi, :shard_layout, :packed)
Mix.Task.run("app.start")
alias Kitsunebi.{Index, Native, Store}
"""
WRITE = START + """
for ns <- [11, 12] do
  put = fn bytes ->
    {:ok, [%{hash: hash}]} = Store.put_batch(ns, [{Native.blake3_hash(bytes), bytes}])
    Base.encode16(hash, case: :lower)
  end
  data = "added after migration"
  hex = put.(data)
  manifest = put.(Jason.encode!(%{format: "kitsunebi-release/1", name: "test", version: "1",
    files: [%{path: "demo", size: byte_size(data), blake3: hex}]}))
  for branch <- ["one", "two"], rev <- 1..250 do
    {:created, _} = Kitsunebi.Snapshots.publish(ns, branch,
      %{"sub" => "owner", "resource" => "blake3:" <> manifest},
      %{"operation" => "op-#{rev}", "expected" => rev-1, "manifest" => manifest})
  end
end
[[1000]] = Index.query("SELECT COUNT(*) FROM snapshot_revisions WHERE ns IN (11,12)")
"""
READ = START + """
for [ns, hash, size] <- Index.query("SELECT ns,hash,size FROM objects WHERE size>0") do
  ^hash = Store.stream(ns, hash, 0, size-1) |> Enum.join() |> Native.blake3_hash()
end
"""


def run(d, code, root=ROOT, crash=False):
    setup = 'dir = System.fetch_env!("READER_FIXTURE"); Application.put_env(:kitsunebi,:data_dir,dir); '
    command = MIX + ["-e", setup + (PAUSE if crash else "") + code]
    env = dict(ENV, MIX_ENV="test", READER_FIXTURE=str(d))
    if not crash:
        subprocess.run(command, cwd=root, env=env, check=True, timeout=180)
        return
    with subprocess.Popen(command, cwd=root, env=env, stdout=subprocess.PIPE, text=True) as proc:
        try:
            assert any(line.strip() == "PARTIAL" for line in proc.stdout)
        finally:
            proc.kill()
            proc.wait(timeout=20)


def inspect(d, version, original=None):
    with closing(sqlite3.connect(d / "index.sqlite3")) as db:
        assert db.execute("PRAGMA user_version").fetchone() == (version,)
        assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        wr = {row[1]: row[4] for row in db.execute("PRAGMA table_list")}
        assert all(wr[t] == version - 14 for t in TABLES[:3])
        assert wr["objects"] == 0
        names = {r[0] for r in db.execute("SELECT name FROM sqlite_schema")}
        assert "object_chunks_by_start" in names
        assert ("snapshot_objects_by_hash" in names) == (version == 14)
        assert not any(n.startswith("migration_") for n in names)
        if original:
            db.execute("ATTACH ? AS saved", (str(original / "index.sqlite3"),))
            for t in TABLES:
                for a, b in [("main", "saved"), ("saved", "main")]:
                    assert not db.execute(f"SELECT * FROM {a}.{t} EXCEPT SELECT * FROM {b}.{t} LIMIT 1").fetchone()
        print(version, "bytes", db.execute("PRAGMA page_count").fetchone()[0] * db.execute("PRAGMA page_size").fetchone()[0],
              "free pages", db.execute("PRAGMA freelist_count").fetchone()[0], flush=True)


def backup(src, dest):
    dest.mkdir()
    with closing(sqlite3.connect((src / "index.sqlite3").as_uri() + "?mode=ro", uri=True)) as db, \
         closing(sqlite3.connect(dest / "index.sqlite3")) as target:
        db.backup(target)
    shutil.copytree(src / "shards", dest / "shards")
    if (src / "issuers").exists():
        shutil.copyfile(src / "issuers", dest / "issuers")


def fixture(old, d):
    d.mkdir()
    env = dict(ENV, MIX_ENV="test", METADATA_PROBE="0", READER_PACKED="1", READER_FIXTURE=str(d))
    with subprocess.Popen(MIX + ["reader/tests/fixture.exs"], cwd=old, env=env,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as proc:
        try:
            assert any(line.strip() == "FIXTURE READY" for line in proc.stdout)
            f = json.loads((d / "fixture.json").read_text())
            reference = matrix(f["port"], f)
            return f, reference
        finally:
            if proc.poll() is None:
                proc.kill()


def check(tmp, old, sample=None):
    d, saved, restored = tmp / "db", tmp / "saved", tmp / "restored"
    if sample:
        backup(sample, d)
    else:
        f, reference = fixture(old, d)
    inspect(d, 14)
    backup(d, saved)
    run(d, OPEN, crash=True)
    inspect(d, 14, saved)
    if sample:
        run(d, OPEN)
    else:
        with reader(d) as port:
            compare(port, f, reference)
            run(d, OPEN)
            compare(port, f, reference)
            print(len(reference), "HTTP cases match across live migration")
    run(d, OPEN)
    inspect(d, 15, saved)
    run(d, COMPACT)
    inspect(d, 15, saved)
    run(d, WRITE)
    inspect(d, 15)
    backup(d, restored)
    run(restored, OPEN)
    run(restored, READ)
    run(restored, ROLLBACK, crash=True)
    inspect(restored, 15, d)
    run(restored, ROLLBACK)
    run(restored, ROLLBACK)
    inspect(restored, 14, d)
    run(restored, READ, old)
    inspect(restored, 14, d)
    if not sample:
        with reader(restored) as port:
            compare(port, f, reference)
    run(restored, OPEN)
    inspect(restored, 15, d)
    run(restored, COMPACT)
    inspect(restored, 15, d)
    print("migration, restore, rollback and re-upgrade OK")


if __name__ == "__main__":
    if not __debug__ or len(sys.argv) not in (2, 3):
        raise SystemExit("python3 tests/migration_test.py OLD_CHECKOUT [TEST_DATA_DIR]")
    with tempfile.TemporaryDirectory() as tmp:
        check(Path(tmp), *(Path(arg).resolve() for arg in sys.argv[1:]))

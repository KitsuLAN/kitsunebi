# SPDX-License-Identifier: AGPL-3.0-or-later
"""Measure SQLite layouts on private copies of a v14 snapshot benchmark fixture."""
from contextlib import closing
import json
from pathlib import Path
import re
import sqlite3
import sys
import tempfile
import time

DDL = Path(__file__).resolve().parents[1] / "test/support/metadata_probe.sql"
TABLES = ("objects", "object_chunks", "outboards", "chunks", "snapshot_objects")
CHUNKS = """
ALTER TABLE chunks RENAME TO previous_chunks;
CREATE TABLE chunks(hash BLOB NOT NULL PRIMARY KEY, shard INTEGER NOT NULL,
  offset INTEGER NOT NULL, size INTEGER NOT NULL, refs INTEGER NOT NULL DEFAULT 0)
  WITHOUT ROWID;
INSERT INTO chunks SELECT hash,shard,offset,size,refs FROM previous_chunks ORDER BY hash;
DROP TABLE previous_chunks;
CREATE INDEX chunks_by_location ON chunks(shard,offset);
"""
# Estimate two format changes only. Do not silently infer either from object size.
SPARSE = """
ALTER TABLE objects ADD COLUMN flags INTEGER NOT NULL DEFAULT 0;
UPDATE objects AS o SET flags=1
WHERE on_node=1 AND size>0 AND EXISTS (
  SELECT 1 FROM object_chunks m JOIN chunks c ON c.hash=m.chunk
  WHERE m.ns=o.ns AND m.object=o.hash AND m.idx=0 AND m.start=0
    AND m.chunk=o.hash AND c.size=o.size)
  AND (SELECT count(*) FROM object_chunks m WHERE m.ns=o.ns AND m.object=o.hash)=1;
DELETE FROM object_chunks WHERE EXISTS (
  SELECT 1 FROM objects o WHERE o.ns=object_chunks.ns AND o.hash=object_chunks.object AND flags=1);
UPDATE objects SET flags=flags|2 WHERE hash IN (SELECT hash FROM outboards WHERE size=0);
DELETE FROM outboards WHERE size=0 AND EXISTS (
  SELECT 1 FROM objects o WHERE o.hash=outboards.hash AND (flags&2)!=0);
CREATE TEMP VIEW parts AS SELECT * FROM object_chunks UNION ALL
  SELECT ns,hash,0,hash,0 FROM objects WHERE (flags&1)!=0;
CREATE TEMP VIEW trees AS SELECT * FROM outboards UNION ALL
  SELECT DISTINCT hash,0 FROM objects WHERE (flags&2)!=0;
"""
LOOKUPS = {
    "branch": "SELECT 1 FROM snapshot_objects WHERE ns=?1 AND branch=?2 AND hash=?3",
    "all_branches": "SELECT 1 FROM snapshot_objects WHERE ns=?1 AND hash=?2 LIMIT 1",
    "retained": "SELECT 1 FROM snapshot_objects WHERE hash=?1 LIMIT 1",
    "range": """SELECT c.hash,c.shard,c.offset,c.size,m.start FROM object_chunks m
              JOIN chunks c ON c.hash=m.chunk WHERE m.ns=?1 AND m.object=?2 AND m.start<=?4
              AND m.start >= (SELECT max(start) FROM object_chunks
                WHERE ns=?1 AND object=?2 AND start<=?3) ORDER BY m.start LIMIT 8""",
}


def emit(**row):
    print(json.dumps(row, separators=(",", ":")), flush=True)


def scalar(db, sql):
    return db.execute(sql).fetchone()[0]


def footprint(db, name):
    pages = {n: dict(bytes=b, payload=p, unused=u) for n, b, p, u in db.execute(
        "SELECT name,sum(pgsize),sum(payload),sum(unused) FROM dbstat GROUP BY name ORDER BY 1")}
    page = scalar(db, "PRAGMA page_size")
    total = page * scalar(db, "PRAGMA page_count")
    emit(layout=name, bytes=total, page=page, free_pages=scalar(db, "PRAGMA freelist_count"),
         unused=sum(r["unused"] for r in pages.values()),
         trees={k: v for k, v in pages.items() if v["bytes"] > page})


def verify(db, sparse):
    if scalar(db, "PRAGMA integrity_check") != "ok":
        raise RuntimeError("integrity_check")
    aliases = {"object_chunks": "parts", "outboards": "trees"} if sparse else {}
    for table in TABLES:
        columns = ",".join(r[1] for r in db.execute(f"PRAGMA original.table_info({table})"))
        expected = f"SELECT {columns} FROM original.{table}"
        actual = f"SELECT {columns} FROM {aliases.get(table, table)}"
        if scalar(db, f"SELECT count(*) FROM ({actual})") != scalar(db, f"SELECT count(*) FROM ({expected})"):
            raise RuntimeError(f"row count: {table}")
        for a, b in ((actual, expected), (expected, actual)):
            if db.execute(f"{a} EXCEPT {b} LIMIT 1").fetchone():
                raise RuntimeError(f"content: {table}")


def lookups(db, name):
    samples = list(db.execute("SELECT ns,branch,hash FROM snapshot_objects ORDER BY hash,ns,branch LIMIT 2048"))
    ns, branch, h = samples[0]
    params = {"branch": samples, "all_branches": [(n,k) for n,_,k in samples],
              "retained": [(k,) for _,_,k in samples], "range": [(n,k,0,0) for n,_,k in samples]}
    results = {}
    for key, sql in LOOKUPS.items():
        plan = [r[3] for r in db.execute("EXPLAIN QUERY PLAN "+sql, params[key][0])]
        if any("SCAN " in line or "TEMP B-TREE" in line for line in plan):
            raise RuntimeError(plan)
        timings = []
        for _ in range(4):
            start = time.perf_counter_ns()
            for args in params[key]:
                if db.execute(sql, args).fetchone() is None:
                    raise RuntimeError(key)
            timings.append((time.perf_counter_ns()-start)//1000)
        results[key] = dict(plan=plan, median_us=sorted(timings[1:])[1])
    emit(layout=name, queries=len(samples), lookups=results)
    # Check the writer's conflict target, branch isolation and wildcard access.
    db.execute("BEGIN")
    try:
        insert = """INSERT INTO snapshot_objects(ns,branch,hash) VALUES(?,?,?)
                    ON CONFLICT(ns,branch,hash) DO NOTHING"""
        if db.execute(insert, (ns,branch,h)).rowcount != 0:
            raise RuntimeError("duplicate")
        if db.execute(LOOKUPS["branch"], (ns,"probe",h)).fetchone():
            raise RuntimeError("unexpected grant")
        db.execute(insert, (ns,"probe",h))
        db.execute("DELETE FROM snapshot_objects WHERE ns=? AND branch=? AND hash=?", (ns,branch,h))
        if (db.execute(LOOKUPS["branch"], (ns,branch,h)).fetchone()
                or not db.execute(LOOKUPS["all_branches"], (ns,h)).fetchone()
                or db.execute(LOOKUPS["all_branches"], (~ns,h)).fetchone()):
            raise RuntimeError("scope")
    finally:
        db.rollback()


def run(path, root):
    pieces = re.split(r"^-- (\w+)\n", DDL.read_text(), flags=re.M)
    scripts = dict(zip(pieces[1::2], pieces[2::2], strict=True))
    combined = "".join(scripts.values())
    original = root / "source.sqlite3"
    with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro", uri=True)) as src:
        src.execute("PRAGMA query_only=ON")
        if scalar(src, "PRAGMA user_version") != 14 or scalar(src, "SELECT count(*) FROM snapshot_revisions") != 1:
            raise ValueError("use a stock schema 14 fixture with one revision")
        with closing(sqlite3.connect(original)) as db:
            src.backup(db)
    with closing(sqlite3.connect(original)) as src:
        emit(sqlite=sqlite3.sqlite_version, counts={t: scalar(src, "SELECT count(*) FROM "+t) for t in TABLES},
             zero_trees=scalar(src,"SELECT count(*) FROM outboards WHERE size=0"))
        footprint(src,"original")
        for name, script in {"vacuum": "", **scripts, "chunks": CHUNKS,
                             "combined": combined, "sparse": combined+SPARSE}.items():
            work = root / (name+".sqlite3")
            with closing(sqlite3.connect(work, uri=True)) as db:
                src.backup(db)
                db.executescript("BEGIN IMMEDIATE;"+script+"COMMIT;")
                db.execute("VACUUM")
                db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
                db.execute("ATTACH ? AS original", (original.as_uri()+"?mode=ro",))
                verify(db,name=="sparse")
                footprint(db,name)
                if name in ("vacuum","combined"):
                    lookups(db,name)
                if name=="sparse":
                    emit(sparse_flags=list(db.execute("SELECT flags,count(*) FROM objects GROUP BY flags")))
            work.unlink()


if __name__ == "__main__":
    if len(sys.argv)!=2:
        raise SystemExit("python3 examples/metadata_bench.py <test fixture index.sqlite3>")
    with tempfile.TemporaryDirectory() as temp:
        run(Path(sys.argv[1]),Path(temp))

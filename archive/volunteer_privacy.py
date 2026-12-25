#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Offline v4 index copy and aggregate-only volunteer exposure reports."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import tempfile
from contextlib import closing

LEGACY = "typeof(sub)='text' AND length(sub) BETWEEN 1 AND 19 AND sub NOT GLOB '*[^0-9]*' AND instr(sub,char(0))=0"
CURRENT = "typeof(sub)='text' AND length(sub)=43 AND sub NOT GLOB '*[^a-zA-Z0-9_-]*' AND instr(sub,char(0))=0"
STATE = ("swarm_epochs", "swarm_state")
PRESERVE = ("swarm_keys", "swarm_passes", "swarm_aliases")
LOG_FIELDS = {
    "swarm_path": rb"/swarm/(?!revoke(?:[/?\s]|$))[^/?\s]+/",
    "ticket": rb"[?&](?:passport|key)=|kitsunebi-passport\s*[:=]",
    "peer_query": rb"[?&](?:peer_id|info_hash)=",
    "ip_like": rb"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])|(?:[a-f0-9]{0,4}:){3,}|::[a-f0-9]",
}


def check(condition):
    if not condition:
        raise ValueError("unexpected schema or inconsistent data")


def connect(path, readonly=False):
    uri = path.resolve().as_uri() + ("?mode=ro" if readonly else "?mode=rwc")
    db = sqlite3.connect(uri, uri=True, timeout=5)
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA temp_store=MEMORY")
    return db


def inventory(db):
    def scalar(sql):
        return db.execute(sql).fetchone()[0]

    version = scalar("PRAGMA user_version")
    check(version in (14, 15))
    check(db.execute("PRAGMA integrity_check").fetchall() == [("ok",)])
    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
    check("probes" in tables)
    # Early backups predate passes. Never infer v4 from a partial set of tables.
    has_swarm = any(t.startswith("swarm_") for t in tables)
    if has_swarm:
        check(version == 15 and set((*STATE, *PRESERVE)) <= tables)
    check(not scalar("SELECT count(*) FROM sqlite_schema WHERE type='trigger' AND tbl_name IN ('probes','swarm_state','swarm_epochs')"))
    result = {"schema": version}
    for table in STATE:
        if table not in tables:
            continue
        total = scalar(f"SELECT count(*) FROM {table}")
        old = scalar(f"SELECT count(*) FROM {table} WHERE {LEGACY}")
        current = scalar(f"SELECT count(*) FROM {table} WHERE {CURRENT}")
        result[table] = dict(numeric=old, v4=current, unknown=total-old-current)
    for table in (*PRESERVE, "probes", "swarm_permanent"):
        if table in tables:
            result[table] = scalar(f"SELECT count(*) FROM {table}")
    return result


def same_rows(source, target, table, where):
    # Compare complete rows in primary-key order without printing subjects or ciphertext.
    pk = sorted((r[5], r[1]) for r in source.execute(f"PRAGMA table_info({table})") if r[5])
    check(pk and all(re.fullmatch("[a-z_]+", col) for _, col in pk))
    order = ",".join(col for _, col in pk)
    left = source.execute(f"SELECT * FROM {table} WHERE {where} ORDER BY {order}")
    right = target.execute(f"SELECT * FROM {table} ORDER BY {order}")
    for row in left:
        check(row == right.fetchone())
    check(right.fetchone() is None)


def inspect_index(path, output=None):
    with closing(connect(path, True)) as src:
        src.execute("BEGIN")
        before = inventory(src)
        if output is None:
            return {"before": before}
        states = [t for t in STATE if t in before]
        check(not any(before[t]["unknown"] for t in states))
        # Never overwrite an existing index or publish a partially checked copy.
        if any(os.path.lexists(str(output) + ext) for ext in ("", "-wal", "-shm", "-journal")):
            raise FileExistsError()
        with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
            candidate = Path(tmp) / "index.sqlite3"
            with closing(connect(candidate)) as dest:
                src.backup(dest)
                check(dest.execute("PRAGMA journal_mode=DELETE").fetchone() == ("delete",))
                dest.execute("PRAGMA secure_delete=ON")
                with dest:
                    for table in states:
                        dest.execute(f"DELETE FROM {table} WHERE {LEGACY}")
                    dest.execute("DELETE FROM probes")
                # secure_delete zeroes deleted cells. VACUUM also discards free pages.
                dest.execute("VACUUM")
                after = inventory(dest)
                check(after["probes"] == 0)
                for table in states:
                    same_rows(src, dest, table, CURRENT)
                for table in (*PRESERVE, "swarm_permanent"):
                    if table in before:
                        same_rows(src, dest, table, "1")
            candidate.chmod(0o600)
            os.link(candidate, output)
            return {"before": before, "after": after}


def logs(stream):
    fields = {k: re.compile(v, re.I) for k, v in LOG_FIELDS.items()}
    totals = dict.fromkeys(fields, 0)
    lines = 0
    for line in stream:
        lines += 1
        for key, pattern in fields.items():
            totals[key] += int(bool(pattern.search(line)))
    return {"lines": lines, "matches": totals}


def snapshots(rows, cutoff):
    check(isinstance(rows, list) and cutoff.tzinfo is not None)
    times = []
    for row in rows:
        if row["hostname"] == "kitsulan" and "kitsulan" in (row.get("tags") or []):
            value = datetime.fromisoformat(row["time"].replace("Z", "+00:00"))
            check(value.tzinfo is not None)
            times.append(value.astimezone(timezone.utc))
    return {"count": len(times), "before_cleanup": sum(t < cutoff for t in times),
            "oldest": min(times).isoformat() if times else None,
            "latest": max(times).isoformat() if times else None}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    index = commands.add_parser("index")
    index.add_argument("source", type=Path)
    index.add_argument("--clean-copy", type=Path)
    commands.add_parser("logs")
    restic = commands.add_parser("snapshots")
    restic.add_argument("--since", required=True, help="first clean backup timestamp with UTC offset")
    args = parser.parse_args()
    try:
        if args.command == "index":
            result = inspect_index(args.source, args.clean_copy)
        elif args.command == "logs":
            result = logs(sys.stdin.buffer)
        else:
            result = snapshots(json.load(sys.stdin), datetime.fromisoformat(args.since.replace("Z", "+00:00")))
        print(json.dumps(result, sort_keys=True))
    except (sqlite3.Error, OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        parser.exit(1, f"Audit failed ({type(error).__name__}). Check input, schema and destination.\n")


if __name__ == "__main__":
    main()

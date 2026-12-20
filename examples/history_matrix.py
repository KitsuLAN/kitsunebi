# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run the history benchmark from the Kitsunebi root. JSONL on stdout."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

CASES = [
    (1000, 0, 1000, "reuse", 0),
    (1000, 0, 1000, "spread", 0),
    (1000, 1, 1000, "spread", 0),
    (1000, 10, 1000, "spread", 0),
    (1000, 100, 1000, "spread", 0),
    (1000, 1000, 100, "spread", 0),
    (1000, 10, 100, "local", 0),
    (1000, 1, 1000, "spread", 100),
    (1000, 10, 100, "local", 100),
    (1000, 10, 100, "spread", 100),
    (10000, 0, 100, "spread", 0),
    (10000, 100, 100, "local", 0),
    (10000, 100, 100, "spread", 0),
    (10000, 0, 100, "spread", 100),
    (10000, 100, 100, "local", 100),
]


def validate(rows, case):
    files, changed, steps, mode, group = case
    checkpoints = sorted({0, 10, 100, 500, 1000, steps})
    if [r["updates"] for r in rows] != [p for p in checkpoints if p <= steps]:
        raise ValueError(f"missing checkpoints in {case}")
    for r in rows:
        if (r["files"], r["changed"], r["mode"], r["group"]) != (files, changed, mode, group):
            raise ValueError(f"unexpected series for {case}")
        versions = files + changed * r["updates"]
        if not (versions * 256 <= r["unique"] <= r["shards"] and r["objects"] > versions):
            raise ValueError(f"inconsistent object accounting in {case}")
        if mode == "reuse" and r["shards"] != rows[0]["shards"]:
            raise ValueError("unexpected writes for a reused root")


def main():
    root = Path(__file__).resolve().parents[1]
    for case in CASES:
        print(case, file=sys.stderr)
        with tempfile.TemporaryDirectory() as work:
            proc = subprocess.run(
                ["mix", "run", "--no-start", "examples/history_bench.exs", *map(str, case)],
                cwd=root, env=dict(os.environ, MIX_ENV="test", TMPDIR=work),
                stdout=subprocess.PIPE, text=True, check=True,
            )
            lines = proc.stdout.splitlines()
            if "verified" not in lines:
                raise RuntimeError(f"incomplete run for {case}")
            rows = [json.loads(line) for line in lines if line.startswith("{")]
            validate(rows, case)
            for row in rows:
                print(json.dumps(row, sort_keys=True, separators=(",", ":")), flush=True)


if __name__ == "__main__":
    main()

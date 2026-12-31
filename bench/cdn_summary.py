# SPDX-License-Identifier: AGPL-3.0-or-later
"""Collect three standalone runs and one --swarm run, or summarize saved JSONL."""
import json
import sys
from collections import defaultdict
from statistics import median


def collect(paths):
    for run, filename in zip(("base1", "base2", "base3", "swarm"), paths):
        with open(filename) as source:
            rows = [json.loads(line[6:]) for line in source if line.startswith("CDN94 ")]
        cases = {row["case"] for row in rows}
        if not {"fixture", "mirror_503", "sdk_cache", "spread-verified"} <= cases:
            raise ValueError(f"incomplete run {run}")
        if (run == "swarm") != ("swarm_ok" in cases):
            raise ValueError(f"unexpected swarm status {run}")
        for row in rows:
            print(json.dumps(dict(row, run=run), sort_keys=True, separators=(",", ":")))


def summarize(source):
    groups = defaultdict(list)
    for line in source:
        r = json.loads(line)
        name = r["case"]
        if r["run"] == "swarm" and not name.startswith(("before_", "repair", "after_")):
            continue
        if "requests" in r:
            groups[name, r["clients"]].append(r)
    print("case clients waves ok/http/attempts MiB/s p50_ms p95_ms decode_us storage/useful max_BEAM_MiB")
    for (name, clients), rows in groups.items():
        def total(key):
            return sum(r[key] for r in rows)

        def mid(key):
            return median(r[key] for r in rows)

        print(name, clients, len(rows), f"{total('ok')}/{total('http')}/{total('requests')}",
              round(mid("mib_s"), 2), mid("p50_us") / 1000, mid("p95_us") / 1000,
              mid("decode_p50_us"), round(total("storage") / total("useful"), 2),
              round(max(r["beam_sample_bytes"] for r in rows) / 2**20, 1))


if __name__ == "__main__":
    if len(sys.argv) == 5:
        collect(sys.argv[1:])
    elif len(sys.argv) == 2:
        with open(sys.argv[1]) as recorded:
            summarize(recorded)
    else:
        sys.exit("cdn_summary.py RESULTS.jsonl | BASE1 BASE2 BASE3 SWARM")

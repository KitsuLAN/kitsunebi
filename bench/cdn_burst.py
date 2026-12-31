# SPDX-License-Identifier: AGPL-3.0-or-later
"""Validate the 256-client experiment from a raw run or recorded JSONL."""
import json
import sys
from statistics import median


def summarize(rows):
    by_key = {(r["case"], r["window"]): r for r in rows}
    if len(rows) != 72 or len(by_key) != 72:
        raise ValueError("expected six complete permutations")
    print("mode window ok starts http attempts p95_ms MiB/s peak")
    for mode in ("range", "verified", "full", "sdk"):
        for limit in (0, 32, 64):
            group = [by_key[f"burst_{i}_{mode}", limit] for i in range(1, 7)]
            for r in group:
                if not (r["clients"] == r["requests"] == 256
                        and r["ok"] + sum(r["errors"].values()) == 256
                        and r["ok"] <= r["http"] <= r["starts"] <= 256
                        and r["useful"] == r["ok"] * (4194304 if mode == "full" else 16384)):
                    raise ValueError(r["case"])
            print(mode, limit, *(sum(r[key] for r in group)
                                 for key in ("ok", "starts", "http", "requests")),
                  round(median(r["p95_us"] for r in group) / 1000, 2),
                  round(median(r["mib_s"] for r in group), 2),
                  max(r["peak"] for r in group))


if __name__ == "__main__":
    with open(sys.argv[1]) as source:
        samples = [json.loads(line.removeprefix("CDN94 ")) for line in source
                   if line.startswith(("CDN94 ", "{")) and '"burst_' in line]
    summarize(samples)
    if any(r["window"] and r["errors"] for r in samples):
        sys.exit("windowed request failed")

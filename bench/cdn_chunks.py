# SPDX-License-Identifier: AGPL-3.0-or-later
"""Validate and summarize the five short-range rounds from bench/cdn.sh --chunks."""
import json
import sys
from statistics import median


def summarize(rows):
    by_key = {row["case"]: row for row in rows}
    if len(rows) != 50 or len(by_key) != 50:
        raise ValueError("expected 50 distinct waves")
    print("mode budget phase storage_B reads p50_us p95_us MiB/s")
    for mode in ("range", "verified"):
        for limit in (0, 524288, 8388608):
            for phase in (("cold", "repeat") if limit else ("off",)):
                group = [by_key[f"chunks_{n}_{mode}_{limit}_{phase}"] for n in range(1, 6)]
                for r in group:
                    if not (r["requests"] == r["ok"] == r["http"] == 256
                            and r["clients"] == 16 and r["useful"] == 4194304
                            and r["body"] == (4194304 if mode == "range" else 4327424)
                            and not r["errors"]):
                        raise ValueError(r["case"])
                    if limit:
                        c = r["cache"]
                        if not (c["bytes"] <= c["limit"] == limit
                                and c["waiting"] == c["pending"] == c["reserved"] == 0):
                            raise ValueError(c)
                    if limit == 8388608:
                        expected = 4194304 if mode == "range" else 4210624
                        if r["storage"] != (expected if phase == "cold" else 0):
                            raise ValueError(r["case"])
                print(mode, limit, phase, *(round(median(r[k] for r in group), 2)
                      for k in ("storage", "reads", "p50_us", "p95_us", "mib_s")))


if __name__ == "__main__":
    with open(sys.argv[1]) as source:
        summarize([json.loads(line.removeprefix("CDN94 ")) for line in source
                   if line.startswith(("CDN94 ", "{")) and '"chunks_' in line])

# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check all stream waves and print medians. Accept the raw log or saved JSONL."""
import json
import sys
from statistics import median


def summarize(rows):
    by_name = {r["case"]: r for r in rows}
    if len(rows) != 78 or len(by_name) != 78:
        raise ValueError("expected six complete permutations")

    def waves(variant, mode):
        return [by_name[f"stream_{i}_{variant}_{mode}"] for i in range(1, 7)]

    print("variant parts max_part_B prepare_us consume_us")
    for variant in ("old", "node", "both"):
        group = waves(variant, "build")
        if any(r["parts"] != (512 if variant == "old" else 56) for r in group):
            raise ValueError(variant)
        print(variant, *(median(r[k] for r in group)
                         for k in ("parts", "largest", "prepare_us", "consume_us")))

    print("mode variant MiB/s p50_us p95_us server_us decode_us max_BEAM_MiB")
    for mode, count, useful, body in (("full_8", 32, 4194304, 4194304),
                                      ("full-verified_8", 32, 4194304, 4210632),
                                      ("full-verified_1", 16, 4194304, 4210632),
                                      ("verified_16", 256, 16384, 16904)):
        for variant in (("plain",) if mode == "full_8" else ("old", "node", "both")):
            group = waves(variant, mode)
            for r in group:
                if not (r["http"] == r["ok"] == r["requests"] == count
                        and r["clients"] == int(mode.split("_")[-1])
                        and r["body"] == count * body and r["useful"] == count * useful
                        and not r["errors"]):
                    raise ValueError(r["case"])
            print(mode, variant, *(round(median(r[k] for r in group), 2)
                                   for k in ("mib_s", "p50_us", "p95_us",
                                             "server_p50_us", "decode_p50_us")),
                  round(max(r["beam_sample_bytes"] for r in group) / 2**20, 1))


if __name__ == "__main__":
    with open(sys.argv[1]) as source:
        summarize([json.loads(line.removeprefix("CDN94 ")) for line in source
                   if line.startswith(("CDN94 ", "{")) and '"stream_' in line])

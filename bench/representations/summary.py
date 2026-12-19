# SPDX-License-Identifier: AGPL-3.0-or-later
"""Summarize three runs without counting shared CPU/TCP measurements twice."""
import json
import statistics
import sys

rows = [json.loads(line) for line in sys.stdin]
groups = ["binary", "packed", "source", "svg", "text"]
codecs = ["raw", "zstd3", "lz4"]
assert len(rows) == 90
mb = 2**20
for codec in codecs:
    subset = [r for r in rows if r["codec"] == codec]
    def total(field, alignment=4096):
        return statistics.median(sum(r[field] for r in subset if r["round"] == n
                                     and r["alignment"] == alignment) for n in range(3))
    print(codec, "files/chunks/compressed", total("files"), total("chunks"), total("compressed"),
          "wire/aligned/dense MiB", *(round(n/mb, 3) for n in
          (total("wire_bytes"), total("disk_bytes"), total("disk_bytes", 1))),
          "CPU encode/verify, TCP ms", *(total(k)/1000 for k in ("encode_cpu_us", "verify_cpu_us", "tcp_us")),
          "requested/pread MiB", round(total("requested")/mb, 3), round(total("pread_bytes")/mb, 3))
    for group in groups:
        def median(field, alignment=4096):
            items = [r for r in subset if r["group"] == group and r["alignment"] == alignment]
            assert sorted(r["round"] for r in items) == [0, 1, 2]
            return statistics.median(r[field] for r in items)
        print(group, median("files"), *(round(median(k)/mb, 3) for k in ("wire_bytes", "disk_bytes")),
              round(median("disk_bytes", 1)/mb, 3), "p50/p99 aligned + dense µs",
              *(round(median(k, a)/1000, 2) for a in (4096,1) for k in ("p50_ns","p99_ns")))

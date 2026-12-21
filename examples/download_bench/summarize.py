# SPDX-License-Identifier: AGPL-3.0-or-later
"""Read run.py stdout, emit only validated CSV rows and summarize to stderr."""
import re
import statistics
import sys
from itertools import product

rows = {}
for line in sys.stdin:
    if re.fullmatch(r"[0-9]+,[0-9]+,[0-9]+,(sdk|sdk4|lan1|lan4),[0-9]+,[0-9]+", line.strip()):
        size, delay, trial, mode, count, us = line.strip().split(",")
        key = int(size), int(delay), int(trial), mode
        if key in rows or min(int(count), int(us)) <= 0:
            raise ValueError("duplicate or empty measurement")
        rows[key] = int(count), int(us)

sizes, delays, modes = (262144, 33554432), (0, 25), ("sdk", "sdk4", "lan1", "lan4")
if set(rows) != set(product(sizes, delays, range(9), modes)):
    raise ValueError("expected warmup plus eight runs per case")
print("bytes,delay_ms,round,mode,requests,us")
for key, value in rows.items():
    print(*key, *value, sep=",")
for size, delay, mode in product(sizes, delays, modes):
    counts, times = zip(*(rows[size, delay, i, mode] for i in range(1, 9)))
    ms = statistics.median(times) / 1000
    print(size, delay, mode, f"{min(counts)}-{max(counts)} requests",
          f"{ms:.2f} ms", f"{size / 1048576 * 1000 / ms:.2f} MiB/s", file=sys.stderr)

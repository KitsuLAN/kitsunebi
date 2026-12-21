# SPDX-License-Identifier: AGPL-3.0-or-later
"""Read run.py stdout, emit only validated CSV rows and summarize to stderr."""
import argparse
import re
import statistics
import sys
from itertools import product

parser = argparse.ArgumentParser()
parser.add_argument("--stream", action="store_true")
stream = parser.parse_args().stream
columns = "us,first_us,peak_kib" if stream else "us"
modes = ("sdk", "sdk4", "stream1", "stream4") if stream else ("sdk", "sdk4", "lan1", "lan4")
rows = {}
for line in sys.stdin:
    if re.match(r"^[0-9]+,[0-9]+,[0-9]+,", line):
        size, delay, trial, mode, count, us, *extra = line.strip().split(",")
        key = int(size), int(delay), int(trial), mode
        if len(extra) != (2 if stream else 0) or (stream and int(extra[0]) > int(us)):
            raise ValueError("unexpected columns or first progress time")
        if key in rows or min(int(count), int(us), *map(int, extra)) <= 0:
            raise ValueError("duplicate or empty measurement")
        rows[key] = int(count), int(us), *map(int, extra)

sizes, delays = (262144, 33554432), (0, 25)
if set(rows) != set(product(sizes, delays, range(9), modes)):
    raise ValueError("expected warmup plus eight runs per case")
print("bytes,delay_ms,round,mode,requests," + columns)
for key, value in rows.items():
    print(*key, *value, sep=",")
for size, delay, mode in product(sizes, delays, modes):
    counts, times, *extra = zip(*(rows[size, delay, i, mode] for i in range(1, 9)))
    ms = statistics.median(times) / 1000
    detail = ""
    if stream:
        first, peak = map(statistics.median, extra)
        detail = f"first {first/1000:.2f} ms, RSS {peak/1024:.2f} MiB"
    print(size, delay, mode, f"{min(counts)}-{max(counts)} requests",
          f"{ms:.2f} ms", f"{size / 1048576 * 1000 / ms:.2f} MiB/s", detail, file=sys.stderr)

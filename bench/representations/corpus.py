# SPDX-License-Identifier: AGPL-3.0-or-later
"""Write a local benchmark corpus from Git objects, without checkout changes."""
import subprocess
import sys
from pathlib import Path

repo = sys.argv[1]
revision = "d270387f41267cff18636ab57c9bfc8516c515b4"
formats = {
    "source": "ts tsx css",
    "svg": "svg",
    "text": "po json",
    "binary": "wasm onnx",
    "packed": "woff2 png mp3 gz",
}
groups = {ext: group for group, values in formats.items() for ext in values.split()}
git = ["git", "-C", repo]
listing = subprocess.check_output(git + ["ls-tree", "-rz", revision, "--",
                                        "clients/desktop/src", "clients/packages/fonts", "services/core/priv/static"])
with subprocess.Popen(git + ["cat-file", "--batch"], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as p:
    for row in listing.split(b"\0"):
        if not row:
            continue
        meta, name = row.split(b"\t", 1)
        mode, kind, oid = meta.split()
        group = groups.get(Path(name.decode()).suffix[1:])
        if not group or kind != b"blob" or mode == b"120000":
            continue
        p.stdin.write(oid + b"\n")
        p.stdin.flush()
        found, kind, size = p.stdout.readline().split()
        if found != oid or kind != b"blob":
            raise ValueError("Missing Git object")
        data = p.stdout.read(int(size))
        if len(data) != int(size) or p.stdout.read(1) != b"\n":
            raise ValueError("Truncated Git object")
        if data:
            sys.stdout.buffer.write(group.encode() + b" " + size + b"\n" + data)
    p.stdin.close()
    if p.wait():
        raise RuntimeError("git cat-file failed")

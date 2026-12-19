# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run from reader/ after cargo build --release. Emit JSONL on stdout."""
import contextlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from compare import ENV, ROOT, reader

count = int(sys.argv[1]) if len(sys.argv) > 1 else 100_000
cmd = ["mix", "run", "--no-start", "examples/snapshot_bench.exs", str(count), "compare"]
with contextlib.ExitStack() as stack:
    tmp = stack.enter_context(tempfile.TemporaryDirectory())
    beam = subprocess.Popen(cmd, cwd=ROOT, env=dict(ENV, MIX_ENV="test", TMPDIR=tmp),
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        samples = 0
        for line in beam.stdout:
            if not line.startswith("{"):
                print(line.rstrip(), file=sys.stderr)
                continue
            row = json.loads(line)
            row.pop("data_dir", None)
            if "reader_dir" in row:
                directory = Path(row.pop("reader_dir"))
                if not directory.resolve().is_relative_to(Path(tmp).resolve()):
                    raise RuntimeError("Unexpected test data directory")
                port = stack.enter_context(reader(directory))
                beam.stdin.write(str(port)+"\n")
                beam.stdin.flush()
            if "timings" in row:
                samples += 1
            print(json.dumps(row, separators=(",", ":")), flush=True)
        if beam.wait() or samples != 36:
            raise RuntimeError(f"Incomplete comparison: {samples}/36")
    finally:
        if beam.poll() is None:
            beam.kill()
            beam.wait()

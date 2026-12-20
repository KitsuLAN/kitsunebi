# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run the retention measurements in disposable, separate BEAM processes."""
import argparse
import base64
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile
import time


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--files", type=int, default=100_000)
    parser.add_argument("--revisions", type=int, default=50_000)
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--unique", action="store_true",
                        help="one unique root per revision, with a shared child")
    parser.add_argument("--keep", type=int, nargs="+", default=[1],
                        help="keep_last values, tested on the same cold copy")
    parser.add_argument("--scheduled", action="store_true")
    args = parser.parse_args()
    if args.scheduled and len(args.keep) != 1:
        parser.error("scheduled runs require one --keep per archive")
    if args.unique and (args.files != 2 * args.revisions or args.files < 100):
        parser.error("--unique requires two files per revision and at least 100 files")
    if not args.unique and args.keep != [1]:
        parser.error("multiple retained roots require --unique")
    if any(not 1 <= k < args.revisions for k in args.keep):
        parser.error("--keep must retain at least one revision and remove at least one")
    if not 1 <= args.runs <= 10:
        parser.error("runs must be between 1 and 10")
    env = {k: v for k, v in os.environ.items() if not k.startswith("KITSUNEBI_")}
    env["MIX_ENV"] = "test"
    state = dict(vars(args), key=base64.b64encode(secrets.token_bytes(32)).decode(),
                 trial=secrets.token_hex(32))

    def phase(name, path):
        proc = subprocess.run(["mix", "run", "--no-start", "--no-compile",
                               "examples/prune_bench.exs", name, str(path)],
                              input=json.dumps(state)+"\n", text=True, env=env,
                              stdout=subprocess.PIPE, timeout=600)
        for line in proc.stdout.splitlines():
            if line.startswith("MEASURE "):
                print(line, flush=True)
        if proc.returncode:
            print(proc.stdout[-1500:])
            proc.check_returncode()
        return json.loads(next(line[7:] for line in proc.stdout.splitlines()
                               if line.startswith("RESULT ")))

    with tempfile.TemporaryDirectory(prefix="prune-") as work:
        source = Path(work) / "cold"
        seeded = phase("seed", source)
        if args.scheduled:
            state["job"] = seeded
        else:
            print(seeded, flush=True)
        started = time.monotonic()
        state["receipt"] = phase("receipt", source)
        print("receipt_seconds", round(time.monotonic() - started, 3), flush=True)
        for keep in sorted(set(args.keep)):
            state["keep"] = keep
            print("keep_last", keep, flush=True)
            failures = ["full"] if keep == max(args.keep) else []
            for mode in ["normal"] * args.runs + failures:
                with tempfile.TemporaryDirectory(dir=work) as trial:
                    node = Path(trial) / "node"
                    shutil.copytree(source, node)
                    print(phase(mode, node), flush=True)


if __name__ == "__main__":
    main()

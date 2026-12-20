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


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--files", type=int, default=100_000)
    parser.add_argument("--revisions", type=int, default=50_000)
    parser.add_argument("--runs", type=int, default=3)
    args = parser.parse_args()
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
        print(phase("seed", source), flush=True)
        state["receipt"] = phase("receipt", source)
        for mode in ["normal"] * args.runs + ["full"]:
            with tempfile.TemporaryDirectory(dir=work) as trial:
                node = Path(trial) / "node"
                shutil.copytree(source, node)
                print(phase(mode, node), flush=True)


if __name__ == "__main__":
    main()

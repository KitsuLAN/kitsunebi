# SPDX-License-Identifier: AGPL-3.0-or-later
"""K6.3.3. Run from repository root after MIX_ENV=test mix compile."""
import argparse
import base64
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile


def measure(node):
    shards = [p.stat() for p in (node / "shards").glob("*.shard")]
    assert shards
    return {"length": sum(s.st_size for s in shards),
            "allocated": sum(s.st_blocks * 512 for s in shards)}


def main():
    if not __debug__:
        raise RuntimeError("assertions required")
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("KITSUNEBI_", "RESTIC_"))}
    env["MIX_ENV"] = "test"
    state = {"keys": [base64.b64encode(secrets.token_bytes(32)).decode() for _ in range(2)]}
    parser = argparse.ArgumentParser()
    parser.add_argument("--scheduled", action="store_true")
    state["scheduled"] = parser.parse_args().scheduled
    state["trial"] = secrets.token_hex(32)
    password = secrets.token_hex(32)
    image = os.environ.get("RESTIC_IMAGE")

    def limit_wal():
        # Restrict only the disposable child process. The trigger in
        # scheduled_prune.exs forces a write past this bound at COMMIT.
        import resource
        import signal
        signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
        resource.setrlimit(resource.RLIMIT_FSIZE, (2097152, 2097152))

    def phase(name, path):
        proc = subprocess.run(["mix", "run", "--no-compile", "--no-start",
                               "examples/retention_node.exs", name, str(path)],
                              input=json.dumps(state)+"\n", text=True, env=env,
                              stdout=subprocess.PIPE, timeout=180,
                              preexec_fn=limit_wal if name == "wal_full" else None)
        if name in ("before_commit", "after_commit"):
            assert proc.returncode == (81 if name == "before_commit" else 82), proc.returncode
            return
        if proc.returncode:
            print(proc.stdout)
            proc.check_returncode()
        return json.loads(next(line[5:] for line in proc.stdout.splitlines()
                               if line.startswith("K633 ")))

    with tempfile.TemporaryDirectory(prefix="k633-") as work, \
            tempfile.TemporaryDirectory(prefix="k633-archive-", dir=os.getenv("K633_ARCHIVE_PARENT")) as archive:
        root = Path(work).resolve()
        live = root / "node"
        repo = Path(archive).resolve()

        def restic(*args, mount=None):
            cmd = ["restic", "-r", str(repo)]
            if image:
                cmd = ["docker", "run", "--rm", "-i", "--network", "none",
                       "-v", f"{repo}:/repo"]
                if mount:
                    cmd += ["-v", mount]
                cmd += ["--entrypoint", "restic", image, "-r", "/repo"]
            subprocess.run(cmd + ["--no-cache", *args],
                           cwd=root, env=env, input=password+"\n", text=True,
                           check=True, timeout=180)

        def restore(name):
            dest = root / name
            dest.mkdir()
            restic("restore", "latest", "--target", "/out" if image else str(dest),
                   mount=f"{dest}:/out")
            return dest / "node"

        state["files"] = phase("seed", live)
        before = measure(live)
        restic("init")
        restic("backup", "/node" if image else "node", mount=f"{live}:/node:ro")
        restic("check", "--read-data")
        state["receipt"] = phase("receipt", restore("check"))
        if state["scheduled"]:
            state["approved"] = phase("plan", live)
            crash = root / "crash"
            shutil.copytree(live, crash)
            phase("before_commit", crash)
            phase("after_commit", crash)
            assert phase("replay", crash) == 1
            print("Crash recovery and replay passed", flush=True)
            wal = root / "wal"
            shutil.copytree(live, wal)
            print("WAL write failed at", phase("wal_full", wal), "bytes", flush=True)
            phase("after_commit", wal)
            assert phase("replay", wal) == 1
        result = phase("clean", live)
        gc = measure(live)
        assert before == gc
        compact = phase("compact", live)
        after = measure(live)
        assert after["length"] < before["length"]
        assert after["allocated"] < before["allocated"]
        assert phase("live", live) == compact["usage"] == result["after_gc"]
        assert phase("restore", restore("isolated")) == result["before"]
        for name in ("old", "draft", "shared"):
            file = root / "isolated" / "revision-1" / name
            assert file.stat().st_size == state["files"][name]["size"]
        assert phase("live", live) == result["after_gc"]
        assert measure(live) == after
        assert phase("reuse", live) == 600_000
        print(json.dumps(dict(result, shards_before=before, shards_after=after,
                              retired=compact["retired"]), indent=2))


if __name__ == "__main__":
    main()

# SPDX-License-Identifier: AGPL-3.0-or-later
"""Test the actual archive worker against a disposable repository and release."""
import base64
import fcntl
import json
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import sys
import tempfile


def main():
    if not __debug__:
        raise RuntimeError("assertions required")
    with tempfile.TemporaryDirectory(prefix="archive-test-") as tmp:
        root = Path(tmp).resolve()
        source, traffic, state = root/"data", root/"traffic", root/"state"
        traffic.mkdir()
        (root/"repo").mkdir()
        (root/"password").write_text(secrets.token_hex(32))
        env = {k: v for k, v in os.environ.items()
               if k in ("PATH", "HOME", "LANG", "DOCKER_HOST", "DOCKER_CONTEXT")}
        env["MIX_ENV"] = "test"
        seed = {"trial": secrets.token_hex(32), "scheduled": True,
                "keys": [base64.b64encode(secrets.token_bytes(32)).decode() for _ in range(2)]}
        subprocess.run(["mix", "run", "--no-start", "--no-compile", "examples/retention_node.exs",
                        "seed", str(source)], input=json.dumps(seed)+"\n", text=True, env=env,
                       check=True, stdout=subprocess.DEVNULL, timeout=90)
        db = sqlite3.connect(source/"index.sqlite3")
        issuer, job = db.execute("SELECT issuer,id FROM snapshot_runs JOIN publisher_namespaces USING(ns)").fetchone()
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA wal_autocheckpoint=0")
        # A plain copy of the main file would see the wrong job ID.
        temporary_job = secrets.token_hex(11)
        db.execute("UPDATE snapshot_runs SET id=? WHERE id=?", (temporary_job, job))
        db.commit()
        assert db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0] == 0
        db.execute("UPDATE snapshot_runs SET id=? WHERE id=?", (job, temporary_job))
        db.commit()
        (source/"traffic.sqlite3").rename(traffic/"traffic.sqlite3")
        (root/"targets.json").write_text(json.dumps({"translations": {
            "issuer": issuer, "namespace": "demo", "branch": "main"}}))
        env.update(KITSUNEBI_DATA_DIR=str(source), KITSUNEBI_TRAFFIC_DIR=str(traffic),
                   KITSUNEBI_ARCHIVE_STATE=str(state), KITSUNEBI_BIN=str(Path("_build/prod/rel/kitsunebi/bin/kitsunebi").resolve()),
                   KITSUNEBI_ARCHIVE_TARGETS_FILE=str(root/"targets.json"),
                   RESTIC_PASSWORD_FILE=str(root/"password"), RESTIC_REPOSITORY=str(root/"repo"))
        image = os.environ.get("RESTIC_IMAGE")
        if image:
            wrapper = root/"restic"
            wrapper.write_text("""#!/bin/sh
exec docker run --rm --network none -v "$RESTIC_REPOSITORY:/repo" -v "$RESTIC_PASSWORD_FILE:/password:ro" \\
  -e RESTIC_REPOSITORY=/repo -e RESTIC_PASSWORD_FILE=/password -v "$PWD:$PWD" -w "$PWD" \\
  --entrypoint restic "$RESTIC_IMAGE" "$@"
""")
            wrapper.chmod(0o700)
            env.update(RESTIC_IMAGE=image, PATH=str(root)+os.pathsep+env["PATH"])
        (root/"init").mkdir()
        subprocess.run(["restic", "init"], cwd=root/"init", env=env, check=True,
                       stdout=subprocess.DEVNULL, timeout=90)

        def run(expected):
            proc = subprocess.run([sys.executable, "archive/run.py"], env=env,
                                  capture_output=True, text=True, timeout=180)
            print(proc.stdout or proc.stderr, flush=True)
            assert proc.returncode == expected
            assert issuer not in proc.stdout+proc.stderr
            assert not (source/".archive-hold").exists()
            assert not list(state.glob("run-*"))
            return json.loads(proc.stdout or proc.stderr)

        repo = env["RESTIC_REPOSITORY"]
        env["RESTIC_REPOSITORY"] = "relative-repo"
        assert run(1)["step"] == "config"
        env["RESTIC_REPOSITORY"] = repo
        (source/".backup-hold").touch()
        assert run(0)["receipts"] == 1
        assert (source/".backup-hold").exists()
        assert (source/"index.sqlite3-wal").stat().st_size > 0
        db.close()
        verified = state/"verified.json"
        report = json.loads(verified.read_bytes())
        assert len(report["archive"]) == 64 and report["stats"]["publishers"] == 2
        proof = report["receipts"]["translations"]
        assert proof["archive"] == report["archive"] and proof["run"] == job
        assert verified.stat().st_mode & 0o077 == 0
        # Run a second cycle without any selected branches.
        env.pop("KITSUNEBI_ARCHIVE_TARGETS_FILE")
        policy = root / "policy.json"
        policy.write_text(json.dumps(dict(daily=0, weekly=0, monthly=0)))
        env["KITSUNEBI_ARCHIVE_POLICY_FILE"] = str(policy)
        preview = run(0)
        assert preview["receipts"] == 0
        assert preview["archive_policy"]["forgotten"] == 0
        journal = state/"archive-policy.json"
        plan = json.loads(journal.read_text())
        assert plan["verified"] == 2 and plan["candidates"] == [proof["archive"]]
        second = plan["archive"]
        policy.write_text(json.dumps(dict(mode="auto", repository=plan["repository"],
                                          pins=[proof["archive"]], max_percent=50,
                                          daily=0, weekly=0, monthly=0)))
        assert run(0)["archive_policy"]["forgotten"] == 1
        applied = json.loads(journal.read_text())
        assert applied["candidates"] == [second]
        assert "pin" in applied["protected"][proof["archive"]]
        assert "latest" in applied["protected"][applied["archive"]]
        assert not (state/"forget-pending.json").exists()
        subprocess.run(["restic", "check", "--read-data"], cwd=root/"init", env=env,
                       check=True, stdout=subprocess.DEVNULL, timeout=90)
        report = json.loads(verified.read_bytes())
        assert report["archive"] != proof["archive"] and report["receipts"] == {}
        with (state/"lock").open() as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            assert run(1)["step"] == "busy"
        shard = max((source/"shards").glob("*.shard"), key=lambda p: p.stat().st_size)
        shard.rename(root/"held")
        assert run(1)["step"] == "stage"
        (root/"held").rename(shard)
        for part in (source/"shards").glob("*.shard"):
            part.write_bytes(bytes(part.stat().st_size))
        assert run(1)["step"] == "verify"
        (root/"password").write_text(secrets.token_hex(32))
        assert run(1)["step"] == "backup"
        assert json.loads(verified.read_bytes()) == report
        assert json.loads(journal.read_bytes()) == applied
        print("verified archive, receipt, lock, missing shard, bad password and cleanup")


if __name__ == "__main__":
    main()

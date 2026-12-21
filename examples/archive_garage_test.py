# SPDX-License-Identifier: AGPL-3.0-or-later
"""Disposable Garage with separate shard and Restic buckets. No host credentials."""
import base64
import contextlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import threading
import sys
import tempfile
import time


def docker(*args):
    return subprocess.run(["docker", *args], check=True, capture_output=True,
                          text=True, timeout=60).stdout.strip()


@contextlib.contextmanager
def garage(root):
    name = "k646-" + secrets.token_hex(8)
    mounts = []
    if os.getenv("MEASURE_GARAGE"):
        (root/"blocks").mkdir()
        mounts = ["-v", f"{root / 'blocks'}:/var/lib/garage/data"]
    config = root / "garage.toml"
    config.write_text(f'''metadata_dir = "/var/lib/garage/meta"
data_dir = "/var/lib/garage/data"
db_engine = "sqlite"
replication_factor = 1
rpc_bind_addr = "[::]:3901"
rpc_public_addr = "127.0.0.1:3901"
rpc_secret = "{secrets.token_hex(32)}"
[s3_api]
s3_region = "garage"
api_bind_addr = "[::]:3900"
root_domain = ".s3.garage.localhost"
''')
    with contextlib.ExitStack() as cleanup:
        network = docker("network", "create", name)
        cleanup.callback(docker, "network", "rm", network)
        cid = docker("run", "-d", "--pull=never", "--network", name,
                     "--network-alias", "store", "-p", "127.0.0.1::3900",
                     *mounts,
                     "-v", f"{config}:/etc/garage.toml:ro",
                     "dxflrs/garage:v2.5.0", "/garage", "server")
        cleanup.callback(docker, "rm", "-fv", cid)

        def cli(*args):
            return docker("exec", cid, "/garage", *args)

        for attempt in range(40):
            try:
                node = cli("node", "id").split("@")[0]
                break
            except subprocess.CalledProcessError:
                if attempt == 39:
                    raise
                time.sleep(0.25)
        cli("layout", "assign", "-z", "lab", "-c", "1G", node)
        cli("layout", "apply", "--version", "1")
        port = int(docker("port", cid, "3900/tcp").split(":")[-1])

        def bucket(key):
            cli("bucket", "create", key)
            cli("key", "create", key)
            cli("bucket", "allow", "--read", "--write", "--key", key, key)
            return dict(id=cli("key", "info", "--key-id", key),
                        secret=cli("key", "info", "--secret-key", key), port=port)

        yield name, bucket("shards"), bucket("archives"), cid


def drill(root, network, shards, archives, cid):
    live, state = root / "node", root / "state"
    env = {k: v for k, v in os.environ.items()
           if k in ("PATH", "HOME", "LANG", "DOCKER_HOST", "DOCKER_CONTEXT")}
    env["MIX_ENV"] = "test"
    trial = dict(trial=secrets.token_hex(32), scheduled=True, garage=shards,
                 keys=[base64.b64encode(secrets.token_bytes(32)).decode() for _ in range(2)])

    def phase(name, path=live):
        print(name, flush=True)
        proc = subprocess.run(["mix", "run", "--no-compile", "--no-start",
                               "examples/retention_node.exs", name, str(path)],
                              input=json.dumps(trial)+"\n", text=True, env=env,
                              capture_output=True, timeout=180, check=True)
        return json.loads(next(line[5:] for line in proc.stdout.splitlines()
                               if line.startswith("K633 ")))

    trial["files"] = phase("seed")
    job = trial["files"]["job"]["id"]
    with contextlib.closing(sqlite3.connect(live / "index.sqlite3")) as db:
        issuer, = db.execute("SELECT issuer FROM snapshot_runs JOIN publisher_namespaces "
                             "USING(ns) WHERE id=?", (job,)).fetchone()
        count, = db.execute("SELECT count(*) FROM shards WHERE sealed=1 AND length>0").fetchone()
    assert count and not any(p.stat().st_size for p in (live/"shards").glob("*.shard"))
    targets = root / "targets.json"
    targets.write_text(json.dumps({"test": dict(issuer=issuer, namespace="demo", branch="main")}))
    wrapper = root / "restic"
    wrapper.write_text("""#!/bin/sh
exec docker run --rm --pull=never --network "$TRIAL_NETWORK" -v "$PWD:$PWD" -w "$PWD" \\
  -e RESTIC_REPOSITORY -e RESTIC_PASSWORD -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY \\
  -e AWS_DEFAULT_REGION --entrypoint restic "$RESTIC_IMAGE" -o s3.bucket-lookup=path "$@"
""")
    wrapper.chmod(0o700)
    job_env = dict(env, PATH=str(root)+os.pathsep+env["PATH"], TRIAL_NETWORK=network,
                   RESTIC_IMAGE=os.environ.get("RESTIC_IMAGE", "kitsulan-fresh-backup:latest"),
                   RESTIC_REPOSITORY="s3:http://store:3900/archives/node",
                   RESTIC_PASSWORD=secrets.token_hex(32), AWS_DEFAULT_REGION="garage",
                   AWS_ACCESS_KEY_ID=archives["id"], AWS_SECRET_ACCESS_KEY=archives["secret"],
                   KITSUNEBI_BIN=str(Path("_build/prod/rel/kitsunebi/bin/kitsunebi").resolve()),
                   KITSUNEBI_DATA_DIR=str(live), KITSUNEBI_ARCHIVE_STATE=str(state),
                   KITSUNEBI_ARCHIVE_TARGETS_FILE=str(targets),
                   KITSUNEBI_S3_ENDPOINT=f"http://127.0.0.1:{shards['port']}",
                   KITSUNEBI_S3_BUCKET="shards", KITSUNEBI_S3_PREFIX="trial",
                   KITSUNEBI_S3_REGION="garage", KITSUNEBI_S3_ACCESS_KEY_ID=shards["id"],
                   KITSUNEBI_S3_SECRET_ACCESS_KEY=shards["secret"])
    cold = root / "cold"
    cold.mkdir()

    def restic(*args):
        return subprocess.run(["restic", *args], cwd=cold, env=job_env, check=True,
                              capture_output=True, text=True, timeout=180).stdout

    restic("init")
    # Keep the HTTP writer open while the external service takes the backup.
    with subprocess.Popen(["mix", "run", "--no-compile", "--no-start",
                           "examples/retention_node.exs", "serve", str(live)],
                          text=True, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as server:
        watchdog = threading.Timer(360, server.kill)
        watchdog.start()
        try:
            server.stdin.write(json.dumps(trial)+"\n")
            server.stdin.flush()
            settings = next(line[6:] for line in server.stdout if line.startswith("READY "))
            config = root / "apply.json"
            config.write_text(settings)
            verify_only = job_env.copy()
            job_env["KITSUNEBI_ARCHIVE_APPLY_FILE"] = str(config)
            # Swapping the two credentials must fail before a receipt is issued.
            bad = dict(job_env, KITSUNEBI_S3_ACCESS_KEY_ID=archives["id"],
                       KITSUNEBI_S3_SECRET_ACCESS_KEY=archives["secret"])
            bad_repo = dict(job_env, AWS_ACCESS_KEY_ID=shards["id"],
                            AWS_SECRET_ACCESS_KEY=shards["secret"])
            for settings, failure in [(bad, "stage"), (bad_repo, "backup"), (verify_only, None), (job_env, None)]:
                result = subprocess.run([sys.executable, "archive/run.py"], env=settings,
                                        capture_output=True, text=True, timeout=240)
                print(result.stdout or result.stderr, flush=True)
                assert result.returncode == int(bool(failure))
                if settings is verify_only:
                    assert json.loads(result.stdout)["receipts"] == 1
                    assert not (state/"retention.json").exists()
                    with contextlib.closing(sqlite3.connect(live / "index.sqlite3")) as db:
                        assert db.execute("SELECT count(*) FROM snapshot_revisions").fetchone() == (4,)
                if failure:
                    assert json.loads(result.stderr)["step"] == failure
                    assert not (state/"verified.json").exists()
                    assert not (live/".archive-hold").exists()
                    with contextlib.closing(sqlite3.connect(live / "index.sqlite3")) as db:
                        assert db.execute("SELECT count(*) FROM snapshot_run_receipts").fetchone() == (0,)
                        assert db.execute("SELECT count(*) FROM snapshot_revisions").fetchone() == (4,)
            report = json.loads((state/"verified.json").read_bytes())
            proof = report["receipts"]["test"]
            assert proof["run"] == job and proof["archive"] == report["archive"]
            journal = json.loads((state/"retention.json").read_bytes())
            assert journal["archive"] == report["archive"]
            assert journal["targets"]["test"] == dict(status="applied", run=job, removed=1, replay=False)
            stdout, _ = server.communicate("done\n", timeout=120)
            assert server.returncode == 0
            result = json.loads(next(line[5:] for line in stdout.splitlines() if line.startswith("K633 ")))
        finally:
            watchdog.cancel()
            if server.poll() is None:
                server.kill()
    if os.getenv("MEASURE_GARAGE"):
        def usage():
            stats = []
            for p in (root/"blocks").rglob("*"):
                # Garage unlinks files concurrently with the measurement.
                with contextlib.suppress(FileNotFoundError):
                    if p.is_file():
                        stats.append(p.stat())
            return dict(files=len(stats), bytes=sum(s.st_size for s in stats),
                        allocated=sum(s.st_blocks * 512 for s in stats))

        before = usage()
        print("before", before, flush=True)
        assert before["allocated"] > result["forecast"]
        start = time.monotonic()
        compact = phase("compact")
        assert compact["usage"] == result["after_gc"]
        with contextlib.closing(sqlite3.connect(live/"index.sqlite3")) as db:
            assert db.execute("SELECT count(*) FROM shards WHERE retired_at IS NOT NULL").fetchone() == (0,)
            remaining, = db.execute("SELECT count(*) FROM shards WHERE sealed=1 AND length>0").fetchone()
            assert count - remaining == compact["retired"]
        print("retired", compact["retired"], "immediate", usage(), flush=True)
        last = None
        while True:
            current = usage()
            elapsed = int(time.monotonic()-start)
            if current != last or elapsed % 60 < 5:
                print(elapsed, current, flush=True)
                last = current
            # Seed data is incompressible. Allow one 64 KiB chunk of variation
            # for filesystem allocation rounding and the small inline object.
            freed = before["allocated"] - current["allocated"]
            if freed >= result["forecast"] - 65536:
                assert current["files"] < before["files"]
                print("freed", freed, "elapsed", elapsed, flush=True)
                break
            assert elapsed < 3900, "Garage has not released the blocks"
            time.sleep(5)
    assert phase("live") == result["after_gc"]
    if os.getenv("TEST_ARCHIVE_POLICY"):
        # Keep the recovery point used for branch deletion. Retire only
        # the redundant first backup, then restore the pinned archive.
        config = root / "policy.json"
        repo = json.loads(restic("cat", "config"))["id"]
        config.write_text(json.dumps(dict(mode="auto", repository=repo,
                                          pins=[report["archive"]], max_percent=50,
                                          daily=0, weekly=0, monthly=0)))
        verify_only["KITSUNEBI_ARCHIVE_POLICY_FILE"] = str(config)
        run = subprocess.run([sys.executable, "archive/run.py"], env=verify_only,
                             capture_output=True, text=True, timeout=240, check=True)
        print(run.stdout, flush=True)
        assert json.loads(run.stdout)["archive_policy"]["forgotten"] == 1
        latest = json.loads((state/"verified.json").read_bytes())["archive"]
        assert {r["id"] for r in json.loads(restic("snapshots", "--json"))} == {latest, report["archive"]}
    restic("check", "--read-data")
    restic("restore", report["archive"], "--verify", "--target", str(cold))
    docker("stop", cid)
    assert docker("inspect", "-f", "{{.State.Running}}", cid) == "false"
    recovered = cold / "node"
    (recovered/".retention-trial").write_text(trial["trial"])
    del trial["garage"]
    assert phase("restore", recovered) == result["before"]
    for file in ("old", "draft", "shared"):
        assert (cold/"revision-1"/file).stat().st_size == trial["files"][file]["size"]
    print(json.dumps(dict(remote_shards=count, removed=1, restored=1, **result)))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="k646-") as directory:
        root = Path(directory).resolve()
        with garage(root) as settings:
            drill(root, *settings)

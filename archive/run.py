#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""One verified online backup. The timer or container supervisor supplies the schedule."""
import argparse
import contextlib
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import signal
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time


def now():
    return int(time.time())


def require(condition):
    if not condition:
        raise ValueError("archive invariant")


def save(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", delete=False) as out:
        json.dump(data, out)
        out.flush()
        os.fsync(out.fileno())
    os.replace(out.name, path)


@contextlib.contextmanager
def lock(path):
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def snapshot(source, dest, deadline):
    def progress(_status, _remaining, _pages):
        if time.monotonic() > deadline:
            raise TimeoutError()

    require(stat.S_ISREG(source.lstat().st_mode))
    with contextlib.closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)) as src:
        with contextlib.closing(sqlite3.connect(dest)) as dst:
            src.backup(dst, pages=512, progress=progress)
            require(dst.execute("PRAGMA journal_mode=DELETE").fetchone()[0] == "delete")


def execute(args, cwd, env, timeout, data=None):
    require(timeout > 0)
    # Never relay backend diagnostics: repository paths, credentials and object names are private.
    with tempfile.TemporaryFile(dir=cwd, mode="w+b") as output:
        with subprocess.Popen(args, cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=output,
                              stderr=subprocess.DEVNULL, start_new_session=True) as proc:
            try:
                proc.communicate(input=data, timeout=timeout)
            except BaseException:
                if proc.poll() is None:
                    os.killpg(proc.pid, signal.SIGKILL)
                raise
            require(proc.returncode == 0)
        output.seek(0)
        return output.readlines()


def helper(work, timeout, **job):
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "LANG", "SSL_CERT_FILE")
           or (job["op"] == "stage" and k.startswith("KITSUNEBI_S3_"))}
    env["KITSUNEBI_DATA_DIR"] = str(work / "unused")
    env["ERL_CRASH_DUMP"] = os.devnull
    binary = os.environ.get("KITSUNEBI_BIN", "/app/bin/kitsunebi")
    require(Path(binary).is_absolute())
    rows = execute([binary, "eval", "Kitsunebi.Archive.main()"], work, env, timeout,
                   json.dumps(job, default=str).encode() + b"\n")
    result, = [json.loads(row[8:]) for row in rows if row.startswith(b"ARCHIVE ")]
    return result


def restic(work, timeout, *args):
    env = {k: v for k, v in os.environ.items() if not k.startswith("KITSUNEBI_")}
    return execute(["restic", "--no-cache", *args], work, env, timeout)


def stage(work, source, traffic, timeout):
    dest = work / "node"
    dest.mkdir()
    deadline = time.monotonic() + timeout
    marker = source / ".archive-hold"
    # Separate marker from the Compose backup. A stale marker is safe to
    # reclaim after taking the exclusive lock on this node.
    fd = os.open(marker, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        os.utime(fd)
        created = now()
        snapshot(source / "index.sqlite3", dest / "index.sqlite3", deadline)
        snapshot(traffic / "traffic.sqlite3", dest / "traffic.sqlite3", deadline)
        key = source / "node_key"
        require(stat.S_ISREG(key.lstat().st_mode) and key.stat().st_size == 32)
        shutil.copyfile(key, dest / "node_key")
        helper(work, deadline - time.monotonic(), op="stage", source=source, dest=dest)
        require(os.path.samestat(os.fstat(fd), marker.lstat()) and created <= now() < created + 86400)
        return created
    finally:
        os.close(fd)
        marker.unlink(missing_ok=True)


def cycle():
    step = "config"
    started = now()
    locked = False
    try:
        source = Path(os.environ["KITSUNEBI_DATA_DIR"]).resolve(strict=True)
        traffic = Path(os.environ.get("KITSUNEBI_TRAFFIC_DIR", source)).resolve(strict=True)
        state = Path(os.environ["KITSUNEBI_ARCHIVE_STATE"]).resolve()
        require(all(not state.is_relative_to(d) and not d.is_relative_to(state)
                    for d in (source, traffic)))
        state.mkdir(mode=0o700, parents=True, exist_ok=True)
        require(state.stat().st_uid == os.geteuid() and state.stat().st_mode & 0o077 == 0)
        with lock(state / "lock"), lock(source / ".archive-lock"):
            locked = True
            try:
                timeout = int(os.environ.get("KITSUNEBI_ARCHIVE_TIMEOUT", "7200"))
                require(1 <= timeout <= 82800)
                repo = os.environ.get("RESTIC_REPOSITORY")
                repo_file = os.environ.get("RESTIC_REPOSITORY_FILE")
                require(bool(repo) != bool(repo_file))
                for path in (repo_file, os.environ.get("RESTIC_PASSWORD_FILE")):
                    require(not path or Path(path).is_absolute())
                if repo_file:
                    repo = Path(repo_file).read_text().strip()
                require(repo and "\n" not in repo)
                if repo.startswith(("/", "local:")) or ":" not in repo:
                    local = Path(repo.removeprefix("local:"))
                    require(local.is_absolute())
                    local = local.resolve(strict=True)
                    require(all(not local.is_relative_to(d) and not d.is_relative_to(local)
                                for d in (source, traffic, state)))
                targets_path = os.environ.get("KITSUNEBI_ARCHIVE_TARGETS_FILE")
                targets = json.loads(Path(targets_path).read_text()) if targets_path else {}
                require(isinstance(targets, dict))
                save(state / "status.json", {"status": "running", "started": started})
                with tempfile.TemporaryDirectory(prefix="run-", dir=state) as directory:
                    work = Path(directory)
                    step = "stage"
                    created = stage(work, source, traffic, timeout)
                    step = "backup"
                    rows = restic(work, timeout, "backup", "--json", "--tag", "kitsunebi", "node")
                    archive, = [r["snapshot_id"] for r in map(json.loads, rows)
                                if r.get("message_type") == "summary"]
                    require(re.fullmatch("[a-f0-9]{64}", archive))
                    step = "check"
                    restic(work, timeout, "check")
                    step = "restore"
                    restored = work / "restored"
                    restored.mkdir()
                    restic(work, timeout, "restore", archive, "--verify", "--target", str(restored))
                    step = "verify"
                    dest = restored / "node"
                    require((dest / "node_key").read_bytes() == (work / "node/node_key").read_bytes())
                    result = helper(work, timeout, op="verify", dest=dest, targets=targets,
                                    archive=archive, created=created)
                    step = "publish"
                    save(state / "verified.json", dict(result, archive=archive, created_at=created,
                                                       verified_at=now()))
                status = {"status": "verified", "started": started, "finished": now(),
                          "targets": len(targets), "receipts": sum(bool(r) for r in result["receipts"].values())}
                save(state / "status.json", status)
                print(json.dumps(status), flush=True)
                return 0
            except Exception:
                save(state / "status.json", {"status": "failed", "step": step, "started": started,
                                              "finished": now()})
                raise
    except Exception as error:
        if isinstance(error, BlockingIOError) and not locked:
            step = "busy"
        print(json.dumps({"status": "failed", "step": step}), file=sys.stderr, flush=True)
        return 1


def terminate(*_):
    raise SystemExit(143)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, terminate)
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--interval", type=int, default=0, help="seconds between runs, 0 runs once")
    args = parser.parse_args()
    if args.interval < 0:
        parser.error("negative interval")
    while True:
        code = cycle()
        if not args.interval:
            sys.exit(code)
        time.sleep(args.interval)

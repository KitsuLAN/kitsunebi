#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""One verified online backup. The timer or container supervisor supplies the schedule."""
import argparse
import base64
import http.client
from urllib.parse import quote, urlsplit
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

import archive_policy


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
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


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


def restic(repo, work, timeout, *args):
    env = {k: v for k, v in os.environ.items() if not k.startswith("KITSUNEBI_")}
    # Freeze the configured backend for the whole cycle, including forget.
    env.pop("RESTIC_REPOSITORY_FILE", None)
    env["RESTIC_REPOSITORY"] = repo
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


def post(origin, path, token, body, timeout):
    # No redirects or environment proxies. Never forward a bearer to another origin.
    cls = http.client.HTTPSConnection if origin.scheme == "https" else http.client.HTTPConnection
    with contextlib.closing(cls(origin.hostname, origin.port, timeout=timeout)) as conn:
        conn.request("POST", path, json.dumps(body).encode(), {
            "Authorization": "Bearer " + token, "Content-Type": "application/json"})
        response = conn.getresponse()
        data = response.read(16385)
        require(len(data) <= 16384)
        return response.status, json.loads(data)


def retention_request(origin, target, token, receipt, timeout, record):
    if not receipt:
        return {"status": "no_run"}
    run = receipt["run"]
    # Reject accidentally supplied broad credentials before sending. The node
    # verifies the signature, admin role, scope and live policy independently.
    _, payload, _ = token.split(".")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=="))
    require(claims["action"] == "node:retention" and claims["publisher"] == target["issuer"]
            and claims["namespace"] == target["namespace"] and claims["branch"] == target["branch"]
            and claims["etag"] == receipt["etag"] and claims["exp"] > now())
    require(re.fullmatch(r"[a-zA-Z0-9_-]{22}", run) and now() < receipt["expires_at"])
    parts = [target["issuer"], target["namespace"], "branches", target["branch"], "runs", run]
    require(all(p not in (".", "..") for p in parts))
    base = "/v1/node/retention/" + "/".join(quote(p, safe=":") for p in parts)
    code, plan = post(origin, base + "/plan", token, receipt, timeout)
    if code == 409 and plan.get("error") in ("no_changes", "review_required"):
        return {"status": plan["error"], "run": run}
    require(code == 200 and plan["run"] == run and plan["status"] == "reported"
            and re.fullmatch("apply-[0-9a-f]{64}", plan["plan"])
            and plan["expires_at"] == receipt["expires_at"]
            and receipt["checked_at"] <= plan["as_of"] < plan["expires_at"]
            and 0 < plan["candidates"] < plan["revisions"])
    body = {"plan": plan["plan"], "as_of": plan["as_of"], "receipt": receipt}
    record({"status": "pending", "run": run, "body": body})
    for attempt in range(2):
        require(now() < receipt["expires_at"])
        try:
            code, result = post(origin, base + "/apply", token, body, timeout)
            break
        except (OSError, http.client.HTTPException):
            # A commit may already have succeeded. Replay only this exact body.
            if attempt:
                raise
    if code in (400, 401, 403, 409, 413, 507) and not attempt:
        return {"status": "rejected", "run": run, "code": code}
    require(code == 200 and result["run"] == run and result["removed"] == plan["candidates"]
            and isinstance(result["replay"], bool))
    return {"status": "applied", "run": run, "removed": result["removed"], "replay": result["replay"]}


def apply_retention(path, state, targets, receipts, archive, timeout):
    config = json.loads(Path(path).read_text())
    require(set(config) == {"origin", "passports"})
    origin = urlsplit(config["origin"])
    require(origin.hostname and origin.username is None and not origin.query and not origin.fragment
            and origin.path in ("", "/") and (origin.scheme == "https" or
            (origin.scheme == "http" and origin.hostname in ("127.0.0.1", "::1"))))
    tokens = config["passports"]
    require(isinstance(tokens, dict) and tokens and tokens.keys() <= targets.keys())
    journal = state / "retention.json"
    outcomes = {}
    if journal.exists():
        previous = json.loads(journal.read_text())
        # Preserve evidence across restarts if the commit result is unknown.
        require(all(r["status"] != "pending" for r in previous["targets"].values()))

    def persist():
        save(journal, {"archive": archive, "targets": outcomes, "updated": now()})

    for name, token in tokens.items():
        def record(entry):
            outcomes[name] = entry
            persist()

        try:
            record(retention_request(origin, targets[name], token, receipts[name], timeout, record))
        except Exception:
            if name not in outcomes:
                record({"status": "failed"})
            raise
        require(outcomes[name]["status"] not in ("review_required", "rejected"))
    return sum(r.get("removed", 0) for r in outcomes.values())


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
                    rows = restic(repo, work, timeout, "backup", "--json", "--tag", "kitsunebi", "node")
                    archive, = [r["snapshot_id"] for r in map(json.loads, rows)
                                if r.get("message_type") == "summary"]
                    require(re.fullmatch("[a-f0-9]{64}", archive))
                    step = "check"
                    restic(repo, work, timeout, "check")
                    step = "restore"
                    restored = work / "restored"
                    restored.mkdir()
                    restic(repo, work, timeout, "restore", archive, "--verify", "--target", str(restored))
                    step = "verify"
                    dest = restored / "node"
                    require((dest / "node_key").read_bytes() == (work / "node/node_key").read_bytes())
                    result = helper(work, timeout, op="verify", dest=dest, targets=targets,
                                    archive=archive, created=created)
                    step = "publish"
                    verified = now()
                    save(state / "verified.json", dict(result, archive=archive, created_at=created,
                                                       verified_at=verified))
                    catalog = archive_policy.remember(state, (dest / "node_key").read_bytes(),
                                                      archive, created, verified, save)
                status = {"status": "verified", "started": started,
                          "targets": len(targets), "receipts": sum(bool(r) for r in result["receipts"].values())}
                settings = os.environ.get("KITSUNEBI_ARCHIVE_APPLY_FILE")
                if settings:
                    step = "retention"
                    status["removed"] = apply_retention(settings, state, targets, result["receipts"],
                                                       archive, min(timeout, 180))
                policy = os.environ.get("KITSUNEBI_ARCHIVE_POLICY_FILE")
                if policy:
                    step = "archive_policy"
                    with tempfile.TemporaryDirectory(prefix="run-", dir=state) as directory:
                        def command(*args):
                            return restic(repo, Path(directory), timeout, *args)

                        status["archive_policy"] = archive_policy.process(
                            policy, state, catalog, archive, command, save)
                status["finished"] = now()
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

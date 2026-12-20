# SPDX-License-Identifier: AGPL-3.0-or-later
"""Crash, offline verification and cold restore of two independent publishers."""
from contextlib import contextmanager, closing
from pathlib import Path
import http.client
import json
import os
import shutil
import sqlite3
import subprocess
import tempfile

MIX = ["mix", "run", "--no-compile", "--no-start"]
BLOB = "/v1/ns/demo/blob"
ENV = {k: v for k, v in os.environ.items() if not k.startswith("KITSUNEBI_")}
ENV["MIX_ENV"] = "test"


def receive(proc):
    for line in proc.stdout:
        if line.startswith("K95 "):
            return json.loads(line[4:])
    raise RuntimeError("BEAM exited unexpectedly")


@contextmanager
def node(path, keys=()):
    with subprocess.Popen(MIX + ["examples/isolation_node.exs"], text=True,
                          env=dict(ENV, ISOLATION_DIR=str(path)),
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        try:
            print(json.dumps(keys), file=proc.stdin, flush=True)
            port, users = receive(proc)

            def request(user, action, url, method="GET", body=None, expected=200):
                with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=10)) as conn:
                    if action == "short":
                        conn.request(method, url + "?key=" + user[action])
                    else:
                        conn.request(method, url, body, {"Kitsunebi-Passport": user[action]})
                    resp = conn.getresponse()
                    data = resp.read()
                    assert resp.status == expected, (method, url, resp.status, expected)
                    return data

            yield proc, request, users
            if proc.poll() is None:
                print("stop", file=proc.stdin, flush=True)
                assert proc.wait(timeout=15) == 0
        finally:
            if proc.poll() is None:
                proc.kill()


def verify(path, failure=None):
    cmd = 'IO.puts(Jason.encode!(Kitsunebi.Recovery.verify!(System.fetch_env!("ISOLATION_DIR"))))'
    p = subprocess.run(MIX + ["-e", cmd], env=dict(ENV, ISOLATION_DIR=str(path)),
                       text=True, capture_output=True, timeout=30)
    if failure:
        assert p.returncode and failure in p.stderr, (failure, p.stderr)
    else:
        assert p.returncode == 0, p.stderr
        assert json.loads(p.stdout.splitlines()[-1]) == dict(
            local_files=4, remote_files=0, publishers=2, bandwidth_rules=2, replication_rules=2)


def upload(req, user, data):
    return json.loads(req(user, "cas:upload", BLOB, "PUT", data, 201))["blake3"]


def usage(req, user, name):
    return json.loads(req(user, "node:usage", "/v1/node/" + name))


def check(req, users, shared, private):
    for i, user in enumerate(users):
        quota = usage(req, user, "quota")
        assert quota["max_bytes"] == (i+1)*2_000_000 and quota["files"] == 2
        assert quota["used_bytes"] == len(shared[1]) + len(private[i][1])
        rule = usage(req, user, "bandwidth")
        assert rule["weight"] == i+2 and rule["outgoing_bytes_per_second"] == (i+1)*10_000_000
        assert usage(req, user, "replication")["mode"] == ("keep", "standard")[i]
        req(user, "node:stats", "/v1/node/traffic/all", expected=403)
        req(user, "node:settings", "/v1/node/quotas", expected=403)
        before = usage(req, users[1-i], "traffic")
        assert req(user, "short", BLOB + "/" + private[i][0]) == private[i][1]
        req(user, "short", BLOB + "/" + private[1-i][0], expected=404)
        for digest, data in [shared, private[i]]:
            assert req(user, "cas:download", BLOB + "/" + digest) == data
        req(user, "cas:download", BLOB + "/" + private[1-i][0], expected=404)
        assert before == usage(req, users[1-i], "traffic")


def trial(root):
    live, backup, restored = [root / name for name in ("live", "backup", "restored")]
    with node(live) as (proc, req, users):
        keys = [u["issuer"] for u in users]
        a, b = users
        for u in users:
            u["short"] = json.loads(req(u, "cas:download", "/v1/ns/demo/key", "POST"))["key"]
        data = os.urandom(1_200_000)
        shared = (upload(req, a, data), data)
        assert upload(req, b, data) == shared[0]
        private = []
        for u, payload in [(a, os.urandom(800_000)), (b, b"B only")]:
            private.append((upload(req, u, payload), payload))
            if u is a:
                req(a, "cas:upload", BLOB, "PUT", b"over", 507)
        check(req, users, shared, private)
        totals = [usage(req, u, "traffic") for u in users]
        print("pause", file=proc.stdin, flush=True)
        assert receive(proc) == "paused"
        assert req(b, "cas:download", BLOB + "/" + private[1][0]) == private[1][1]
        proc.kill()
        proc.wait(timeout=10)

    with node(live, keys) as (_, req, _):
        for u, old in zip(users, totals):
            current = usage(req, u, "traffic")
            assert current["incoming_bytes"] == old["incoming_bytes"]
            assert current["outgoing_bytes"] >= old["outgoing_bytes"]
        check(req, users, shared, private)
        totals = [usage(req, u, "traffic") for u in users]

    shutil.copytree(live, backup)
    shutil.copytree(backup, restored)
    verify(restored)
    with node(restored, keys) as (_, req, _):
        assert [usage(req, u, "traffic") for u in users] == totals
        check(req, users, shared, private)
        req(a, "cas:upload", BLOB, "PUT", b"over", 507)
        upload(req, b, b"B continues")
        assert usage(req, a, "quota")["used_bytes"] == 2_000_000

    with node(restored, [keys[1]]) as (_, req, _):
        req(a, "cas:download", BLOB + "/" + private[0][0], expected=401)
        req(a, "short", BLOB + "/" + private[0][0], expected=401)
        assert req(b, "cas:download", BLOB + "/" + private[1][0]) == private[1][1]

    mutations = {
        "quota_mismatch": "UPDATE publisher_quotas SET used_bytes=0",
        "proof_digest": "DELETE FROM outboard_chunks",
        "unbound_namespace": "DELETE FROM publisher_namespaces",
    }
    for problem in (*mutations, "traffic.sqlite3", "node_key", "chunk_digest", "missing or short shard"):
        path = shutil.copytree(backup, root / problem)
        if problem in ("traffic.sqlite3", "node_key"):
            (path / problem).unlink()
        elif problem in mutations:
            with closing(sqlite3.connect(path / "index.sqlite3")) as db:
                db.execute(mutations[problem])
                db.commit()
        else:
            shard = min((path / "shards").glob("*.shard"))
            if problem == "chunk_digest":
                with shard.open("r+b") as f:
                    byte = f.read(1)[0]
                    f.seek(0)
                    f.write(bytes([byte ^ 1]))
            else:
                shard.unlink()
        verify(path, problem)
    verify(backup)
    print("OK: 2 publishers, writer crash, cold restore, seven rejected copies")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("enable Python assertions")
    with tempfile.TemporaryDirectory() as tmp:
        trial(Path(tmp))

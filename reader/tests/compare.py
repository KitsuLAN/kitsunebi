# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run from reader/ after cargo build. Only stdlib and the sibling Mix project."""
import concurrent.futures
import contextlib
import http.client
import fcntl
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
BIN = Path(os.environ.get("READER_BIN", ROOT / "reader/target/debug/kitsunebi-reader")).resolve()
ENV = {k: v for k, v in os.environ.items() if not k.startswith("KITSUNEBI_") and k not in ("READER_FAULT", "READER_TEST_S3")}
HEADERS = ("accept-ranges", "content-type", "etag", "content-range", "content-length",
           "cache-control", "x-content-type-options", "content-security-policy",
           "content-disposition", "referrer-policy", "cross-origin-resource-policy")


@contextlib.contextmanager
def reader(directory, **extra):
    env = dict(ENV, KITSUNEBI_DATA_DIR=str(directory), KITSUNEBI_READER_LISTEN="127.0.0.1:0",
               KITSUNEBI_TRUSTED_ISSUERS_FILE=str(directory / "issuers"),
               KITSUNEBI_CORS_ORIGINS="https://chat.example")
    env.update(extra)
    proc = subprocess.Popen([BIN], env=env, stdout=subprocess.PIPE, text=True)
    try:
        addr = proc.stdout.readline()
        assert addr.startswith("kitsunebi-reader "), addr
        port = int(addr.rsplit(":", 1)[1])
        assert request(port, "/ready")[0] == 200
        yield port
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def request(port, path, token=None, method="GET", **headers):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    if token:
        headers["Authorization"] = "Bearer " + token
    try:
        conn.request(method, path, headers=headers)
        response = conn.getresponse()
        return response.status, {k.lower(): v for k, v in response.getheaders()}, response.read()
    finally:
        conn.close()


def matrix(port, f):
    base = "/v1/ns/" + f["ns"] + "/blob/"
    private = base + f["hex"]
    public = "/v1/public/" + f["other"]
    b = f["boundary"]
    results = []
    def check(code, *args, **kwargs):
        status, headers, body = request(port, *args, **kwargs)
        assert status == code, (len(results), status, code)
        keys = HEADERS if code in (200, 206) else ("kitsunebi-error", "content-range")
        results.append((status, {key: headers.get(key) for key in keys}, body if code < 400 else b""))
    for method in ("HEAD", "GET"):
        for path, token in ((private, f["scoped"]), (public, None)):
            check(200, path, token, method)
            for spec in ("0-1", "-5", "1999990-", f"{b-1}-{b}", "999-1234567"):
                check(206, path, token, method, Range="bytes="+spec)
            check(416, path, token, method, Range="bytes=4000000-")
            check(304, path, token, method, **{"If-None-Match": '"'+path[-64:]+'"'})
        check(401, private, method=method)
        check(401, private, f["expired"], method)
        check(404, private, f["foreign"], method)
        check(403, private, f["draft"], method)
        check(200, private, f["main"], method, **{})
        check(404, "/v1/public/"+f["hex"], method=method)
        check(200, base+f["empty"], f["read"], method)
        check(416, base+f["empty"], f["read"], method, Range="bytes=-1")
        check(200, base+f["small"], f["read"], method)
    check(204, private, f["upload"], "HEAD")
    check(403, private, f["upload"])
    check(403, base+f["small"], f["scoped"])
    check(200, private, **{"Kitsunebi-Passport": f["read"]})
    check(200, private+"?passport="+f["read"])
    return results


def compare(port, f, reference):
    for i, (actual, expected) in enumerate(zip(matrix(port, f), reference, strict=True)):
        assert actual == expected, (i, actual[:2], expected[:2])


def run(directory, crash):
    env = dict(ENV, MIX_ENV="test", READER_FIXTURE=str(directory))
    beam = subprocess.Popen(["mix","run","--no-start","reader/tests/fixture.exs"], cwd=ROOT,
                            env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        for line in beam.stdout:
            if line.strip() == "FIXTURE READY":
                break
        else:
            raise RuntimeError("BEAM fixture failed")
        f = json.loads((directory / "fixture.json").read_text())
        reference = matrix(f["port"], f)
        with reader(directory) as port:
            compare(port, f, reference)
            print(len(reference), "cases match live BEAM")
            def command(text, reply):
                beam.stdin.write(text+"\n")
                beam.stdin.flush()
                for line in beam.stdout:
                    if line.strip() == reply:
                        return
                raise RuntimeError("BEAM lock check failed")

            fd = os.open(directory / "shards", os.O_RDONLY)
            try:
                fcntl.flock(fd, fcntl.LOCK_SH)
                command("locked", "DEFERRED")
            finally:
                os.close(fd)
            command("unlocked", "RETIRED")
            if crash:
                beam.kill()
                beam.wait(timeout=20)
            else:
                beam.communicate("stop\n", timeout=20)
                assert beam.returncode == 0
            compare(port, f, reference)
            print("BEAM stopped, same reader OK")
        with reader(directory) as port:
            compare(port, f, reference)
            print("cold start without BEAM OK")
            private = "/v1/ns/"+f["ns"]+"/blob/"+f["hex"]
            original = next(body for _, _, body in reference if len(body) == 3_000_000)
            def read(i):
                r = request(port, private, f["read"], Range=f"bytes={i}-{i+1023}")
                assert r[0] == 206 and r[2] == original[i:i+1024]
            with concurrent.futures.ThreadPoolExecutor(8) as pool:
                list(pool.map(read, range(64)))
            assert request(port, private, f["read"], **{"Kitsunebi-Passport":f["read"]})[0] == 401
            assert request(port, private, f["read"], **{"Origin":"https://chat.example"})[1]["access-control-allow-origin"] == "https://chat.example"
            trust = directory / "issuers"
            before = trust.read_bytes()
            trust.write_bytes(b"")
            assert request(port, private, f["read"])[0] == 401
            trust.unlink()
            assert request(port, "/ready")[0] == 503
            assert request(port, private, f["read"])[0] == 503
            trust.write_bytes(before)
            db = sqlite3.connect(f"file:{directory}/index.sqlite3?mode=ro", uri=True)
            shard, offset = db.execute("SELECT shard,offset FROM chunks c JOIN object_chunks m ON m.chunk=c.hash WHERE m.object=? AND m.idx=0", (bytes.fromhex(f["hex"]),)).fetchone()
            db.close()
            with (directory / "shards" / f"{shard:08d}.shard").open("r+b") as file:
                file.seek(offset)
                value = file.read(1)[0]
                file.seek(offset)
                file.write(bytes([value ^ 1]))
            assert request(port, private, f["read"], Range="bytes=1-2")[0] == 503
            print("concurrency, trust rotation and corrupt chunk OK")
    finally:
        if beam.poll() is None:
            beam.kill()
            beam.wait()


if __name__ == "__main__":
    for crash in (False, True):
        print("SIGKILL" if crash else "normal stop", flush=True)
        with tempfile.TemporaryDirectory() as tmp:
            run(Path(tmp), crash)

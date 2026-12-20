# SPDX-License-Identifier: AGPL-3.0-or-later
"""Isolated Garage, BEAM writer, independent S3 Reader. No production config."""
import concurrent.futures
import contextlib
import http.client
import http.server
import json
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import threading
import time

from compare import BIN, ENV, ROOT, compare, matrix, reader, request


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True, stderr=subprocess.PIPE).strip()


@contextlib.contextmanager
def garage(root):
    cfg = root / "garage.toml"
    cfg.write_text(f'''metadata_dir = "/tmp/meta"
data_dir = "/tmp/data"
db_engine = "sqlite"
replication_factor = 1
rpc_bind_addr = "127.0.0.1:3901"
rpc_public_addr = "127.0.0.1:3901"
rpc_secret = "{secrets.token_hex(32)}"
[s3_api]
s3_region = "garage"
api_bind_addr = "0.0.0.0:3900"
''')
    cid = docker("run", "-d", "--rm", "-p", "127.0.0.1::3900",
                 "-v", f"{cfg}:/etc/garage.toml:ro", "dxflrs/garage:v2.5.0")
    def cli(*args):
        return docker("exec", cid, "/garage", *args)
    try:
        for _ in range(50):
            try:
                status = cli("status")
                if re.search(r"(?m)^[0-9a-f]{16}", status):
                    break
            except subprocess.CalledProcessError:
                pass
            time.sleep(.2)
        else:
            raise RuntimeError("Garage not ready")
        node = re.search(r"(?m)^[0-9a-f]{16}", status)[0]
        cli("layout", "assign", "-z", "test", "-c", "1G", node)
        cli("layout", "apply", "--version", "1")
        cli("bucket", "create", "fixture")
        keys = []
        for name in ("writer", "reader"):
            output = cli("key", "create", name)
            key = re.search(r"GK[0-9a-f]{24}", output)[0]
            secret = re.search(r"(?i)secret key:\s*([0-9a-f]{64})", output)[1]
            cli("bucket", "allow", "--read", *(["--write"] if name=="writer" else []),
                "--key", key, "fixture")
            keys.append((key, secret))
        port = int(docker("port", cid, "3900/tcp").rsplit(":", 1)[1])
        # Test the actual policy with a disposable object. Keep credentials off argv.
        config = f'user = "{keys[1][0]}:{keys[1][1]}"'
        for method in ("PUT", "DELETE"):
            status = subprocess.check_output(
                ["curl", "-q", "--config", "-", "--aws-sigv4", "aws:amz:garage:s3",
                 "--noproxy", "*", "--silent", "--output", "/dev/null", "--write-out", "%{http_code}",
                 "--request", method, "--max-time", "5", "-H", "Content-Length: 0",
                 f"http://127.0.0.1:{port}/fixture/node/forbidden"],
                input=config, text=True)
            assert status == "403", (method, status)
        print("Reader key PUT/DELETE denied", flush=True)
        def revoke():
            cli("bucket", "deny", "--read", "--key", keys[1][0], "fixture")
        yield port, keys, revoke
    finally:
        docker("rm", "-f", "-v", cid)


@contextlib.contextmanager
def writer(directory, port, key):
    cfg = json.dumps(dict(endpoint=f"http://127.0.0.1:{port}", id=key[0], secret=key[1]))
    env = dict(ENV, MIX_ENV="test", READER_FIXTURE=str(directory), READER_TEST_S3=cfg)
    with subprocess.Popen(["mix", "run", "--no-start", "reader/tests/fixture.exs"],
                          cwd=ROOT, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          text=True) as proc:
        def command(name, reply):
            if name:
                proc.stdin.write(name+"\n")
                proc.stdin.flush()
            for line in proc.stdout:
                if line.strip() == reply:
                    return
            raise RuntimeError("BEAM fixture failed: "+reply)
        try:
            command("", "FIXTURE READY")
            yield json.loads((directory / "fixture.json").read_text()), command
            command("stop", "STOPPED")
            assert proc.wait(timeout=10) == 0
        finally:
            if proc.poll() is None:
                proc.kill()


# Forward the original Host for SigV4. Hold one Range until its generation is deleted.
class Gate(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        state = self.server
        assert self.headers["Range"].startswith("bytes=")
        assert state.key in self.headers["Authorization"]
        state.calls += 1
        if state.pause:
            state.pause = False
            state.started.set()
            assert state.resume.wait(20)
        if state.fail_at == state.calls:
            self.send_error(503)
            return
        conn = http.client.HTTPConnection("127.0.0.1", state.upstream, timeout=5)
        try:
            conn.request("GET", self.path, headers=dict(self.headers))
            response = conn.getresponse()
            body = response.read()
            state.statuses.append(response.status)
            if state.corrupt and body:
                body = bytes([body[0]^1])+body[1:]
            self.send_response(response.status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        finally:
            conn.close()


def run(root, gate):
    directory = root / "data"
    directory.mkdir()
    with garage(root) as (port, (write, read), revoke):
        gate.upstream = port
        gate.key = read[0]
        secret = root / "read.key"
        secret.write_text(read[1])
        env = dict(KITSUNEBI_S3_ENDPOINT=f"http://127.0.0.1:{gate.server_port}",
                   KITSUNEBI_S3_BUCKET="fixture", KITSUNEBI_S3_REGION="garage",
                   KITSUNEBI_S3_PREFIX="node", KITSUNEBI_READER_S3_ACCESS_KEY_ID=read[0],
                   KITSUNEBI_READER_S3_SECRET_FILE=str(secret))
        with writer(directory, port, write) as (f, command):
            # Even valid writer credentials cannot replace a missing Reader key.
            invalid = dict(ENV, **env, KITSUNEBI_DATA_DIR=str(directory),
                           KITSUNEBI_S3_ACCESS_KEY_ID=write[0], KITSUNEBI_S3_SECRET_ACCESS_KEY=write[1])
            del invalid["KITSUNEBI_READER_S3_SECRET_FILE"]
            denied = subprocess.run([BIN], env=invalid, capture_output=True, timeout=5)
            assert denied.returncode and b"missing Reader secret file" in denied.stderr
            assert write[1].encode() not in denied.stderr
            ref = matrix(f["port"], f)
            path = "/v1/ns/"+f["ns"]+"/blob/"+f["hex"]
            def get(p):
                return request(p, path, f["main"], Range="bytes=0-4095")
            expected = get(f["port"])
            assert expected[0] == 206
            command("cold", "COLD")
            with reader(directory, **env) as p:
                assert request(p, path, f["draft"])[0] == 403
                assert request(p, path, f["main"], "HEAD")[0] == 200
                assert gate.calls == 0
                compare(p, f, ref)
                print("55 cases, cold S3, signed Range GETs:", gate.calls, flush=True)
                gate.pause = True
                with concurrent.futures.ThreadPoolExecutor(1) as pool:
                    pending = pool.submit(get, p)
                    assert gate.started.wait(3)
                    try:
                        command("move", "RETAINED")
                        assert get(p)[2] == expected[2]
                        command("delete", "RETIRED")
                    finally:
                        gate.resume.set()
                    assert pending.result()[2] == expected[2]
                    assert gate.statuses[-2:] == [404, 206], gate.statuses[-3:]
                print("retention and stale Range after compaction OK", flush=True)
        with reader(directory, **env) as p:
            compare(p, f, ref)
            print("55 cases after BEAM stop and Reader restart", flush=True)
            gate.fail_at = gate.calls+1
            status, headers, body = get(p)
            assert status == 503 and headers["retry-after"] == "2" and not body
            gate.corrupt = True
            assert get(p)[0] == 503
            gate.corrupt = False
            gate.fail_at = gate.calls+2
            try:
                request(p, path, f["main"])
            except http.client.IncompleteRead as exc:
                assert 0 < len(exc.partial) < 3_000_000
            else:
                raise AssertionError("late S3 failure must abort the stream")
            assert get(p)[2] == expected[2]
            print("503, corrupted bytes, interrupted stream and recovery OK", flush=True)
            revoke()
            assert get(p)[0] == 503 and gate.statuses[-1] == 403
            print("revoked Reader key: S3 403, client 503", flush=True)
    env["KITSUNEBI_S3_ENDPOINT"] = f"http://127.0.0.1:{port}"
    with reader(directory, **env) as p:
        assert get(p)[0] == 503
        assert request(p, path, f["main"], "HEAD")[0] == 200
        print("Garage stopped: cold GET 503, metadata HEAD 200", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp, http.server.ThreadingHTTPServer(("127.0.0.1", 0), Gate) as gate:
        gate.calls = gate.fail_at = 0
        gate.statuses = []
        gate.corrupt = gate.pause = False
        gate.started, gate.resume = threading.Event(), threading.Event()
        threading.Thread(target=gate.serve_forever, daemon=True).start()
        try:
            run(Path(tmp), gate)
        finally:
            gate.shutdown()

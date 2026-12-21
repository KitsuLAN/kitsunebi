# SPDX-License-Identifier: AGPL-3.0-or-later
"""Three local BEAM processes with independent shards, SQLite and HTTP ports."""
from contextlib import ExitStack, contextmanager
import http.client
import http.server
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import time

here = Path(__file__).resolve().parent
root = here.parents[1]
core = Path(os.environ.get("CORE_DIR", root.parent/"kitsunebi-core")).resolve()
env = {k: v for k, v in os.environ.items() if not k.startswith("KITSUNEBI_")}
env.update(MIX_ENV="test", ERL_FLAGS="+S 2:2")


@contextmanager
def node(path):
    proc = subprocess.Popen(["mix", "run", "--no-compile", "--no-start", str(here/"parallel.exs"),
                             str(path)], cwd=root, env=env, stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, text=True)
    try:
        info = next(json.loads(line[4:]) for line in proc.stdout if line.startswith("K46 "))
        yield info, proc
    finally:
        proc.stdin.close()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        proc.stdout.close()


@contextmanager
def relay(info, proc, delay, stop):
    # All relays are temporary loopback endpoints. Only one fixed public object is visible.
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            if self.path != f"/v1/public/{info['hash']}/verified" or self.headers.get("Authorization"):
                self.send_error(403)
                return
            conn = http.client.HTTPConnection("127.0.0.1", info["port"], timeout=10)
            try:
                conn.request("GET", self.path, headers={"Range": self.headers["Range"]})
                res = conn.getresponse()
                assert res.status == 200
                self.send_response(200)
                self.send_header("Connection", "close")
                self.end_headers()
                sent = 0
                while part := res.read(65536):
                    time.sleep(delay)
                    self.wfile.write(part)
                    sent += len(part)
                    if stop and sent >= 524288 and proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=10)
                        return
            except (OSError, http.client.HTTPException):
                pass  # Shorten cancels the outstanding body.
            finally:
                conn.close()

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, args=(0.03,))
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()


def run(binary, nodes, name, delays):
    info = nodes[0][0]
    with ExitStack() as stack:
        urls = [stack.enter_context(relay(*nodes[i], delay, name == "loss" and i == 0))
                for i, delay in enumerate(delays)]
        output = subprocess.check_output([binary, info["hash"], str(info["size"]), *urls],
                                         text=True, timeout=60)
        result = json.loads(output)
        sources = result["sources"]
        assert all(0 < s["unique"] <= s["payload"] <= s["bytes"] for s in sources)
        excess = sum(s["payload"] for s in sources) - info["size"]
        assert excess >= result["duplicates"]
        if name == "one":
            assert excess == 0
        if name == "loss":
            assert nodes[0][1].poll() is not None
            assert sources[0]["failed"] and 0 < sources[0]["unique"] < 524288
        else:
            assert not any(s["failed"] for s in sources)
        if name == "uneven":
            assert sources[0]["cuts"] and sources[0]["unique"] < sources[1]["unique"]
        print(json.dumps(dict(case=name, excess=excess, **result)), flush=True)


def main():
    if not __debug__:
        raise RuntimeError("assertions required")
    with tempfile.TemporaryDirectory(prefix="k46-") as tmp, ExitStack() as stack:
        path = Path(tmp)
        target = Path(env.get("CARGO_TARGET_DIR", path/"target")).resolve()
        subprocess.run(["cargo", "build", "--locked", "--release", "--example", "parallel",
                        "--target-dir", target], cwd=core/"http", env=env, check=True)
        binary = target/"release/examples/parallel"
        nodes = [stack.enter_context(node(path/str(i))) for i in range(3)]
        assert len({info["hash"] for info, _ in nodes}) == 1
        assert len({info["port"] for info, _ in nodes}) == 3
        for _ in range(3):
            run(binary, nodes, "one", [0.002])
            run(binary, nodes, "equal", [0.002]*3)
            run(binary, nodes, "uneven", [0.025, 0.002, 0.002])
        run(binary, nodes, "loss", [0.003, 0.002, 0.002])


if __name__ == "__main__":
    main()

# SPDX-License-Identifier: AGPL-3.0-or-later
"""Three isolated Kitsunebi nodes with public nested manifests, no external services."""
from contextlib import ExitStack
from pathlib import Path
import http.client
import json
import os
import socket
import subprocess
import tempfile
import time


def ports():
    with ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(3)]
        for sock in sockets:
            sock.bind(("127.0.0.1", 0))
        return [sock.getsockname()[1] for sock in sockets]


class Node:
    def __init__(self, path, addresses, idx, issuer=None):
        self.port = addresses[idx]
        urls = [f"http://127.0.0.1:{port}" for port in addresses]
        env = {k: v for k, v in os.environ.items()
               if not k.startswith(("KITSUNEBI_", "TRIAL_"))}
        env.update(MIX_ENV="test", TRIAL_URL=urls[idx], TRIAL_ORIGIN=urls[0],
                   TRIAL_DATA=str(path / str(idx)), TRIAL_MIRRORS=",".join(urls[1:]))
        if issuer:
            env["TRIAL_ISSUER"] = issuer
        self.proc = subprocess.Popen(
            ["mix", "run", "--no-compile", "--no-start", "examples/replicas_node.exs"],
            cwd=Path(__file__).resolve().parents[1], env=env, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, text=True)
        self.issuer = self.read()

    def read(self):
        for line in self.proc.stdout:
            if line.startswith("K941 "):
                return json.loads(line[5:])
            print(line.strip())
        raise RuntimeError(f"node exited: {self.proc.wait()}")

    def cmd(self, *args):
        self.proc.stdin.write(json.dumps(args) + "\n")
        self.proc.stdin.flush()
        return self.read()

    def stop(self):
        if self.proc.poll() is None:
            self.proc.stdin.close()
            self.proc.wait(timeout=10)

    def get(self, suffix):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request("GET", "/v1/public/" + suffix)
            resp = conn.getresponse()
            data = resp.read()
            assert resp.status in (200, 404), (resp.status, data[:100])
            return data if resp.status == 200 else None
        finally:
            conn.close()

    def ready(self, release):
        state = self.get("replicas/" + self.issuer)
        return bool(state and release["token"] in json.loads(state)["ready"])


def eventually(check):
    deadline = time.monotonic() + 15
    while not check():
        assert time.monotonic() < deadline, "placement timeout"
        time.sleep(0.1)


def run(path):
    addresses = ports()
    with ExitStack() as stack:
        def start(idx, issuer=None):
            node = Node(path, addresses, idx, issuer)
            stack.callback(node.stop)
            return node

        origin = start(0)
        small, big = start(1, origin.issuer), start(2, origin.issuer)
        for node, quota in zip((origin, small, big), (2000000, 300000, 1100000)):
            node.cmd("limit", quota)
            node.cmd("sync")
        a, b, c = origin.cmd("names", 3)
        first = origin.cmd("publish", a, 1, 200000)
        second = origin.cmd("publish", b, 1, 600000)
        origin.cmd("sync")
        for node in [small, big]:
            node.cmd("auto")
        eventually(lambda: small.ready(first) and big.ready(second))
        assert not big.ready(first) and not small.ready(second)
        assert len(json.loads(big.get("sources/trial"))["sources"]) == 1
        assert small.cmd("usage")["files"] == 4
        expected = origin.get(first["hash"])
        assert small.get(first["hash"]) == expected and len(expected) == 200000
        assert big.get(second["hash"]) == origin.get(second["hash"])
        assert small.get(second["hash"]) is None
        print("placement and quota fallback:", [n.cmd("usage")["used_bytes"]
                                                 for n in (origin, small, big)])
        small.stop()
        start_time = time.monotonic()
        eventually(lambda: big.ready(first))
        assert big.get(first["hash"]) == expected
        print(f"mirror offline, repair in {time.monotonic()-start_time:.2f}s")
        small = start(1, origin.issuer)
        small.cmd("auto")
        eventually(lambda: small.ready(first))
        assert big.ready(first)
        small.cmd("fault", first["hash"])
        third = origin.cmd("publish", c, 1, 400000)
        origin.cmd("sync")
        eventually(lambda: small.cmd("faults") > 0)
        assert big.ready(first) and big.get(first["hash"]) == expected
        assert not big.ready(third)
        small.cmd("fault", None)
        eventually(lambda: big.ready(third))
        assert not big.ready(first) and big.get(first["hash"]) is None
        assert small.ready(first) and origin.ready(first)
        assert big.ready(second)
        assert big.cmd("usage")["used_bytes"] <= 1100000
        print("surplus kept until pressure, failed verification blocks removal, retry OK")
        withdrawn = origin.cmd("publish", a, 2, 0)
        origin.cmd("sync")
        eventually(lambda: small.ready(withdrawn) and big.ready(withdrawn))
        assert small.get(first["hash"]) is None and big.get(first["hash"]) is None
        print("restart and signed withdrawal OK")
        small.cmd("limit", 1400000)
        print("origin peak scheduled blob bytes / 1s:", origin.cmd("peak"))
        origin.stop()
        eventually(lambda: small.ready(second) and small.ready(third))
        assert small.get(second["hash"]) == big.get(second["hash"])
        report = small.cmd("report")[0]
        assert report["reachable"] == 2 and report["target"] == 2
        assert len(report["releases"]) == 2 and all(r["missing"] == 0 for r in report["releases"])
        print("origin offline, repaired from mirror OK")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        run(Path(work))

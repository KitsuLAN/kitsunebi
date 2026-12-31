# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run from the node repository. Only child BEAMs and temporary stores are used."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import queue
import socket
import subprocess
import sys
import tempfile
import threading
import time

env = {k: v for k, v in os.environ.items()
       if not k.startswith("KITSUNEBI_") and not k.lower().endswith("_proxy")}
env.update(MIX_ENV="test", ERL_FLAGS="+S 2:2", HEX_OFFLINE="1", NO_PROXY="127.0.0.1")


class Node:
    def __init__(self, stack, directory, role):
        self.lines = queue.Queue()
        self.process = subprocess.Popen(
            ["mix", "run", "--no-start", "--no-compile", "bench/survival/node.exs", directory, role],
            env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        stack.callback(self.stop)
        threading.Thread(target=self.read, daemon=True).start()
        info = self.reply()
        self.url = info["url"]
        self.issuer = info["issuer"]

    def read(self):
        for line in self.process.stdout:
            if line.startswith("DRILL "):
                self.lines.put(json.loads(line[6:]))
        self.lines.put(None)

    def reply(self):
        value = self.lines.get(timeout=60)
        if value is None:
            raise RuntimeError("node exited or returned no release")
        return value

    def send(self, seq, **command):
        print(json.dumps(command), file=self.process.stdin, flush=True)
        result = self.reply()
        if result != seq:
            raise RuntimeError(f"expected revision {seq}, received {result}")

    def stop(self):
        if self.process.poll() is None:
            self.process.kill()
            self.process.wait(timeout=10)


def run(directory, stack):
    origin = Node(stack, directory / "origin", "origin")
    issuer = origin.issuer
    replicas = [Node(stack, directory / str(i), issuer) for i in range(4)]
    urls = [n.url for n in [origin, *replicas]]

    def client(mode, seq, *addresses):
        subprocess.run([sys.argv[1], mode, directory / "catalog", issuer, str(seq), *addresses],
                       env=env, check=True, timeout=30)

    origin.send(1, publish=1, urls=urls)
    for node in replicas:
        node.send(1, sync=origin.url)
    client("save", 1, origin.url)
    for node in replicas[:2]:
        node.stop()
    # B reaches only one survivor. Keep A pinned in the client's signed catalog.
    origin.send(2, publish=2, urls=urls)
    replicas[3].send(2, sync=origin.url)
    origin.stop()
    print("origin=down mirrors=2/4", flush=True)
    client("resolve", 1, *urls)
    client("direct", 2, replicas[3].url)
    client("save", 2, replicas[3].url)
    client("stale", 2, replicas[2].url)
    for i in range(2):
        replicas[i] = Node(stack, directory / str(i), issuer)
        client("stale", 2, replicas[i].url)
    start = time.monotonic()
    for i in (2, 1, 0):
        replicas[i].send(2, sync=replicas[i+1].url)
    print(f"cascade_ms={(time.monotonic()-start)*1000:.1f}", flush=True)
    for i, node in enumerate(replicas):
        client("pin" if i == 0 else "direct", 2, node.url)

    # Keep one local replica, with only the restricted paired HTTPS listener.
    for node in replicas[1:]:
        node.stop()
    identity = directory / "tls"
    fingerprint = subprocess.check_output(
        ["sh", "tools/lan-init.sh", identity, "drill.local"], env=env, text=True).strip()
    last = replicas[0]
    print(json.dumps({"lan_only": str(identity)}), file=last.process.stdin, flush=True)
    port = last.reply()
    for url in set(urls + [n.url for n in replicas]):
        with socket.socket() as sock:
            sock.settimeout(1)
            if sock.connect_ex(("127.0.0.1", int(url.rsplit(":", 1)[1]))) == 0:
                raise RuntimeError("HTTP listener still active")
    client("lan", 2, str(port), identity / "card.der", fingerprint, *urls[:2])


with tempfile.TemporaryDirectory() as work, ExitStack() as stack:
    run(Path(work), stack)

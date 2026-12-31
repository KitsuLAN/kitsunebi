# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run from node root after MIX_ENV=test mix compile. Only loopback is used."""
import os
import secrets
import shutil
import subprocess as sp
import sys
import tempfile
from pathlib import Path

BIN = Path(os.environ["KN_LAN_TEST_BIN"]).resolve(strict=True)
IFACE = "lo0" if sys.platform == "darwin" else "lo"
SIZE = "2097883"
ENV = {k: v for k, v in os.environ.items() if not k.startswith("KITSUNEBI_")}
ENV["MIX_ENV"] = "test"


def read(proc, prefix):
    for line in proc.stdout:
        if line.startswith(prefix):
            return line.strip().split()[-1]
    raise RuntimeError(f"node stopped before {prefix}")


class Node:
    def __init__(self, base, role):
        self.role = role
        self.dir = base / role
        self.dir.mkdir()
        self.host = "kn-" + secrets.token_hex(5) + ".local"
        self.pin = sp.check_output(["sh", "tools/lan-init.sh", self.dir / "id",
                                    self.host], text=True).strip()
        self.port = "0"
        self.proc = None

    def start(self):
        self.proc = sp.Popen(["mix", "run", "--no-start", "--no-compile",
                              "examples/lan_chain/node.exs", self.role, self.dir,
                              self.host, BIN, IFACE, self.port], env=ENV,
                             stdin=sp.PIPE, stdout=sp.PIPE, text=True)
        if self.role == "a":
            self.root = read(self.proc, "ROOT ")
        self.port = read(self.proc, "READY ")

    def pair(self, dest):
        sp.run([BIN, "pair", dest, self.host, self.port,
                self.dir / "id/card.der", self.pin], check=True)

    def send(self, command):
        self.proc.stdin.write(command + "\n")
        self.proc.stdin.flush()
        read(self.proc, "DONE")

    def stop(self):
        if self.proc:
            proc, self.proc = self.proc, None
            proc.stdin.close()
            try:
                proc.wait(timeout=12)
            except sp.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise
            proc.stdout.close()
            if proc.returncode:
                raise RuntimeError(f"node exited {proc.returncode}")


def carry(base, a, b, tool):
    # The origin and receiving nodes never run concurrently.
    a.send("export " + a.root)
    a.stop()
    first, second, sparse = (base / x for x in ("first", "second", "sparse"))
    for d in (first, second, sparse):
        d.mkdir()
    g = 16384
    mid = 64 * g
    args = [tool, "pack", a.dir / "source", first / "left.knt", "0", str(mid),
            second / "right.knt", str(mid), "end",
            sparse / "head.knt", "0", str(g),
            sparse / "middle.knt", str(2 * g), str(mid),
            sparse / "last.knt", str(mid + g), str(2 * mid)]
    sp.run(args, check=True, timeout=30)
    (a.dir / "source").unlink()
    slot = base / "slot"
    first.rename(slot)
    # The CLI closes the first volume before reporting partial progress.
    with sp.Popen([tool, "watch", "10", a.root, SIZE, b.dir / "stage", slot],
                  stderr=sp.PIPE, text=True) as proc:
        report = proc.stderr.readline()
        assert "media_bytes: 1048576," in report, report
        shutil.rmtree(slot)
        import time
        time.sleep(1.1)
        second.rename(slot)
        assert proc.wait(timeout=15) == 0
    shutil.rmtree(slot)
    b.start()
    return sparse


with tempfile.TemporaryDirectory() as tmp:
    base = Path(tmp)
    a, b = Node(base, "a"), Node(base, "b")
    c = base / "c"
    c.mkdir()
    try:
        a.start()
        stage = b.dir / "stage"
        portable = sys.argv[1:] == ["--carry"]
        if portable:
            tool = BIN.with_name("kn-carry")
            sparse = carry(base, a, b, tool)
        else:
            b.start()
            a.pair(b.dir)
            sp.run([BIN, "fetch", b.dir, a.host, a.port, "127.0.0.1",
                    a.root, SIZE, stage, IFACE], check=True, timeout=30)
        b.send("keep " + a.root)
        stage.unlink()
        a.stop()
        b.stop()
        b.start()
        if not portable:
            a.pair(c)
        b.pair(c)
        dest = c / "copy"
        if portable:
            result = sp.check_output([tool, "hybrid", c, b.host, "127.0.0.1:" + b.port,
                                      a.root, SIZE, dest, sparse], text=True, timeout=30)
            assert "session_data=33499 " in result, result
            print(result.strip())
        else:
            result = sp.check_output([BIN, "fetch-any", c, IFACE, a.root, SIZE, dest,
                                      a.host, "127.0.0.1:" + a.port,
                                      b.host, "127.0.0.1:" + b.port], text=True, timeout=30)
            assert result.strip() == f"verified {SIZE} peer 1", result
        assert dest.read_bytes() == b"/" * int(SIZE)
        b.send("withdraw " + a.root)
        dest.write_bytes(b"keep")
        failed = sp.run([BIN, "fetch", c, b.host, b.port, "127.0.0.1",
                         a.root, SIZE, dest, "--direct"], capture_output=True, timeout=30)
        assert failed.returncode and b"404" in failed.stderr, failed
        assert dest.read_bytes() == b"keep"
        print("A offline, B restarted, C verified", SIZE, "bytes, withdrawal OK")
    finally:
        try:
            a.stop()
        finally:
            b.stop()

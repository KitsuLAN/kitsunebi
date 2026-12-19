# SPDX-License-Identifier: AGPL-3.0-or-later
"""Crash and compaction checks. Only the spawned VM sees the temporary data."""
import concurrent.futures
import contextlib
import http.client
import json
import socket
import sqlite3
import subprocess
import tempfile
import threading
from pathlib import Path

from compare import ENV, ROOT, compare, matrix, reader, request


def send(beam, command):
    beam.stdin.write(command + "\n")
    beam.stdin.flush()


def wait_for(beam, prefix):
    for line in beam.stdout:
        if line.startswith(prefix):
            return line.split()[1:]
    raise RuntimeError(f"VM exited before {prefix}")


def catalog(directory):
    with contextlib.closing(sqlite3.connect(f"file:{directory}/index.sqlite3?mode=ro", uri=True)) as db:
        return {r[0] for r in db.execute("SELECT lower(hex(hash)) FROM objects")}


def check_pending(port, directory, f, before):
    assert catalog(directory) == before
    hashes = (directory / "pending").read_text().splitlines()
    assert hashes and before.isdisjoint(hashes)
    for h in {hashes[0], hashes[-1]}:
        path = "/v1/ns/" + f["ns"] + "/blob/" + h
        assert request(port, path, f["read"])[0] == 404


def compact(beam, port, directory, f, reference):
    path = "/v1/ns/" + f["ns"] + "/blob/" + f["hex"]
    original = next(body for _, _, body in reference if len(body) == 3_000_000)
    initial = set((directory / "shards").glob("*.shard"))
    # Keep one full response in flight while ranges are read on other connections.
    slow = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    slow.connect()
    slow.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32768)
    slow.request("GET", path, headers={"Authorization": "Bearer " + f["main"]})
    response = slow.getresponse()
    assert response.status == 200 and response.read(1) == original[:1]
    ready = threading.Barrier(9, timeout=15)
    stop = threading.Event()

    def ranges(worker):
        ready.wait()
        n = 0
        while not stop.is_set() or n < 8:
            start = (f["boundary"] - 1 + worker*31817 + n*121909) % (len(original)-16384)
            status, _, data = request(port, path, f["main"], Range=f"bytes={start}-{start+16383}")
            assert status == 206 and data == original[start:start+16384]
            n += 1
        return n

    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        jobs = [pool.submit(ranges, i) for i in range(8)]
        ready.wait()
        try:
            send(beam, "compact")
            wait_for(beam, "COMPACTING")
            moved, = wait_for(beam, "MOVED")
        finally:
            stop.set()
        requests = sum(job.result() for job in jobs)
    assert response.read() == original[1:]
    slow.close()
    send(beam, "drain")
    wait_for(beam, "DRAINED")
    deleted = sum(not p.exists() for p in initial)
    assert deleted > 0
    compare(port, f, reference)
    print(f"compact: {moved} relocations, {deleted} initial shards removed, {requests} ranges + full stream OK")
    send(beam, "stop")
    assert beam.wait(timeout=20) == 0


def run(directory, mode):
    env = dict(ENV, MIX_ENV="test", READER_FIXTURE=str(directory), READER_FAULT=mode)
    cmd = ["mix", "run", "--no-start", "reader/tests/fixture.exs"]
    beam = subprocess.Popen(cmd, cwd=ROOT, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        wait_for(beam, "FIXTURE READY")
        f = json.loads((directory / "fixture.json").read_text())
        reference = matrix(f["port"], f)
        before = catalog(directory)
        with reader(directory) as port:
            if mode == "compact":
                compact(beam, port, directory, f, reference)
                return
            fault = mode.removeprefix("cold-")
            send(beam, fault)
            details = wait_for(beam, fault.upper())
            check_pending(port, directory, f, before)
            compare(port, f, reference)
            # For cold-transaction, exit the reader context before killing the writer.
            if mode != "cold-transaction":
                beam.kill()
                beam.wait(timeout=20)
                compare(port, f, reference)
                check_pending(port, directory, f, before)
        if mode == "cold-transaction":
            beam.kill()
            beam.wait(timeout=20)
            assert (directory / "index.sqlite3-wal").stat().st_size > 32
        with reader(directory) as port:
            compare(port, f, reference)
            check_pending(port, directory, f, before)
            result = subprocess.run(cmd[:-1]+["reader/tests/recover.exs"], cwd=ROOT, env=env,
                                    check=True, stdout=subprocess.PIPE, text=True, timeout=30)
            recovered, = [line for line in result.stdout.splitlines() if line.startswith("RECOVERED ")]
            if mode == "tail":
                assert recovered.split()[1:] == details[:2]
            compare(port, f, reference)
            check_pending(port, directory, f, before)
            print(mode, *details, "SIGKILL, cold Reader and recovered writer OK")
    finally:
        if beam.poll() is None:
            beam.kill()
            beam.wait()


if __name__ == "__main__":
    for scenario in ("tail", "transaction", "cold-transaction", "compact"):
        with tempfile.TemporaryDirectory() as tmp:
            run(Path(tmp), scenario)

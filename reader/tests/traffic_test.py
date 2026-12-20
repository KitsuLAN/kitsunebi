# SPDX-License-Identifier: AGPL-3.0-or-later
"""Cross-process byte accounting with BEAM running, stopped and a cold Reader."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import time

from compare import ENV, ROOT, reader, request


def totals(directory):
    path = (directory / "traffic.sqlite3").as_uri() + "?mode=ro"
    with closing(sqlite3.connect(path, uri=True)) as db:
        return dict(db.execute("SELECT issuer,outgoing FROM traffic WHERE day=-1"))


def check(directory):
    env = dict(ENV, MIX_ENV="test", READER_FIXTURE=str(directory), READER_TRAFFIC="1")
    beam = subprocess.Popen(["mix", "run", "--no-start", "reader/tests/fixture.exs"],
                            cwd=ROOT, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            text=True)
    try:
        assert any(line.strip() == "FIXTURE READY" for line in beam.stdout)
        f = json.loads((directory / "fixture.json").read_text())
        a, b = (directory / "issuers").read_text().splitlines()
        private = f"/v1/ns/{f['ns']}/blob/{f['hex']}"
        shared = "/v1/public/" + f["shared"]
        public = "/v1/public/" + f["other"]
        with reader(directory) as port:
            def ranges(i):
                server = port if i % 2 else f["port"]
                code, _, data = request(server, private, f["main"], Range="bytes=31-1030")
                assert code == 206 and len(data) == 1000

            with ThreadPoolExecutor(8) as pool:
                list(pool.map(ranges, range(100)))
            for server in [port, f["port"]]:
                assert request(server, shared, Range="bytes=0-8")[0] == 206
                assert request(server, public, Range="bytes=0-6")[0] == 206
                assert request(server, private, f["read"], "HEAD")[0] == 200
                assert request(server, private, f["read"], Range="bytes=4000000-")[0] == 416
                assert request(server, private, f["expired"])[0] == 401
            expected = {a: 100000, b: 14, "": 18}
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                code, _, data = request(f["port"], "/v1/node/traffic", f["usage"])
                assert code == 200
                if json.loads(data)["outgoing_bytes"] == 100000 and totals(directory) == expected:
                    break
                time.sleep(0.05)
            else:
                raise AssertionError("traffic did not converge")
            beam.communicate("stop\n", timeout=10)
            assert beam.returncode == 0
            assert len(request(port, private, f["read"])[2]) == 3000000
        expected[a] += 3000000
        assert totals(directory) == expected
        with reader(directory) as port:
            assert request(port, public, Range="bytes=0-2")[0] == 206
        expected[b] += 3
        assert totals(directory) == expected
        print("100 concurrent ranges, two issuers, shared public traffic, shutdown and restart OK")
    finally:
        if beam.poll() is None:
            beam.kill()
            beam.wait()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        check(Path(work))

# SPDX-License-Identifier: AGPL-3.0-or-later
"""Cross-process byte accounting with BEAM running, stopped and a cold Reader."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import http.client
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


def bandwidth(f, port, issuer):
    def configure(scope, rate, **extra):
        conn = http.client.HTTPConnection("127.0.0.1", f["port"], timeout=5)
        body = dict(scope=scope, incoming_bytes_per_second=None,
                    outgoing_bytes_per_second=rate, **extra)
        try:
            conn.request("PUT", "/v1/node/bandwidth/all", json.dumps(body),
                         {"Authorization": "Bearer " + f["settings"]})
            response = conn.getresponse()
            assert response.status == 200, (response.status, response.read())
            response.read()
        finally:
            conn.close()

    configure("node", 600000, policy="weighted")
    configure("publisher", None, issuer=issuer, weight=2)
    private = f"/v1/ns/{f['ns']}/blob/{f['hex']}"
    public = "/v1/public/" + f["other"]

    def fetch(server, path, token):
        status, _, data = request(server, path, token, Range="bytes=0-599999")
        assert status == 206 and len(data) == 600000
        return time.monotonic() - start, data

    with ThreadPoolExecutor(2) as pool:
        start = time.monotonic()
        a = pool.submit(fetch, f["port"], private, f["read"])
        b = pool.submit(fetch, port, public, None)
        first, data = a.result()
        last, other = b.result()
        assert data == other
        assert 1.25 < first < last - 0.15 and 1.88 < last < 3.5, (first, last)
        print(f"2:1 weighted, 600000 B/s combined: {first:.3f}s, {last:.3f}s")
        for mode in ("equal", "strict"):
            configure("node", 600000, policy=mode)
            time.sleep(0.12)
            start = time.monotonic()
            a = pool.submit(fetch, f["port"], private, f["read"])
            b = pool.submit(fetch, port, public, None)
            first, last = a.result()[0], b.result()[0]
            print(f"{mode}: {first:.3f}s, {last:.3f}s")
            assert 1.85 < max(first, last) < 3.5
            if mode == "strict":
                assert 0.88 < first < 1.4
            else:
                assert abs(first-last) < 0.35
        configure("node", None, policy="weighted")
        configure("publisher", 1200000, issuer=issuer, weight=1)
        time.sleep(0.12)
        start = time.monotonic()
        a = pool.submit(fetch, f["port"], private, f["read"])
        b = pool.submit(fetch, port, private, f["read"])
        elapsed = max(a.result()[0], b.result()[0])
        assert 0.9 < elapsed < 2.5, elapsed
        print(f"Same publisher via both servers, 1200000 B/s: {elapsed:.3f}s")

        # Wait for the first bytes, then remove a limit that would take 10 seconds.
        configure("publisher", 60000, issuer=issuer, weight=1)
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
        try:
            conn.request("GET", private, headers={"Range": "bytes=0-599999",
                                                  "Authorization": "Bearer " + f["read"]})
            response = conn.getresponse()
            assert response.status == 206 and response.read(100) == data[:100]
            configure("publisher", None, issuer=issuer, weight=1)
            assert response.read() == data[100:]
        finally:
            conn.close()

    configure("publisher", 1500000, issuer=issuer, weight=1)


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
            bandwidth(f, port, a)
            expected[a] += 3600000
            expected[b] += 1800000
            beam.communicate("stop\n", timeout=10)
            assert beam.returncode == 0
            start = time.monotonic()
            assert len(request(port, private, f["read"])[2]) == 3000000
            elapsed = time.monotonic() - start
            assert 1.88 < elapsed < 3.5, elapsed
            print(f"Reader alone, 1500000 B/s: {elapsed:.3f}s")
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

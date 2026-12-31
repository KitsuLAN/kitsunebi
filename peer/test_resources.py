# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run in the peer image with networking disabled."""
import base64
import os
import unittest

os.environ["KITSUNEBI_PEER_TOKEN"] = "test-only"
import peer


def request(n):
    info = {b"name": b"test%d" % n, b"length": 1, b"piece length": 16384,
            b"pieces": b"a" * 20, b"private": 1}
    wire = peer.lt.bencode({b"info": info})
    return {"hash": str(n) * 64, "torrent": base64.b64encode(wire).decode(),
            "background_down": 1048576, "background_up": 524288}


class Resources(unittest.TestCase):
    def test_share_and_promote(self):
        a, b = request(1), request(2)
        peer.recall(a)
        peer.recall(b)
        x, y = (peer.recalls[r["hash"]]["handle"] for r in (a, b))
        self.assertEqual(x.download_limit(), 524288)
        self.assertEqual(y.upload_limit(), 262144)
        peer.recall(dict(b, background_down=262144, background_up=131072))
        self.assertEqual(x.download_limit(), 131072)
        peer.recall({"hash": a["hash"]})
        self.assertLessEqual(x.download_limit(), 0)
        self.assertLessEqual(x.upload_limit(), 0)
        self.assertEqual(y.download_limit(), 262144)
        self.assertEqual(y.upload_limit(), 131072)

    def test_invalid_budget(self):
        for rate in [-1, True, 0, "4", 2**40]:
            with self.assertRaises(ValueError):
                peer.recall(dict(request(3), background_down=rate))


if __name__ == "__main__":
    unittest.main()

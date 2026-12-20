# SPDX-License-Identifier: AGPL-3.0-or-later
import base64
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import run


class RetentionTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.policy = self.root / "apply.json"
        self.journal = self.root / "retention.json"
        self.target = dict(issuer="kitsulan:" + "a"*64, namespace="demo", branch="main")
        self.claims = dict(action="node:retention", publisher=self.target["issuer"],
                           namespace="demo", branch="main", etag="v1", exp=run.now()+600)
        self.receipt = dict(run="A"*22, etag="v1", checked_at=run.now(), expires_at=run.now()+600)
        self.plan = dict(run="A"*22, status="reported", plan="apply-"+"f"*64, as_of=run.now(),
                         expires_at=self.receipt["expires_at"], candidates=1, revisions=2)
        mock = patch.object(run, "post")
        self.post = mock.start()
        self.addCleanup(mock.stop)

    def invoke(self, origin="https://node.example"):
        payload = base64.urlsafe_b64encode(json.dumps(self.claims).encode()).decode().rstrip("=")
        self.policy.write_text(json.dumps(dict(origin=origin, passports={"demo": "x."+payload+".y"})))
        return run.apply_retention(self.policy, self.root, {"demo": self.target},
                                   {"demo": self.receipt}, "archive", 1)

    def test_exact_replay_on_disconnect(self):
        self.post.side_effect = [(200, self.plan), ConnectionResetError(),
                                 (200, dict(run="A"*22, removed=1, replay=True))]
        self.assertEqual(self.invoke(), 1)
        self.assertEqual(self.post.call_args_list[1], self.post.call_args_list[2])
        self.assertTrue(json.loads(self.journal.read_text())["targets"]["demo"]["replay"])
        self.assertNotIn("passports", self.journal.read_text())

    def test_unknown_commit_blocks_next_cycle(self):
        self.post.side_effect = [(200, self.plan), TimeoutError(), TimeoutError()]
        self.assertRaises(TimeoutError, self.invoke)
        self.assertRaises(ValueError, self.invoke)
        self.assertEqual(self.post.call_count, 3)
        self.assertEqual(json.loads(self.journal.read_text())["targets"]["demo"]["status"], "pending")

    def test_fail_closed(self):
        for origin in ("http://node.example", "https://x@y", "https://node.example/path"):
            self.assertRaises(ValueError, self.invoke, origin)
        for key, value in (("action", "node:settings"), ("branch", "*"), ("etag", "v2"), ("exp", 0)):
            with patch.dict(self.claims, {key: value}):
                self.assertRaises(ValueError, self.invoke)
        self.post.assert_not_called()

    def test_no_plan_no_apply(self):
        self.post.return_value = (409, {"error": "no_changes"})
        self.assertEqual(self.invoke(), 0)
        self.post.return_value = (409, {"error": "review_required"})
        self.assertRaises(ValueError, self.invoke)
        self.post.return_value = (200, dict(self.plan, run="B"*22))
        self.assertRaises(ValueError, self.invoke)
        self.assertEqual(self.post.call_count, 3)

    def test_no_open_window(self):
        self.receipt = None
        self.assertEqual(self.invoke(), 0)
        self.post.assert_not_called()


if __name__ == "__main__":
    unittest.main()

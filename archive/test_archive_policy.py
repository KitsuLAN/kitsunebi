# SPDX-License-Identifier: AGPL-3.0-or-later
import json
from datetime import datetime, timezone
from pathlib import Path
import tempfile
import unittest

import archive_policy as policy
from run import save


class ArchivePolicyTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name)
        self.path = self.state / "policy.json"
        self.path.write_text("{}")
        self.repo = "e"*64
        self.rules = policy.load_policy(self.path)
        self.rows = {}
        self.log = []
        self.add("2024-12-29")
        self.add("2024-12-30")
        self.add("2024-12-31")
        self.add("2025-01-01")

    def add(self, date):
        t = int(datetime.fromisoformat(date).replace(tzinfo=timezone.utc).timestamp())
        self.current = f"{len(self.rows)+1:064x}"
        self.rows[self.current] = ["kitsunebi"]
        self.catalog = policy.remember(self.state, bytes(32), self.current, t, t+10, save)

    def plan(self, **kw):
        return policy.select(self.rows, self.catalog, self.current, self.rules | kw, 2000000000)

    def restic(self, *args):
        self.log.append(args)
        if args == ("cat", "config"):
            return [json.dumps({"id": self.repo}).encode()]
        if args == ("snapshots", "--json"):
            return [json.dumps([dict(id=i, tags=t) for i, t in self.rows.items()]).encode()]
        self.assertEqual(args[0], "forget")
        for sid in args[1:]:
            del self.rows[sid]
        return []

    def process(self, **kwargs):
        self.path.write_text(json.dumps(dict(mode="auto", repository=self.repo,
                                             daily=0, weekly=0, monthly=0) | kwargs))
        return policy.process(self.path, self.state, self.catalog, self.current, self.restic, save)

    def test_calendar_boundaries(self):
        a, b, c, d = self.rows
        self.assertEqual(self.plan()["candidates"], [])
        self.assertEqual(self.plan(daily=1, weekly=2, monthly=2)["candidates"], [b])
        self.assertEqual(self.plan(daily=0, weekly=2, monthly=0)["candidates"], [b, c])
        self.assertEqual(self.plan(daily=0, weekly=0, monthly=2)["candidates"], [a, b])
        self.assertEqual(self.plan(daily=0, weekly=0, monthly=0)["protected"], {d: ["latest"]})

    def test_empty_periods_and_same_second(self):
        self.add("2025-04-04")
        old = self.current
        self.add("2025-04-04")
        plan = self.plan(daily=0, weekly=0, monthly=2)
        self.assertIn(old, plan["candidates"])
        self.assertEqual(len(plan["protected"]), 2)

    def test_foreign_unverified_and_extra_tags_are_protected(self):
        a, b, c, d = self.rows
        self.rows[a].append("pin")
        (self.catalog/b).unlink()
        self.rows["f"*64] = ["kitsunebi"]
        self.assertEqual(self.process(pins=[c])["status"], "no_changes")
        self.assertTrue(all(call[0] != "forget" for call in self.log))

    def test_repository_limits_and_missing_pins_fail_closed(self):
        for cfg in ({"repository": "a"*64}, {"pins": ["b"*64]}):
            self.assertRaises(ValueError, self.process, **cfg)
        for cfg in ({}, {"max_remove": 2, "max_percent": 100}):
            report = self.process(**cfg)
            self.assertEqual(report, dict(status="review_required", candidates=3, forgotten=0))
        self.assertTrue(all(call[0] != "forget" for call in self.log))

    def test_unresolved_branch_application(self):
        save(self.state/"retention.json", {"targets": {"a": {"status": "pending"}}})
        self.assertRaises(ValueError, self.process, max_percent=100)
        self.assertTrue(all(call[0] != "forget" for call in self.log))

    def test_no_retry_after_partial_forget(self):
        restic = self.restic

        def partial(*args):
            if args[0] == "forget":
                restic(*args[:2])
                raise TimeoutError()
            return restic(*args)
        self.restic = partial
        self.assertRaises(TimeoutError, self.process, max_percent=100)
        self.assertRaises(ValueError, self.process, max_percent=100)
        self.assertTrue((self.state/"forget-pending.json").is_file())
        self.assertEqual(len(self.rows), 3)

    def test_inclusive_limit_and_full_ids(self):
        for i in range(36):
            self.add("2025-01-02")
        pins = list(self.rows)[10:-1]
        candidates = list(self.rows)[:10]
        self.assertEqual(self.process(pins=pins)["forgotten"], 10)
        self.assertEqual(self.log[-2], ("forget", *candidates))
        self.assertIn(self.current, self.rows)

    def test_snapshot_added_after_plan(self):
        original = self.restic

        def concurrent(*args):
            if args[0] == "snapshots" and args in self.log:
                self.rows["f"*64] = ["other"]
            return original(*args)
        self.restic = concurrent
        self.assertRaises(ValueError, self.process, max_percent=100)
        self.assertTrue(all(call[0] != "forget" for call in self.log))

    def test_strict_policy(self):
        for raw in ('{"mode":"auto"}', '{"daily":1,"daily":2}', '{"weekly":true}',
                    '{"pins":["123"]}', '{"misspelled":5}', '{"max_percent":101}'):
            self.path.write_text(raw)
            with self.assertRaises((ValueError, KeyError)):
                policy.load_policy(self.path)


if __name__ == "__main__":
    unittest.main()

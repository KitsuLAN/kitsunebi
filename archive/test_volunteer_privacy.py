# SPDX-License-Identifier: AGPL-3.0-or-later
import io
import sqlite3
import tempfile
import unittest
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

import volunteer_privacy as audit


class PrivacyTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.source = Path(work.name) / "index.sqlite3"
        self.copy = Path(work.name) / "result"
        db = sqlite3.connect(self.source)
        self.addCleanup(db.close)
        self.db = db
        db.executescript("""
            PRAGMA user_version=15;
            PRAGMA journal_mode=WAL;
            CREATE TABLE probes(hash BLOB, person TEXT, at INT, ok INT, PRIMARY KEY(hash,person));
            CREATE TABLE swarm_epochs(ns INTEGER, sub TEXT, epoch INTEGER, PRIMARY KEY(ns,sub)) WITHOUT ROWID;
            CREATE TABLE swarm_state(ns INTEGER, sub TEXT, resource TEXT, epoch INT, serial INT, seq INT,
              blocked INT, PRIMARY KEY(ns,sub,resource)) WITHOUT ROWID;
            CREATE TABLE swarm_keys(digest BLOB PRIMARY KEY, expires INT, claims TEXT);
            CREATE TABLE swarm_passes(digest BLOB PRIMARY KEY, claims TEXT);
            CREATE TABLE swarm_permanent(digest BLOB PRIMARY KEY, claims TEXT);
            CREATE TABLE swarm_aliases(ns INT,resource TEXT,hash BLOB,PRIMARY KEY(ns,resource,hash));
            INSERT INTO swarm_keys VALUES(x'01',100,'finite');
            INSERT INTO swarm_passes VALUES(x'02','permanent');
            INSERT INTO swarm_permanent VALUES(x'03','opaque');
            INSERT INTO swarm_aliases VALUES(1,'resource',x'04');
            INSERT INTO probes VALUES(x'05','private-probe',0,1);
        """)
        for sub in ["987654321012345678", "a" * 41 + "-_", "9" * 43]:
            db.execute("INSERT INTO swarm_epochs VALUES (1,?,3)", (sub,))
            db.execute("INSERT INTO swarm_state VALUES (1,?,'resource',3,5,7,1)", (sub,))
        db.commit()

    def test_wal_readonly_rollback_and_repeat(self):
        before = audit.inspect_index(self.source)
        self.assertFalse(self.copy.exists())
        report = audit.inspect_index(self.source, self.copy)
        self.assertEqual(before["before"], report["before"])
        self.assertEqual(before, audit.inspect_index(self.source))
        self.assertEqual(self.copy.stat().st_mode & 0o777, 0o600)
        for marker in (b"private-probe", b"987654321012345678"):
            self.assertNotIn(marker, self.copy.read_bytes())
        with closing(sqlite3.connect(self.copy)) as db:
            self.assertEqual(db.execute("SELECT epoch,serial,seq,blocked FROM swarm_state").fetchall(),
                             [(3,5,7,1)] * 2)
        second = audit.inspect_index(self.copy, self.copy.with_suffix(".second"))
        self.assertEqual(second["before"], second["after"])

    def test_ambiguous_subject_fails_closed(self):
        for sub in ["old-other", "1\x00", "A" * 42, "12345678901234567890"]:
            self.db.execute("UPDATE swarm_state SET sub=? WHERE length(sub)=18", (sub,))
            self.db.commit()
            self.assertRaises(ValueError, audit.inspect_index, self.source, self.copy)
            self.assertFalse(self.copy.exists())
            self.db.execute("UPDATE swarm_state SET sub='987654321012345678' WHERE sub IS ?", (sub,))
            self.db.commit()

    def test_pre_swarm_backup(self):
        old = self.source.with_suffix(".old")
        with closing(sqlite3.connect(old)) as db:
            db.executescript("""
                PRAGMA user_version=14;
                CREATE TABLE probes(hash BLOB, person TEXT, at INT, ok INT);
                INSERT INTO probes VALUES (x'00','legacy',0,1);
            """)
        result = audit.inspect_index(old, self.copy)
        self.assertEqual(result["before"], {"schema": 14, "probes": 1})
        self.assertEqual(result["after"], {"schema": 14, "probes": 0})

    def test_no_overwrite(self):
        for target in (self.source, self.copy):
            target.touch()
            self.assertRaises(FileExistsError, audit.inspect_index, self.source, target)

    def test_schema_or_trigger_rejected(self):
        self.db.execute("PRAGMA user_version=16")
        self.assertRaises(ValueError, audit.inspect_index, self.source, self.copy)
        self.db.executescript("""PRAGMA user_version=15;
          CREATE TRIGGER surprise AFTER DELETE ON probes BEGIN DELETE FROM swarm_keys; END;""")
        self.assertRaises(ValueError, audit.inspect_index, self.source, self.copy)
        self.assertFalse(self.copy.exists())

    def test_log_counters_only(self):
        report = audit.logs(io.BytesIO(b"127.0.0.1 /swarm/SECRET/announce?peer_id=SECRET\n"
                                       b"/swarm/revoke\nGET /file?key=SECRET\nKitsunebi-Passport: SECRET\n"))
        self.assertEqual(report["matches"], dict(ip_like=1, swarm_path=1, peer_query=1, ticket=2))
        self.assertNotIn("SECRET", str(report))

    def test_archive_boundary(self):
        rows = [dict(hostname="kitsulan",tags=["kitsulan"],time=t)
                for t in ("2026-01-01T01:00:00+02:00", "2026-01-01T00:00:00Z")]
        rows.append(dict(hostname="other",tags=["kitsulan"]))
        cutoff = datetime(2026,1,1,tzinfo=timezone.utc)
        self.assertEqual(audit.snapshots(rows, cutoff)["before_cleanup"], 1)
        self.assertEqual(audit.snapshots([], cutoff)["count"], 0)

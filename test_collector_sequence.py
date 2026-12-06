"""Check sequencing, transactional migration, retention, and stale acknowledgements."""

import copy
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from collector_sequence import acknowledge, compact, initialize, read_pending
from run_sequence_handoff_lab import exercise, insert
from tcp_observation_store import SCHEMA


class SequenceTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.path = Path(self.folder.name)

    def database(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.executescript(SCHEMA)
        with db:
            insert(db, "tcp", 1)
            insert(db, "tcp", 2)
        initialize(db, "tcp")
        return db

    def test_both_schema_labs_commit_gap_retention_and_rowid_reuse(self):
        for kind in ("tcp", "ssh"):
            with self.subTest(kind=kind):
                result = exercise(self.path, kind)
                self.assertEqual(result["new_pending_sequence"], 4)

    def test_stale_wrong_identity_and_modified_payload_cannot_ack(self):
        db = self.database()
        batch = read_pending(db, 1)
        for field, value in (("identity", "wrong"), ("kind", "ssh"), ("after", 1)):
            changed = copy.deepcopy(batch)
            changed[field] = value
            with self.assertRaises(ValueError):
                acknowledge(db, changed)
        changed = copy.deepcopy(batch)
        changed["rows"][0]["payload"] = "{}"
        with self.assertRaises(ValueError):
            acknowledge(db, changed)
        self.assertEqual(read_pending(db, 1), batch)
        acknowledge(db, batch)
        with self.assertRaises(ValueError):
            acknowledge(db, batch)

    def test_gap_ack_and_immutable_events_fail(self):
        db = self.database()
        batch = read_pending(db, 2)
        batch["rows"] = batch["rows"][1:]
        with self.assertRaises(ValueError):
            acknowledge(db, batch)
        for table in ("delivery_events", "tcp_observations"):
            with self.assertRaises(sqlite3.IntegrityError), db:
                db.execute(f"UPDATE {table} SET event_id='changed'")
        self.assertEqual(len(read_pending(db)["rows"]), 2)
        self.assertEqual(compact(db), 0)

    def test_source_insert_and_queue_append_rollback_together(self):
        db = self.database()
        db.execute("CREATE TRIGGER test_failure BEFORE INSERT ON delivery_events BEGIN SELECT RAISE(ABORT,'injected'); END")
        with self.assertRaises(sqlite3.IntegrityError), db:
            insert(db, "tcp", 3)
        self.assertEqual(db.execute("SELECT COUNT(*) FROM tcp_observations").fetchone(), (2,))
        db.execute("DROP TRIGGER test_failure")
        with db:
            insert(db, "tcp", 3)
        self.assertEqual(read_pending(db)["rows"][-1]["sequence"], 3)

    def test_migration_failure_rolls_back_identity_and_tables(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.execute("CREATE TABLE tcp_observations(event_id TEXT, details TEXT)")
        with db:
            db.executemany("INSERT INTO tcp_observations VALUES (?,?)", [("same", "{}"), ("same", "{}")])
        with self.assertRaises(sqlite3.IntegrityError):
            initialize(db, "tcp")
        self.assertFalse(db.execute("SELECT name FROM sqlite_master WHERE name='delivery_source'").fetchone())

    def test_new_database_identity_and_readonly_pending_snapshot(self):
        first, second = self.database(), self.database()
        self.assertNotEqual(read_pending(first)["identity"], read_pending(second)["identity"])
        path = self.path / "readonly.sqlite3"
        with closing(sqlite3.connect(path)) as db:
            first.backup(db)
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
            self.assertEqual(len(read_pending(db)["rows"]), 2)
        for limit in (0, 101, True):
            with self.assertRaises(ValueError):
                read_pending(first, limit)
        with self.assertRaises(ValueError):
            initialize(first, "ssh")

    def test_incomplete_schema_and_missing_sequence_fail_closed(self):
        db = self.database()
        db.execute("DROP TRIGGER delivery_queue_pin")
        with self.assertRaisesRegex(ValueError, "incomplete delivery schema"):
            initialize(db, "tcp")
        with db:
            db.execute("DELETE FROM delivery_events WHERE sequence=1")
        with self.assertRaisesRegex(ValueError, "sequence gap"):
            read_pending(db)

    def test_acknowledgement_sql_failure_keeps_pending_batch(self):
        db = self.database()
        batch = read_pending(db)
        db.execute("CREATE TRIGGER fail_ack BEFORE UPDATE ON delivery_source BEGIN SELECT RAISE(ABORT,'injected ack failure'); END")
        with self.assertRaises(sqlite3.IntegrityError):
            acknowledge(db, batch)
        self.assertEqual(read_pending(db), batch)

    def test_retention_delete_is_all_or_nothing_when_pending_event_remains(self):
        db = self.database()
        acknowledge(db, read_pending(db, 1))
        with self.assertRaises(sqlite3.IntegrityError), db:
            db.execute("DELETE FROM tcp_observations")
        self.assertEqual(db.execute("SELECT COUNT(*) FROM tcp_observations").fetchone(), (2,))


if __name__ == "__main__":
    unittest.main()

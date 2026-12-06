"""Test atomic queue admission limits and read-only health semantics."""

import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from collector_sequence import acknowledge, compact, read_pending
from queue_backlog import health, install_limits, progress
from run_backlog_health_lab import create, exercise
from run_sequence_handoff_lab import insert


class BacklogTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)
        self.db = create(self.folder / "test.sqlite3", "tcp")
        self.addCleanup(self.db.close)

    def test_both_schema_labs(self):
        for kind in ("tcp", "ssh"):
            self.assertEqual(exercise(self.folder, kind)["recovered"]["highest_sequence"], 4)

    def test_warning_duplicate_and_retained_acknowledged_rows(self):
        install_limits(self.db, 5, 10000)
        with self.db:
            for n in range(1, 5):
                insert(self.db, "tcp", n)
            insert(self.db, "tcp", 1)
        self.assertEqual(health(self.db)["state"], "warning")
        acknowledge(self.db, read_pending(self.db))
        self.assertEqual(health(self.db)["retained_rows"], 4)
        self.assertEqual(compact(self.db), 4)
        self.assertEqual(health(self.db)["retained_payload_bytes"], 0)

    def test_existing_oversized_queue_rejected_without_schema_changes(self):
        with self.db:
            insert(self.db, "tcp", 1)
            insert(self.db, "tcp", 2)
        with self.assertRaises(ValueError):
            install_limits(self.db, 1, 10000)
        self.assertFalse(self.db.execute("SELECT 1 FROM sqlite_master WHERE name='queue_budget'").fetchone())
        self.assertEqual(len(read_pending(self.db)["rows"]), 2)

    def test_byte_limit_uses_utf8_bytes_and_rolls_back_sequence(self):
        raw = '{"event_id":"unicode","value":"é"}'
        size = len(raw.encode("utf-8"))
        install_limits(self.db, 2, size - 1)
        with self.assertRaises(sqlite3.IntegrityError), self.db:
            self.db.execute("INSERT INTO tcp_observations VALUES ('unicode','2026-01-01',1,?)", (raw,))
        self.assertEqual(health(self.db)["retained_rows"], 0)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM tcp_observations").fetchone(), (0,))

    def test_readonly_snapshot_and_inconsistent_counter_or_schema(self):
        install_limits(self.db, 3, 4096)
        with closing(sqlite3.connect((self.folder / "test.sqlite3").as_uri() + "?mode=ro", uri=True)) as db:
            self.assertEqual(health(db)["state"], "healthy")
        with self.db:
            self.db.execute("UPDATE queue_budget SET retained_rows=1")
        with self.assertRaisesRegex(ValueError, "inconsistent"):
            health(self.db)
        with self.db:
            self.db.execute("UPDATE queue_budget SET retained_rows=0")
        self.db.execute("DROP TRIGGER queue_budget_guard")
        with self.assertRaisesRegex(ValueError, "inconsistent"):
            health(self.db)

    def test_stall_boundary_progress_and_changed_identity(self):
        previous = {"identity": "same", "acknowledged": 0, "pending_rows": 2}
        self.assertEqual(progress(previous, previous, 29.9), "no_stall_observed")
        self.assertEqual(progress(previous, previous, 30), "stalled")
        self.assertEqual(progress(previous, {**previous, "acknowledged": 1}, 30), "no_stall_observed")
        with self.assertRaises(ValueError):
            progress(previous, {**previous, "identity": "other"}, 30)

    def test_enrollment_validation_and_no_implicit_reconfiguration(self):
        for rows, size in ((True, 10), (0, 10), (1, 0)):
            with self.assertRaises(ValueError):
                install_limits(self.db, rows, size)
        install_limits(self.db, 3, 4096)
        with self.assertRaises(ValueError):
            install_limits(self.db, 10, 10000)

    def test_whole_source_transaction_rolls_back_budget_and_sequence(self):
        install_limits(self.db, 1, 4096)
        with self.assertRaises(sqlite3.IntegrityError), self.db:
            insert(self.db, "tcp", 1)
            insert(self.db, "tcp", 2)
        state = health(self.db)
        self.assertEqual((state["retained_rows"],state["highest_sequence"]), (0,0))
        with self.db:
            insert(self.db, "tcp", 1)
        self.assertEqual(health(self.db)["highest_sequence"], 1)

    def test_missing_health_cli_does_not_create_file_and_bad_clock_is_rejected(self):
        missing = self.folder / "missing.sqlite3"
        response = subprocess.run([sys.executable,"-B",str(Path(__file__).with_name("queue_backlog.py")),"--db",str(missing)], capture_output=True,text=True,timeout=10)
        self.assertEqual(response.returncode, 1)
        self.assertIn('"state": "unknown"', response.stdout)
        self.assertFalse(missing.exists())
        sample = {"identity":"same","acknowledged":0,"pending_rows":1}
        for elapsed in (float("nan"),float("inf"),True):
            with self.assertRaises(ValueError):
                progress(sample,sample,elapsed)


if __name__ == "__main__":
    unittest.main()

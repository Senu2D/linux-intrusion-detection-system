"""Verify durable staging, advisory disk guards and explicit failure outcomes."""

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from admission_control import AdmissionWriter, StatusPersistenceError
from queue_backlog import install_limits
from run_admission_lab import example, exercise
from run_backlog_health_lab import create


class AdmissionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)
        self.source = self.folder / "source.sqlite3"
        self.status = self.folder / "status.json"
        db = create(self.source, "tcp")
        try:
            install_limits(db, 4, 8192)
        finally:
            db.close()

    def writer(self, probe=lambda path: 1000000):
        writer = AdmissionWriter(self.source, self.status, "tcp", reserve_bytes=4096, space_probe=probe)
        self.addCleanup(writer.close)
        return writer

    def test_both_schema_labs(self):
        for kind in ("tcp", "ssh"):
            self.assertTrue(exercise(self.folder, kind)["restart_recovered_pending"])

    def test_disk_reserve_boundary_and_no_partial_source_write(self):
        writer = self.writer(lambda path: 4095)
        self.assertEqual(writer.submit(example("tcp", 1))["reason"], "low_disk_space")
        self.assertEqual(writer.database.execute("SELECT COUNT(*) FROM delivery_events").fetchone(), (0,))
        with self.assertRaises(ValueError):
            writer.submit(example("tcp", 2))
        writer.space_probe = lambda path: 4096
        self.assertEqual(writer.retry()["reason"], "stored")

    def test_probe_failure_retains_input_and_can_retry(self):
        def failed(path):
            raise OSError("simulated inaccessible filesystem")
        writer = self.writer(failed)
        self.assertEqual(writer.submit(example("tcp", 1))["reason"], "disk_probe_failed")
        writer.space_probe = lambda path: 1000000
        self.assertEqual(writer.retry()["state"], "ready")

    def test_sqlite_full_and_busy_are_explicit_retryable_pauses(self):
        writer = self.writer(lambda path: 0)
        writer.submit(example("tcp", 1))
        for code, reason in ((sqlite3.SQLITE_FULL, "storage_full"), (sqlite3.SQLITE_BUSY, "database_busy")):
            error = sqlite3.OperationalError("injected SQLite failure")
            error.sqlite_errorcode = code
            with patch.object(writer, "_write", side_effect=error):
                result = writer.retry()
            self.assertEqual(result["reason"], reason)
            self.assertTrue(result["retryable"])
            self.assertIsNotNone(json.loads(self.status.read_bytes())["pending"])

    def test_stage_persistence_failure_never_writes_source_and_stops_writer(self):
        writer = self.writer()
        with patch("admission_control.os.replace", side_effect=OSError("simulated status full")):
            with self.assertRaises(StatusPersistenceError):
                writer.submit(example("tcp", 1))
        self.assertEqual(writer.database.execute("SELECT COUNT(*) FROM delivery_events").fetchone(), (0,))
        with self.assertRaises(StatusPersistenceError):
            writer.retry()

    def test_source_commit_before_status_clear_failure_recovers_as_duplicate(self):
        writer = self.writer()
        from admission_control import durable_status
        def fail_on_clear(path, state):
            if state["pending"] is None:
                raise StatusPersistenceError("injected failure after source commit")
            durable_status(path, state)
        with patch("admission_control.durable_status", side_effect=fail_on_clear):
            with self.assertRaises(StatusPersistenceError):
                writer.submit(example("tcp", 1))
        first = writer.database.execute("SELECT received_at FROM tcp_observations").fetchone()
        self.assertIsNotNone(json.loads(self.status.read_bytes())["pending"])
        recovered = self.writer()
        self.assertEqual(recovered.retry()["reason"], "duplicate")
        self.assertEqual(recovered.database.execute("SELECT received_at FROM tcp_observations").fetchone(), first)

    def test_conflicting_id_stops_without_overwriting_evidence(self):
        writer = self.writer()
        original = example("tcp", 1)
        writer.submit(original)
        changed = {**original, "destination_port": 2224}
        result = writer.submit(changed)
        self.assertEqual(result["state"], "stopped")
        self.assertFalse(result["retryable"])
        with self.assertRaises(ValueError):
            writer.retry()
        raw = writer.database.execute("SELECT details FROM tcp_observations").fetchone()[0]
        self.assertEqual(json.loads(raw)["destination_port"], original["destination_port"])

    def test_checkpoint_binding_and_sidecar_paths_are_rejected(self):
        writer = self.writer(lambda path: 0)
        writer.submit(example("tcp", 1))
        with writer.database:
            writer.database.execute("UPDATE delivery_source SET identity='changed-source'")
        with self.assertRaises(ValueError):
            self.writer()
        for status in (self.source, Path(str(self.source) + "-wal")):
            with self.assertRaises(ValueError):
                AdmissionWriter(self.source, status, "tcp")

    def test_invalid_and_oversized_input_do_not_stage_or_write(self):
        writer = self.writer()
        for record in ([], {}, {**example("tcp", 1), "extra": "x" * 40000}):
            with self.assertRaises((ValueError, KeyError)):
                writer.submit(record)
        self.assertFalse(self.status.exists())
        self.assertEqual(writer.database.execute("SELECT COUNT(*) FROM delivery_events").fetchone(), (0,))

    def test_bad_checkpoint_counts_fail_before_retry_or_source_write(self):
        writer = self.writer(lambda path: 0)
        writer.submit(example("tcp", 1))
        state = json.loads(self.status.read_bytes())
        state["counts"]["stored"] = True
        self.status.write_text(json.dumps(state), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "outcome counts"):
            self.writer()
        self.assertEqual(writer.database.execute("SELECT COUNT(*) FROM delivery_events").fetchone(), (0,))


if __name__ == "__main__":
    unittest.main()

"""Verify both destination/source transaction gaps and fail-closed source binding."""

import sqlite3
import subprocess
import sys
import unittest

from collector_sequence import compact, initialize, read_pending
from durable_receipt_processor import DurableReceiptProcessor
from evaluate_detection import DEFAULT_SETTINGS
from run_collector_adapter_lab import create_sources
from sequenced_receipt_adapter import poll
import test_paired_capture as fixtures


class SequencedReceiptTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.PairedCaptureTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        inputs = self.fixture.capture_fixture()
        paths = create_sources(self.fixture.folder, inputs["tcp"], inputs["ssh"])
        self.sources = {}
        for kind, path in paths.items():
            db = sqlite3.connect(path)
            self.addCleanup(db.close)
            initialize(db, kind)
            self.sources[kind] = db
        self.state = self.fixture.folder / "sequenced.sqlite3"
        self.processor = self.open()

    def open(self):
        worker = DurableReceiptProcessor(self.state, "test-kali", DEFAULT_SETTINGS, "same-test-boot")
        self.addCleanup(worker.close)
        return worker

    def test_drain_exact_provenance_ack_and_retention(self):
        first = poll(self.processor, self.sources)
        self.assertEqual(first["new_observations"], 8)
        second = poll(self.open(), self.sources)
        self.assertEqual(second["state"]["stored_policy_decisions"], 2)
        self.assertEqual(poll(self.processor, self.sources)["new_observations"], 0)
        for kind, count in (("tcp", 7), ("ssh", 6)):
            self.assertEqual(read_pending(self.sources[kind])["after"], count)
            self.assertEqual(compact(self.sources[kind]), count)
        self.assertEqual(self.processor.database.execute("SELECT COUNT(*) FROM sequence_receipts").fetchone(), (13,))

    def test_restarts_at_each_commit_boundary(self):
        # Each subtest gets its own databases because acknowledged progress is real.
        for stage in ("after_accept", "after_provenance", "after_ack"):
            with self.subTest(stage=stage):
                if stage != "after_accept":
                    self.doCleanups()
                    self.setUp()
                def crash(current, *_):
                    if current == stage:
                        raise RuntimeError("lab restart")
                with self.assertRaisesRegex(RuntimeError, "lab restart"):
                    poll(self.processor, self.sources, hook=crash)
                old = dict(self.processor.database.execute("SELECT event_id,receipt_monotonic FROM observations"))
                resumed = poll(self.open(), self.sources)
                self.assertEqual(resumed["duplicates"], 0 if stage == "after_ack" else 1)
                now = dict(self.processor.database.execute("SELECT event_id,receipt_monotonic FROM observations"))
                self.assertTrue(all(now[key] == value for key, value in old.items()))

    def test_ack_sql_failure_keeps_batch_and_retries_every_committed_row(self):
        self.sources["tcp"].execute("CREATE TRIGGER fail_ack BEFORE UPDATE ON delivery_source BEGIN SELECT RAISE(ABORT,'lab ack failure'); END")
        with self.assertRaises(sqlite3.IntegrityError):
            poll(self.processor, self.sources)
        self.assertEqual(read_pending(self.sources["tcp"])["after"], 0)
        self.assertEqual(self.processor.summary()["stored_observations"], 4)
        self.sources["tcp"].execute("DROP TRIGGER fail_ack")
        self.assertEqual(poll(self.open(), self.sources)["duplicates"], 4)

    def test_provenance_failure_never_acknowledges_committed_observation(self):
        from sequenced_receipt_adapter import setup
        setup(self.processor)
        self.processor.database.execute("CREATE TRIGGER fail_provenance BEFORE INSERT ON sequence_receipts BEGIN SELECT RAISE(ABORT,'lab failure'); END")
        with self.assertRaises(sqlite3.IntegrityError):
            poll(self.processor, self.sources)
        self.assertEqual(read_pending(self.sources["tcp"])["after"], 0)
        self.processor.database.execute("DROP TRIGGER fail_provenance")
        self.assertEqual(poll(self.open(), self.sources)["duplicates"], 1)

    def test_changed_identity_and_source_ack_ahead_of_target_fail(self):
        poll(self.processor, self.sources)
        with self.sources["tcp"]:
            self.sources["tcp"].execute("UPDATE delivery_source SET identity='00000000-0000-0000-0000-000000000000'")
        with self.assertRaisesRegex(ValueError, "source identity changed"):
            poll(self.processor, self.sources)

    def test_new_target_rejects_previously_acknowledged_source(self):
        poll(self.processor, self.sources)
        new = DurableReceiptProcessor(self.fixture.folder / "other.sqlite3", "test-kali", DEFAULT_SETTINGS, "same-test-boot")
        self.addCleanup(new.close)
        with self.assertRaisesRegex(ValueError, "already acknowledged"):
            poll(new, self.sources)
        self.assertEqual(new.summary()["stored_observations"], 0)

    def test_source_ack_ahead_of_durable_frontier_fails(self):
        poll(self.processor, self.sources)
        with self.sources["tcp"]:
            self.sources["tcp"].execute("UPDATE delivery_source SET acknowledged=5")
        with self.assertRaisesRegex(ValueError, "exceeds durable progress"):
            poll(self.processor, self.sources)

    def test_malformed_batch_does_not_partially_accept_source(self):
        db = self.sources["tcp"]
        db.execute("DROP TRIGGER delivery_queue_immutable")
        with db:
            db.execute("UPDATE delivery_events SET payload='{}' WHERE sequence=2")
        with self.assertRaises((KeyError, ValueError)):
            poll(self.processor, self.sources)
        self.assertEqual(self.processor.summary()["stored_observations"], 0)
        self.assertEqual(read_pending(db)["after"], 0)

    def test_actual_process_exit_after_destination_commit(self):
        code = """
import os, sqlite3, sys
from pathlib import Path
from durable_receipt_processor import DurableReceiptProcessor
from evaluate_detection import DEFAULT_SETTINGS
from sequenced_receipt_adapter import poll
root = Path(sys.argv[1])
sources = {kind: sqlite3.connect(root / (kind + '.sqlite3')) for kind in ('tcp','ssh')}
processor = DurableReceiptProcessor(root / 'sequenced.sqlite3', 'test-kali', DEFAULT_SETTINGS, 'same-test-boot')
def exit_after_commit(stage, *args):
    if stage == 'after_accept':
        os._exit(17)
poll(processor, sources, hook=exit_after_commit)
"""
        response = subprocess.run([sys.executable, "-B", "-c", code, str(self.fixture.folder)],
                                  capture_output=True, text=True, cwd=fixtures.PROJECT, timeout=20)
        self.assertEqual(response.returncode, 17, response.stderr)
        self.assertEqual(read_pending(self.sources["tcp"])["after"], 0)
        self.assertEqual(self.processor.summary()["stored_observations"], 1)
        self.assertEqual(poll(self.open(), self.sources)["duplicates"], 1)


if __name__ == "__main__":
    unittest.main()

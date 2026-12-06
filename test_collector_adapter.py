"""Verify bounded source reads, progress anchors, and commit-gap recovery."""

import hashlib
import json
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from collector_batch_reader import read_batch
from collector_receipt_adapter import checkpoint, poll, source_batch
from durable_receipt_processor import DurableReceiptProcessor
from evaluate_detection import DEFAULT_SETTINGS
from run_collector_adapter_lab import create_sources
import test_paired_capture as fixtures


class CollectorAdapterTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.PairedCaptureTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        events = self.fixture.capture_fixture()
        self.paths = create_sources(self.fixture.folder, events["tcp"], events["ssh"])
        self.source = "127.2.3.4"
        self.state = self.fixture.folder / "adapter.sqlite3"
        self.processor = self.open()

    def open(self):
        processor = DurableReceiptProcessor(self.state, "test-kali", DEFAULT_SETTINGS, "test-boot")
        self.addCleanup(processor.close)
        return processor

    def test_bounded_oldest_first_progress_drains_without_modifying_sources(self):
        before = {kind: hashlib.sha256(path.read_bytes()).hexdigest() for kind, path in self.paths.items()}
        first = poll(self.processor, self.paths, self.source, 4)
        self.assertEqual((first["rows_read"], first["new_observations"]), (8, 8))
        self.assertEqual(first["state"]["stored_policy_decisions"], 0)
        resumed = self.open()
        second = poll(resumed, self.paths, self.source, 4)
        self.assertEqual((second["rows_read"], second["new_observations"]), (5, 5))
        self.assertEqual(second["state"]["stored_policy_decisions"], 2)
        third = poll(resumed, self.paths, self.source, 4)
        self.assertEqual(third["rows_read"], 0)
        self.assertEqual(third["state"]["stored_observations"], 13)
        self.assertEqual({kind: hashlib.sha256(path.read_bytes()).hexdigest() for kind,path in self.paths.items()}, before)

    def test_commit_before_checkpoint_interruption_retries_without_refreshing_age(self):
        def fail(*_args):
            raise RuntimeError("commit gap")
        with self.assertRaisesRegex(RuntimeError, "commit gap"):
            poll(self.processor, self.paths, self.source, after_commit=fail)
        self.assertEqual(self.processor.summary()["stored_observations"], 1)
        self.assertEqual(checkpoint(self.processor, "tcp")["cursor"], 0)
        self.assertIsNotNone(checkpoint(self.processor, "tcp")["descriptor"])
        original = self.processor.database.execute("SELECT receipt_monotonic FROM observations").fetchone()[0]
        result = poll(self.open(), self.paths, self.source)
        self.assertEqual(result["duplicates"], 1)
        first_id = result["acknowledgements"][0]["event_id"]
        self.assertEqual(self.processor.database.execute("SELECT receipt_monotonic FROM observations WHERE event_id=?", (first_id,)).fetchone()[0], original)

    def test_deleted_anchor_fails_before_new_input_is_delivered(self):
        poll(self.processor, self.paths, self.source)
        with sqlite3.connect(self.paths["tcp"]) as source:
            source.execute("DELETE FROM tcp_observations WHERE rowid=4")
        with self.assertRaisesRegex(ValueError, "anchor disappeared"):
            poll(self.processor, self.paths, self.source)
        self.assertEqual(self.processor.summary()["stored_observations"], 8)

    def test_source_replacement_and_changed_filter_are_rejected(self):
        poll(self.processor, self.paths, self.source)
        with self.assertRaisesRegex(ValueError, "identity or filter changed"):
            poll(self.processor, self.paths, "127.2.3.5")
        replacement = self.fixture.folder / "replacement.sqlite3"
        shutil.copyfile(self.paths["tcp"], replacement)
        replacement.replace(self.paths["tcp"])
        with self.assertRaisesRegex(ValueError, "identity or filter changed"):
            poll(self.processor, self.paths, self.source)

    def test_backdated_event_still_arrives_after_cursor_by_insertion_order(self):
        poll(self.processor, self.paths, self.source, 8)
        with sqlite3.connect(self.paths["tcp"]) as source:
            raw = json.loads(source.execute("SELECT details FROM tcp_observations LIMIT 1").fetchone()[0])
            raw.update(event_id="backdated-observation", timestamp="2025-01-01T00:00:00+00:00")
            source.execute("INSERT INTO tcp_observations VALUES (?,?,?,?)", (raw["event_id"], raw["timestamp"], 1, json.dumps(raw)))
        result = poll(self.processor, self.paths, self.source, 8)
        self.assertEqual(result["new_observations"], 1)
        self.assertEqual(result["acknowledgements"][0]["event_id"], "backdated-observation")

    def test_invalid_source_batch_does_not_advance_that_source(self):
        with sqlite3.connect(self.paths["ssh"]) as source:
            source.execute("UPDATE failures SET target_host='other-host' WHERE rowid=1")
        with self.assertRaisesRegex(ValueError, "configured target"):
            poll(self.processor, self.paths, self.source)
        self.assertEqual(checkpoint(self.processor, "ssh")["cursor"], 0)
        self.assertEqual(self.processor.summary()["stored_observations"], 4)

    def test_checkpoint_sql_failure_cannot_skip_committed_input(self):
        from collector_receipt_adapter import initialize_adapter
        initialize_adapter(self.processor)
        self.processor.database.execute("CREATE TRIGGER fail_progress BEFORE INSERT ON adapter_provenance BEGIN SELECT RAISE(ABORT,'test progress failure'); END")
        with self.assertRaises(sqlite3.IntegrityError):
            poll(self.processor, self.paths, self.source)
        self.assertEqual(self.processor.summary()["stored_observations"], 1)
        self.assertEqual(checkpoint(self.processor, "tcp")["cursor"], 0)
        self.processor.database.execute("DROP TRIGGER fail_progress")
        self.assertEqual(poll(self.processor, self.paths, self.source)["duplicates"], 1)

    def test_reader_rejects_missing_source_without_creating_it_and_bounds_batches(self):
        missing = self.fixture.folder / "missing.sqlite3"
        with self.assertRaises(FileNotFoundError):
            read_batch(missing, "tcp", self.source, 4)
        self.assertFalse(missing.exists())
        with self.assertRaises(ValueError):
            read_batch(self.paths["tcp"], "tcp", self.source, 9)
        result = read_batch(self.paths["tcp"], "tcp", self.source, 2)
        self.assertEqual([row["rowid"] for row in result["rows"]], [1, 2])

    def test_installed_owner_mode_restricts_paths_before_starting_process(self):
        with patch("collector_receipt_adapter.subprocess.run") as process:
            with self.assertRaisesRegex(ValueError, "fixed installed database"):
                source_batch(self.paths["tcp"], "tcp", self.source, 4,
                             {"cursor":0,"event_id":"","anchor_digest":""}, True)
        process.assert_not_called()

    def test_actual_reader_subprocess_uses_same_bounded_protocol(self):
        command = [sys.executable, "-B", str(fixtures.PROJECT / "collector_batch_reader.py"),
                   "--kind", "tcp", "--db", str(self.paths["tcp"]), "--source", self.source, "--limit", "3"]
        result = subprocess.run(command, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        batch = json.loads(result.stdout)
        self.assertEqual(len(batch["rows"]), 3)
        self.assertEqual(batch["descriptor"]["source_ip"], self.source)


if __name__ == "__main__":
    unittest.main()

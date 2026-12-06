"""Test quiescent backups, copy-only enrollment and matched-set rollback guards."""

import json
import sqlite3
import unittest
from contextlib import closing

from durable_receipt_processor import DurableReceiptProcessor
from evaluate_detection import DEFAULT_SETTINGS
from rehearsal_storage import RehearsalStore, export_tree, inspect, sha
from run_collector_adapter_lab import create_sources
from run_migration_batch_lab import exercise, enroll, process
import test_paired_capture as fixtures


class MigrationBatchTests(unittest.TestCase):
    def setUp(self):
        self.fixture=fixtures.PairedCaptureTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        events=self.fixture.capture_fixture()
        self.inputs={"trial":{"target_host":"test-kali"},"tcp":events["tcp"],"ssh":events["ssh"]}
        self.folder=self.fixture.folder

    def base(self):
        store=RehearsalStore(self.folder/"lab")
        original=store.root/"originals"
        original.mkdir()
        paths=create_sources(original,self.inputs["tcp"],self.inputs["ssh"])
        paths["target"]=original/"target.sqlite3"
        processor=DurableReceiptProcessor(paths["target"],"test-kali",DEFAULT_SETTINGS,"test-boot")
        processor.close()
        return store,paths

    def test_complete_offline_batch_both_rollback_boundaries(self):
        result=exercise(self.folder,self.inputs,DEFAULT_SETTINGS,"test-boot")
        self.assertEqual(result["status"],"passed")
        self.assertTrue(result["pre_ack_rollback_matches_baseline"])
        self.assertTrue(result["restored_set_matches_post_ack"])
        self.assertEqual(len(result["partial_rollback_rejected"]),2)
        self.assertEqual(result["migration"]["state"]["stored_observations"],13)
        self.assertEqual(result["coordinated_replay"]["state"]["stored_policy_decisions"],2)

    def test_backup_and_restore_preserve_exact_logical_content_without_overwrite(self):
        store,paths=self.base()
        hashes={k:sha(p) for k,p in paths.items()}
        snapshot=store.snapshot("baseline",paths)
        restored=store.restore("new_branch",snapshot)
        self.assertEqual({k:inspect(p) for k,p in paths.items()},{k:inspect(p) for k,p in restored.items()})
        self.assertEqual(hashes,{k:sha(p) for k,p in paths.items()})
        with self.assertRaises(FileExistsError):
            store.restore("new_branch",snapshot)
        with self.assertRaises(FileExistsError):
            store.snapshot("baseline",paths)

    def test_tampered_backup_is_rejected_before_restore_branch_is_created(self):
        store,paths=self.base()
        snapshot=store.snapshot("baseline",paths)
        with (snapshot/"tcp.sqlite3").open("r+b") as stream:
            stream.write(b"corrupt")
        with self.assertRaisesRegex(ValueError,"checksum"):
            store.restore("bad_restore",snapshot)
        self.assertFalse((store.root/"restores/bad_restore").exists())

    def test_incomplete_manifest_and_foreign_identity_are_rejected(self):
        store,paths=self.base()
        snapshot=store.snapshot("baseline",paths)
        manifest_path=snapshot/"manifest.json"
        original=json.loads(manifest_path.read_bytes())
        missing={**original,"files":{k:v for k,v in original["files"].items() if k!="target"}}
        manifest_path.write_text(json.dumps(missing),encoding="utf-8")
        with self.assertRaises(ValueError):
            store.restore("missing_target",snapshot)
        manifest_path.write_text(json.dumps({**original,"lab_identity":"other-lab"}),encoding="utf-8")
        with self.assertRaises(ValueError):
            store.restore("foreign",snapshot)

    def test_outside_paths_and_branch_traversal_cannot_touch_external_data(self):
        store,paths=self.base()
        with self.assertRaisesRegex(ValueError,"inside"):
            store.snapshot("external",{**paths,"tcp":self.folder/"outside.sqlite3"})
        with self.assertRaises(ValueError):
            store.snapshot("../outside",paths)
        self.assertFalse((self.folder/"outside.sqlite3").exists())
        with self.assertRaises(ValueError):
            store.snapshot("missing_role",{k:v for k,v in paths.items() if k!="target"})

    def test_sqlite_backup_includes_committed_wal_contents(self):
        store,paths=self.base()
        with closing(sqlite3.connect(paths["tcp"])) as writer:
            self.assertEqual(writer.execute("PRAGMA journal_mode=WAL").fetchone()[0],"wal")
            with writer:
                writer.execute("UPDATE tcp_observations SET received_at=123456789")
            snapshot=store.snapshot("wal_backup",paths)
            with closing(sqlite3.connect((snapshot/"tcp.sqlite3").as_uri()+"?mode=ro",uri=True)) as copied:
                self.assertEqual(copied.execute("SELECT DISTINCT received_at FROM tcp_observations").fetchall(),[(123456789,)])

    def test_nested_evidence_copy_is_verified_and_preserves_originals(self):
        store,paths=self.base()
        store.snapshot("baseline",paths)
        destination=self.folder/"export"
        export_tree(store.root,destination)
        self.assertEqual(sha(store.root/"snapshots/baseline/tcp.sqlite3"),sha(destination/"snapshots/baseline/tcp.sqlite3"))
        with self.assertRaises(FileExistsError):
            export_tree(store.root,destination)

    def test_semantically_inconsistent_target_cannot_be_snapshotted(self):
        store,paths=self.base()
        enroll(paths)
        process(paths,"test-kali",DEFAULT_SETTINGS,"test-boot")
        with closing(sqlite3.connect(paths["target"])) as target, target:
            target.execute("DELETE FROM observations WHERE event_id=(SELECT event_id FROM observations LIMIT 1)")
        with self.assertRaisesRegex(ValueError,"checkpoint"):
            store.snapshot("bad_state",paths)
        self.assertFalse((store.root/"snapshots/bad_state").exists())


if __name__=="__main__":
    unittest.main()

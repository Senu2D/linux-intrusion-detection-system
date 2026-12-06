"""Check ownership, immutable replay recovery and redacted joint health."""

import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from admission_control import StatusPersistenceError
from collector_runtime import AdmissionSession, ReplaySession, WriterBusy, combined_health
from queue_backlog import install_limits
from run_admission_lab import example
from run_backlog_health_lab import create
from run_runtime_batch_lab import exercise, export_evidence


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)
        self.source, self.status, self.inputs = (self.folder/name for name in ("source.sqlite3","status.json","input.jsonl"))
        with closing(create(self.source,"tcp")) as db:
            install_limits(db,4,8192)
        self.inputs.write_text("".join(json.dumps(example("tcp",n))+"\n" for n in range(1,4)),encoding="utf-8")

    def session(self, **options):
        session = ReplaySession(self.source,self.status,"tcp",self.inputs,reserve_bytes=4096,**options)
        self.addCleanup(session.close)
        return session

    def test_both_actual_process_labs(self):
        for kind in ("tcp","ssh"):
            result = exercise(self.folder,kind)
            self.assertEqual(result["abrupt_owner_exit"],17)

    def test_source_and_checkpoint_each_have_exclusive_ownership(self):
        owner = self.session()
        with self.assertRaises(WriterBusy):
            AdmissionSession(self.source,self.folder/"other.status","tcp",reserve_bytes=4096)
        other = self.folder/"other.sqlite3"
        with closing(create(other,"tcp")) as db:
            install_limits(db,4,8192)
        with self.assertRaises(WriterBusy):
            AdmissionSession(other,self.status,"tcp",reserve_bytes=4096)
        owner.close()
        self.session().close()

    def test_pause_leaves_cursor_and_later_malformed_line_unconsumed(self):
        self.inputs.write_text(json.dumps(example("tcp",1))+"\nnot-json\n",encoding="utf-8")
        session=self.session(space_probe=lambda path:0)
        self.assertEqual(session.pump()["position"],0)
        session.writer.space_probe=lambda path:1000000
        self.assertEqual(session.pump(1)["position"],1)
        with self.assertRaises(ValueError):
            session.pump()
        self.assertEqual(session.position,1)

    def test_changed_input_is_rejected_without_overwriting_cursor(self):
        session=self.session(space_probe=lambda path:0)
        session.pump()
        session.close()
        self.inputs.write_text(json.dumps(example("tcp",3))+"\n",encoding="utf-8")
        with self.assertRaisesRegex(ValueError,"source changed"):
            self.session()

    def test_cursor_failure_after_source_commit_replays_as_duplicate(self):
        session=self.session(space_probe=lambda path:1000000)
        with patch("collector_runtime.durable_status",side_effect=StatusPersistenceError("injected cursor failure")):
            with self.assertRaises(StatusPersistenceError):
                session.pump(1)
        with self.assertRaises(StatusPersistenceError):
            session.pump()
        session.close()
        resumed=self.session(space_probe=lambda path:1000000)
        self.assertEqual(resumed.pump(1)["position"],1)
        self.assertEqual(resumed.writer.state["counts"]["duplicates"],1)
        self.assertEqual(resumed.writer.database.execute("SELECT COUNT(*) FROM tcp_observations").fetchone(),(1,))

    def test_missing_cursor_cannot_silently_rewind_existing_history(self):
        session=self.session(space_probe=lambda path:1000000)
        session.pump(1)
        session.close()
        Path(str(self.status)+".replay.json").unlink()
        with self.assertRaisesRegex(ValueError,"fresh dedicated source"):
            self.session()

    def test_combined_health_does_not_treat_writer_ready_as_queue_capacity(self):
        session=self.session(space_probe=lambda path:1000000)
        session.pump()
        with session.writer.database:
            session.writer.database.execute("UPDATE queue_budget SET max_rows=3")
        snapshot=combined_health(self.source,self.status)
        self.assertEqual(snapshot["state"],"full")
        self.assertEqual(snapshot["admission"]["state"],"ready")
        self.assertNotIn("record",json.dumps(snapshot))
        corrupted=json.loads(self.status.read_bytes())
        corrupted["counts"]={"record":"should not be exposed"}
        self.status.write_text(json.dumps(corrupted),encoding="utf-8")
        invalid=combined_health(self.source,self.status)
        self.assertEqual(invalid["state"],"unknown")
        self.assertNotIn("should not be exposed",json.dumps(invalid))
        self.status.write_text("invalid",encoding="utf-8")
        self.assertEqual(combined_health(self.source,self.status)["state"],"unknown")

    def test_evidence_export_preserves_original_and_never_overwrites(self):
        original=self.folder/"evidence"
        original.mkdir()
        (original/"result.json").write_text('{"status":"passed"}',encoding="utf-8")
        destination=self.folder/"export"
        export_evidence(original,destination)
        self.assertEqual((original/"result.json").read_bytes(),(destination/"result.json").read_bytes())
        with self.assertRaises(FileExistsError):
            export_evidence(original,destination)
        with patch("run_runtime_batch_lab.shutil.copytree") as copier:
            corrupted=self.folder/"bad-export"
            corrupted.mkdir()
            (corrupted/"result.json").write_text("corrupt",encoding="utf-8")
            with self.assertRaises(ValueError):
                export_evidence(original,corrupted)


if __name__=="__main__":
    unittest.main()

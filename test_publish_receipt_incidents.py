"""Verify durable incident publication, replay, and the dashboard read path."""

import base64
import json
import sqlite3
import unittest
from contextlib import closing
from http.client import HTTPConnection
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread

from collector_sequence import initialize
from durable_receipt_processor import DurableReceiptProcessor
from incident_dashboard import DashboardServer
from paired_capture_evidence import verify_protocol
from publish_receipt_incidents import publish, publish_tracked
from run_collector_adapter_lab import create_sources
from sequenced_receipt_adapter import poll


class ReceiptPublishingTests(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(TemporaryDirectory()))
        project = Path(__file__).resolve().parent
        capture = project / "evaluation/paired_baseline/kali_collector_adapter/input.json"
        if not capture.is_file():
            self.skipTest("Recorded publication fixture is unavailable")
        captured = json.loads(capture.read_bytes())
        protocol, _ = verify_protocol(project)
        paths = create_sources(self.folder, captured["tcp"], captured["ssh"])
        self.receipts = self.folder / "receipts.sqlite3"
        self.incidents = self.folder / "incidents.sqlite3"
        sources = {kind: self.enterContext(closing(sqlite3.connect(path))) for kind, path in paths.items()}
        for kind, source in sources.items():
            initialize(source, kind)
        with closing(DurableReceiptProcessor(self.receipts, captured["trial"]["target_host"],
                                             protocol["settings"], "fixture", active_limit=16)) as worker:
            while poll(worker, sources)["receipts"]:
                pass
            self.incident_id, = worker.database.execute("SELECT DISTINCT incident_id FROM decisions").fetchone()

    def test_publish_retry_and_existing_dashboard(self):
        source_bytes = self.receipts.read_bytes()
        first = publish(self.receipts, self.incidents, limit=1)
        self.assertEqual(first["saved"], 1)
        self.assertEqual(publish(self.receipts, self.incidents, limit=1)["already_present"], 1)
        second = publish(self.receipts, self.incidents, limit=1, after=first["next_after"])
        self.assertEqual((second["saved"], second["already_present"]), (0, 1))
        self.assertEqual(publish(self.receipts, self.incidents, after=second["next_after"])["scanned_decisions"], 0)
        self.assertEqual(self.receipts.read_bytes(), source_bytes)

        server = self.enterContext(DashboardServer(self.incidents, b"test-only", port=0))
        thread = Thread(target=server.serve_forever)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        for route, expected in [
            ("/", [self.incident_id]),
            (f"/incidents/{self.incident_id}", ["Port scan evidence", "SSH failure evidence"]),
            (f"/incidents/{self.incident_id}/export", [self.incident_id]),
        ]:
            with closing(HTTPConnection("127.0.0.1", server.server_port, timeout=2)) as conn:
                auth = "Basic " + base64.b64encode(b"ids:test-only").decode()
                conn.request("GET", route, headers={"Authorization": auth})
                response = conn.getresponse()
                self.assertEqual(response.status, 200)
                body = response.read().decode()
                for text in expected:
                    self.assertIn(text, body)

    def test_refuses_missing_evidence_before_writing(self):
        with closing(sqlite3.connect(self.receipts)) as source, source:
            decision = json.loads(source.execute("SELECT details FROM decisions LIMIT 1").fetchone()[0])
            source.execute("DELETE FROM observations WHERE event_id=?", (decision["evidence_ids"][0],))
        with self.assertRaisesRegex(ValueError, "evidence payload is missing"):
            publish(self.receipts, self.incidents)
        self.assertFalse(self.incidents.exists())

    def test_tracked_checkpoint_rolls_back_with_incident_write(self):
        first = publish_tracked(self.receipts, self.incidents, limit=1)
        with closing(sqlite3.connect(self.incidents)) as db, db:
            db.execute("DELETE FROM incidents")
            db.execute("""CREATE TRIGGER reject_checkpoint BEFORE UPDATE ON receipt_publication
                          BEGIN SELECT RAISE(ABORT,'test interrupted checkpoint'); END""")
        with self.assertRaisesRegex(sqlite3.IntegrityError, "interrupted checkpoint"):
            publish_tracked(self.receipts, self.incidents, limit=1)
        with closing(sqlite3.connect(self.incidents)) as db, db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM incidents").fetchone(), (0,))
            self.assertEqual(db.execute("SELECT position FROM receipt_publication").fetchone(), (first["next_after"],))
            db.execute("DROP TRIGGER reject_checkpoint")
        retry = publish_tracked(self.receipts, self.incidents, limit=1)
        self.assertEqual((retry["saved"], retry["scanned_decisions"]), (1, 1))
        self.assertEqual(publish_tracked(self.receipts, self.incidents)["scanned_decisions"], 0)

    def test_tracked_checkpoint_rejects_rewound_source(self):
        result = publish_tracked(self.receipts, self.incidents, limit=1)
        with closing(sqlite3.connect(self.receipts)) as source, source:
            source.execute("DELETE FROM decisions WHERE rowid=?", (result["next_after"],))
        with self.assertRaisesRegex(ValueError, "history no longer matches"):
            publish_tracked(self.receipts, self.incidents)

"""Validate acknowledgement protocol before source-owner SQL is reached."""

import copy
import io
import json
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from queue_access_helper import main, request, source_path, verify_package


class QueueAccessTests(unittest.TestCase):
    def setUp(self):
        self.batch = {"identity": "lab-source", "kind": "tcp", "after": 0,
                      "rows": [{"sequence": 1, "event_id": "lab-event", "payload": "{}"}]}

    def test_valid_batch_and_no_extra_paths_or_commands(self):
        self.assertEqual(request(io.StringIO(json.dumps(self.batch))), self.batch)
        for field in ("path", "sql", "command"):
            changed = {**self.batch, field: "untrusted"}
            with self.assertRaises(ValueError):
                request(io.StringIO(json.dumps(changed)))

    def test_bounds_types_and_malformed_rows(self):
        for field, value in (("rows", []), ("rows", self.batch["rows"] * 5), ("after", True), ("after", -1), ("kind", "other")):
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                request(io.StringIO(json.dumps({**self.batch, field: value})))
        with self.assertRaises(ValueError):
            request(io.StringIO("x" * 65537))
        for field, value in (("sequence", True), ("payload", {}), ("event_id", 1)):
            changed = copy.deepcopy(self.batch)
            changed["rows"][0][field] = value
            with self.assertRaises(ValueError):
                request(io.StringIO(json.dumps(changed)))

    def test_untrusted_package_metadata_and_root_execution_fail(self):
        from pathlib import Path
        from types import SimpleNamespace
        for uid, mode in ((1000, 0o100644), (0, 0o100666), (0, 0o120777)):
            with patch.object(Path, "lstat", return_value=SimpleNamespace(st_uid=uid, st_mode=mode)):
                with self.assertRaises(ValueError):
                    verify_package(Path("package"))
        with patch("queue_access_helper.os.geteuid", return_value=0, create=True), patch.object(Path, "lstat", return_value=SimpleNamespace(st_uid=0, st_mode=0o40700)):
            with self.assertRaises(ValueError):
                source_path("tcp")

    def test_helper_protocol_read_ack_roundtrip_with_real_sqlite(self):
        # Ownership/sudo are verified separately in Kali, not simulated as passed.
        from pathlib import Path
        from collector_sequence import initialize
        from run_sequence_handoff_lab import insert
        from tcp_observation_store import SCHEMA
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "source.sqlite3"
            db = sqlite3.connect(path)
            try:
                db.executescript(SCHEMA)
                with db:
                    insert(db, "tcp", 1)
                initialize(db, "tcp")
            finally:
                db.close()
            def invoke(action, payload=""):
                output = io.StringIO()
                with patch("queue_access_helper.verify_package"), patch("queue_access_helper.source_path", return_value=path), patch("sys.argv", ["helper", "tcp", action]), patch("sys.stdin", io.StringIO(payload)), patch("sys.stdout", output), patch("sys.path", list(__import__('sys').path)):
                    main()
                return json.loads(output.getvalue())
            batch = invoke("read")
            self.assertEqual(len(batch["rows"]), 1)
            self.assertEqual(invoke("ack", json.dumps(batch)), {"acknowledged_through": 1})
            self.assertEqual(invoke("read")["rows"], [])


if __name__ == "__main__":
    unittest.main()

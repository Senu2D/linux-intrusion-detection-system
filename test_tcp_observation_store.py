"""Check the live-input SQLite writer, replay, and retention."""

import json
import sqlite3
import subprocess
import sys
import time
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from collector_sequence import acknowledge, initialize, read_pending
from tcp_observation_store import SCHEMA, remove_expired, verify_writer_access


PROJECT = Path(__file__).resolve().parent
SYN = "1767261600.000000 IP 192.0.2.10.49152 > 192.0.2.20.2223: Flags [S], seq 1, length 0\n"


class TcpStorageTests(unittest.TestCase):
    def test_enrolled_retention_keeps_pending_expired_records(self):
        with closing(sqlite3.connect(self.database)) as db:
            db.executescript(SCHEMA)
            initialize(db, "tcp")
            with db:
                db.executemany("INSERT INTO tcp_observations VALUES (?, ?, 1, '{}')",
                               [("acked", "timestamp"), ("pending", "timestamp")])
            acknowledge(db, read_pending(db, 1))
            with db:
                self.assertEqual(remove_expired(db, 3602, 3600), 1)
            self.assertEqual(db.execute("SELECT event_id FROM tcp_observations").fetchall(), [("pending",)])
            acknowledge(db, read_pending(db, 1))
            with db:
                self.assertEqual(remove_expired(db, 3602, 3600), 1)

    def test_service_writer_rejects_root_or_inherited_capabilities(self):
        status = "CapInh: 0\nCapPrm: 0\nCapEff: 0\nCapAmb: 0\nNoNewPrivs: 1\n"
        verify_writer_access(status, 1000)
        for unsafe, uid in [(status, 0), (status.replace("CapEff: 0", "CapEff: 2000"), 1000),
                            (status.replace("NoNewPrivs: 1", "NoNewPrivs: 0"), 1000),
                            (status.replace("CapAmb: 0\n", ""), 1000)]:
            with self.subTest(status=unsafe, uid=uid), self.assertRaisesRegex(ValueError, "TCP writer requires"):
                verify_writer_access(unsafe, uid)

    def setUp(self):
        folder = self.enterContext(TemporaryDirectory())
        self.database = Path(folder) / "tcp.sqlite3"
        self.command = [sys.executable, "-B", str(PROJECT / "tcp_observation_store.py"),
                        "--db", str(self.database)]
        self.collect = [*self.command, "collect", "-", "--interface", "lab"]

    def run_command(self, command, data=""):
        return subprocess.run(command, input=data, capture_output=True, text=True,
                              encoding="utf-8", timeout=10)

    def exported(self):
        result = self.run_command([*self.command, "export"])
        self.assertEqual(result.returncode, 0, result.stderr)
        return [json.loads(line) for line in result.stdout.splitlines()]

    def test_saves_before_capture_ends_and_restart_skips_replay(self):
        process = subprocess.Popen(self.collect, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, text=True, encoding="utf-8")
        with process:
            try:
                process.stdin.write(SYN)
                process.stdin.flush()
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    result = self.run_command([*self.command, "export"])
                    if result.returncode == 0 and result.stdout:
                        break
                    time.sleep(0.05)
                else:
                    self.fail("observation was not readable while the writer was still running")
                self.assertIsNone(process.poll())
                stdout, stderr = process.communicate(timeout=5)
                self.assertEqual(process.returncode, 0, stderr)
                self.assertEqual(json.loads(stdout)["stored"], 1)
            finally:
                if process.poll() is None:
                    process.kill()

        replay = self.run_command(self.collect, SYN)
        self.assertEqual(replay.returncode, 0, replay.stderr)
        self.assertEqual(json.loads(replay.stdout), {"stored": 0, "duplicates": 1, "expired": 0})
        observation, = self.exported()
        self.assertEqual(observation["destination_port"], 2223)

    def test_retention_removes_old_receipts_on_restart(self):
        second = SYN.replace("1767261600", "1767261601").replace(".2223:", ".2224:")
        accepted = self.run_command(self.collect, SYN + second)
        self.assertEqual(accepted.returncode, 0, accepted.stderr)
        with closing(sqlite3.connect(self.database)) as database, database:
            database.execute("UPDATE tcp_observations SET received_at = 1 WHERE details LIKE ?",
                             ('%"destination_port": 2223%',))

        restarted = self.run_command([*self.collect, "--retention-hours", "1"])
        self.assertEqual(restarted.returncode, 0, restarted.stderr)
        self.assertEqual(json.loads(restarted.stdout)["expired"], 1)
        observation, = self.exported()
        self.assertEqual(observation["destination_port"], 2224)

    def test_bad_input_reports_line_without_losing_already_committed_event(self):
        result = self.run_command(self.collect, SYN + "bad line\n")
        self.assertEqual(result.returncode, 1)
        self.assertIn("capture line 2", result.stderr)
        self.assertEqual(len(self.exported()), 1)


if __name__ == "__main__":
    unittest.main()

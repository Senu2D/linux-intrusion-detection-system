"""Check collector restart, rollback, and journal checkpoint handling."""

import json
import sqlite3
import sys
import unittest
from argparse import Namespace
from contextlib import closing
from pathlib import Path
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
from unittest.mock import patch

from collector_sequence import acknowledge, compact, initialize, read_pending
from queue_backlog import install_limits
from ssh_journal_collector import SCHEMA, SCOPED_READER, collect, read_batch, read_blocked_cursor, read_cursor, save_batch
from ssh_scoped_journal_reader import journal_command, main as scoped_reader_main


UNIT = "ids-test.service"


def failure(number: int) -> dict:
    return {
        "MESSAGE": "Failed password for invalid user lab from 127.0.0.1 port 50000 ssh2",
        "__CURSOR": f"entry-{number}",
        "__REALTIME_TIMESTAMP": str(1_790_000_000_000_000 + number * 15_000_000),
        "_HOSTNAME": "test-host",
    }


class CollectorTests(unittest.TestCase):
    def test_queue_capacity_resumes_exact_blocked_cursor_after_restart(self):
        args = Namespace(unit=UNIT, namespace=None, invocation=None, lookback_seconds=300,
                         sudo_journal=False, scoped_journal=False, once=True)
        with TemporaryDirectory() as folder:
            path = Path(folder) / "collector.sqlite3"
            with closing(sqlite3.connect(path)) as db:
                db.executescript(SCHEMA)
                initialize(db, "ssh")
                install_limits(db, 1, 8192)
                with patch("ssh_journal_collector.read_batch", return_value=[failure(0), failure(1)]):
                    collect(db, args)
                self.assertEqual(read_cursor(db, UNIT), "entry-0")
                self.assertEqual(read_blocked_cursor(db, UNIT), "entry-1")
                acknowledge(db, read_pending(db, 1))
                self.assertEqual(compact(db), 1)
            with closing(sqlite3.connect(path)) as db:
                # A third journal record arrived while the first pause was in effect.
                output = "\n".join(json.dumps(entry) for entry in [failure(1), failure(2)])
                with patch("ssh_journal_collector.subprocess.run",
                           return_value=CompletedProcess([], 0, output, "")) as journal:
                    collect(db, args)
                    self.assertIn("--cursor=entry-1", journal.call_args.args[0])
                self.assertEqual(read_cursor(db, UNIT), "entry-1")
                self.assertEqual(read_blocked_cursor(db, UNIT), "entry-2")
                acknowledge(db, read_pending(db, 1))
                self.assertEqual(compact(db), 1)
                with patch("ssh_journal_collector.read_batch", return_value=[failure(2)]):
                    collect(db, args)
                self.assertIsNone(read_blocked_cursor(db, UNIT))
                self.assertEqual(read_cursor(db, UNIT), "entry-2")
                self.assertEqual(db.execute("SELECT event_id FROM failures ORDER BY rowid").fetchall(),
                                 [("entry-0",), ("entry-1",), ("entry-2",)])

    def test_continuous_collector_reports_first_empty_read_once(self):
        args = Namespace(unit=UNIT, namespace=None, invocation=None, lookback_seconds=300,
                         sudo_journal=False, scoped_journal=True, once=False)
        with closing(sqlite3.connect(":memory:")) as database, \
                patch("ssh_journal_collector.read_batch", return_value=[]), \
                patch("ssh_journal_collector.time.sleep", side_effect=[None, KeyboardInterrupt]), \
                patch("builtins.print") as printed:
            with self.assertRaises(KeyboardInterrupt):
                collect(database, args)
            printed.assert_called_once_with("Journal entries: 0 | New failures: 0 | New alerts: 0", flush=True)

    def test_restart_counts_earlier_failures_and_ignores_replays(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "collector.sqlite3"
            with closing(sqlite3.connect(path)) as database:
                database.executescript(SCHEMA)
                first_four = [failure(number) for number in range(4)]
                self.assertEqual(save_batch(database, UNIT, None, first_four), (4, 0))

            with closing(sqlite3.connect(path)) as database:
                cursor = read_cursor(database, UNIT)
                self.assertEqual(cursor, "entry-3")
                self.assertEqual(save_batch(database, UNIT, cursor, [failure(4)]), (1, 1))
                self.assertEqual(save_batch(database, UNIT, "entry-4", [failure(4)]), (0, 0))
                details, = database.execute("SELECT details FROM alerts").fetchone()
                self.assertEqual(json.loads(details)["evidence_ids"],
                                 [f"entry-{number}" for number in range(5)])

    def test_failed_batch_rolls_back_evidence_and_cursor(self):
        with closing(sqlite3.connect(":memory:")) as database:
            database.executescript(SCHEMA)
            save_batch(database, UNIT, None, [failure(0)])
            malformed = failure(2)
            del malformed["_HOSTNAME"]
            with self.assertRaisesRegex(ValueError, "_HOSTNAME"):
                save_batch(database, UNIT, "entry-0", [failure(1), malformed])
            self.assertEqual(read_cursor(database, UNIT), "entry-0")
            self.assertEqual(database.execute("SELECT count(*) FROM failures").fetchone(), (1,))

    def test_resume_checks_cursor_and_skips_the_checkpoint_record(self):
        output = "\n".join(json.dumps(entry) for entry in [failure(1), failure(2)])
        with patch("ssh_journal_collector.subprocess.run",
                   return_value=CompletedProcess([], 0, output, "")) as journal:
            self.assertEqual(read_batch(UNIT, "entry-1", 300), [failure(2)])
            self.assertIn("--cursor=entry-1", journal.call_args.args[0])
            self.assertIn("--lines=+101", journal.call_args.args[0])
            self.assertIn("--system", journal.call_args.args[0])
            with self.assertRaisesRegex(RuntimeError, "no longer visible"):
                read_batch(UNIT, "missing", 300)

    def test_denied_journal_read_does_not_look_like_an_empty_batch(self):
        with patch("ssh_journal_collector.subprocess.run",
                   return_value=CompletedProcess([], 0, "", "Permission warning")):
            with self.assertRaisesRegex(RuntimeError, "Permission warning"):
                read_batch(UNIT, None, 300)

    def test_named_journal_reads_only_its_requested_namespace(self):
        output = "\n".join(json.dumps(entry) for entry in [failure(3), failure(4)])
        with patch("ssh_journal_collector.subprocess.run",
                   return_value=CompletedProcess([], 0, output, "")) as journal:
            self.assertEqual(read_batch(UNIT, "entry-3", 300, True, "rotation-lab"), [failure(4)])
            command = journal.call_args.args[0]
            self.assertEqual(command[:4], ["sudo", "-n", "--", "journalctl"])
            self.assertIn("--namespace=rotation-lab", command)
            self.assertIn(f"--unit={UNIT}", command)
            self.assertNotIn("--system", command)

    def test_checkpoint_cannot_be_reused_in_another_namespace(self):
        with closing(sqlite3.connect(":memory:")) as database:
            database.executescript(SCHEMA)
            save_batch(database, UNIT, None, [failure(0)])
            with self.assertRaisesRegex(ValueError, "another journal source"):
                save_batch(database, f"rotation-lab/{UNIT}", None, [failure(1)])
            self.assertEqual(read_cursor(database, UNIT), "entry-0")

    def test_scoped_reader_keeps_the_unit_and_batch_limits_fixed(self):
        initial = journal_command(None, 300)
        resumed = journal_command("s=journal;i=record", None)
        self.assertEqual(initial[0], "/usr/bin/journalctl")
        self.assertEqual(resumed[:-2], initial[:-2])
        self.assertIn("--unit=ssh.service", resumed)
        self.assertEqual(initial[-2:], ["--since=-300s", "--lines=+100"])
        self.assertEqual(resumed[-2:], ["--cursor=s=journal;i=record", "--lines=+101"])
        with self.assertRaises(ValueError):
            journal_command("cursor\n--unit=other.service", None)

    def test_scoped_reader_rejects_arbitrary_journal_options(self):
        with patch.object(sys, "argv", [SCOPED_READER, "--lookback-seconds=1", "--unit=other.service"]), \
                patch("sys.stderr"), patch("ssh_scoped_journal_reader.os.execve") as execute:
            with self.assertRaises(SystemExit) as exit_status:
                scoped_reader_main()
            self.assertEqual(exit_status.exception.code, 2)
            execute.assert_not_called()

    def test_scoped_collector_resumes_through_the_installed_reader(self):
        output = "\n".join(json.dumps(entry) for entry in [failure(3), failure(4)])
        with patch("ssh_journal_collector.subprocess.run",
                   return_value=CompletedProcess([], 0, output, "")) as journal:
            entries = read_batch("ssh.service", "entry-3", 300, scoped_journal=True)
            self.assertEqual(entries, [failure(4)])
            self.assertEqual(journal.call_args.args[0], ["sudo", "-n", "--", SCOPED_READER, "--cursor=entry-3"])

    def test_invocation_only_narrows_the_scoped_service(self):
        invocation = "a" * 32
        command = journal_command("entry-3", None, invocation)
        self.assertIn("--unit=ssh.service", command)
        self.assertIn(f"--invocation={invocation}", command)
        with self.assertRaisesRegex(ValueError, "invocation"):
            journal_command(None, 300, "--unit=other.service")

        output = "\n".join(json.dumps(entry) for entry in [failure(3), failure(4)])
        with patch("ssh_journal_collector.subprocess.run",
                   return_value=CompletedProcess([], 0, output, "")) as journal:
            entries = read_batch("ssh.service", "entry-3", 300, scoped_journal=True, invocation=invocation)
            self.assertEqual(entries, [failure(4)])
            self.assertEqual(journal.call_args.args[0][-2:], ["--cursor=entry-3", f"--invocation={invocation}"])


if __name__ == "__main__":
    unittest.main()

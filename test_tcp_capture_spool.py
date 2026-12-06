"""Exercise spool restart, queue backpressure and the bounded ingress failure."""

import io
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from collector_sequence import acknowledge, compact, read_pending
from queue_backlog import install_limits
from run_backlog_health_lab import create
from tcp_capture_spool import CaptureSpoolFull, capture, drain, initialize_spool, open_spool


def line(number):
    return f"176726160{number}.0 IP 127.0.0.1.{41000 + number} > 127.0.0.1.2223: Flags [S], length 0\n"


class CaptureSpoolTests(unittest.TestCase):
    def test_pause_restart_and_commit_gap(self):
        folder = Path(self.enterContext(TemporaryDirectory()))
        spool, source, checkpoint = (folder / name for name in ("spool.db", "source.db", "pause.json"))
        initialize_spool(spool, 2, 8192)
        with closing(create(source, "tcp")) as queue:
            install_limits(queue, 1, 8192)
            with closing(open_spool(spool)) as capture_db:
                capture(capture_db, io.StringIO(line(1) + line(2)))
                self.assertEqual(drain(spool, source, checkpoint),
                                 {"consumed": 1, "waiting": 1, "paused": "queue_budget_reached"})
                capture(capture_db, io.StringIO(line(3)))
                with self.assertRaises(CaptureSpoolFull):
                    capture(capture_db, io.StringIO(line(4)))
                self.assertEqual(capture_db.execute("SELECT sequence FROM pending ORDER BY sequence").fetchall(),
                                 [(2,), (3,)])

            acknowledge(queue, read_pending(queue, 1))
            compact(queue)

            def interrupt():
                raise InterruptedError("after admission")

            with self.assertRaises(InterruptedError):
                drain(spool, source, checkpoint, after_accept=interrupt)
            self.assertEqual(read_pending(queue, 1)["rows"][0]["sequence"], 2)
            self.assertEqual(drain(spool, source, checkpoint),
                             {"consumed": 1, "waiting": 1, "paused": "queue_budget_reached"})
            acknowledge(queue, read_pending(queue, 1))
            compact(queue)
            self.assertEqual(drain(spool, source, checkpoint),
                             {"consumed": 1, "waiting": 0, "paused": None})
            self.assertEqual(read_pending(queue, 1)["rows"][0]["sequence"], 3)
            self.assertEqual(queue.execute("SELECT COUNT(*) FROM tcp_observations").fetchone(), (3,))

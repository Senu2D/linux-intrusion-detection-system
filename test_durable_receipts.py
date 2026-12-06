"""Check durable receipt transactions, expiry, conflicts, and process recovery."""

import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from durable_receipt_processor import DurableReceiptProcessor
from evaluate_detection import DEFAULT_SETTINGS
from run_live_delivery_test import delivery_schedule
import test_live_delivery as fixtures


class DurableReceiptTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.database = Path(self.directory.name) / "receipt.sqlite3"
        tcp, ssh = fixtures.LiveDeliveryTests().records()
        self.items = delivery_schedule(tcp, ssh, 0, 0)

    def open(self, **changes):
        args = {"target_host": "test-kali", "settings": DEFAULT_SETTINGS, "boot_id": "test-boot"}
        args.update(changes)
        processor = DurableReceiptProcessor(self.database, **args)
        self.addCleanup(processor.close)
        return processor

    def send(self, processor, item, now=100):
        return processor.accept({"kind": item["kind"], "record": item["record"], "sent_monotonic": now}, now,
                                "2026-11-19T10:00:00+00:00")

    def prefix(self, processor):
        for item in self.items[:10]:  # Six TCP observations and four failures.
            self.send(processor, item)

    def test_partial_window_and_decisions_survive_reopen(self):
        processor = self.open()
        self.prefix(processor)
        self.assertEqual(processor.summary()["stored_policy_decisions"], 0)
        resumed = self.open()
        for item in self.items[10:]:
            self.send(resumed, item, 101)
        self.assertEqual(resumed.summary()["stored_observations"], 12)
        self.assertEqual(resumed.summary()["incident_counts"], {"30": 1, "120": 1})
        self.assertEqual(processor.summary(), resumed.summary())

    def test_replay_after_commit_does_not_refresh_age_or_reemit(self):
        processor = self.open()
        for item in self.items:
            self.send(processor, item)
        original_receipts = processor.database.execute("SELECT event_id,receipt_monotonic FROM observations ORDER BY event_id").fetchall()
        resumed = self.open()
        for item in self.items:
            ack = self.send(resumed, item, 200)
            self.assertEqual(ack["type"], "duplicate")
            self.assertEqual(ack["new_decisions"], 0)
            self.assertFalse(ack["receipt_age_refreshed"])
        self.assertEqual(resumed.summary()["stored_policy_decisions"], 2)
        self.assertEqual(original_receipts, resumed.database.execute("SELECT event_id,receipt_monotonic FROM observations ORDER BY event_id").fetchall())

    def test_conflicting_id_rolls_back_without_changing_snapshot(self):
        processor = self.open()
        self.send(processor, self.items[0])
        before = processor.database.execute("SELECT details FROM snapshot").fetchone()[0]
        item = {"kind": self.items[0]["kind"], "record": dict(self.items[0]["record"])}
        item["record"]["destination_port"] += 1
        with self.assertRaisesRegex(ValueError, "conflicts"):
            self.send(processor, item, 101)
        self.assertEqual(processor.database.execute("SELECT details FROM snapshot").fetchone()[0], before)
        self.assertEqual(processor.summary()["stored_observations"], 1)

    def test_sql_failure_rolls_back_observation_snapshot_and_both_decisions(self):
        processor = self.open()
        self.prefix(processor)
        before = processor.database.execute("SELECT details FROM snapshot").fetchone()[0]
        processor.database.execute("CREATE TRIGGER fail_decision BEFORE INSERT ON decisions BEGIN SELECT RAISE(ABORT, 'test rollback'); END")
        with self.assertRaises(sqlite3.IntegrityError):
            self.send(processor, self.items[10], 101)
        self.assertEqual(processor.database.execute("SELECT details FROM snapshot").fetchone()[0], before)
        self.assertEqual(processor.summary()["stored_observations"], 10)
        self.assertEqual(processor.summary()["stored_policy_decisions"], 0)
        processor.database.execute("DROP TRIGGER fail_decision")
        self.send(processor, self.items[10], 101)
        self.assertEqual(processor.summary()["stored_policy_decisions"], 2)

    def test_downtime_counts_toward_retention(self):
        processor = self.open()
        self.prefix(processor)
        resumed = self.open()
        for item in self.items[10:]:
            self.send(resumed, item, 131)
        self.assertEqual(resumed.summary()["detections"], {"30": False, "120": True})

    def test_changed_boot_host_settings_and_clock_are_rejected(self):
        processor = self.open()
        self.send(processor, self.items[0], 100)
        for changes in ({"boot_id": "different-boot"}, {"target_host": "other-host"},
                        {"settings": {**DEFAULT_SETTINGS, "ssh_threshold": 3}}):
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, "different boot"):
                self.open(**changes)
        with self.assertRaisesRegex(ValueError, "clock precedes"):
            self.send(processor, self.items[1], 99)
        self.assertEqual(processor.summary()["stored_observations"], 1)

    def test_interleaved_connections_reload_committed_state(self):
        first = self.open()
        second = self.open()
        self.send(first, self.items[0])
        self.send(second, self.items[1], 101)
        self.send(first, self.items[2], 102)
        self.assertEqual(first.summary()["stored_observations"], 3)
        self.assertEqual(second.summary()["observations_received"], 3)

    def test_actual_process_exit_and_recovery_do_not_require_clean_shutdown(self):
        # Explicit test boot identity keeps this cross-platform core test separate
        # from the Linux worker's mandatory kernel boot-ID check.
        script = '''
import json,os,sys,time
from datetime import datetime,timezone
from pathlib import Path
from durable_receipt_processor import DurableReceiptProcessor
from evaluate_detection import DEFAULT_SETTINGS
p=DurableReceiptProcessor(Path(sys.argv[1]),'test-kali',DEFAULT_SETTINGS,'test-boot')
types=[]
for item in json.load(sys.stdin):
    sent=time.monotonic()
    ack=p.accept({'kind':item['kind'],'record':item['record'],'sent_monotonic':sent},time.monotonic(),datetime.now(timezone.utc).isoformat())
    types.append(ack['type'])
print(json.dumps({'summary':p.summary(),'types':types}),flush=True)
if sys.argv[2]=='crash': os._exit(17)
p.close()
'''
        def child(items, mode):
            return subprocess.run([sys.executable, "-B", "-c", script, str(self.database), mode],
                                  input=json.dumps(items), capture_output=True, text=True, timeout=10)
        before = child(self.items[:10], "crash")
        self.assertEqual(before.returncode, 17, before.stderr)
        self.assertEqual(json.loads(before.stdout)["summary"]["stored_observations"], 10)
        after = child(self.items[10:], "normal")
        self.assertEqual(after.returncode, 0, after.stderr)
        self.assertEqual(json.loads(after.stdout)["summary"]["stored_policy_decisions"], 2)
        replay = child(self.items, "normal")
        self.assertEqual(replay.returncode, 0, replay.stderr)
        self.assertEqual(json.loads(replay.stdout)["types"], ["duplicate"] * 12)
        self.assertEqual(json.loads(replay.stdout)["summary"]["stored_observations"], 12)


if __name__ == "__main__":
    unittest.main()

"""Test live pipe receipt, cache rules, malformed input, and bounded cleanup."""

import copy
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

from evaluate_detection import DEFAULT_SETTINGS
from live_receipt_processor import LiveReceiptProcessor
from run_live_delivery_test import Worker, delivery_schedule, run_case


class LiveDeliveryTests(unittest.TestCase):
    def records(self):
        base = datetime(2026, 1, 1, tzinfo=timezone.utc)
        tcp = [{"event_type": "tcp_syn", "event_id": f"tcp-{i}",
                "timestamp": (base + timedelta(milliseconds=i)).isoformat(), "interface": "lo",
                "source_ip": "127.2.3.4", "source_port": 40000 + i,
                "destination_ip": "127.0.0.1", "destination_port": 2300 + i} for i in range(6)]
        ssh = [{"event_id": f"ssh-{i}", "timestamp": (base + timedelta(milliseconds=10+i)).isoformat(),
                "source_ip": "127.2.3.4", "target_host": "test-kali", "outcome": "failure"} for i in range(6)]
        return tcp, ssh

    def test_producer_offsets_keep_original_events_and_delay_only_one_source(self):
        tcp, ssh = self.records()
        before = copy.deepcopy((tcp, ssh))
        schedule = delivery_schedule(tcp, ssh, 45, 0)
        self.assertEqual(schedule[0]["kind"], "ssh")
        self.assertEqual(schedule[-1]["kind"], "tcp")
        self.assertGreaterEqual(schedule[-1]["offset_seconds"], 45)
        self.assertEqual((tcp, ssh), before)
        with self.assertRaisesRegex(ValueError, "five seconds"):
            ssh[-1]["timestamp"] = "2026-01-01T00:00:10+00:00"
            delivery_schedule(tcp, ssh, 0, 0)

    def test_core_expires_short_policy_and_preserves_long_policy(self):
        tcp, ssh = self.records()
        processor = LiveReceiptProcessor("test-kali", DEFAULT_SETTINGS)
        for item in delivery_schedule(tcp, ssh, 45, 0):
            received = 100 + item["offset_seconds"]
            with patch("live_receipt_processor.time.monotonic", return_value=received + 0.001):
                receipt = processor.accept({"kind": item["kind"], "record": item["record"],
                                            "sent_monotonic": received - 0.001}, received, "2026-11-19T10:00:00+00:00")
            for policy in receipt["policies"].values():
                for decision in policy["new_decisions"]:
                    self.assertGreaterEqual(decision["receive_to_decision_seconds"], 0)
        self.assertEqual(processor.summary()["detections"], {"30": False, "120": True})
        self.assertEqual(processor.summary()["incident_counts"], {"30": 0, "120": 1})

    def test_exact_retention_boundary_and_clock_validation(self):
        tcp, _ = self.records()
        for gap, retained in ((30, 2), (30.0001, 1)):
            processor = LiveReceiptProcessor("test-kali", DEFAULT_SETTINGS)
            for i, now in enumerate((100, 100 + gap)):
                result = processor.accept({"kind": "tcp", "record": tcp[i], "sent_monotonic": now}, now, "utc")
            self.assertEqual(result["policies"]["30"]["retained_count"], retained)
        processor = LiveReceiptProcessor("test-kali", DEFAULT_SETTINGS)
        with self.assertRaisesRegex(ValueError, "monotonic"):
            processor.accept({"kind": "tcp", "record": tcp[0], "sent_monotonic": 101}, 100, "utc")

    def test_duplicate_and_malformed_observations_are_rejected(self):
        tcp, _ = self.records()
        processor = LiveReceiptProcessor("test-kali", DEFAULT_SETTINGS)
        message = {"kind": "tcp", "record": tcp[0], "sent_monotonic": 100}
        processor.accept(message, 100, "utc")
        with self.assertRaisesRegex(ValueError, "duplicate"):
            processor.accept(message, 100, "utc")
        with self.assertRaises(ValueError):
            processor.accept({"kind": "unknown", "record": {}, "sent_monotonic": 100}, 100, "utc")

    def test_real_child_pipe_records_receipt_and_decision_times(self):
        tcp, ssh = self.records()
        with tempfile.TemporaryDirectory() as temporary:
            result = run_case(Path(temporary), "test-kali", delivery_schedule(tcp, ssh, 0, 0))
            self.assertEqual(result["status"], "completed", result["errors"])
            self.assertEqual(result["summary"]["observations_received"], 12)
            self.assertEqual(result["summary"]["detections"], {"30": True, "120": True})
            self.assertEqual(len(result["receipts"]), 12)
            for receipt in result["receipts"]:
                self.assertGreaterEqual(receipt["received_monotonic"], receipt["sent_monotonic"])
                self.assertGreaterEqual(receipt["send_to_receive_seconds"], 0)

    def test_interruption_cleans_up_worker_and_preserves_partial_result(self):
        tcp, ssh = self.records()
        with tempfile.TemporaryDirectory() as temporary:
            with patch("run_live_delivery_test.Worker") as worker_type:
                worker = worker_type.return_value
                worker.receive.side_effect = KeyboardInterrupt()
                result = run_case(Path(temporary), "test-kali", delivery_schedule(tcp, ssh, 0, 0))
                worker.stop.assert_called_once()
            self.assertEqual(result["status"], "incomplete")
            self.assertIn("interrupted", result["errors"])
            self.assertTrue((Path(temporary) / "result.json").exists())

    def test_real_delay_changes_pipe_receipt_order_with_measured_elapsed_time(self):
        tcp, ssh = self.records()
        with tempfile.TemporaryDirectory() as temporary:
            result = run_case(Path(temporary), "test-kali", delivery_schedule(tcp, ssh, 0.1, 0))
            self.assertEqual(result["status"], "completed", result["errors"])
            self.assertEqual(result["receipts"][0]["kind"], "ssh")
            self.assertGreaterEqual(result["elapsed_seconds"], 0.1)
            first_tcp = next(row for row in result["receipts"] if row["kind"] == "tcp")
            self.assertGreaterEqual(first_tcp["actual_send_offset_seconds"], 0.1)

    def test_worker_exit_and_stalled_acknowledgement_are_explicit(self):
        with tempfile.TemporaryDirectory() as temporary:
            with (Path(temporary) / "worker.log").open("w") as log:
                worker = Worker("test-kali", log)
                try:
                    worker.receive("ready")
                    worker.process.stdin.write('{"kind":"bad"}\n')
                    worker.process.stdin.flush()
                    with self.assertRaisesRegex(ValueError, "exited"):
                        worker.receive("receipt")
                finally:
                    worker.stop()
        import queue
        worker = object.__new__(Worker)
        worker.messages = Mock()
        worker.messages.get.side_effect = queue.Empty()
        with self.assertRaisesRegex(ValueError, "five seconds"):
            worker.receive("receipt")


if __name__ == "__main__":
    unittest.main()

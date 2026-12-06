"""Offline checks for pilot integrity, evidence isolation, replay, and cleanup."""

import copy
import json
import shutil
import subprocess
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock, patch

from paired_capture_evidence import (FROZEN_FILES, check_acquisition, normalize_evidence,
                                     replay_evidence, select_condition, verify_protocol)
from paired_capture_pilot import TemporaryServices, generate_steps


PROJECT = Path(__file__).resolve().parent


class PairedCaptureTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.folder = Path(self.directory.name).resolve()
        self.protocol = json.loads((PROJECT / "evaluation/paired_capture_protocol.json").read_text())
        self.trial = {"source_ip": "127.2.3.4", "target_host": "test-kali", "ssh_port": 2222,
                      "probe_ports": list(range(2300, 2306)),
                      "started_at": "2026-01-01T00:00:00+00:00",
                      "ended_at": "2026-01-01T00:00:20+00:00",
                      "condition": copy.deepcopy(select_condition(self.protocol, "scan_then_ssh")),
                      "actions": [{"step": "scan", "start_monotonic": 100, "end_monotonic": 101,
                                   "elapsed_seconds": 1},
                                  {"step": "ssh", "start_monotonic": 102, "end_monotonic": 110,
                                   "elapsed_seconds": 8, "client_returncode": 255}]}

    def capture_fixture(self):
        base = int(datetime(2026, 1, 1, tzinfo=timezone.utc).timestamp())
        lines = [f"{base + 1}.{index:06d} IP 127.2.3.4.{40000 + index} > 127.0.0.1.{port}: Flags [S], length 0"
                 for index, port in enumerate(self.trial["probe_ports"])]
        lines.append(f"{base + 3}.000000 IP 127.2.3.4.41000 > 127.0.0.1.2222: Flags [S], length 0")
        (self.folder / "tcpdump.txt").write_text("\n".join(lines) + "\n")
        journal = [{"MESSAGE": "Failed password for invalid user ids-lab-test from 127.2.3.4 port 41000 ssh2",
                    "_HOSTNAME": "test-kali", "__CURSOR": f"original-cursor-{i}",
                    "__REALTIME_TIMESTAMP": str((base + 4 + i) * 1_000_000)} for i in range(6)]
        (self.folder / "journal.jsonl").write_text("".join(json.dumps(row) + "\n" for row in journal))
        return normalize_evidence(self.folder, self.trial)

    def test_freeze_rejects_changed_source_before_capture(self):
        for name in FROZEN_FILES | {"evaluation/paired_capture_freeze.json"}:
            destination = self.folder / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(PROJECT / name, destination)
        verify_protocol(self.folder)
        with (self.folder / "ssh_detector.py").open("a") as changed:
            changed.write("\n# changed\n")
        with self.assertRaisesRegex(ValueError, "frozen input changed"):
            verify_protocol(self.folder)

    def test_original_references_and_isolated_replay(self):
        self.capture_fixture()
        references = json.loads((self.folder / "references.json").read_text())
        self.assertEqual(references[0]["line"], 1)
        self.assertEqual(references[-1]["journal_cursor"], "original-cursor-5")
        raw = (self.folder / "journal.jsonl").read_bytes()
        replay = replay_evidence(self.folder, self.trial, self.protocol["settings"])
        self.assertEqual(replay["incident_count"], 1)
        self.assertEqual(replay["replay_save"]["saved"], 0)
        self.assertEqual((self.folder / "journal.jsonl").read_bytes(), raw)
        self.assertFalse(replay["included_in_scored_evaluation"])

    def test_boundary_and_identity_exclusions_keep_original_files(self):
        self.capture_fixture()
        original = (self.folder / "tcpdump.txt").read_text()
        with (self.folder / "tcpdump.txt").open("a") as output:
            output.write(original.splitlines()[0].replace("127.2.3.4", "127.2.3.5") + "\n")
            output.write(original.splitlines()[0].replace("1767225601", "1767225700") + "\n")
        events = normalize_evidence(self.folder, self.trial)
        self.assertEqual(len(events["tcp"]), 7)
        reasons = {row["reason"] for row in json.loads((self.folder / "exclusions.json").read_text())}
        self.assertEqual(reasons, {"other_source", "outside_trial_bounds"})
        self.assertEqual(len((self.folder / "tcpdump.txt").read_text().splitlines()), 9)

    def test_bad_acquisition_is_not_a_detector_miss(self):
        events = self.capture_fixture()
        good = check_acquisition(events, self.trial, self.protocol, "0 packets dropped by kernel\n")
        self.assertEqual(good["status"], "passed")
        events["ssh"].pop()
        self.trial["actions"][0]["elapsed_seconds"] = 4
        bad = check_acquisition(events, self.trial, self.protocol, "2 packets dropped by kernel\n")
        self.assertEqual(bad["status"], "failed")
        self.assertEqual(len(bad["errors"]), 3)

    def test_authorised_label_survives_positive_detector_predictions(self):
        self.capture_fixture()
        self.trial["condition"] = copy.deepcopy(select_condition(self.protocol, "authorised_lookalike"))
        replay = replay_evidence(self.folder, self.trial, self.protocol["settings"])
        self.assertTrue(replay["correlated"])
        self.assertFalse(replay["labels"]["ordered_episode"])
        self.assertFalse(replay["labels"]["ssh"])

    def test_unknown_condition_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "unknown condition"):
            select_condition(self.protocol, "made-up")

    def test_ssh_helper_removed_on_client_failure(self):
        self.trial["condition"] = select_condition(self.protocol, "ssh_only")
        self.trial["actions"] = []
        with patch("paired_capture_pilot.subprocess.run", side_effect=subprocess.TimeoutExpired("ssh", 35)):
            with self.assertRaises(subprocess.TimeoutExpired):
                generate_steps(self.folder, self.trial, self.protocol, [])
        self.assertFalse((self.folder / "askpass").exists())
        self.assertEqual(self.trial["actions"], [])
        self.assertIn('"phase": "start"', (self.folder / "actions.jsonl").read_text())

    def test_cleanup_attempts_every_tracked_unit_and_reports_failures(self):
        services = TemporaryServices(self.folder)
        services.units = ["pilot-ssh.service", "pilot-tcp.service"]
        services.capture = Mock(returncode=0)
        with patch("paired_capture_pilot.sudo", side_effect=[subprocess.TimeoutExpired("stop", 20), None]) as stop:
            with patch("paired_capture_pilot.subprocess.run", return_value=Mock(returncode=3)):
                errors = services.stop()
        self.assertEqual(stop.call_count, 2)
        self.assertEqual(len(errors), 1)
        services.capture.wait.assert_called_once_with(timeout=10)


if __name__ == "__main__":
    unittest.main()

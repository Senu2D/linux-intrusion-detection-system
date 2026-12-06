"""Verify deterministic removals and faithful replay of a completed capture baseline."""

import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from evaluate_missing_evidence import CONDITIONS, evaluate, remove_evidence, validate_baseline
from paired_capture_evidence import verify_protocol
import test_paired_capture as fixtures


class MissingEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.protocol, self.freeze = verify_protocol(fixtures.PROJECT)
        baseline_path = fixtures.PROJECT / "evaluation/paired_baseline/kali_result.json"
        if not baseline_path.is_file():
            self.skipTest("Recorded evaluation baseline is unavailable")
        self.report = json.loads(baseline_path.read_text())

    def test_supplied_report_metrics_and_labels_are_recomputed(self):
        validate_baseline(self.report, self.protocol, self.freeze)
        for mutation in ("metric", "label", "case_order", "incident_count", "completion"):
            changed = copy.deepcopy(self.report)
            if mutation == "metric":
                changed["episode_metrics"]["correlated"]["precision"] = 1.0
            elif mutation == "label":
                changed["cases"][0]["labels"]["ssh"] = False
            elif mutation == "case_order":
                changed["cases"].reverse()
            elif mutation == "incident_count":
                changed["cases"][0]["incident_count"] = 0
            else:
                changed["valid_trials"] = 17
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                validate_baseline(changed, self.protocol, self.freeze)

    def test_removal_uses_event_identity_without_changing_inputs_or_ssh_syns(self):
        tcp = [{"event_id": f"probe-{i}", "timestamp": f"2026-01-01T00:00:0{i}+00:00", "destination_port": 2300 + i}
               for i in range(6)]
        tcp.append({"event_id": "ssh-syn", "timestamp": "2026-01-01T00:00:07+00:00", "destination_port": 2222})
        ssh = [{"event_id": f"ssh-{i}", "timestamp": f"2026-01-01T00:00:0{i}+00:00"} for i in range(6)]
        before = copy.deepcopy((tcp, ssh))
        kept_tcp, kept_ssh, removed = remove_evidence(tcp, list(reversed(ssh)), {"probe_ports": list(range(2300, 2306))}, "remove_two_ssh")
        self.assertEqual(removed["ssh"], ["ssh-0", "ssh-1"])
        self.assertEqual(len(kept_ssh), 4)
        self.assertEqual(kept_tcp, tcp)
        kept_tcp, _, removed = remove_evidence(tcp, ssh, {"probe_ports": list(range(2300, 2306))}, "remove_three_probes")
        self.assertEqual(len(kept_tcp), 4)
        self.assertIn("ssh-syn", {e["event_id"] for e in kept_tcp})
        self.assertEqual((tcp, ssh), before)
        self.assertEqual(len(remove_evidence([], [], {"probe_ports": []}, "missing_tcp_source")[2]["tcp"]), 0)

    def test_complete_replay_required_and_original_files_remain_unchanged(self):
        fixture = fixtures.PairedCaptureTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.capture_fixture()
        trial = fixture.trial
        trial.update(trial_id="r01-scan_then_ssh", mode="scored")
        initial = copy.deepcopy(trial)
        initial.pop("ended_at")
        for name, value in (("trial_end.json", trial), ("trial.json", initial)):
            (fixture.folder / name).write_text(json.dumps(value))
        hashes = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in fixture.folder.iterdir() if p.is_file()}
        (fixture.folder / "evidence_hashes.json").write_text(json.dumps(hashes))
        # Use the reviewed one-trial fixture only inside this isolated test.
        protocol = copy.deepcopy(self.protocol)
        protocol["conditions"] = protocol["conditions"][:1]
        protocol["scored_repetitions"] = 1
        report = copy.deepcopy(self.report)
        report["cases"] = report["cases"][:1]
        for key in ("planned_trials", "attempted_trials", "valid_trials"):
            report[key] = 1
        from evaluate_detection import metrics
        for key, outcome_key in (("episode_metrics", "episode_outcomes"), ("source_metrics", "source_outcomes")):
            report[key] = {method: metrics([{"outcome": report["cases"][0][outcome_key][method]}]) for method in report[key]}
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            source = root / "capture"
            source.mkdir()
            fixture.folder.rename(source / "r01-scan_then_ssh")
            (source / "result.json").write_text(json.dumps(report))
            before = {str(p.relative_to(source)): p.read_bytes() for p in source.rglob("*") if p.is_file()}
            with patch("evaluate_missing_evidence.verify_protocol", return_value=(protocol, self.freeze)):
                result = evaluate(source, root / "output")
            self.assertEqual(result["status"], "completed", result["errors"])
            self.assertEqual(len(result["cases"]), len(CONDITIONS))
            by_condition = {case["condition"]: case for case in result["cases"]}
            self.assertTrue(by_condition["remove_one_ssh"]["predictions"]["correlated"])
            self.assertFalse(by_condition["remove_two_ssh"]["predictions"]["correlated"])
            self.assertFalse(by_condition["remove_three_probes"]["predictions"]["correlated"])
            self.assertEqual(before, {str(p.relative_to(source)): p.read_bytes() for p in source.rglob("*") if p.is_file()})
            trial_folder = source / "r01-scan_then_ssh"
            with (trial_folder / "ssh.jsonl").open("a") as changed:
                changed.write("\n")
            with patch("evaluate_missing_evidence.verify_protocol", return_value=(protocol, self.freeze)):
                result = evaluate(source, root / "tampered")
            self.assertEqual(result["status"], "incomplete")
            self.assertIn("captured evidence changed", result["errors"][0])


if __name__ == "__main__":
    unittest.main()

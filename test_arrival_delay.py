"""Test causal receipt processing, cache expiry, and preserved event timestamps."""

import copy
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from auth_events import AuthEvent
from evaluate_arrival_delay import PROTOCOL_PATH, arrival_schedule, evaluate, simulate
from evaluate_detection import DEFAULT_SETTINGS, metrics
from paired_capture_evidence import verify_protocol
from port_scan_detector import SynEvent
import test_paired_capture as fixtures


class ArrivalDelayTests(unittest.TestCase):
    def setUp(self):
        self.base = datetime(2026, 1, 1, tzinfo=timezone.utc)
        self.tcp = [SynEvent(f"tcp-{i}", self.base + timedelta(seconds=i), "lo", "127.2.3.4",
                             40000 + i, "127.0.0.1", 2300 + i) for i in range(6)]
        self.ssh = [AuthEvent(f"ssh-{i}", self.base + timedelta(seconds=6 + i),
                              "127.2.3.4", "test-kali", "failure") for i in range(6)]
        self.method = json.loads(PROTOCOL_PATH.read_text())

    def condition(self, name):
        return next(c for c in self.method["conditions"] if c["id"] == name)

    def run_case(self, name, retention):
        return simulate(self.tcp, self.ssh, "test-kali", DEFAULT_SETTINGS, self.condition(name), retention)

    def test_no_delay_matches_ordered_attack_and_preserves_inputs(self):
        before = copy.deepcopy((self.tcp, self.ssh))
        result = self.run_case("no_delay", 30)
        self.assertEqual(result["predictions"], {"host_only": True, "network_only": True, "correlated": True})
        self.assertEqual(len(result["incident_decisions"]), 1)
        self.assertEqual(result["incident_decisions"][0]["simulated_receipt_delay_seconds"], 0)
        self.assertEqual((self.tcp, self.ssh), before)

    def test_delayed_tcp_and_ssh_depend_on_receipt_retention(self):
        for source in ("tcp", "ssh"):
            with self.subTest(source=source):
                self.assertTrue(self.run_case(f"{source}_delay_20s", 30)["predictions"]["correlated"])
                self.assertFalse(self.run_case(f"{source}_delay_45s", 30)["predictions"]["correlated"])
                self.assertTrue(self.run_case(f"{source}_delay_45s", 120)["predictions"]["correlated"])

    def test_receipt_clock_reorders_sources_without_future_evidence(self):
        arrivals = arrival_schedule(self.tcp, self.ssh, self.condition("tcp_delay_20s"))
        self.assertEqual(arrivals[0]["kind"], "ssh")
        self.assertEqual(arrivals[0]["event"].timestamp, self.ssh[0].timestamp)
        self.assertEqual(arrivals[-1]["received_at"], self.tcp[-1].timestamp + timedelta(seconds=20))
        result = self.run_case("tcp_delay_20s", 30)
        receipt_by_id = {item["event"].event_id: item["received_at"] for item in arrivals}
        for decision in result["incident_decisions"]:
            decision_time = datetime.fromisoformat(decision["decision_time"])
            self.assertTrue(all(receipt_by_id[identity] <= decision_time for identity in decision["evidence_ids"]))
        self.assertEqual(result["first_decision_times"]["correlated"], (self.base + timedelta(seconds=24)).isoformat())

    def test_cache_keeps_exact_receipt_boundary_and_expires_after_it(self):
        for seconds, count in ((30, 2), (30.000001, 1)):
            ssh = [AuthEvent("boundary", self.base + timedelta(seconds=seconds), "127.2.3.4", "test-kali", "failure")]
            result = simulate(self.tcp[:1], ssh, "test-kali", DEFAULT_SETTINGS, self.condition("no_delay"), 30)
            self.assertEqual(result["trace"][-1]["retained_count"], count)

    def test_empty_and_reversed_episodes_do_not_create_an_incident(self):
        empty = simulate([], [], "test-kali", DEFAULT_SETTINGS, self.condition("no_delay"), 30)
        self.assertFalse(any(empty["predictions"].values()))
        self.assertTrue(all(value is None for value in empty["first_decision_times"].values()))
        later_tcp = [SynEvent(e.event_id, e.timestamp + timedelta(seconds=20), e.interface, e.source_ip,
                              e.source_port, e.destination_ip, e.destination_port) for e in self.tcp]
        reversed_result = simulate(later_tcp, self.ssh, "test-kali", DEFAULT_SETTINGS, self.condition("ssh_delay_45s"), 120)
        self.assertFalse(reversed_result["predictions"]["correlated"])

    def test_invalid_delays_and_retention_are_rejected(self):
        for delay in (-1, True, 1.5):
            with self.assertRaises(ValueError):
                arrival_schedule(self.tcp, self.ssh, {"tcp_delay_seconds": delay, "ssh_delay_seconds": 0})
        with self.assertRaises(ValueError):
            self.run_case("no_delay", 0)

    def test_saved_capture_fixture_generates_traces_for_all_conditions_and_policies(self):
        fixture = fixtures.PairedCaptureTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.capture_fixture()
        trial = fixture.trial
        trial.update(trial_id="r01-scan_then_ssh", mode="scored")
        (fixture.folder / "trial_end.json").write_text(json.dumps(trial))
        import hashlib
        hashes = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in fixture.folder.iterdir() if p.is_file()}
        (fixture.folder / "evidence_hashes.json").write_text(json.dumps(hashes))
        protocol, freeze = verify_protocol(fixtures.PROJECT)
        protocol = copy.deepcopy(protocol)
        protocol["conditions"] = protocol["conditions"][:1]
        protocol["scored_repetitions"] = 1
        baseline_path = fixtures.PROJECT / "evaluation/paired_baseline/kali_result.json"
        if not baseline_path.is_file():
            self.skipTest("Recorded evaluation baseline is unavailable")
        baseline = json.loads(baseline_path.read_text())
        baseline["cases"] = baseline["cases"][:1]
        for field in ("planned_trials", "attempted_trials", "valid_trials"):
            baseline[field] = 1
        for key, outcomes in (("episode_metrics", "episode_outcomes"), ("source_metrics", "source_outcomes")):
            baseline[key] = {name: metrics([{"outcome": baseline["cases"][0][outcomes][name]}]) for name in baseline[key]}
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "capture"
            source.mkdir()
            fixture.folder.rename(source / trial["trial_id"])
            (source / "result.json").write_text(json.dumps(baseline))
            before = {str(p.relative_to(source)): p.read_bytes() for p in source.rglob("*") if p.is_file()}
            output = Path(temporary) / "output"
            with patch("evaluate_arrival_delay.verify_protocol", return_value=(protocol, freeze)):
                result = evaluate(source, output)
            self.assertEqual(result["status"], "completed", result["errors"])
            self.assertEqual(len(result["cases"]), 10)
            self.assertEqual(before, {str(p.relative_to(source)): p.read_bytes() for p in source.rglob("*") if p.is_file()})
            trace = json.loads((output / trial["trial_id"] / "tcp_delay_45s-receipt_retention_120s.json").read_text())
            self.assertEqual(len(trace["trace"]), 13)
            self.assertTrue(trace["predictions"]["correlated"])


if __name__ == "__main__":
    unittest.main()

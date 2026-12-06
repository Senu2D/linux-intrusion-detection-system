"""Verify fixed trial order, scoring denominators, and interrupted collection."""

import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from paired_capture_evaluation import execute_schedule, make_schedule, summarize
from paired_capture_evidence import check_acquisition, normalize_evidence, replay_evidence, verify_protocol
import test_paired_capture as capture_fixtures

PROJECT = capture_fixtures.PROJECT


class PairedEvaluationTests(unittest.TestCase):
    def setUp(self):
        self.protocol, self.freeze = verify_protocol(PROJECT)
        self.schedule = make_schedule(self.protocol)

    def result(self, assigned, predictions=(True, True, True)):
        return {"trial_id": assigned["trial_id"], "status": "passed",
                "included_in_scored_evaluation": True, "acquisition": {"status": "passed"},
                "cleanup_errors": [], "replay": {"labels": copy.deepcopy(assigned["labels"]),
                "host_only": predictions[0], "network_only": predictions[1], "correlated": predictions[2],
                "incident_count": int(predictions[2]), "replay_save": {"saved": 0}}}

    def test_schedule_is_predefined_with_unique_sources_and_independent_labels(self):
        self.assertEqual(len(self.schedule), 18)
        self.assertEqual(len({row["source_ip"] for row in self.schedule}), 18)
        self.assertEqual([row["condition_id"] for row in self.schedule[:6]],
                         [condition["id"] for condition in self.protocol["conditions"]])
        self.assertEqual([row["repetition"] for row in self.schedule], [1] * 6 + [2] * 6 + [3] * 6)
        self.schedule[0]["labels"]["ssh"] = False
        self.assertTrue(self.protocol["conditions"][0]["labels"]["ssh"])

    def test_complete_fixture_reports_episode_and_source_tasks_separately(self):
        by_condition = {"scan_then_ssh": (True, True, True), "ssh_only": (True, False, False),
                        "scan_only": (False, True, False), "idle": (False, False, False),
                        "ssh_then_scan": (True, True, False), "authorised_lookalike": (True, True, True)}
        report = summarize(self.schedule, [self.result(a, by_condition[a["condition_id"]]) for a in self.schedule])
        self.assertEqual(report["status"], "completed")
        primary = report["episode_metrics"]
        self.assertEqual([primary["correlated"][k] for k in
                          ("true_positive", "false_positive", "false_negative", "true_negative")], [3, 3, 0, 12])
        self.assertEqual(primary["host_only"]["false_positive"], 9)
        self.assertEqual(report["source_metrics"]["ssh"]["false_positive"], 3)
        self.assertEqual(report["source_metrics"]["ssh"]["true_positive"], 9)

    def test_missing_acquisitions_never_become_false_negatives_or_true_negatives(self):
        failed = {"trial_id": self.schedule[0]["trial_id"], "status": "failed", "errors": ["missing journal"]}
        report = summarize(self.schedule, [failed])
        self.assertEqual((report["attempted_trials"], report["valid_trials"], report["failed_trials"]), (1, 0, 1))
        self.assertEqual(len(report["not_attempted"]), 17)
        self.assertIsNone(report["episode_metrics"]["correlated"]["recall"])
        self.assertEqual(report["episode_metrics"]["correlated"]["false_negative"], 0)

    def test_success_cannot_overwrite_labels_or_import_a_pilot(self):
        result = self.result(self.schedule[0])
        result["replay"]["labels"]["ssh"] = False
        with self.assertRaisesRegex(ValueError, "preassigned labels"):
            summarize(self.schedule, [result])
        result = self.result(self.schedule[0])
        result["included_in_scored_evaluation"] = False
        with self.assertRaisesRegex(ValueError, "scored membership"):
            summarize(self.schedule, [result])
        with self.assertRaisesRegex(ValueError, "duplicate trial"):
            summarize(self.schedule, [self.result(self.schedule[0])] * 2)

    def test_capture_failure_is_retained_without_retrying_or_skipping_next_condition(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            schedule = self.schedule[:2]
            failed = {"status": "failed", "errors": ["missing event"]}
            good = self.result(schedule[1], (True, False, False))
            with patch("paired_capture_evaluation.collect_trial", side_effect=[failed, good]) as capture:
                report = execute_schedule(PROJECT, folder, self.protocol, self.freeze, schedule)
            self.assertEqual(capture.call_count, 2)
            self.assertEqual((report["valid_trials"], report["failed_trials"]), (1, 1))
            self.assertTrue((folder / schedule[0]["trial_id"]).is_dir())
            self.assertEqual(json.loads((folder / "result.json").read_text())["status"], "incomplete")

    def test_cleanup_failure_and_interruption_stop_further_workloads(self):
        for failure in ({"status": "failed", "cleanup_errors": ["listener not stopped"]},
                        {"status": "failed", "interrupted": True}):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as directory:
                with patch("paired_capture_evaluation.collect_trial", return_value=failure) as capture:
                    report = execute_schedule(PROJECT, Path(directory), self.protocol, self.freeze, self.schedule)
                self.assertEqual(capture.call_count, 1)
                self.assertEqual(len(report["not_attempted"]), 17)
                self.assertEqual(report["status"], "incomplete")
        with tempfile.TemporaryDirectory() as directory:
            with patch("paired_capture_evaluation.collect_trial", side_effect=KeyboardInterrupt()):
                report = execute_schedule(PROJECT, Path(directory), self.protocol, self.freeze, self.schedule)
            self.assertEqual(report["attempted_trials"], 1)
            self.assertEqual(report["failed_trials"], 1)
            self.assertEqual(len(report["not_attempted"]), 17)

    def test_all_six_conditions_normalize_and_replay_actual_format_fixtures(self):
        # These are offline fixtures, not claims of new live capture results.
        for condition in self.protocol["conditions"]:
            with self.subTest(condition=condition["id"]):
                fixture = capture_fixtures.PairedCaptureTests()
                fixture.setUp()
                try:
                    fixture.capture_fixture()
                    trial = fixture.trial
                    trial["condition"] = copy.deepcopy(condition)
                    trial["mode"] = "scored"
                    original_actions = {a["step"]: a for a in trial["actions"]}
                    actions = []
                    start = 100
                    for step in condition["steps"]:
                        action = copy.deepcopy(original_actions.get(step, {"elapsed_seconds": 10}))
                        action.update(step=step, start_monotonic=start,
                                      end_monotonic=start + action["elapsed_seconds"])
                        start = action["end_monotonic"] + 1
                        actions.append(action)
                    trial["actions"] = actions
                    tcp = (fixture.folder / "tcpdump.txt").read_text().splitlines()
                    if "scan" not in condition["steps"]:
                        tcp = tcp[-1:]
                    if "ssh" not in condition["steps"]:
                        tcp = [line for line in tcp if ".2222:" not in line]
                        (fixture.folder / "journal.jsonl").write_text("")
                    if condition["id"] == "ssh_then_scan":
                        tcp = [line.replace("1767225601", "1767225615") if ".2222:" not in line else line for line in tcp]
                    (fixture.folder / "tcpdump.txt").write_text("\n".join(tcp))
                    events = normalize_evidence(fixture.folder, trial)
                    acquisition = check_acquisition(events, trial, self.protocol, "0 packets dropped by kernel\n")
                    self.assertEqual(acquisition["status"], "passed", acquisition["errors"])
                    replay = replay_evidence(fixture.folder, trial, self.protocol["settings"])
                    self.assertEqual(replay["correlated"], condition["id"] in {"scan_then_ssh", "authorised_lookalike"})
                    self.assertTrue(replay["included_in_scored_evaluation"])
                finally:
                    fixture.doCleanups()


if __name__ == "__main__":
    unittest.main()

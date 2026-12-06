"""Verify confusion-matrix arithmetic and honest reporting of rule limitations."""

import json
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from evaluate_detection import DEFAULT_SCENARIOS, evaluate, metrics


class DetectionEvaluationTests(unittest.TestCase):
    def test_metrics_and_undefined_denominators(self):
        result = metrics([{"outcome": value} for value in
                          ("true_positive", "true_positive", "false_positive",
                           "false_negative", "true_negative")])
        self.assertEqual(result["precision"], 2 / 3)
        self.assertEqual(result["recall"], 2 / 3)
        self.assertEqual(result["accuracy"], 3 / 5)
        self.assertEqual(result["f1"], 2 / 3)
        self.assertEqual(result["false_positive_rate"], 1 / 2)
        self.assertIsNone(metrics([])["precision"])
        self.assertIsNone(metrics([])["accuracy"])

    def test_baseline_exposes_false_alerts_and_missed_attacks(self):
        report = evaluate(DEFAULT_SCENARIOS)
        self.assertEqual(len(report["cases"]), 16)
        results = {case["id"]: case["outcome"] for case in report["cases"]}
        self.assertEqual(results["ssh-authorized-retries"], "false_positive")
        self.assertEqual(results["ssh-distributed-guessing"], "false_negative")
        self.assertEqual(results["tcp-slow-scan"], "false_negative")
        self.assertEqual(results["correlation-linked-attack"], "true_positive")
        self.assertEqual(results["correlation-unrelated-admins"], "true_negative")
        self.assertEqual(results["correlation-missing-failure"], "false_negative")
        repeated = evaluate(DEFAULT_SCENARIOS)
        self.assertEqual(report["cases"], repeated["cases"])
        self.assertEqual(report["metrics"], repeated["metrics"])
        self.assertEqual(report["dataset_sha256"], repeated["dataset_sha256"])

    def test_invalid_label_and_duplicate_ids_are_rejected(self):
        dataset = json.loads(DEFAULT_SCENARIOS.read_text())
        with TemporaryDirectory() as folder:
            path = Path(folder) / "scenarios.json"
            dataset["scenarios"][0]["malicious"] = "false"
            path.write_text(json.dumps(dataset))
            with self.assertRaisesRegex(ValueError, "boolean"):
                evaluate(path)
            dataset["scenarios"][0]["malicious"] = False
            dataset["scenarios"].append(dataset["scenarios"][0])
            path.write_text(json.dumps(dataset))
            with self.assertRaisesRegex(ValueError, "unique"):
                evaluate(path)

    def test_cli_writes_report_and_preserves_an_existing_report(self):
        with TemporaryDirectory() as folder:
            output = Path(folder) / "result.json"
            command = [sys.executable, "-B", str(Path(__file__).with_name("evaluate_detection.py")),
                       "--output", str(output)]
            result = subprocess.run(command, capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(len(json.loads(output.read_text())["cases"]), 16)
            original = output.read_bytes()
            result = subprocess.run(command, capture_output=True, text=True, check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(output.read_bytes(), original)

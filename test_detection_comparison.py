"""Verify comparable labels, unchanged defaults, and measurable threshold tradeoffs."""

import json
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from compare_detection_settings import compare
from evaluate_detection import DEFAULT_SCENARIOS, DEFAULT_SETTINGS, evaluate


class DetectionComparisonTests(unittest.TestCase):
    def test_configurations_use_the_same_labels_and_preserve_the_default_baseline(self):
        original = dict(DEFAULT_SETTINGS)
        report = compare(DEFAULT_SCENARIOS)
        baseline = evaluate(DEFAULT_SCENARIOS)
        self.assertEqual(report["configurations"]["default"]["metrics"], baseline["metrics"])
        self.assertEqual(DEFAULT_SETTINGS, original)
        labels = [(case["id"], case["malicious"]) for case in baseline["cases"]]
        for result in report["configurations"].values():
            self.assertEqual(result["dataset_sha256"], report["dataset_sha256"])
            self.assertEqual([(case["id"], case["malicious"]) for case in result["cases"]], labels)
        lower = report["configurations"]["lower_thresholds"]["metrics"]["ssh"]
        self.assertGreater(lower["true_positive"], baseline["metrics"]["ssh"]["true_positive"])
        self.assertGreater(lower["false_positive"], baseline["metrics"]["ssh"]["false_positive"])
        changes = {row["id"]: row for row in report["changes_from_default"]["longer_windows"]}
        self.assertEqual(changes["tcp-slow-scan"]["compared_outcome"], "true_positive")
        self.assertEqual(changes["correlation-delayed-attack"]["compared_outcome"], "true_positive")

    def test_invalid_settings_are_rejected_before_evaluation(self):
        for settings in ({"ssh_threshold": 0}, {"scan_threshold": 1},
                         {"ssh_threshold": True}, {"correlation_window_seconds": -1},
                         {"unknown": 10}):
            with self.subTest(settings=settings), self.assertRaises(ValueError):
                evaluate(DEFAULT_SCENARIOS, settings)

    def test_cli_exports_all_runs_and_preserves_an_existing_report(self):
        with TemporaryDirectory() as folder:
            output = Path(folder) / "result.json"
            args = [sys.executable, "-B", str(Path(__file__).with_name("compare_detection_settings.py")),
                    "--output", str(output)]
            result = subprocess.run(args, capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            report = json.loads(output.read_text())
            self.assertEqual(report["scenario_count"], 16)
            self.assertEqual(len(report["configurations"]), 3)
            saved = output.read_bytes()
            self.assertNotEqual(subprocess.run(args, capture_output=True).returncode, 0)
            self.assertEqual(output.read_bytes(), saved)

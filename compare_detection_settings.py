"""Compare three offline rule settings against one fixed synthetic scenario collection."""

import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from evaluate_detection import DEFAULT_SCENARIOS, DEFAULT_SETTINGS, evaluate


def compare(path: Path) -> dict:
    configurations = {
        "default": dict(DEFAULT_SETTINGS),
        "longer_windows": dict(DEFAULT_SETTINGS, ssh_window_seconds=90,
                               scan_window_seconds=15, correlation_window_seconds=180),
        "lower_thresholds": dict(DEFAULT_SETTINGS, ssh_threshold=3, scan_threshold=4),
    }
    # Use identical dataset bytes for all configurations even if the source file changes mid-run.
    raw = path.read_bytes()
    with TemporaryDirectory(prefix="ids-settings-") as folder:
        snapshot = Path(folder) / "scenarios.json"
        snapshot.write_bytes(raw)
        evaluations = {name: evaluate(snapshot, settings) for name, settings in configurations.items()}
    baseline = {case["id"]: case for case in evaluations["default"]["cases"]}
    changes = {}
    for name, evaluation in evaluations.items():
        if name == "default":
            continue
        changes[name] = [
            {"id": case["id"], "stage": case["stage"],
             "default_outcome": baseline[case["id"]]["outcome"], "compared_outcome": case["outcome"],
             "default_detection_count": baseline[case["id"]]["detection_count"],
             "compared_detection_count": case["detection_count"]}
            for case in evaluation["cases"]
            if (case["outcome"], case["detection_count"]) !=
               (baseline[case["id"]]["outcome"], baseline[case["id"]]["detection_count"])
        ]
    return {
        "compared_at": datetime.now(timezone.utc).isoformat(),
        "dataset_sha256": evaluations["default"]["dataset_sha256"],
        "scenario_count": len(baseline),
        "scope": "Exploratory sensitivity analysis using the same synthetic scenarios and intent labels",
        "configurations": evaluations, "changes_from_default": changes,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenarios", type=Path, default=DEFAULT_SCENARIOS)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        report = compare(args.scenarios)
        with args.output.open("x", encoding="utf-8") as output:
            json.dump(report, output, indent=2, allow_nan=False)
            output.write("\n")
    except (OSError, ValueError, OverflowError) as error:
        parser.exit(1, f"Detection comparison error: {error}\n")
    for name, evaluation in report["configurations"].items():
        print(name)
        for stage, values in evaluation["metrics"].items():
            print(f"  {stage}: TP={values['true_positive']} FP={values['false_positive']} "
                  f"FN={values['false_negative']} TN={values['true_negative']}")
    print(f"Detection comparison completed: {len(report['configurations'])} configurations, "
          f"{report['scenario_count']} scenarios each.")
    print(f"Report: {args.output}")


if __name__ == "__main__":
    main()

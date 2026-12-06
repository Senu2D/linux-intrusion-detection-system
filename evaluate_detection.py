"""Evaluate existing IDS rules against labelled, synthetic activity scenarios."""

import argparse
import hashlib
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from auth_events import load_events, required_text
from incident_correlation import DEFAULT_WINDOW_SECONDS as CORRELATION_WINDOW
from incident_correlation import SCAN_RULE, SSH_RULE, correlate_alerts, prepare_alerts
from port_scan_detector import DEFAULT_THRESHOLD as SCAN_THRESHOLD
from port_scan_detector import DEFAULT_WINDOW_SECONDS as SCAN_WINDOW
from port_scan_detector import detect_port_scans, load_syn_events
from ssh_detector import DEFAULT_THRESHOLD as SSH_THRESHOLD
from ssh_detector import DEFAULT_WINDOW_SECONDS as SSH_WINDOW
from ssh_detector import detect_failures


DEFAULT_SCENARIOS = Path(__file__).parent / "evaluation" / "scenarios.json"
BASE_TIME = datetime(2026, 1, 1, tzinfo=timezone.utc)
DEFAULT_SETTINGS = {
    "ssh_threshold": SSH_THRESHOLD, "ssh_window_seconds": SSH_WINDOW,
    "scan_threshold": SCAN_THRESHOLD, "scan_window_seconds": SCAN_WINDOW,
    "correlation_window_seconds": CORRELATION_WINDOW,
}


def number(pattern: dict, field: str, default: int) -> int:
    value = pattern.get(field, default)
    if type(value) is not int or not 0 <= value <= 3600:
        raise ValueError(f"{field} must be an integer between 0 and 3600")
    return value


def make_records(scenario: dict, kind: str) -> list[dict]:
    """Expand compact activity patterns into normal event records for the existing loaders."""
    patterns = scenario.get(kind, [])
    if not isinstance(patterns, list) or len(patterns) > 20:
        raise ValueError(f"{kind} must contain up to 20 activity patterns")
    records = []
    for pattern in patterns:
        if not isinstance(pattern, dict):
            raise ValueError("activity pattern must be an object")
        start = number(pattern, "start_seconds", 0)
        interval = number(pattern, "interval_seconds", 1)
        if kind == "ssh":
            count = number(pattern, "count", 1)
        else:
            ports = pattern.get("ports")
            if not isinstance(ports, list):
                raise ValueError("TCP pattern requires a ports list")
            count = len(ports)
        if not 1 <= count <= 1000 or len(records) + count > 1000:
            raise ValueError("each scenario supports 1 to 1000 records per event type")
        for index in range(count):
            observed = BASE_TIME + timedelta(seconds=start + index * interval)
            record = {"event_id": f"{scenario['id']}-{kind}-{len(records)}",
                      "timestamp": observed.isoformat(),
                      "source_ip": pattern.get("source_ip", "192.0.2.10")}
            if kind == "ssh":
                record.update(target_host=pattern.get("target_host", "lab-kali"),
                              outcome=pattern.get("outcome", "failure"))
            else:
                record.update(event_type="tcp_syn", interface="lab",
                              source_port=40000 + len(records),
                              destination_ip=pattern.get("destination_ip", "192.0.2.20"),
                              destination_port=ports[index])
            records.append(record)
    return records


def evaluate_case(scenario: dict, folder: Path, settings: dict | None = None) -> dict:
    """Run normal event parsers and rules with the selected offline settings."""
    if settings is None:
        settings = DEFAULT_SETTINGS
    stage = scenario["stage"]
    for kind in ("ssh", "tcp"):
        records = make_records(scenario, kind)
        (folder / f"{kind}.jsonl").write_text(
            "".join(json.dumps(record) + "\n" for record in records), encoding="utf-8"
        )
    ssh = detect_failures(load_events(folder / "ssh.jsonl"), settings["ssh_threshold"],
                          settings["ssh_window_seconds"])
    scans = detect_port_scans(load_syn_events(folder / "tcp.jsonl"), settings["scan_threshold"],
                              settings["scan_window_seconds"])
    if stage == "ssh":
        detections = ssh
    elif stage == "scan":
        detections = scans
    else:
        detections = correlate_alerts(
            prepare_alerts(scans, SCAN_RULE, scenario["id"]),
            prepare_alerts(ssh, SSH_RULE, scenario["id"]),
            {"192.0.2.20": "lab-kali"}, settings["correlation_window_seconds"],
        )
    detected = bool(detections)
    # Labels describe scenario intent, so authorized lookalike activity can reveal false alerts.
    if scenario["malicious"]:
        outcome = "true_positive" if detected else "false_negative"
    else:
        outcome = "false_positive" if detected else "true_negative"
    return {"id": scenario["id"], "stage": stage, "description": scenario["description"],
            "malicious": scenario["malicious"], "detected": detected,
            "detection_count": len(detections), "outcome": outcome}


def metrics(cases: list[dict]) -> dict:
    counts = {name: sum(case["outcome"] == name for case in cases)
              for name in ("true_positive", "false_positive", "false_negative", "true_negative")}
    tp, fp, fn, tn = (counts[key] for key in
                      ("true_positive", "false_positive", "false_negative", "true_negative"))

    def ratio(numerator: int, denominator: int):
        return numerator / denominator if denominator else None

    return {"scenario_count": len(cases), **counts,
            "precision": ratio(tp, tp + fp), "recall": ratio(tp, tp + fn),
            "false_positive_rate": ratio(fp, fp + tn),
            "f1": ratio(2 * tp, 2 * tp + fp + fn), "accuracy": ratio(tp + tn, len(cases))}


def evaluate(path: Path, settings: dict | None = None) -> dict:
    configuration = dict(DEFAULT_SETTINGS)
    if settings is not None:
        if not isinstance(settings, dict) or set(settings) - set(DEFAULT_SETTINGS):
            raise ValueError("use supported evaluation settings")
        configuration.update(settings)
    for key, value in configuration.items():
        minimum = 2 if key == "scan_threshold" else 1
        if type(value) is not int or value < minimum:
            raise ValueError(f"{key} must be an integer of at least {minimum}")
    raw = path.read_bytes()
    dataset = json.loads(raw)
    if not isinstance(dataset, dict) or dataset.get("version") != 1:
        raise ValueError("expected scenario dataset version 1")
    label_definition = required_text(dataset, "label_definition")
    scenarios = dataset.get("scenarios")
    if not isinstance(scenarios, list) or not 1 <= len(scenarios) <= 100:
        raise ValueError("dataset requires 1 to 100 scenarios")
    identities = set()
    for scenario in scenarios:
        if not isinstance(scenario, dict):
            raise ValueError("scenario must be an object")
        identity = required_text(scenario, "id")
        required_text(scenario, "description")
        if identity in identities:
            raise ValueError("scenario IDs must be unique")
        identities.add(identity)
        if scenario.get("stage") not in {"ssh", "scan", "correlation"}:
            raise ValueError("stage must be ssh, scan, or correlation")
        if type(scenario.get("malicious")) is not bool:
            raise ValueError("malicious must be a boolean label")
    with TemporaryDirectory(prefix="ids-evaluation-") as temporary:
        cases = [evaluate_case(scenario, Path(temporary), configuration) for scenario in scenarios]
    return {
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
        "dataset_kind": "synthetic_scenario_baseline",
        "dataset_sha256": hashlib.sha256(raw).hexdigest(),
        "label_definition": label_definition,
        "scope": "Scenario-level results for this synthetic dataset and configured rule thresholds.",
        "settings": configuration,
        "metrics": {stage: metrics([case for case in cases if case["stage"] == stage])
                    for stage in ("ssh", "scan", "correlation")},
        "cases": cases,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenarios", type=Path, default=DEFAULT_SCENARIOS)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        report = evaluate(args.scenarios)
        with args.output.open("x", encoding="utf-8") as output:
            json.dump(report, output, indent=2, allow_nan=False)
            output.write("\n")
    except (OSError, ValueError, OverflowError) as error:
        parser.exit(1, f"Detection evaluation error: {error}\n")
    for stage, values in report["metrics"].items():
        precision = "undefined" if values["precision"] is None else f"{values['precision']:.1%}"
        recall = "undefined" if values["recall"] is None else f"{values['recall']:.1%}"
        print(f"{stage}: TP={values['true_positive']} FP={values['false_positive']} "
              f"FN={values['false_negative']} TN={values['true_negative']} "
              f"precision={precision} recall={recall}")
    print(f"Detection evaluation completed: {len(report['cases'])} labelled synthetic scenarios.")
    print(f"Report: {args.output}")


if __name__ == "__main__":
    main()

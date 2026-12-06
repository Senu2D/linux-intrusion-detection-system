"""Replay verified paired captures with predefined observation removals."""

import argparse
import hashlib
import json
import os
import sqlite3
import tempfile
from datetime import datetime
from pathlib import Path

from evaluate_detection import metrics
from paired_capture_evaluation import classify
from paired_capture_evidence import in_trial, replay_evidence, verify_protocol, write_json, write_jsonl


PROJECT = Path(__file__).resolve().parent
CONDITIONS = (
    "complete", "remove_one_ssh", "remove_two_ssh", "remove_one_probe",
    "remove_three_probes", "missing_ssh_source", "missing_tcp_source",
)


def validate_baseline(report: dict, protocol: dict, freeze: dict) -> None:
    """Recompute outcomes and metrics rather than trusting the reported totals."""
    total = len(protocol["conditions"]) * protocol["scored_repetitions"]
    if (report.get("status") != "completed" or report.get("settings") != protocol["settings"]
            or report.get("protocol_sha256") != freeze["sha256"]["evaluation/paired_capture_protocol.json"]
            or report.get("pilot_included") is not False
            or report.get("independent_external_validation") is not False):
        raise ValueError("expected a completed controlled baseline with the reviewed settings and protocol")
    if any(report.get(key) != total for key in ("planned_trials", "attempted_trials", "valid_trials")):
        raise ValueError("baseline must contain all planned valid trials")
    if report.get("failed_trials") != 0 or report.get("failures") != [] or report.get("not_attempted") != []:
        raise ValueError("baseline contains failed or unattempted trials")
    cases = report["cases"]
    if len(cases) != total:
        raise ValueError("baseline case count does not match the protocol")
    index = 0
    for repetition in range(1, protocol["scored_repetitions"] + 1):
        for condition in protocol["conditions"]:
            case = cases[index]
            index += 1
            if (case["trial_id"] != f"r{repetition:02d}-{condition['id']}"
                    or case["repetition"] != repetition or case["condition_id"] != condition["id"]
                    or case["labels"] != condition["labels"]):
                raise ValueError("baseline order or labels differ from the predefined assignment")
            expected_episode = {}
            for method in ("host_only", "network_only", "correlated"):
                prediction = case["predictions"][method]
                if type(prediction) is not bool:
                    raise ValueError("baseline predictions must be booleans")
                expected_episode[method] = classify(case["labels"]["ordered_episode"], prediction)
            expected_source = {"ssh": classify(case["labels"]["ssh"], case["predictions"]["host_only"]),
                               "scan": classify(case["labels"]["scan"], case["predictions"]["network_only"])}
            if case["episode_outcomes"] != expected_episode or case["source_outcomes"] != expected_source:
                raise ValueError("baseline outcome disagrees with its label and prediction")
            count = case["incident_count"]
            if type(count) is not int or count < 0 or bool(count) != case["predictions"]["correlated"]:
                raise ValueError("baseline incident count disagrees with its prediction")
    for metric_key, outcome_key, methods in (
            ("episode_metrics", "episode_outcomes", ("host_only", "network_only", "correlated")),
            ("source_metrics", "source_outcomes", ("ssh", "scan"))):
        expected = {method: metrics([{"outcome": case[outcome_key][method]} for case in cases]) for method in methods}
        if report[metric_key] != expected:
            raise ValueError("baseline metrics disagree with its individual outcomes")
    extras = sum(max(0, case["incident_count"] - 1) for case in cases)
    if report.get("extra_incidents_beyond_one_per_trial") != extras:
        raise ValueError("baseline extra-incident count disagrees with its cases")


def verified_json(folder: Path, filename: str, hashes: dict):
    """Verify one fixed-name evidence file against the saved capture manifest."""
    raw = (folder / filename).read_bytes()
    if hashlib.sha256(raw).hexdigest() != hashes.get(filename):
        raise ValueError(f"captured evidence changed: {folder.name}/{filename}")
    if filename.endswith(".jsonl"):
        return [json.loads(line) for line in raw.decode("utf-8").splitlines() if line.strip()]
    return json.loads(raw)


def remove_evidence(tcp: list[dict], ssh: list[dict], trial: dict, condition: str) -> tuple[list, list, dict]:
    """Select removals by original event time and ID, independent of decisions."""
    if condition not in CONDITIONS:
        raise ValueError("unknown missing-evidence condition")
    removed_tcp = []
    removed_ssh = []
    if condition in {"remove_one_ssh", "remove_two_ssh", "missing_ssh_source"}:
        count = {"remove_one_ssh": 1, "remove_two_ssh": 2, "missing_ssh_source": len(ssh)}[condition]
        removed_ssh = sorted(ssh, key=lambda event: (datetime.fromisoformat(event["timestamp"]), event["event_id"]))[:count]
    if condition in {"remove_one_probe", "remove_three_probes"}:
        probes = [event for event in tcp if event["destination_port"] in trial["probe_ports"]]
        count = 1 if condition == "remove_one_probe" else 3
        removed_tcp = sorted(probes, key=lambda event: (datetime.fromisoformat(event["timestamp"]), event["event_id"]))[:count]
    elif condition == "missing_tcp_source":
        removed_tcp = list(tcp)
    tcp_ids = {event["event_id"] for event in removed_tcp}
    ssh_ids = {event["event_id"] for event in removed_ssh}
    return ([event for event in tcp if event["event_id"] not in tcp_ids],
            [event for event in ssh if event["event_id"] not in ssh_ids],
            {"tcp": sorted(tcp_ids), "ssh": sorted(ssh_ids)})


def evaluate(folder: Path, output: Path) -> dict:
    protocol, freeze = verify_protocol(PROJECT)
    raw_report = (folder / "result.json").read_bytes()
    baseline = json.loads(raw_report)
    validate_baseline(baseline, protocol, freeze)
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    report = {"status": "incomplete", "conditions": list(CONDITIONS), "cases": [],
              "baseline_report_sha256": hashlib.sha256(raw_report).hexdigest(),
              "protocol_sha256": baseline["protocol_sha256"], "settings": protocol["settings"],
              "scope": "Offline observation removal on controlled local captures; no live delay or external validation",
              "errors": []}
    write_json(output / "method.json", {"conditions": list(CONDITIONS),
               "selection": "Earliest original timestamp then event ID; probe removals exclude the SSH listener port",
               "labels": "Original preassigned intent labels remain unchanged",
               "script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest()})
    try:
        for case in baseline["cases"]:
            original = folder / case["trial_id"]
            hashes = json.loads((original / "evidence_hashes.json").read_text())
            trial = verified_json(original, "trial_end.json", hashes)
            initial = verified_json(original, "trial.json", hashes)
            tcp = verified_json(original, "tcp.jsonl", hashes)
            ssh = verified_json(original, "ssh.jsonl", hashes)
            if (trial["condition"]["labels"] != case["labels"] or initial["condition"] != trial["condition"]
                    or trial["mode"] != "scored" or trial["trial_id"] != case["trial_id"]):
                raise ValueError("captured trial metadata does not match the baseline")
            if any(in_trial(event, trial, kind) for kind, events in (("tcp", tcp), ("ssh", ssh)) for event in events):
                raise ValueError("captured inputs include evidence outside the assigned trial")
            for condition in CONDITIONS:
                destination = output / case["trial_id"] / condition
                destination.mkdir(mode=0o700, parents=True)
                kept_tcp, kept_ssh, removed = remove_evidence(tcp, ssh, trial, condition)
                write_jsonl(destination / "tcp.jsonl", kept_tcp)
                write_jsonl(destination / "ssh.jsonl", kept_ssh)
                write_json(destination / "removed_ids.json", removed)
                replay = replay_evidence(destination, trial, protocol["settings"])
                predictions = {method: replay[method] for method in ("host_only", "network_only", "correlated")}
                if condition == "complete" and (predictions != case["predictions"] or replay["incident_count"] != case["incident_count"]):
                    raise ValueError("unmodified replay does not reproduce the recorded baseline")
                report["cases"].append({"trial_id": case["trial_id"], "condition": condition,
                    "labels": case["labels"], "predictions": predictions,
                    "removed_ids": removed, "retained_counts": {"tcp": len(kept_tcp), "ssh": len(kept_ssh)},
                    "removal_applied": bool(removed["tcp"] or removed["ssh"]),
                    "episode_outcomes": {method: classify(case["labels"]["ordered_episode"], detected)
                                         for method, detected in predictions.items()}})
        report["metrics"] = {condition: {method: metrics([
            {"outcome": case["episode_outcomes"][method]} for case in report["cases"] if case["condition"] == condition])
            for method in ("host_only", "network_only", "correlated")} for condition in CONDITIONS}
        report["status"] = "completed"
    except (OSError, ValueError, KeyError, sqlite3.Error, KeyboardInterrupt) as error:
        report["errors"].append(str(error) or "interrupted")
    finally:
        write_json(output / "result.json", report)
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture_directory", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        root = Path(tempfile.mkdtemp(prefix="ids-missing-evidence.", dir=Path.home()))
        report = evaluate(args.capture_directory.resolve(), root / "replays")
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f"Missing-evidence evaluation error: {error}\n")
    if report["status"] == "completed":
        for condition in CONDITIONS:
            values = report["metrics"][condition]["correlated"]
            print(f"{condition}: correlation TP={values['true_positive']} FP={values['false_positive']} "
                  f"FN={values['false_negative']} TN={values['true_negative']}")
    print(f"Missing-evidence evaluation {report['status']}: {len(report['cases'])} replays.")
    print(f"Report: {root / 'replays' / 'result.json'}")
    raise SystemExit(0 if report["status"] == "completed" else 1)


if __name__ == "__main__":
    main()

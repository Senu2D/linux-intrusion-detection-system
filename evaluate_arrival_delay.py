"""Evaluate receipt-order processing under fixed simulated source delays."""

import argparse
import hashlib
import json
import os
import tempfile
from datetime import timedelta
from pathlib import Path

from auth_events import load_events
from evaluate_detection import metrics
from evaluate_missing_evidence import validate_baseline, verified_json
from incident_correlation import SCAN_RULE, SSH_RULE, correlate_alerts, prepare_alerts
from paired_capture_evaluation import classify
from paired_capture_evidence import in_trial, verify_protocol, write_json, write_jsonl
from port_scan_detector import detect_port_scans, load_syn_events
from ssh_detector import detect_failures


PROJECT = Path(__file__).resolve().parent
PROTOCOL_PATH = PROJECT / "evaluation/arrival_delay_protocol.json"


def arrival_schedule(tcp: list, ssh: list, condition: dict) -> list[dict]:
    """Assign separate receipt timestamps without changing original event times."""
    arrivals = []
    for kind, events in (("tcp", tcp), ("ssh", ssh)):
        delay = condition[f"{kind}_delay_seconds"]
        if type(delay) is not int or delay < 0:
            raise ValueError("source delay must be a nonnegative integer")
        for event in events:
            arrivals.append({"kind": kind, "event": event,
                             "received_at": event.timestamp + timedelta(seconds=delay)})
    return sorted(arrivals, key=lambda item: (item["received_at"], item["event"].timestamp,
                                             item["kind"], item["event"].event_id))


def simulate(tcp: list, ssh: list, target_host: str, settings: dict,
             condition: dict, retention_seconds: int) -> dict:
    """Process arrivals one at a time; future observations never enter the cache."""
    if type(retention_seconds) is not int or retention_seconds < 1:
        raise ValueError("receipt retention must be a positive integer")
    cache = []
    emitted = set()
    predictions = {"host_only": False, "network_only": False, "correlated": False}
    first_decision_times = {method: None for method in predictions}
    trace = []
    decisions = []
    peak_cache = 0
    for arrival in arrival_schedule(tcp, ssh, condition):
        now = arrival["received_at"]
        oldest = now - timedelta(seconds=retention_seconds)
        expired = [item["event"].event_id for item in cache if item["received_at"] < oldest]
        cache = [item for item in cache if item["received_at"] >= oldest]
        cache.append(arrival)
        peak_cache = max(peak_cache, len(cache))
        received_ids = {item["event"].event_id for item in cache}
        current_tcp = sorted((item["event"] for item in cache if item["kind"] == "tcp"),
                             key=lambda event: (event.timestamp, event.event_id))
        current_ssh = sorted((item["event"] for item in cache if item["kind"] == "ssh"),
                             key=lambda event: (event.timestamp, event.event_id))
        scans = detect_port_scans(current_tcp, settings["scan_threshold"], settings["scan_window_seconds"])
        failures = detect_failures(current_ssh, settings["ssh_threshold"], settings["ssh_window_seconds"])
        incidents = correlate_alerts(prepare_alerts(scans, SCAN_RULE, "arrival scan"),
                                     prepare_alerts(failures, SSH_RULE, "arrival SSH"),
                                     {"127.0.0.1": target_host}, settings["correlation_window_seconds"])
        current = {"host_only": bool(failures), "network_only": bool(scans), "correlated": bool(incidents)}
        for method, detected in current.items():
            if detected and not predictions[method]:
                first_decision_times[method] = now.isoformat()
            predictions[method] = predictions[method] or detected
        for incident in incidents:
            if incident["incident_id"] in emitted:
                continue
            evidence_ids = {identity for alert in incident["alerts"] for identity in alert["evidence_ids"]}
            if not evidence_ids <= received_ids:
                raise ValueError("decision references evidence outside the received retained subset")
            evidence = [item["event"] for item in cache if item["event"].event_id in evidence_ids]
            final_event_time = max(event.timestamp for event in evidence)
            if final_event_time > now:
                raise ValueError("decision used a future event")
            decisions.append({"incident_id": incident["incident_id"], "decision_time": now.isoformat(),
                              "evidence_ids": sorted(evidence_ids), "final_evidence_event_time": final_event_time.isoformat(),
                              "simulated_receipt_delay_seconds": (now - final_event_time).total_seconds()})
            emitted.add(incident["incident_id"])
        trace.append({"event_id": arrival["event"].event_id, "source": arrival["kind"],
                      "event_time": arrival["event"].timestamp.isoformat(), "receipt_time": now.isoformat(),
                      "expired_ids": expired, "retained_count": len(cache), "current_predictions": current})
    return {"predictions": predictions, "first_decision_times": first_decision_times,
            "peak_retained_observations": peak_cache, "incident_decisions": decisions,
            "additional_incident_identities": max(0, len(emitted) - 1), "trace": trace}


def evaluate(capture: Path, output: Path) -> dict:
    detector_protocol, freeze = verify_protocol(PROJECT)
    method_bytes = PROTOCOL_PATH.read_bytes()
    method = json.loads(method_bytes)
    if method["version"] != 1:
        raise ValueError("expected arrival protocol version one")
    baseline_bytes = (capture / "result.json").read_bytes()
    baseline = json.loads(baseline_bytes)
    validate_baseline(baseline, detector_protocol, freeze)
    output.mkdir(mode=0o700, exist_ok=False)
    report = {"status": "incomplete", "experiment_kind": method["experiment_kind"],
              "baseline_sha256": hashlib.sha256(baseline_bytes).hexdigest(),
              "arrival_protocol_sha256": hashlib.sha256(method_bytes).hexdigest(),
              "detector_protocol_sha256": baseline["protocol_sha256"],
              "settings": baseline["settings"], "cases": [], "errors": [],
              "clock": "Logical clock; receipt and decision times are simulated, event times are original",
              "independent_external_validation": False}
    write_json(output / "method.json", method)
    write_json(output / "source_hashes.json", {name: hashlib.sha256((PROJECT / name).read_bytes()).hexdigest()
               for name in ("evaluate_arrival_delay.py", "evaluate_missing_evidence.py", "paired_capture_evidence.py",
                            "incident_correlation.py", "port_scan_detector.py", "ssh_detector.py", "auth_events.py")})
    try:
        for original in baseline["cases"]:
            source = capture / original["trial_id"]
            hashes = json.loads((source / "evidence_hashes.json").read_text())
            trial = verified_json(source, "trial_end.json", hashes)
            tcp_rows = verified_json(source, "tcp.jsonl", hashes)
            ssh_rows = verified_json(source, "ssh.jsonl", hashes)
            if trial["condition"]["labels"] != original["labels"] or trial["trial_id"] != original["trial_id"]:
                raise ValueError("captured trial and assigned labels differ from baseline")
            if any(in_trial(event, trial, kind) for kind, rows in (("tcp", tcp_rows), ("ssh", ssh_rows)) for event in rows):
                raise ValueError("captured event is outside its trial")
            trial_output = output / original["trial_id"]
            trial_output.mkdir(mode=0o700)
            write_jsonl(trial_output / "tcp.jsonl", tcp_rows)
            write_jsonl(trial_output / "ssh.jsonl", ssh_rows)
            tcp = load_syn_events(trial_output / "tcp.jsonl")
            ssh = load_events(trial_output / "ssh.jsonl")
            for condition in method["conditions"]:
                for policy in method["policies"]:
                    result = simulate(tcp, ssh, trial["target_host"], baseline["settings"], condition, policy["retention_seconds"])
                    if condition["id"] == "no_delay" and result["predictions"] != original["predictions"]:
                        raise ValueError("no-delay processing did not reproduce baseline predictions")
                    write_json(trial_output / f"{condition['id']}-{policy['id']}.json", result)
                    result.pop("trace")
                    report["cases"].append({"trial_id": original["trial_id"], "condition": condition["id"],
                        "policy": policy["id"], "labels": original["labels"], **result,
                        "episode_outcomes": {name: classify(original["labels"]["ordered_episode"], detected)
                                             for name, detected in result["predictions"].items()}})
        report["metrics"] = {condition["id"]: {policy["id"]: {name: metrics([
            {"outcome": case["episode_outcomes"][name]} for case in report["cases"]
            if case["condition"] == condition["id"] and case["policy"] == policy["id"]])
            for name in ("host_only", "network_only", "correlated")}
            for policy in method["policies"]} for condition in method["conditions"]}
        report["status"] = "completed"
    except (OSError, ValueError, KeyError, KeyboardInterrupt) as error:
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
        root = Path(tempfile.mkdtemp(prefix="ids-arrival-delay.", dir=Path.home()))
        report = evaluate(args.capture_directory.resolve(), root / "replays")
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f"Arrival evaluation error: {error}\n")
    for condition, policies in report.get("metrics", {}).items():
        for policy, methods in policies.items():
            values = methods["correlated"]
            print(f"{condition}/{policy}: TP={values['true_positive']} FP={values['false_positive']} "
                  f"FN={values['false_negative']} TN={values['true_negative']}")
    print(f"Arrival-delay simulation {report['status']}: {len(report['cases'])} replays.")
    print(f"Report: {root / 'replays' / 'result.json'}")
    raise SystemExit(0 if report["status"] == "completed" else 1)


if __name__ == "__main__":
    main()

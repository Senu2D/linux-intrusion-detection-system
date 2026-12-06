"""Run the predefined 18 local capture trials and report intent-labelled decisions."""

import argparse
import copy
import hashlib
import json
import os
import signal
import subprocess
import sys
import tempfile
from pathlib import Path

from evaluate_detection import metrics
from paired_capture_evidence import verify_protocol, write_json
from paired_capture_pilot import (PROJECT, collect_trial, fresh_source, interrupt_pilot,
                                  require_kali, utc_now)


def make_schedule(protocol: dict) -> list[dict]:
    """Preassign labels and unique sources before the first detector decision."""
    schedule = []
    used_sources = set()
    for repetition in range(1, protocol["scored_repetitions"] + 1):
        for condition in protocol["conditions"]:
            schedule.append({"trial_id": f"r{repetition:02d}-{condition['id']}",
                             "repetition": repetition, "condition_id": condition["id"],
                             "source_ip": fresh_source(used_sources),
                             "labels": copy.deepcopy(condition["labels"])})
    return schedule


def classify(label: bool, detected: bool) -> str:
    if label:
        return "true_positive" if detected else "false_negative"
    return "false_positive" if detected else "true_negative"


def summarize(schedule: list[dict], results: list[dict]) -> dict:
    """Score valid acquisitions only; expose missing trials and failed denominators."""
    planned = {trial["trial_id"]: trial for trial in schedule}
    if len(planned) != len(schedule):
        raise ValueError("duplicate planned trial ID")
    seen = set()
    cases = []
    failures = []
    extra_incidents = 0
    for result in results:
        trial_id = result["trial_id"]
        if trial_id not in planned or trial_id in seen:
            raise ValueError("unexpected or duplicate trial result")
        seen.add(trial_id)
        assigned = planned[trial_id]
        if result["status"] != "passed":
            failures.append({"trial_id": trial_id, "errors": result.get("errors", []),
                             "cleanup_errors": result.get("cleanup_errors", []),
                             "acquisition": result.get("acquisition")})
            continue
        if not result.get("included_in_scored_evaluation") or result.get("acquisition", {}).get("status") != "passed":
            raise ValueError("a scored success requires a valid acquisition and scored membership")
        replay = result["replay"]
        if replay["labels"] != assigned["labels"]:
            raise ValueError("result labels differ from preassigned labels")
        if replay["replay_save"]["saved"] != 0:
            raise ValueError("duplicate incidents added on replay")
        predictions = {method: replay[method] for method in ("host_only", "network_only", "correlated")}
        if any(type(value) is not bool for value in predictions.values()):
            raise ValueError("predictions must be booleans")
        labels = assigned["labels"]
        cases.append({"trial_id": trial_id, "condition_id": assigned["condition_id"],
                      "repetition": assigned["repetition"], "labels": labels,
                      "predictions": predictions,
                      "episode_outcomes": {method: classify(labels["ordered_episode"], detected)
                                           for method, detected in predictions.items()},
                      "source_outcomes": {"ssh": classify(labels["ssh"], predictions["host_only"]),
                                          "scan": classify(labels["scan"], predictions["network_only"])},
                      "incident_count": replay["incident_count"]})
        extra_incidents += max(0, replay["incident_count"] - 1)
    not_attempted = [trial["trial_id"] for trial in schedule if trial["trial_id"] not in seen]
    status = "completed" if not failures and not not_attempted else "incomplete"
    return {"status": status, "planned_trials": len(schedule), "attempted_trials": len(results),
            "valid_trials": len(cases), "failed_trials": len(failures),
            "not_attempted": not_attempted, "failures": failures, "cases": cases,
            "extra_incidents_beyond_one_per_trial": extra_incidents,
            "metric_scope": "Valid acquisitions only; failed and unattempted trials excluded and listed separately",
            "episode_metrics": {method: metrics([{"outcome": case["episode_outcomes"][method]} for case in cases])
                                for method in ("host_only", "network_only", "correlated")},
            "source_metrics": {source: metrics([{"outcome": case["source_outcomes"][source]} for case in cases])
                               for source in ("ssh", "scan")}}


def publish_report(folder: Path, report: dict) -> None:
    """Keep the last complete progress report if interrupted while publishing."""
    temporary = folder / "result.json.tmp"
    write_json(temporary, report)
    temporary.replace(folder / "result.json")


def execute_schedule(project: Path, folder: Path, protocol: dict, freeze: dict,
                     schedule: list[dict]) -> dict:
    results = []
    report_context = {"started_at": utc_now(), "protocol_version": protocol["protocol_version"],
                      "protocol_sha256": freeze["sha256"]["evaluation/paired_capture_protocol.json"],
                      "settings": protocol["settings"], "evidence_origin": protocol["evidence_origin"],
                      "independent_external_validation": False, "pilot_included": False}
    write_json(folder / "assignments.json", schedule)
    write_json(folder / "protocol.json", protocol)
    write_json(folder / "freeze.json", freeze)
    sources = ["paired_capture_evaluation.py", "paired_capture_pilot.py", "paired_capture_evidence.py",
               "ssh_journal_import.py", "tcp_connection_events.py", "incident_store.py", "evaluate_detection.py"]
    source_hashes = {name: hashlib.sha256((project / name).read_bytes()).hexdigest() for name in sources}
    write_json(folder / "runner_sources.json", source_hashes)
    report = {**report_context, **summarize(schedule, results)}
    publish_report(folder, report)
    try:
        for assigned in schedule:
            # The capture module checks frozen detector inputs again per trial. Check
            # the acquisition/scoring helpers too, so an edit cannot mix versions.
            for name, expected in source_hashes.items():
                if hashlib.sha256((project / name).read_bytes()).hexdigest() != expected:
                    raise ValueError(f"runner source changed during evaluation: {name}")
            trial_folder = folder / assigned["trial_id"]
            trial_folder.mkdir(mode=0o700)
            print(f"Trial {len(results) + 1}/{len(schedule)}: {assigned['trial_id']}", flush=True)
            # Preserve the attempted trial even if interruption prevents its result
            # file from being finalized. It must not be presented as unattempted.
            results.append({"trial_id": assigned["trial_id"], "status": "failed",
                            "errors": ["trial did not finalize; inspect its retained evidence"]})
            result = collect_trial(project, trial_folder, protocol, freeze,
                                   assigned["condition_id"], assigned["source_ip"], scored=True)
            result["trial_id"] = assigned["trial_id"]
            results[-1] = result
            report = {**report_context, **summarize(schedule, results)}
            publish_report(folder, report)
            if result.get("interrupted") or result.get("cleanup_errors"):
                # Never start another workload if interrupted or restoration failed.
                break
    except (OSError, ValueError, subprocess.SubprocessError, KeyboardInterrupt) as error:
        report = {**report_context, **summarize(schedule, results)}
        report["runner_error"] = str(error) or "interrupted"
        report["status"] = "incomplete"
    report["finished_at"] = utc_now()
    publish_report(folder, report)
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    signal.signal(signal.SIGTERM, interrupt_pilot)
    try:
        protocol, freeze = verify_protocol(PROJECT)
        require_kali()
        os.umask(0o077)
        subprocess.run(["sudo", "-v"], check=True, timeout=120)
        folder = Path(tempfile.mkdtemp(prefix="ids-paired-evaluation.", dir=Path.home())).resolve()
        print(f"Evaluation files: {folder}", flush=True)
        report = execute_schedule(PROJECT, folder, protocol, freeze, make_schedule(protocol))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, KeyboardInterrupt) as error:
        parser.exit(1, f"Paired evaluation error: {error}\n")
    for method, values in report["episode_metrics"].items():
        print(f"{method}: TP={values['true_positive']} FP={values['false_positive']} "
              f"FN={values['false_negative']} TN={values['true_negative']}")
    print(f"Paired capture evaluation {report['status']}: {report['valid_trials']}/{report['planned_trials']} "
          f"valid trials; {report['failed_trials']} failed trials.")
    print(f"Report: {folder / 'result.json'}")
    raise SystemExit(0 if report["status"] == "completed" else 1)


if __name__ == "__main__":
    main()

"""Validate captured pilot evidence before replaying the existing IDS rules."""

import hashlib
import json
import re
import sqlite3
from collections import Counter
from contextlib import closing
from datetime import datetime
from pathlib import Path

from auth_events import load_events
from evaluate_detection import DEFAULT_SETTINGS
from incident_correlation import SCAN_RULE, SSH_RULE, correlate_alerts, prepare_alerts
from incident_store import save_incidents
from port_scan_detector import detect_port_scans, load_syn_events
from ssh_detector import detect_failures
from ssh_journal_import import read_failures
from tcp_connection_events import parse_observation


FROZEN_FILES = {
    "evaluation/paired_capture_protocol.json", "PAIRED_EVALUATION_PLAN.md",
    "ssh_detector.py", "auth_events.py", "port_scan_detector.py", "incident_correlation.py",
}


def write_json(path: Path, value) -> None:
    path.write_text(json.dumps(value, indent=2, allow_nan=False) + "\n", encoding="utf-8")


def write_jsonl(path: Path, values: list[dict]) -> None:
    path.write_text("".join(json.dumps(value) + "\n" for value in values), encoding="utf-8")


def verify_protocol(project: Path) -> tuple[dict, dict]:
    """Fail before privilege requests or traffic if reviewed inputs changed."""
    freeze = json.loads((project / "evaluation/paired_capture_freeze.json").read_text())
    if set(freeze["sha256"]) != FROZEN_FILES:
        raise ValueError("freeze manifest does not contain the six reviewed inputs")
    for name, expected in freeze["sha256"].items():
        if hashlib.sha256((project / name).read_bytes()).hexdigest() != expected:
            raise ValueError(f"frozen input changed: {name}; retain and revise the protocol")
    protocol = json.loads((project / "evaluation/paired_capture_protocol.json").read_text())
    if protocol["settings"] != DEFAULT_SETTINGS or protocol["protocol_version"] != 1:
        raise ValueError("pilot requires the reviewed version-one default settings")
    if protocol["workload"]["destination_ip"] != "127.0.0.1":
        raise ValueError("pilot destination must be IPv4 loopback")
    return protocol, freeze


def select_condition(protocol: dict, name: str) -> dict:
    for condition in protocol["conditions"]:
        if condition["id"] == name:
            return condition
    raise ValueError(f"unknown condition: {name}")


def in_trial(event: dict, trial: dict, kind: str) -> str | None:
    """Return an exclusion reason; preserve raw files even for excluded events."""
    observed = datetime.fromisoformat(event["timestamp"])
    if not datetime.fromisoformat(trial["started_at"]) <= observed <= datetime.fromisoformat(trial["ended_at"]):
        return "outside_trial_bounds"
    if event["source_ip"] != trial["source_ip"]:
        return "other_source"
    if kind == "tcp" and (event["destination_ip"] != "127.0.0.1" or event["interface"] != "lo"):
        return "other_destination_or_interface"
    if kind == "ssh" and event["target_host"] != trial["target_host"]:
        return "other_host"
    return None


def normalize_evidence(folder: Path, trial: dict) -> dict:
    kept = {"tcp": [], "ssh": []}
    exclusions = []
    references = []
    for line_number, line in enumerate((folder / "tcpdump.txt").read_text().splitlines(), 1):
        if not line.strip():
            continue
        event = parse_observation(line, "lo")
        if event is None:
            continue
        reason = in_trial(event, trial, "tcp")
        if reason:
            exclusions.append({"file": "tcpdump.txt", "line": line_number, "reason": reason})
        else:
            kept["tcp"].append(event)
            references.append({"event_id": event["event_id"], "file": "tcpdump.txt", "line": line_number})
    for event in read_failures(folder / "journal.jsonl"):
        reason = in_trial(event, trial, "ssh")
        if reason:
            exclusions.append({"event_id": event["event_id"], "reason": reason})
        else:
            kept["ssh"].append(event)
            references.append({"event_id": event["event_id"], "file": "journal.jsonl", "journal_cursor": event["event_id"]})
    write_jsonl(folder / "tcp.jsonl", kept["tcp"])
    write_jsonl(folder / "ssh.jsonl", kept["ssh"])
    write_json(folder / "references.json", references)
    write_json(folder / "exclusions.json", exclusions)
    return kept


def check_acquisition(events: dict, trial: dict, protocol: dict, capture_log: str) -> dict:
    """Use planned actions and capture facts, never detector predictions, for validity."""
    errors = []
    drops = re.findall(r"^(\d+) packets dropped by kernel\s*$", capture_log, re.MULTILINE)
    if len(drops) != 1 or int(drops[0]) != 0:
        errors.append("capture must report zero kernel drops")
    steps = trial["condition"]["steps"]
    workload = protocol["workload"]
    expected_ports = set(trial["probe_ports"]) if "scan" in steps else set()
    probe_counts = Counter(event["destination_port"] for event in events["tcp"]
                           if event["destination_port"] in trial["probe_ports"])
    if probe_counts != Counter({port: 1 for port in expected_ports}):
        errors.append("captured probe counts do not match the assigned workload")
    expected_ssh = workload["rejected_password_count"] if "ssh" in steps else 0
    if len(events["ssh"]) != expected_ssh or len({e["event_id"] for e in events["ssh"]}) != expected_ssh:
        errors.append("unique SSH failures do not match the assigned workload")
    ssh_syns = sum(event["destination_port"] == trial["ssh_port"] for event in events["tcp"])
    if ("ssh" in steps) != (ssh_syns > 0):
        errors.append("SSH SYN evidence does not match the assigned workload")
    unexpected = [event for event in events["tcp"] if event["destination_port"] not in expected_ports | {trial["ssh_port"]}]
    if unexpected:
        errors.append("unexpected destination ports from the trial source")
    actions = trial["actions"]
    if [action["step"] for action in actions] != steps:
        errors.append("actions do not match the predefined order")
    for index, action in enumerate(actions):
        if action["elapsed_seconds"] < 0:
            errors.append("negative monotonic duration")
        limit_field = "probe_duration_limit_seconds" if action["step"] == "scan" else f"{action['step']}_duration_limit_seconds"
        limit = workload.get(limit_field)
        if limit is not None and action["elapsed_seconds"] > limit:
            errors.append(f"{action['step']} action exceeded its duration limit")
        if index and action["start_monotonic"] - actions[index - 1]["end_monotonic"] > workload["inter_step_start_limit_seconds"]:
            errors.append("inter-step start exceeded its limit")
        if action["step"] == "ssh" and action.get("client_returncode") != 255:
            errors.append("SSH client did not finish with the expected rejection status")
    if events["ssh"]:
        times = [datetime.fromisoformat(e["timestamp"]) for e in events["ssh"]]
        if (max(times) - min(times)).total_seconds() > workload["ssh_duration_limit_seconds"]:
            errors.append("recorded failures exceed the SSH duration limit")
    probe_times = [datetime.fromisoformat(event["timestamp"]) for event in events["tcp"]
                   if event["destination_port"] in expected_ports]
    if probe_times and (max(probe_times) - min(probe_times)).total_seconds() > workload["probe_duration_limit_seconds"]:
        errors.append("recorded probes exceed the probe duration limit")
    return {"status": "failed" if errors else "passed", "errors": errors,
            "probe_syns": sum(probe_counts.values()), "ssh_syns": ssh_syns,
            "ssh_failures": len(events["ssh"]), "kernel_drops": int(drops[0]) if len(drops) == 1 else None}


def replay_evidence(folder: Path, trial: dict, settings: dict) -> dict:
    """Read raw-derived inputs, write only an isolated per-trial incident database."""
    scan = detect_port_scans(load_syn_events(folder / "tcp.jsonl"), settings["scan_threshold"], settings["scan_window_seconds"])
    ssh = detect_failures(load_events(folder / "ssh.jsonl"), settings["ssh_threshold"], settings["ssh_window_seconds"])
    incidents = correlate_alerts(prepare_alerts(scan, SCAN_RULE, "pilot scan"),
                                 prepare_alerts(ssh, SSH_RULE, "pilot SSH"),
                                 {"127.0.0.1": trial["target_host"]}, settings["correlation_window_seconds"])
    for name, value in (("scan_alerts.json", scan), ("ssh_alerts.json", ssh), ("incidents.json", incidents)):
        write_json(folder / name, value)
    database = folder / "incidents.sqlite3"
    if database.exists():
        raise ValueError("pilot replay destination must be a new per-trial database")
    first = save_incidents(database, incidents)
    second = save_incidents(database, incidents)
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as connection:
        count = connection.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
    if second["saved"] != 0 or count != len(incidents):
        raise ValueError("incident replay added duplicates")
    return {"host_only": bool(ssh), "network_only": bool(scan), "correlated": bool(incidents),
            "incident_count": count, "first_save": first, "replay_save": second,
            "labels": trial["condition"]["labels"],
            "included_in_scored_evaluation": trial.get("mode") == "scored"}

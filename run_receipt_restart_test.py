"""Force a same-boot worker restart and verify durable receipt recovery/replay."""

import argparse
import hashlib
import json
import os
import queue
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import closing
from pathlib import Path

from evaluate_missing_evidence import validate_baseline, verified_json
from paired_capture_evidence import in_trial, verify_protocol, write_json
from run_live_delivery_test import PROJECT, Worker, delivery_schedule


class DurableWorker(Worker):
    """Reuse bounded acknowledgements/cleanup with the persistent worker command."""

    def __init__(self, target_host: str, database: Path, log):
        self.process = subprocess.Popen([sys.executable, "-B", str(PROJECT / "durable_receipt_processor.py"),
                                         "--target-host", target_host, "--db", str(database)],
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log,
                                        text=True, encoding="utf-8", bufsize=1)
        self.messages = queue.Queue()
        self.reader = threading.Thread(target=self.read_output, daemon=True)
        self.reader.start()


def worker_phase(folder: Path, database: Path, target: str, items: list[dict],
                 replay: bool = False, crash_after_ack: bool = False) -> dict:
    worker = None
    result = {"status": "incomplete", "acknowledgements": [], "errors": []}
    try:
        with (folder / "worker.log").open("w", encoding="utf-8") as log:
            try:
                worker = DurableWorker(target, database, log)
                result["ready"] = worker.receive("ready")
                for item in items:
                    message = {"kind": item["kind"], "record": item["record"], "sent_monotonic": time.monotonic()}
                    worker.process.stdin.write(json.dumps(message) + "\n")
                    worker.process.stdin.flush()
                    ack = worker.receive("duplicate" if replay else "receipt")
                    if ack["event_id"] != item["record"]["event_id"]:
                        raise ValueError("acknowledgement ID differs from the submitted observation")
                    if not replay and ack.get("committed_before_acknowledgement") is not True:
                        raise ValueError("receipt was not committed before acknowledgement")
                    result["acknowledgements"].append(ack)
                    write_json(folder / "acknowledgements.json", result["acknowledgements"])
                if crash_after_ack:
                    worker.process.kill()  # Abrupt process termination after a known commit.
                    worker.process.wait(timeout=5)
                    result["termination"] = "forced_kill_after_commit_ack"
                    result["returncode"] = worker.process.returncode
                else:
                    worker.process.stdin.close()
                    result["summary"] = worker.receive("finished")
                    worker.process.wait(timeout=5)
                    if worker.process.returncode != 0:
                        raise ValueError("persistent worker did not exit successfully")
                result["status"] = "completed"
            finally:
                if worker is not None:
                    worker.stop()
    except (OSError, ValueError, subprocess.SubprocessError, KeyboardInterrupt) as error:
        result["errors"].append(str(error) or "interrupted")
    finally:
        write_json(folder / "result.json", result)
    return result


def run(capture: Path, output: Path) -> dict:
    protocol, freeze = verify_protocol(PROJECT)
    baseline = json.loads((capture / "result.json").read_bytes())
    validate_baseline(baseline, protocol, freeze)
    original = baseline["cases"][0]
    source = capture / original["trial_id"]
    hashes = json.loads((source / "evidence_hashes.json").read_text())
    trial = verified_json(source, "trial_end.json", hashes)
    tcp = verified_json(source, "tcp.jsonl", hashes)
    ssh = verified_json(source, "ssh.jsonl", hashes)
    if trial["trial_id"] != "r01-scan_then_ssh" or trial["condition"]["labels"] != original["labels"]:
        raise ValueError("restart test requires the original positive smoke capture")
    if any(in_trial(event, trial, kind) for kind, rows in (("tcp", tcp), ("ssh", ssh)) for event in rows):
        raise ValueError("observation lies outside its assigned capture")
    scheduled = delivery_schedule(tcp, ssh, 0, 0)
    failures = 0
    split = None
    for index, item in enumerate(scheduled):
        failures += item["kind"] == "ssh"
        if failures == 4:
            split = index + 1
            break
    if split is None or len(ssh) != 6 or len(scheduled) != 13:
        raise ValueError("expected the 13-observation capture with six SSH failures")
    output.mkdir(mode=0o700, exist_ok=False)
    database = output / "receipt.sqlite3"
    method = {"kind": "same_boot_durable_receipt_restart_smoke_test", "retention_seconds": [30, 120],
              "crash_boundary": "after acknowledgement of the fourth SSH failure",
              "scope": "One historical positive capture, three processes, private SQLite; no reboot or production integration"}
    write_json(output / "method.json", method)
    write_json(output / "input.json", {"trial": trial, "tcp": tcp, "ssh": ssh})
    sources = ["run_receipt_restart_test.py", "durable_receipt_processor.py", "live_receipt_processor.py",
               "run_live_delivery_test.py", "incident_correlation.py", "ssh_detector.py", "port_scan_detector.py"]
    write_json(output / "source_hashes.json", {name: hashlib.sha256((PROJECT / name).read_bytes()).hexdigest() for name in sources})
    report = {"status": "incomplete", "method": method, "phases": [], "errors": []}
    phases = (("before_restart", scheduled[:split], False, True),
              ("after_restart", scheduled[split:], False, False),
              ("duplicate_replay", scheduled, True, False))
    try:
        for name, items, replay, crash in phases:
            print(f"Receipt restart check: {name}", flush=True)
            phase = output / name
            phase.mkdir(mode=0o700)
            result = worker_phase(phase, database, trial["target_host"], items, replay, crash)
            report["phases"].append({"phase": name, **result})
            if result["status"] != "completed":
                raise ValueError(f"{name} did not complete; evidence retained")
        before, after, replay = report["phases"]
        if any(state["ever_detected"] for ack in before["acknowledgements"] for state in ack["policies"].values()):
            raise ValueError("unexpected incident before the fifth SSH failure")
        if after["ready"]["restored"]["stored_observations"] != split:
            raise ValueError("restart did not recover all committed observations")
        for phase in (after, replay):
            summary = phase["summary"]
            if (summary["stored_observations"] != 13 or summary["stored_policy_decisions"] != 2
                    or summary["incident_counts"] != {"30": 1, "120": 1}):
                raise ValueError("restart/replay counts differ from one durable decision per policy")
        if any(ack["new_observations"] or ack["new_decisions"] or ack["receipt_age_refreshed"] for ack in replay["acknowledgements"]):
            raise ValueError("replay changed counts or refreshed receipt ages")
        with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True)) as connection:
            integrity = connection.execute("PRAGMA integrity_check").fetchone()[0]
        if integrity != "ok":
            raise ValueError("SQLite integrity check failed")
        report.update(status="passed", stored_observations=13, stored_policy_decisions=2, duplicate_acknowledgements=13,
                      sqlite_integrity=integrity)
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
        root = Path(tempfile.mkdtemp(prefix="ids-receipt-restart.", dir=Path.home()))
        print(f"Restart test files: {root}", flush=True)
        result = run(args.capture_directory.resolve(), root / "checks")
    except (OSError, ValueError, KeyError, sqlite3.Error, KeyboardInterrupt) as error:
        parser.exit(1, f"Receipt restart error: {error}\n")
    if result["status"] == "passed":
        print("Durable receipt restart check passed: state recovered; replay added no observations or incidents.")
    else:
        print("Durable receipt restart check incomplete; inspect the retained report.")
    print(f"Report: {root / 'checks' / 'result.json'}")
    raise SystemExit(0 if result["status"] == "passed" else 1)


if __name__ == "__main__":
    main()

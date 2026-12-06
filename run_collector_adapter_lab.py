"""Verify bounded collector-schema reads, checkpoint recovery, and source-owner access."""

import argparse
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
from contextlib import closing
from pathlib import Path
from uuid import UUID

from collector_receipt_adapter import INSTALLED, checkpoint, poll, source_batch
from durable_receipt_processor import DurableReceiptProcessor
from evaluate_missing_evidence import validate_baseline, verified_json
from paired_capture_evidence import verify_protocol, write_json
from ssh_journal_collector import SCHEMA as SSH_SCHEMA
from tcp_observation_store import SCHEMA as TCP_SCHEMA


PROJECT = Path(__file__).resolve().parent


def create_sources(folder: Path, tcp: list[dict], ssh: list[dict]) -> dict:
    """Make labelled lab copies in actual collector schemas, preserving event IDs."""
    paths = {"tcp": folder / "tcp.sqlite3", "ssh": folder / "ssh.sqlite3"}
    with closing(sqlite3.connect(paths["tcp"])) as database, database:
        database.executescript(TCP_SCHEMA)
        for record in tcp:
            database.execute("INSERT INTO tcp_observations VALUES (?,?,?,?)",
                             (record["event_id"], record["timestamp"], int(time.time()), json.dumps(record)))
    with closing(sqlite3.connect(paths["ssh"])) as database, database:
        database.executescript(SSH_SCHEMA)
        database.execute("INSERT INTO checkpoint VALUES (1,'adapter-schema-lab',NULL)")
        for record in ssh:
            database.execute("INSERT INTO failures VALUES (?,?,?,?)",
                             (record["event_id"], record["timestamp"], record["source_ip"], record["target_host"]))
    return paths


def run(capture: Path, output: Path, installed_reads: bool) -> dict:
    protocol, freeze = verify_protocol(PROJECT)
    baseline = json.loads((capture / "result.json").read_bytes())
    validate_baseline(baseline, protocol, freeze)
    first = baseline["cases"][0]
    original = capture / first["trial_id"]
    hashes = json.loads((original / "evidence_hashes.json").read_text())
    trial = verified_json(original, "trial_end.json", hashes)
    tcp = verified_json(original, "tcp.jsonl", hashes)
    ssh = verified_json(original, "ssh.jsonl", hashes)
    if trial["trial_id"] != "r01-scan_then_ssh" or len(tcp) != 7 or len(ssh) != 6:
        raise ValueError("expected the known 13-observation positive capture")
    boot = str(UUID(Path("/proc/sys/kernel/random/boot_id").read_text().strip()))
    output.mkdir(mode=0o700, exist_ok=False)
    paths = create_sources(output, tcp, ssh)
    initial_hashes = {kind: hashlib.sha256(path.read_bytes()).hexdigest() for kind, path in paths.items()}
    state = output / "adapter.sqlite3"
    write_json(output / "input.json", {"trial": trial, "tcp": tcp, "ssh": ssh})
    write_json(output / "method.json", {"kind": "bounded_collector_adapter_schema_lab", "batch_size_per_source": 4,
               "source_filter": trial["source_ip"], "installed_reads_requested": installed_reads,
               "scope": "Read-only collector-schema lab copies plus optional installed-owner access checks; no running-service changes"})
    source_names = ["collector_batch_reader.py", "collector_receipt_adapter.py", "run_collector_adapter_lab.py",
                    "durable_receipt_processor.py", "live_receipt_processor.py"]
    write_json(output / "source_hashes.json", {name: hashlib.sha256((PROJECT / name).read_bytes()).hexdigest() for name in source_names})
    result = {"status": "incomplete", "passes": [], "errors": [], "installed_reads_verified": False}
    processor = None
    try:
        processor = DurableReceiptProcessor(state, trial["target_host"], protocol["settings"], boot)
        def interrupt_after_commit(*_args):
            raise RuntimeError("lab interruption after target commit before checkpoint")
        try:
            poll(processor, paths, trial["source_ip"], after_commit=interrupt_after_commit)
        except RuntimeError as error:
            result["commit_gap"] = {"error": str(error), "state": processor.summary(),
                                     "checkpoint": checkpoint(processor, "tcp")}
        else:
            raise ValueError("commit-gap fault was not exercised")
        if result["commit_gap"]["state"]["stored_observations"] != 1 or result["commit_gap"]["checkpoint"]["cursor"] != 0:
            raise ValueError("commit-gap setup did not retain the expected target/checkpoint state")
        processor.close()
        processor = None
        for number in range(1, 5):
            command = [sys.executable, "-B", str(PROJECT / "collector_receipt_adapter.py"),
                       "--tcp-db", str(paths["tcp"]), "--ssh-db", str(paths["ssh"]), "--state-db", str(state),
                       "--source", trial["source_ip"], "--target-host", trial["target_host"], "--batch-size", "4"]
            response = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", timeout=20)
            if response.returncode or response.stderr.strip():
                raise ValueError(response.stderr.strip() or "adapter subprocess failed")
            batch = json.loads(response.stdout)
            result["passes"].append(batch)
            write_json(output / f"pass-{number}.json", batch)
            if batch["rows_read"] == 0:
                break
        if result["passes"][-1]["rows_read"] != 0:
            raise ValueError("bounded passes did not drain the controlled lab inputs")
        final = result["passes"][-1]["state"]
        if final["stored_observations"] != 13 or final["stored_policy_decisions"] != 2:
            raise ValueError("adapter did not store 13 observations and one decision per policy")
        if sum(batch["duplicates"] for batch in result["passes"]) != 1:
            raise ValueError("commit-gap recovery must retry exactly the already committed observation")
        for kind, path in paths.items():
            if hashlib.sha256(path.read_bytes()).hexdigest() != initial_hashes[kind]:
                raise ValueError("adapter changed a source database")
        result["source_hashes_before_after"] = initial_hashes
        if installed_reads:
            subprocess.run(["sudo", "-v"], check=True, timeout=120)
            verified = {}
            empty = {"cursor": 0, "event_id": "", "anchor_digest": ""}
            for kind, (_, path) in INSTALLED.items():
                batch = source_batch(path, kind, trial["source_ip"], 1, empty, True)
                verified[kind] = {"read_succeeded": True, "matching_rows": len(batch["rows"]),
                                  "descriptor": batch["descriptor"]}
            result.update(installed_reads_verified=True, installed_reads=verified)
        result.update(status="passed", stored_observations=13, stored_policy_decisions=2,
                      commit_gap_duplicates=1, sources_unchanged=True)
    except (OSError, ValueError, KeyError, sqlite3.Error, subprocess.SubprocessError, KeyboardInterrupt) as error:
        result["errors"].append(str(error) or "interrupted")
    finally:
        if processor is not None:
            processor.close()
        write_json(output / "result.json", result)
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture_directory", type=Path)
    parser.add_argument("--check-installed-reads", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        root = Path(tempfile.mkdtemp(prefix="ids-collector-adapter.", dir=Path.home()))
        print(f"Adapter lab files: {root}", flush=True)
        result = run(args.capture_directory.resolve(), root / "checks", args.check_installed_reads)
    except (OSError, ValueError, KeyError, sqlite3.Error) as error:
        parser.exit(1, f"Adapter lab error: {error}\n")
    if result["status"] == "passed":
        print("Collector adapter lab passed: 13 observations, two policy decisions; checkpoints resumed without source changes.")
        if result["installed_reads_verified"]:
            print("Installed collector reads passed: source-owner access only; no service changes.")
    else:
        print("Collector adapter lab incomplete; inspect the retained report.")
    print(f"Report: {root / 'checks' / 'result.json'}")
    raise SystemExit(0 if result["status"] == "passed" else 1)


if __name__ == "__main__":
    main()

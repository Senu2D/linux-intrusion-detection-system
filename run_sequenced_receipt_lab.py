"""Verify sequenced source acknowledgements against the durable receipt worker."""

import argparse
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
from contextlib import closing
from pathlib import Path

from collector_sequence import compact, initialize
from run_collector_adapter_lab import create_sources


PROJECT = Path(__file__).resolve().parent


def run(folder):
    input_path = PROJECT / "evaluation/paired_baseline/kali_collector_adapter/input.json"
    reviewed = json.loads((PROJECT / "evaluation/paired_baseline/collector_adapter_review.json").read_bytes())
    if reviewed["status"] != "passed" or hashlib.sha256(input_path.read_bytes()).hexdigest() != reviewed["output_sha256"]["input.json"]:
        raise ValueError("expected the previously reviewed capture input")
    inputs = json.loads(input_path.read_bytes())
    (folder / "input.json").write_bytes(input_path.read_bytes())
    paths = create_sources(folder, inputs["tcp"], inputs["ssh"])
    for kind, path in paths.items():
        with closing(sqlite3.connect(path)) as db:
            initialize(db, kind)
            table = "tcp_observations" if kind == "tcp" else "failures"
            try:
                with db:
                    db.execute(f"DELETE FROM {table}")
            except sqlite3.IntegrityError:
                pass
            else:
                raise ValueError("pending source retention was not blocked")
    target = folder / "receipt.sqlite3"
    command = [sys.executable, "-B", str(PROJECT / "sequenced_receipt_adapter.py"),
               "--tcp-db", str(paths["tcp"]), "--ssh-db", str(paths["ssh"]),
               "--state-db", str(target), "--target-host", inputs["trial"]["target_host"]]
    failed = subprocess.run([*command, "--lab-exit-after-first-commit"], capture_output=True, text=True, timeout=20)
    (folder / "interruption.log").write_text(failed.stderr, encoding="utf-8")
    if failed.returncode != 17 or failed.stdout or failed.stderr:
        raise ValueError("expected deliberate worker exit after first durable commit")
    with closing(sqlite3.connect(target.as_uri() + "?mode=ro", uri=True)) as db:
        first = db.execute("SELECT event_id,receipt_monotonic FROM observations").fetchall()
        if len(first) != 1 or db.execute("SELECT COUNT(*) FROM sequence_receipts").fetchone() != (0,):
            raise ValueError("interruption did not preserve the expected target/provenance gap")
    result = {"status": "incomplete", "fault_exit_code": 17, "initial_committed_receipt": first[0], "passes": [],
              "scope": "One historical capture in disposable enrolled schema copies; same-boot worker restart; no installed service changes"}
    # Retain intermediate evidence so review can distinguish commits from source ack.
    for kind, path in paths.items():
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
            if db.execute("SELECT acknowledged FROM delivery_source").fetchone() != (0,):
                raise ValueError("source acknowledged before destination progress was recorded")
    for index in range(1, 5):
        response = subprocess.run(command, capture_output=True, text=True, timeout=20)
        (folder / f"pass-{index}.stderr").write_text(response.stderr, encoding="utf-8")
        if response.returncode or response.stderr:
            raise ValueError(response.stderr or "adapter subprocess failed")
        batch = json.loads(response.stdout)
        (folder / f"pass-{index}.json").write_text(json.dumps(batch, indent=2) + "\n", encoding="utf-8")
        result["passes"].append(batch)
        if not batch["receipts"]:
            break
    if [(p["new_observations"], p["duplicates"]) for p in result["passes"]] != [(7, 1), (5, 0), (0, 0)]:
        raise ValueError("unexpected bounded drainage or commit-gap retry")
    if result["passes"][-1]["state"]["stored_observations"] != 13 or result["passes"][-1]["state"]["stored_policy_decisions"] != 2:
        raise ValueError("expected 13 observations and one incident decision per retention policy")
    with closing(sqlite3.connect(target.as_uri() + "?mode=ro", uri=True)) as db:
        if db.execute("SELECT receipt_monotonic FROM observations WHERE event_id=?", (first[0][0],)).fetchone() != (first[0][1],):
            raise ValueError("duplicate retry refreshed receipt age")
        if db.execute("SELECT COUNT(*) FROM sequence_receipts").fetchone() != (13,):
            raise ValueError("missing durable source provenance")
    result["source_cleanup"] = {}
    for kind, path in paths.items():
        table = "tcp_observations" if kind == "tcp" else "failures"
        with closing(sqlite3.connect(path)) as db:
            removed = compact(db)
            with db:
                deleted = db.execute(f"DELETE FROM {table}").rowcount
            count = len(inputs[kind])
            if removed != count or deleted != count:
                raise ValueError("acknowledged retention failed")
            result["source_cleanup"][kind] = {"compacted": removed, "source_rows_deleted": deleted,
                "binding": db.execute("SELECT identity,kind,acknowledged FROM delivery_source").fetchone()}
    result["source_hashes"] = {name: hashlib.sha256((PROJECT / name).read_bytes()).hexdigest() for name in (
        "collector_sequence.py", "sequenced_receipt_adapter.py", "durable_receipt_processor.py",
        "live_receipt_processor.py", "run_sequenced_receipt_lab.py", "run_collector_adapter_lab.py")}
    result["status"] = "passed"
    return result


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    os.umask(0o077)
    folder = Path(tempfile.mkdtemp(prefix="ids-sequenced-receipt.", dir=Path.home()))
    result = {"status": "incomplete"}
    try:
        result = run(folder)
    except (OSError, ValueError, KeyError, sqlite3.Error, subprocess.SubprocessError) as error:
        result["error"] = str(error)
    finally:
        (folder / "result.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"Report: {folder / 'result.json'}")
    if result["status"] != "passed":
        raise SystemExit("Sequenced receipt lab incomplete; inspect the retained report.")
    print("Sequenced receipt lab passed: 13 observations, two policy decisions, one retry; source acknowledgement followed durable storage.")


if __name__ == "__main__":
    main()

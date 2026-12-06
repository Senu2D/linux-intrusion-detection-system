"""Exercise durable pause/retry with simulated low space and real private SQLite."""

import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path

from admission_control import AdmissionWriter
from collector_sequence import acknowledge, compact, read_pending
from queue_backlog import install_limits
from run_backlog_health_lab import create


def example(kind, number):
    record = {"event_id": f"admission-{kind}-{number}", "timestamp": "2026-01-01T00:00:00+00:00", "source_ip": "127.0.0.2"}
    if kind == "ssh":
        return {**record, "target_host": "lab-kali", "outcome": "failure"}
    return {**record, "destination_ip": "127.0.0.1", "source_port": 40000 + number,
            "destination_port": 2223, "event_type": "tcp_syn", "interface": "lo"}


def exercise(folder, kind):
    source, status = folder / f"{kind}.sqlite3", folder / f"{kind}.status.json"
    with closing(create(source, kind)) as db:
        install_limits(db, 1, 8192)
    injected_low = [True]
    def probe(path):
        return 0 if injected_low[0] else shutil.disk_usage(path).free
    snapshots = {}
    writer = AdmissionWriter(source, status, kind, reserve_bytes=4096, space_probe=probe)
    try:
        low = writer.submit(example(kind, 1))
        assert low["state"] == "paused" and low["reason"] == "low_disk_space"
        snapshots["low_space"] = json.loads(status.read_bytes())
        assert writer.database.execute("SELECT COUNT(*) FROM delivery_events").fetchone() == (0,)
        try:
            writer.submit(example(kind, 2))
        except ValueError:
            pass
        else:
            raise ValueError("writer consumed new input while paused")
    finally:
        writer.close()
    injected_low[0] = False
    # Reopen the writer to prove the pending event is read from its checkpoint.
    writer = AdmissionWriter(source, status, kind, reserve_bytes=4096, space_probe=probe)
    try:
        assert writer.state["pending"]["record"]["event_id"] == example(kind, 1)["event_id"]
        assert writer.retry()["reason"] == "stored"
        first_batch = read_pending(writer.database)
        assert writer.submit(example(kind, 1))["reason"] == "duplicate"
        assert read_pending(writer.database) == first_batch
        full = writer.submit(example(kind, 2))
        assert full["state"] == "paused" and full["reason"] == "queue_budget_reached"
        snapshots["queue_full"] = json.loads(status.read_bytes())
        with closing(sqlite3.connect(folder / f"{kind}.sink.sqlite3")) as sink:
            sink.execute("CREATE TABLE received(event_id TEXT PRIMARY KEY,payload TEXT NOT NULL)")
            with sink:
                sink.executemany("INSERT INTO received VALUES (?,?)", [(r["event_id"], r["payload"]) for r in first_batch["rows"]])
        acknowledge(writer.database, first_batch)
        assert compact(writer.database) == 1
        table = "tcp_observations" if kind == "tcp" else "failures"
        with writer.database:
            writer.database.execute(f"DELETE FROM {table}")
        assert writer.retry()["reason"] == "stored"
        snapshots["recovered"] = json.loads(status.read_bytes())
        assert snapshots["recovered"]["pending"] is None
        assert snapshots["recovered"]["counts"] == {"stored": 2, "duplicates": 1, "pauses": 2, "errors": 0}
        final = read_pending(writer.database)
        assert final["after"] == 1 and final["rows"][0]["sequence"] == 2
        assert final["rows"][0]["event_id"] == example(kind, 2)["event_id"]
    finally:
        writer.close()
    return {"disk_space_test": "Injected zero free bytes, then real filesystem free-space probe; no disk was filled",
            "reserve_bytes_demo": 4096, "snapshots": snapshots, "final_pending_batch": final,
            "restart_recovered_pending": True, "new_input_blocked_while_paused": True,
            "duplicate_did_not_change_source": True, "first_event_saved_in_sink": True}


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    os.umask(0o077)
    folder = Path(tempfile.mkdtemp(prefix="ids-admission.", dir=Path.home()))
    result = {"status": "incomplete", "sources": {}, "scope": "Private synthetic source/sink/checkpoint lab; low-space injection, not actual filesystem exhaustion; no installed changes"}
    try:
        for kind in ("tcp", "ssh"):
            result["sources"][kind] = exercise(folder, kind)
        result["source_hashes"] = {name: hashlib.sha256(Path(__file__).with_name(name).read_bytes()).hexdigest() for name in (
            "admission_control.py", "run_admission_lab.py", "collector_sequence.py", "queue_backlog.py",
            "run_backlog_health_lab.py", "ssh_journal_collector.py", "live_receipt_processor.py")}
        result["status"] = "passed"
    except (OSError, ValueError, AssertionError, RuntimeError, sqlite3.Error) as error:
        result["error"] = str(error)
    finally:
        (folder / "result.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"Report: {folder / 'result.json'}")
    if result["status"] != "passed":
        raise SystemExit("Admission lab incomplete; inspect retained evidence.")
    print("Admission lab passed: TCP and SSH low-space pause, durable pending restart, blocked new input, duplicate safety, and queue recovery.")


if __name__ == "__main__":
    main()

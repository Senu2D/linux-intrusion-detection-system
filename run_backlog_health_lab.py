"""Verify queue budget backpressure, sampled stalls, and recovery on private copies."""

import argparse
import hashlib
import json
import os
import sqlite3
import tempfile
import time
from contextlib import closing
from pathlib import Path

from collector_sequence import acknowledge, compact, initialize, read_pending
from queue_backlog import health, install_limits, progress
from run_sequence_handoff_lab import insert
from ssh_journal_collector import SCHEMA as SSH_SCHEMA
from tcp_observation_store import SCHEMA as TCP_SCHEMA


def create(path, kind):
    database = sqlite3.connect(path)
    database.executescript(TCP_SCHEMA if kind == "tcp" else SSH_SCHEMA)
    initialize(database, kind)
    return database


def exercise(folder, kind):
    table = "tcp_observations" if kind == "tcp" else "failures"
    with closing(create(folder / f"{kind}.sqlite3", kind)) as db:
        install_limits(db, 3, 4096)
        empty = health(db)
        for number in range(1, 4):
            with db:
                insert(db, kind, number)
        full = health(db)
        assert full["state"] == "full" and full["pending_rows"] == 3
        try:
            with db:
                insert(db, kind, 4)
        except sqlite3.IntegrityError as error:
            assert "backlog budget" in str(error)
        else:
            raise ValueError("full queue accepted a new event")
        assert db.execute(f"SELECT COUNT(*) FROM {table}").fetchone() == (3,)
        start = time.monotonic()
        time.sleep(0.06)
        stalled_sample = health(db)
        elapsed = time.monotonic() - start
        assert progress(full, stalled_sample, elapsed, 0.05) == "stalled"
        batch = read_pending(db)
        with closing(sqlite3.connect(folder / f"{kind}.sink.sqlite3")) as sink:
            sink.execute("CREATE TABLE received(event_id TEXT PRIMARY KEY,payload TEXT NOT NULL)")
            with sink:
                sink.executemany("INSERT INTO received VALUES (?,?)", [(r["event_id"],r["payload"]) for r in batch["rows"]])
        acknowledge(db, batch)
        acknowledged = health(db)
        assert acknowledged["state"] == "full" and acknowledged["pending_rows"] == 0
        assert compact(db) == 3
        with db:
            db.execute(f"DELETE FROM {table}")
            insert(db, kind, 4)
        recovered = health(db)
        assert recovered["state"] == "healthy" and recovered["highest_sequence"] == 4
        assert recovered["pending_rows"] == 1 and recovered["acknowledged"] == 3
    # A separate queue exercises byte exhaustion before the row budget is reached.
    with closing(create(folder / f"{kind}.bytes.sqlite3", kind)) as db:
        with db:
            insert(db, kind, 1)
        size = db.execute("SELECT length(CAST(payload AS BLOB)) FROM delivery_events").fetchone()[0]
        install_limits(db, 10, size)
        try:
            with db:
                insert(db, kind, 2)
        except sqlite3.IntegrityError:
            pass
        else:
            raise ValueError("byte budget failed to block insertion")
        byte_full = health(db)
        assert byte_full["state"] == "full" and byte_full["retained_rows"] == 1
    return {"initial": empty, "full": full, "stalled_sample": stalled_sample,
            "sample_elapsed_seconds": elapsed, "demo_stall_threshold_seconds": 0.05,
            "progress_state": "stalled", "acknowledged_before_compaction": acknowledged,
            "recovered": recovered, "byte_full": byte_full,
            "new_source_insert_rejected_atomically": True, "sink_committed_before_ack": True}


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    os.umask(0o077)
    folder = Path(tempfile.mkdtemp(prefix="ids-backlog-health.", dir=Path.home()))
    result = {"status": "incomplete", "sources": {}, "scope": "Disposable synthetic queues; logical retained-row/payload-byte budgets, not total disk caps; no installed changes"}
    try:
        for kind in ("tcp", "ssh"):
            result["sources"][kind] = exercise(folder, kind)
        result["source_hashes"] = {name: hashlib.sha256(Path(__file__).with_name(name).read_bytes()).hexdigest() for name in (
            "collector_sequence.py", "queue_backlog.py", "run_backlog_health_lab.py", "run_sequence_handoff_lab.py")}
        result["status"] = "passed"
    except (OSError, ValueError, AssertionError, sqlite3.Error) as error:
        result["error"] = str(error)
    finally:
        (folder / "result.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"Report: {folder / 'result.json'}")
    if result["status"] != "passed":
        raise SystemExit("Backlog health lab incomplete; inspect retained evidence.")
    print("Backlog health lab passed: TCP and SSH row/byte budgets, stalled progress, atomic rejection, and recovery after acknowledgement/compaction.")


if __name__ == "__main__":
    main()

"""Review copied backlog evidence read-only and reproduce its controlled cases."""

import hashlib
import json
import sqlite3
import tempfile
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

from queue_backlog import health, progress
from run_backlog_health_lab import exercise


PROJECT = Path(__file__).resolve().parent
FOLDER = PROJECT / "evaluation/paired_baseline/kali_backlog_health"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def logical_database(path):
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("PRAGMA query_only=ON")
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        return list(db.iterdump())


def without_time(snapshot):
    return {key: value for key, value in snapshot.items() if key != "checked_at_utc"}


def review():
    before = {p.name: sha(p) for p in FOLDER.iterdir() if p.is_file()}
    report = json.loads((FOLDER / "result.json").read_bytes())
    assert report["status"] == "passed" and set(report["sources"]) == {"tcp", "ssh"}
    assert set(report["source_hashes"]) == {"collector_sequence.py", "queue_backlog.py", "run_backlog_health_lab.py", "run_sequence_handoff_lab.py"}
    for name, expected in report["source_hashes"].items():
        assert sha(PROJECT / name) == expected, f"implementation changed: {name}"
    snapshot_names = ("initial", "full", "stalled_sample", "acknowledged_before_compaction", "recovered", "byte_full")
    identities = set()
    with tempfile.TemporaryDirectory(prefix="ids-backlog-review.") as temporary:
        for kind in ("tcp", "ssh"):
            saved = report["sources"][kind]
            reproduced = exercise(Path(temporary), kind)
            substitutions = {}
            timestamps = []
            for name in snapshot_names:
                actual, expected = reproduced[name], saved[name]
                UUID(expected["identity"])
                identities.add(expected["identity"])
                substitutions[actual["identity"]] = expected["identity"]
                actual["identity"] = expected["identity"]
                assert without_time(actual) == without_time(expected), f"snapshot differs: {kind}/{name}"
                stamp = datetime.fromisoformat(expected["checked_at_utc"])
                assert stamp.tzinfo is not None
                timestamps.append(stamp)
            assert timestamps == sorted(timestamps)
            assert saved["demo_stall_threshold_seconds"] == 0.05
            assert saved["sample_elapsed_seconds"] >= saved["demo_stall_threshold_seconds"]
            assert progress(saved["full"], saved["stalled_sample"], saved["sample_elapsed_seconds"], saved["demo_stall_threshold_seconds"]) == saved["progress_state"] == "stalled"
            assert saved["new_source_insert_rejected_atomically"] is True
            assert saved["sink_committed_before_ack"] is True
            for suffix in (".sqlite3", ".sink.sqlite3", ".bytes.sqlite3"):
                filename = kind + suffix
                expected_dump = logical_database(Path(temporary) / filename)
                for generated, recorded in substitutions.items():
                    expected_dump = [line.replace(generated, recorded) for line in expected_dump]
                assert logical_database(FOLDER / filename) == expected_dump, f"database schema or state differs: {filename}"
            for filename, snapshot in ((kind + ".sqlite3", "recovered"), (kind + ".bytes.sqlite3", "byte_full")):
                with closing(sqlite3.connect((FOLDER / filename).as_uri() + "?mode=ro", uri=True)) as db:
                    db.execute("PRAGMA query_only=ON")
                    assert without_time(health(db)) == without_time(saved[snapshot])
    assert len(identities) == 4, "normal and byte-limited queues require distinct source identities"
    assert before == {p.name: sha(p) for p in FOLDER.iterdir() if p.is_file()}, "review modified copied evidence"
    result = {"status": "passed", "verified_completion_date_asia_colombo": "2026-11-23",
              "reviewed_at_utc": datetime.now(timezone.utc).isoformat(), "source_kinds_verified": 2,
              "database_integrity_checks": 6, "health_snapshots_verified": 12,
              "distinct_source_identities": 4, "output_sha256": before,
              "checks": ["all four implementation hashes", "all reported snapshot fields against fresh controlled reproduction with UUID/time normalization",
                         "sample timestamps and labelled short stall interval", "six read-only database integrity checks",
                         "complete logical schemas, triggers, counters, sequences, source/queue and sink rows match reproduction",
                         "final recovered and byte-full snapshots recomputed from copied databases", "copied evidence hashes unchanged"],
              "scope": "Final state and reported health fields checked independently. Original rejection, sink-before-ack and short waiting history are driver assertions corroborated by matching code and fresh reproduction, without per-transaction traces. Logical queue budgets only; no physical disk, live collector backpressure, watchdog or production deployment claim."}
    (FOLDER.parent / "backlog_health_review.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print("Backlog health review passed: six databases, 12 health snapshots, row/byte budgets and recovery agree; copied evidence unchanged.")


if __name__ == "__main__":
    review()

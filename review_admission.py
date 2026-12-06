"""Review admission checkpoints/source evidence read-only and reproduce the lab."""

import hashlib
import json
import re
import sqlite3
import tempfile
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

from admission_control import normalize
from collector_sequence import read_pending
from queue_backlog import health
from run_admission_lab import example, exercise


PROJECT = Path(__file__).resolve().parent
FOLDER = PROJECT / "evaluation/paired_baseline/kali_admission"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def readonly(path):
    db = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
    db.execute("PRAGMA query_only=ON")
    assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    return db


def review():
    before = {p.name: sha(p) for p in FOLDER.iterdir() if p.is_file()}
    report = json.loads((FOLDER / "result.json").read_bytes())
    assert report["status"] == "passed" and set(report["sources"]) == {"tcp", "ssh"}
    names = {"admission_control.py", "run_admission_lab.py", "collector_sequence.py", "queue_backlog.py", "run_backlog_health_lab.py", "ssh_journal_collector.py", "live_receipt_processor.py"}
    assert set(report["source_hashes"]) == names
    for name, expected in report["source_hashes"].items():
        assert sha(PROJECT / name) == expected, f"implementation changed: {name}"
    identities = set()
    with tempfile.TemporaryDirectory(prefix="ids-admission-review.") as temporary:
        for kind in ("tcp", "ssh"):
            saved = report["sources"][kind]
            reproduced = exercise(Path(temporary), kind)
            identity = saved["snapshots"]["low_space"]["binding"]["identity"]
            UUID(identity)
            identities.add(identity)
            binding = saved["snapshots"]["low_space"]["binding"]
            assert binding["kind"] == kind and binding["version"] == 1 and binding["reserve_bytes"] == 4096
            assert binding["source"].startswith("/home/kali/ids-admission.") and binding["source"].endswith(f"/{kind}.sqlite3")
            staging_times = []
            for label in ("low_space", "queue_full", "recovered"):
                actual, expected = reproduced["snapshots"][label], saved["snapshots"][label]
                actual["binding"] = binding
                assert expected["binding"] == binding
                if expected["pending"] is not None:
                    timestamp = datetime.fromisoformat(expected["pending"]["staged_at_utc"])
                    assert timestamp.tzinfo is not None
                    staging_times.append(timestamp)
                    number = 1 if label == "low_space" else 2
                    assert expected["pending"]["record"] == normalize(kind, example(kind, number))
                    actual["pending"]["staged_at_utc"] = expected["pending"]["staged_at_utc"]
                assert actual == expected, f"checkpoint snapshot differs: {kind}/{label}"
            assert staging_times == sorted(staging_times)
            assert saved["snapshots"]["recovered"]["pending"] is None
            assert json.loads((FOLDER / f"{kind}.status.json").read_bytes()) == saved["snapshots"]["recovered"]
            reproduced["final_pending_batch"]["identity"] = identity
            assert reproduced["final_pending_batch"] == saved["final_pending_batch"]
            for key in ("disk_space_test", "reserve_bytes_demo", "restart_recovered_pending", "new_input_blocked_while_paused", "duplicate_did_not_change_source", "first_event_saved_in_sink"):
                assert reproduced[key] == saved[key]
            for suffix in (".sqlite3", ".sink.sqlite3"):
                filename = kind + suffix
                with closing(readonly(FOLDER / filename)) as copied, closing(readonly(Path(temporary) / filename)) as local:
                    schema = "SELECT name,type,sql FROM sqlite_master ORDER BY name"
                    assert copied.execute(schema).fetchall() == local.execute(schema).fetchall()
                    for (table,) in local.execute("SELECT name FROM sqlite_master WHERE type='table'"):
                        assert re.fullmatch(r"[a-z_]+", table)
                        expected_rows = local.execute(f"SELECT * FROM {table} ORDER BY rowid").fetchall()
                        actual_rows = copied.execute(f"SELECT * FROM {table} ORDER BY rowid").fetchall()
                        if table == "delivery_source":
                            expected_rows = [(row[0], identity, *row[2:]) for row in expected_rows]
                        if table == "tcp_observations":
                            assert len(actual_rows) == len(expected_rows) == 1
                            # Wall-clock collector receipt changes on reproduction.
                            received = actual_rows[0][2]
                            assert type(received) is int and received >= int(staging_times[-1].timestamp())
                            expected_rows = [(row[0], row[1], received, row[3]) for row in expected_rows]
                        assert actual_rows == expected_rows, f"saved records differ: {filename}/{table}"
                    if suffix == ".sqlite3":
                        assert read_pending(copied) == saved["final_pending_batch"]
                        snapshot = health(copied)
                        assert (snapshot["acknowledged"], snapshot["highest_sequence"], snapshot["retained_rows"], snapshot["pending_rows"]) == (1, 2, 1, 1)
                        assert snapshot["state"] == "full"  # Last input resolved; queue has reached its one-row budget again.
                        assert json.loads(copied.execute("SELECT payload FROM delivery_events").fetchone()[0]) == normalize(kind, example(kind, 2))
                    else:
                        payload = copied.execute("SELECT payload FROM received").fetchone()[0]
                        assert json.loads(payload) == normalize(kind, example(kind, 1))
    assert len(identities) == 2
    assert before == {p.name: sha(p) for p in FOLDER.iterdir() if p.is_file()}, "review changed copied evidence"
    result = {"status": "passed", "verified_completion_date_asia_colombo": "2026-11-23",
              "reviewed_at_utc": datetime.now(timezone.utc).isoformat(), "database_integrity_checks": 4,
              "checkpoint_snapshots_verified": 6, "final_checkpoints_verified": 2,
              "events_preserved_per_source_kind": 2, "output_sha256": before,
              "checks": ["seven implementation hashes", "six checkpoint snapshots and final checkpoints against local reproduction with binding/time normalization",
                         "distinct UUIDs, exact staged event payloads, pause reasons and persisted counts",
                         "four read-only SQLite integrity checks", "exact schemas/triggers, source/queue/sink rows, counters and sequence state match reproduction",
                         "first events in sinks, second events in source queues at sequence 2, no pending staged input",
                         "final queues correctly full at their one-row budget despite writer ready status", "copied evidence unchanged"],
              "scope": "Synthetic controlled low-space injection and close/reopen pending recovery. Final state checked independently; original retry/block/order history corroborated by matching driver and fresh reproduction, not transaction traces. No real disk exhaustion, power loss, live capture/journal coordination or production migration claim."}
    (FOLDER.parent / "admission_review.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print("Admission review passed: four databases, six checkpoint snapshots, both events preserved per source kind; copied evidence unchanged.")


if __name__ == "__main__":
    review()

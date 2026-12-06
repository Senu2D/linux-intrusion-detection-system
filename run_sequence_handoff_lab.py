"""Exercise source sequences and retention on disposable collector-schema files."""

import argparse
import hashlib
import json
import os
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path

from collector_sequence import acknowledge, compact, initialize, read_pending
from ssh_journal_collector import SCHEMA as SSH_SCHEMA
from tcp_observation_store import SCHEMA as TCP_SCHEMA


def insert(database, kind, number):
    event_id = f"sequence-lab-{kind}-{number}"
    timestamp = "2026-01-01T00:00:00+00:00"
    if kind == "tcp":
        payload = {"event_id": event_id, "timestamp": timestamp, "source_ip": "127.0.0.2",
                   "destination_ip": "127.0.0.1", "destination_port": 2223,
                   "source_port": 40000 + number, "interface": "lo", "event_type": "tcp_syn"}
        database.execute("INSERT INTO tcp_observations VALUES (?,?,?,?) ON CONFLICT(event_id) DO NOTHING", (event_id, timestamp, 1, json.dumps(payload)))
    else:
        database.execute("INSERT INTO failures VALUES (?,?,?,?) ON CONFLICT(event_id) DO NOTHING", (event_id, timestamp, "127.0.0.2", "lab-kali"))


def exercise(folder: Path, kind: str) -> dict:
    path = folder / f"{kind}.sqlite3"
    table = "tcp_observations" if kind == "tcp" else "failures"
    with closing(sqlite3.connect(path)) as database:
        database.executescript(TCP_SCHEMA if kind == "tcp" else SSH_SCHEMA)
        with database:
            insert(database, kind, 1)
            insert(database, kind, 2)
        initialize(database, kind)
        initial = read_pending(database, 2)
        initialize(database, kind)
        assert read_pending(database, 2) == initial, "reinitialization changed source identity"
        with database:
            insert(database, kind, 2)  # Duplicate must not consume a delivery number.
            insert(database, kind, 3)
        assert len(read_pending(database, 4)["rows"]) == 3
        for target in (table, "delivery_events"):
            try:
                with database:
                    database.execute(f"DELETE FROM {target}")
            except sqlite3.IntegrityError:
                pass
            else:
                raise ValueError("retention removed unacknowledged evidence")
        # The destination is a separate private database. Commit before source ack.
        with closing(sqlite3.connect(folder / f"{kind}-destination.sqlite3")) as destination:
            destination.execute("CREATE TABLE received (event_id TEXT PRIMARY KEY, payload TEXT NOT NULL)")
            with destination:
                destination.execute("INSERT INTO received VALUES (?,?)", (initial["rows"][0]["event_id"], initial["rows"][0]["payload"]))
        # Simulate stopping between destination commit and source acknowledgement.
    with closing(sqlite3.connect(path)) as database, closing(sqlite3.connect(folder / f"{kind}-destination.sqlite3")) as destination:
        assert read_pending(database, 2) == initial
        duplicates = batches = 0
        while True:
            batch = read_pending(database, 2)
            if not batch["rows"]:
                break
            with destination:
                for row in batch["rows"]:
                    stored = destination.execute("SELECT payload FROM received WHERE event_id=?", (row["event_id"],)).fetchone()
                    if stored:
                        assert stored == (row["payload"],)
                        duplicates += 1
                    else:
                        destination.execute("INSERT INTO received VALUES (?,?)", (row["event_id"], row["payload"]))
            acknowledge(database, batch)
            batches += 1
        assert destination.execute("SELECT COUNT(*) FROM received").fetchone() == (3,)
        assert duplicates == 1 and batches == 2
        assert compact(database) == 3
        with database:
            database.execute(f"DELETE FROM {table}")
            insert(database, kind, 4)
        fourth = read_pending(database)
        assert fourth["rows"][0]["sequence"] == 4, "sequence was reused after emptying queue"
        assert database.execute(f"SELECT rowid FROM {table}").fetchone() == (1,), "lab must demonstrate source rowid reuse"
        assert fourth["identity"] == initial["identity"]
        assert database.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        result = {"source_identity": initial["identity"], "migrated_sequences": [1, 2],
                  "committed_destination_events": 3, "duplicate_retries": duplicates,
                  "acknowledged_sequence": 3, "compacted_events": 3, "new_pending_sequence": 4,
                  "source_rowid_reused": True, "retention_blocked_before_ack": True,
                  "retention_allowed_after_ack": True, "last_pending_batch": fourth}
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    os.umask(0o077)
    folder = Path(tempfile.mkdtemp(prefix="ids-sequence-handoff.", dir=Path.home()))
    result = {"status": "incomplete", "scope": "Disposable schema copies, synthetic records, single consumer; no installed service changes", "sources": {}}
    try:
        for kind in ("tcp", "ssh"):
            result["sources"][kind] = exercise(folder, kind)
        result["source_hashes"] = {name: hashlib.sha256(Path(__file__).with_name(name).read_bytes()).hexdigest() for name in ("collector_sequence.py", "run_sequence_handoff_lab.py")}
        result["status"] = "passed"
    finally:
        (folder / "result.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        print(f"Report: {folder / 'result.json'}")
    print("Sequence handoff lab passed: TCP and SSH; retention protected, restart replay deduplicated, sequence 4 after source rowid reuse.")


if __name__ == "__main__":
    main()

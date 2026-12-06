"""Opt-in retained queue budgets and read-only health for disposable deployments.

Limits cover queue row count and UTF-8 payload bytes, not total SQLite/disk size.
Full queues reject new source inserts transactionally; existing evidence is kept.
"""

import argparse
import json
import math
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path


def install_limits(database, max_rows, max_payload_bytes):
    """Enroll current retained queue copies atomically; refuse an oversized queue."""
    if (type(max_rows) is not int or not 1 <= max_rows <= 100000 or
            type(max_payload_bytes) is not int or not 1 <= max_payload_bytes <= 128 * 1024 * 1024 or database.in_transaction):
        raise ValueError("expected bounded positive integer budgets and no transaction")
    database.execute("BEGIN IMMEDIATE")
    try:
        if database.execute("SELECT 1 FROM sqlite_master WHERE name='queue_budget'").fetchone():
            raise ValueError("queue budget already enrolled; explicit migration required")
        count, size = database.execute("SELECT COUNT(*),COALESCE(SUM(length(CAST(payload AS BLOB))),0) FROM delivery_events").fetchone()
        if count > max_rows or size > max_payload_bytes:
            raise ValueError("retained queue already exceeds requested budget")
        database.execute("CREATE TABLE queue_budget(id INTEGER PRIMARY KEY CHECK(id=1), max_rows INTEGER NOT NULL, max_payload_bytes INTEGER NOT NULL, retained_rows INTEGER NOT NULL, retained_payload_bytes INTEGER NOT NULL)")
        database.execute("INSERT INTO queue_budget VALUES (1,?,?,?,?)", (max_rows, max_payload_bytes, count, size))
        database.execute("CREATE TRIGGER queue_budget_guard BEFORE INSERT ON delivery_events WHEN (SELECT retained_rows+1>max_rows OR retained_payload_bytes+length(CAST(NEW.payload AS BLOB))>max_payload_bytes FROM queue_budget WHERE id=1) BEGIN SELECT RAISE(ABORT,'queue backlog budget reached'); END")
        database.execute("CREATE TRIGGER queue_budget_add AFTER INSERT ON delivery_events BEGIN UPDATE queue_budget SET retained_rows=retained_rows+1,retained_payload_bytes=retained_payload_bytes+length(CAST(NEW.payload AS BLOB)) WHERE id=1; END")
        database.execute("CREATE TRIGGER queue_budget_remove AFTER DELETE ON delivery_events BEGIN UPDATE queue_budget SET retained_rows=retained_rows-1,retained_payload_bytes=retained_payload_bytes-length(CAST(OLD.payload AS BLOB)) WHERE id=1; END")
        database.commit()
    except BaseException:
        database.rollback()
        raise


def health(database):
    """Read one coherent snapshot; detect counter/schema/sequence inconsistencies."""
    if database.in_transaction:
        raise ValueError("health requires its own read snapshot")
    database.execute("BEGIN")
    try:
        identity, kind, acknowledged = database.execute("SELECT identity,kind,acknowledged FROM delivery_source WHERE id=1").fetchone()
        limits = database.execute("SELECT max_rows,max_payload_bytes,retained_rows,retained_payload_bytes FROM queue_budget WHERE id=1").fetchone()
        if limits is None:
            raise ValueError("queue budget missing")
        max_rows, max_bytes, count, size = limits
        actual = database.execute("SELECT COUNT(*),COALESCE(SUM(length(CAST(payload AS BLOB))),0) FROM delivery_events").fetchone()
        pending = database.execute("SELECT COUNT(*) FROM delivery_events WHERE sequence>?", (acknowledged,)).fetchone()[0]
        high_row = database.execute("SELECT seq FROM sqlite_sequence WHERE name='delivery_events'").fetchone()
        high = high_row[0] if high_row else 0
        triggers = {r[0] for r in database.execute("SELECT name FROM sqlite_master WHERE type='trigger'")}
        if (not 1 <= max_rows <= 100000 or not 1 <= max_bytes <= 128 * 1024 * 1024 or
                actual != (count, size) or not 0 <= count <= max_rows or not 0 <= size <= max_bytes or
                high < acknowledged or pending != high - acknowledged or
                not {"queue_budget_guard", "queue_budget_add", "queue_budget_remove"} <= triggers):
            raise ValueError("queue budget or sequence state is inconsistent")
        state = "healthy"
        if count >= max_rows or size >= max_bytes:
            state = "full"
        elif count * 5 >= max_rows * 4 or size * 5 >= max_bytes * 4:
            state = "warning"
        result = {"identity": identity, "kind": kind, "state": state, "acknowledged": acknowledged,
                  "highest_sequence": high, "pending_rows": pending, "retained_rows": count,
                  "retained_payload_bytes": size, "max_rows": max_rows, "max_payload_bytes": max_bytes,
                  "checked_at_utc": datetime.now(timezone.utc).isoformat()}
        database.commit()
        return result
    except BaseException:
        database.rollback()
        raise


def progress(previous, current, elapsed_seconds, stall_seconds=30):
    """Classify no acknowledgement progress over an explicitly sampled interval."""
    if (type(elapsed_seconds) not in (int, float) or type(stall_seconds) not in (int, float) or
            not math.isfinite(elapsed_seconds) or not math.isfinite(stall_seconds) or
            elapsed_seconds < 0 or stall_seconds <= 0 or previous["identity"] != current["identity"]):
        raise ValueError("expected same source and valid sample interval")
    if current["acknowledged"] < previous["acknowledged"]:
        raise ValueError("acknowledgement moved backwards")
    stalled = (elapsed_seconds >= stall_seconds and previous["pending_rows"] > 0 and current["pending_rows"] > 0
               and previous["acknowledged"] == current["acknowledged"])
    return "stalled" if stalled else "no_stall_observed"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, required=True)
    args = parser.parse_args()
    try:
        with closing(sqlite3.connect(args.db.resolve().as_uri() + "?mode=ro", uri=True)) as database:
            database.execute("PRAGMA query_only=ON")
            print(json.dumps(health(database)))
    except (OSError, ValueError, TypeError, sqlite3.Error) as error:
        print(json.dumps({"state": "unknown", "error": str(error)}))
        raise SystemExit(1)


if __name__ == "__main__":
    main()

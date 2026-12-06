"""Single-consumer delivery queue installed explicitly into a collector database.

The queue and source insert share one SQLite transaction. Acknowledgement is a
promise by the caller that the complete batch is durable in its destination.
"""

import sqlite3
from uuid import uuid4


TABLES = {"tcp": "tcp_observations", "ssh": "failures"}


def initialize(database: sqlite3.Connection, kind: str) -> None:
    """Enroll retained rows only; history already deleted cannot be recovered."""
    if kind not in TABLES or database.in_transaction:
        raise ValueError("expected a known collector and no active transaction")
    table = TABLES[kind]
    database.execute("BEGIN IMMEDIATE")
    try:
        if not database.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone():
            raise ValueError("collector table is missing")
        database.execute("CREATE TABLE IF NOT EXISTS delivery_source (id INTEGER PRIMARY KEY CHECK(id=1), identity TEXT NOT NULL, kind TEXT NOT NULL, acknowledged INTEGER NOT NULL CHECK(acknowledged>=0))")
        existing = database.execute("SELECT kind FROM delivery_source WHERE id=1").fetchone()
        if existing is not None:
            if existing != (kind,):
                raise ValueError("queue belongs to a different collector kind")
            required = {"delivery_source", "delivery_events", "delivery_append", "delivery_pin",
                        "delivery_immutable", "delivery_queue_pin", "delivery_queue_immutable"}
            present = {row[0] for row in database.execute("SELECT name FROM sqlite_master")}
            if not required <= present:
                raise ValueError("incomplete delivery schema; inspect before collection")
            database.commit()
            return
        database.execute("INSERT INTO delivery_source VALUES (1,?,?,0)", (str(uuid4()), kind))
        # AUTOINCREMENT prevents committed sequence reuse after the queue empties.
        database.execute("CREATE TABLE delivery_events (sequence INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT NOT NULL UNIQUE, payload TEXT NOT NULL)")
        payload = ("details" if kind == "tcp" else
                   "json_object('event_id',event_id,'timestamp',timestamp,'source_ip',source_ip,'target_host',target_host,'outcome','failure')")
        database.execute(f"INSERT INTO delivery_events(event_id,payload) SELECT event_id,{payload} FROM {table} ORDER BY rowid")
        new_payload = ("NEW.details" if kind == "tcp" else
                       "json_object('event_id',NEW.event_id,'timestamp',NEW.timestamp,'source_ip',NEW.source_ip,'target_host',NEW.target_host,'outcome','failure')")
        database.execute(f"CREATE TRIGGER delivery_append AFTER INSERT ON {table} BEGIN INSERT INTO delivery_events(event_id,payload) VALUES(NEW.event_id,{new_payload}); END")
        # Fail the cleanup transaction instead of silently losing pending input.
        database.execute(f"CREATE TRIGGER delivery_pin BEFORE DELETE ON {table} WHEN EXISTS(SELECT 1 FROM delivery_events,delivery_source WHERE delivery_events.event_id=OLD.event_id AND sequence>acknowledged) BEGIN SELECT RAISE(ABORT,'unacknowledged delivery prevents retention'); END")
        database.execute(f"CREATE TRIGGER delivery_immutable BEFORE UPDATE ON {table} BEGIN SELECT RAISE(ABORT,'sequenced collector events are immutable'); END")
        database.execute("CREATE TRIGGER delivery_queue_pin BEFORE DELETE ON delivery_events WHEN OLD.sequence>(SELECT acknowledged FROM delivery_source WHERE id=1) BEGIN SELECT RAISE(ABORT,'unacknowledged queue event'); END")
        database.execute("CREATE TRIGGER delivery_queue_immutable BEFORE UPDATE ON delivery_events BEGIN SELECT RAISE(ABORT,'delivery queue events are immutable'); END")
        database.commit()
    except BaseException:
        database.rollback()
        raise


def read_pending(database: sqlite3.Connection, limit: int = 4) -> dict:
    """Return a bounded, unfiltered contiguous batch from a read-only snapshot."""
    if type(limit) is not int or not 1 <= limit <= 100 or database.in_transaction:
        raise ValueError("expected limit 1..100 and no active transaction")
    database.execute("BEGIN")
    try:
        identity, kind, acknowledged = database.execute("SELECT identity,kind,acknowledged FROM delivery_source WHERE id=1").fetchone()
        rows = database.execute("SELECT sequence,event_id,payload FROM delivery_events WHERE sequence>? ORDER BY sequence LIMIT ?", (acknowledged, limit)).fetchall()
        # A missing queued sequence must never be treated as successful drainage.
        high = database.execute("SELECT seq FROM sqlite_sequence WHERE name='delivery_events'").fetchone()
        if (rows and [r[0] for r in rows] != list(range(acknowledged + 1, acknowledged + 1 + len(rows)))) or (not rows and high and high[0] > acknowledged):
            raise ValueError("delivery sequence gap; stop and inspect source")
        result = {"identity": identity, "kind": kind, "after": acknowledged,
                  "rows": [{"sequence": seq, "event_id": event_id, "payload": payload} for seq, event_id, payload in rows]}
        database.commit()
        return result
    except BaseException:
        database.rollback()
        raise


def acknowledge(database: sqlite3.Connection, batch: dict) -> None:
    """Advance only the exact batch read earlier, after destination durability.

    This is source-owner write access, separate from the read-only adapter.
    A stale batch is rejected, including one already acknowledged by a caller.
    """
    if database.in_transaction or not batch["rows"]:
        raise ValueError("expected a nonempty batch and no active transaction")
    database.execute("BEGIN IMMEDIATE")
    try:
        binding = database.execute("SELECT identity,kind,acknowledged FROM delivery_source WHERE id=1").fetchone()
        if binding != (batch["identity"], batch["kind"], batch["after"]):
            raise ValueError("source identity or acknowledgement changed")
        rows = batch["rows"]
        if len(rows) > 100 or [r["sequence"] for r in rows] != list(range(batch["after"] + 1, batch["after"] + 1 + len(rows))):
            raise ValueError("acknowledgement must cover a contiguous bounded batch")
        stored = database.execute("SELECT sequence,event_id,payload FROM delivery_events WHERE sequence>? ORDER BY sequence LIMIT ?", (batch["after"], len(rows))).fetchall()
        if stored != [(r["sequence"], r["event_id"], r["payload"]) for r in rows]:
            raise ValueError("acknowledgement differs from stored events")
        database.execute("UPDATE delivery_source SET acknowledged=? WHERE id=1", (rows[-1]["sequence"],))
        database.commit()
    except BaseException:
        database.rollback()
        raise


def compact(database: sqlite3.Connection) -> int:
    """Remove acknowledged queue copies only; keep the sequence high-water mark."""
    if database.in_transaction:
        raise ValueError("compaction requires its own transaction")
    with database:
        return database.execute("DELETE FROM delivery_events WHERE sequence<=(SELECT acknowledged FROM delivery_source WHERE id=1)").rowcount

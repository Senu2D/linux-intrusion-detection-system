"""Persist a bounded TCP capture backlog and drain it into a sequenced source."""

import argparse
import json
import os
import sqlite3
import sys
import time
from contextlib import closing
from pathlib import Path

from admission_control import canonical, normalize
from collector_runtime import AdmissionSession
from collector_sequence import compact, initialize
from queue_backlog import install_limits
from tcp_connection_events import parse_observation
from tcp_observation_store import SCHEMA, remove_expired, verify_writer_access


class CaptureSpoolFull(RuntimeError):
    """Capture must stop because its next observation could not be staged."""


def initialize_spool(path, max_rows, max_bytes):
    if not 1 <= max_rows <= 10000 or not 1 <= max_bytes <= 64 * 1024 * 1024:
        raise ValueError("spool budgets must be positive and bounded")
    # Exclusive creation prevents silently changing an existing spool's budget.
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("CREATE TABLE limits (max_rows INTEGER NOT NULL, max_bytes INTEGER NOT NULL)")
        db.execute("INSERT INTO limits VALUES (?, ?)", (max_rows, max_bytes))
        db.execute("CREATE TABLE pending (sequence INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT UNIQUE NOT NULL, payload TEXT NOT NULL, bytes INTEGER NOT NULL)")


def open_spool(path):
    db = sqlite3.connect(path.resolve().as_uri() + "?mode=rw", uri=True, timeout=3)
    db.execute("PRAGMA synchronous=FULL")
    return db


def append(database, observation):
    payload = canonical(observation)
    size = len(payload.encode("utf-8"))
    with database:
        database.execute("BEGIN IMMEDIATE")
        existing = database.execute("SELECT payload FROM pending WHERE event_id=?", (observation["event_id"],)).fetchone()
        if existing is not None:
            if existing != (payload,):
                raise ValueError("capture event identity conflicts with the spool")
            return
        max_rows, max_bytes = database.execute("SELECT max_rows,max_bytes FROM limits").fetchone()
        rows, used = database.execute("SELECT COUNT(*),COALESCE(SUM(bytes),0) FROM pending").fetchone()
        if rows >= max_rows or used + size > max_bytes:
            raise CaptureSpoolFull("capture spool is full; the current observation could not be saved")
        database.execute("INSERT INTO pending(event_id,payload,bytes) VALUES (?,?,?)",
                         (observation["event_id"], payload, size))


def capture(database, stream):
    while line := stream.readline(4097):
        if len(line) > 4096 or not line.endswith("\n"):
            raise ValueError("capture line exceeded its bound or ended incomplete")
        observation = parse_observation(line, "lo")
        if observation is not None:
            if observation["destination_ip"] != "127.0.0.1":
                raise ValueError("the staged TCP spool supports loopback destinations only")
            append(database, observation)


def drain(spool, source, checkpoint, limit=32, after_accept=None, *, maintain_source=False):
    if not 1 <= limit <= 100:
        raise ValueError("drain limit must be between 1 and 100")
    consumed = 0
    paused = None
    with closing(open_spool(spool)) as database, AdmissionSession(source, checkpoint, "tcp") as session:
        writer = session.writer
        if maintain_source:
            compact(writer.database)
            with writer.database:
                remove_expired(writer.database, int(time.time()), 24 * 3600)
        for _ in range(limit):
            row = database.execute("SELECT sequence,payload FROM pending ORDER BY sequence LIMIT 1").fetchone()
            if row is None:
                if writer.state["pending"] is not None:
                    raise ValueError("admission checkpoint has no matching spool record")
                break
            sequence, payload = row
            event = json.loads(payload)
            pending = writer.state["pending"]
            if pending is not None:
                if pending["record"] != normalize("tcp", event):
                    raise ValueError("admission checkpoint does not match the oldest spool record")
                outcome = writer.retry()
            else:
                outcome = writer.submit(event)
            if outcome["state"] == "paused":
                paused = outcome["reason"]
                break
            if outcome["reason"] not in ("stored", "duplicate"):
                raise ValueError(f"capture admission stopped: {outcome['reason']}")
            if after_accept is not None:
                after_accept()
            # A restart before this delete retries the same immutable observation.
            with database:
                removed = database.execute("DELETE FROM pending WHERE sequence=? AND payload=?",
                                           (sequence, payload)).rowcount
                if removed != 1:
                    raise ValueError("spool entry changed during drain")
            consumed += 1
        waiting = database.execute("SELECT COUNT(*) FROM pending").fetchone()[0]
    return {"consumed": consumed, "waiting": waiting, "paused": paused}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("spool", type=Path)
    commands = parser.add_subparsers(dest="command", required=True)
    setup = commands.add_parser("init")
    setup.add_argument("--max-rows", type=int, required=True)
    setup.add_argument("--max-bytes", type=int, required=True)
    producer = commands.add_parser("capture")
    producer.add_argument("--service-mode", action="store_true")
    producer.add_argument("--input", type=Path, help="read a capture transcript instead of standard input")
    source_setup = commands.add_parser("init-source")
    source_setup.add_argument("--kind", choices=("tcp", "ssh"), default="tcp")
    source_setup.add_argument("--max-rows", type=int, required=True)
    source_setup.add_argument("--max-bytes", type=int, required=True)
    reader = commands.add_parser("drain")
    reader.add_argument("--source", type=Path, required=True)
    reader.add_argument("--checkpoint", type=Path, required=True)
    reader.add_argument("--limit", type=int, default=32)
    reader.add_argument("--maintain-source", action="store_true")
    reader.add_argument("--service-mode", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if getattr(args, "service_mode", False):
            verify_writer_access(Path("/proc/self/status").read_text(), os.getuid())
        if args.command == "init":
            initialize_spool(args.spool, args.max_rows, args.max_bytes)
        elif args.command == "init-source":
            if not 1 <= args.max_rows <= 100000 or not 1 <= args.max_bytes <= 128 * 1024 * 1024:
                raise ValueError("invalid source queue budget")
            with args.spool.open("xb"):
                pass
            schema = SCHEMA
            if args.kind == "ssh":
                from ssh_journal_collector import SCHEMA as schema
            with closing(sqlite3.connect(args.spool)) as database:
                database.executescript(schema)
                initialize(database, args.kind)
                install_limits(database, args.max_rows, args.max_bytes)
        elif args.command == "capture":
            with closing(open_spool(args.spool)) as database:
                if args.input is None:
                    capture(database, sys.stdin)
                else:
                    with args.input.open("r", encoding="ascii") as stream:
                        capture(database, stream)
        else:
            if len({path.resolve() for path in (args.spool, args.source, args.checkpoint)}) != 3:
                raise ValueError("spool, source and admission checkpoint must be separate")
            result = drain(args.spool, args.source, args.checkpoint, args.limit,
                           maintain_source=args.maintain_source)
            print(json.dumps(result))
            if result["paused"]:
                return 75
    except CaptureSpoolFull as error:
        parser.exit(75, f"TCP capture stopped: {error}\n")
    except (OSError, RuntimeError, ValueError, sqlite3.Error) as error:
        parser.exit(1, f"TCP spool error: {error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

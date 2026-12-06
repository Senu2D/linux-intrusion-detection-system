"""Stage one normalized event durably; pause rather than silently discard it.

This is an opt-in local writer for enrolled, budgeted lab databases. It does not
replace a capture service. The caller must stop reading new input while paused.
"""

import json
import os
import shutil
import sqlite3
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from live_receipt_processor import decode_event
from queue_backlog import health
from ssh_journal_collector import save_failure


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False)


class StatusPersistenceError(RuntimeError):
    """Stop the caller: checkpoint durability is uncertain, never report success."""


class PauseWrite(Exception):
    pass


def durable_status(path, state):
    """Atomic replacement plus fsync; no unbounded log or extra pending queue."""
    encoded = canonical(state).encode("utf-8")
    if len(encoded) > 65536:
        raise ValueError("status checkpoint exceeds 64 KiB")
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=path.name + ".", delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        temporary = None
        if os.name == "posix":
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    except (OSError, ValueError) as error:
        raise StatusPersistenceError("status persistence failed; stop input and retain/replay the current event") from error
    finally:
        if temporary is not None:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass  # Preserve the original persistence error; stop the caller.


def normalize(kind, record):
    if type(record) is not dict:
        raise ValueError("normalized event must be a JSON object")
    event = decode_event(kind, record)
    if kind == "ssh":
        if event.outcome != "failure":
            raise ValueError("SSH admission accepts failures only")
        normalized = {"event_id": event.event_id, "timestamp": event.timestamp.isoformat(timespec="microseconds"),
                      "source_ip": event.source_ip, "target_host": event.target_host, "outcome": "failure"}
    else:
        normalized = {**record, "timestamp": event.timestamp.isoformat()}
    if len(canonical(normalized).encode("utf-8")) > 32768:
        raise ValueError("normalized event exceeds 32 KiB staging limit")
    return normalized


class AdmissionWriter:
    """One writer, one durable pending event, explicit bounded retry attempts."""

    def __init__(self, source, status, kind, reserve_bytes=64 * 1024 * 1024, space_probe=None):
        if kind not in ("tcp", "ssh") or type(reserve_bytes) is not int or reserve_bytes < 1:
            raise ValueError("expected collector kind and positive free-space reserve")
        self.source, self.status = Path(source).resolve(), Path(status).resolve()
        forbidden = {self.source, *(Path(str(self.source) + suffix) for suffix in ("-wal", "-shm", "-journal"))}
        if self.status in forbidden or not self.status.parent.is_dir():
            raise ValueError("status requires an existing directory and a separate non-SQLite-sidecar path")
        self.kind, self.reserve_bytes = kind, reserve_bytes
        self.poisoned = False
        self.space_probe = space_probe or (lambda path: shutil.disk_usage(path).free)
        self.database = sqlite3.connect(self.source.as_uri() + "?mode=rw", uri=True, timeout=1)
        try:
            self.database.execute("PRAGMA synchronous=FULL")
            snapshot = health(self.database)
            if snapshot["kind"] != kind:
                raise ValueError("source kind differs from writer")
            self.binding = {"source": str(self.source), "identity": snapshot["identity"], "kind": kind,
                            "reserve_bytes": reserve_bytes, "version": 1}
            self.state = {"binding": self.binding, "pending": None, "counts": {"stored": 0, "duplicates": 0, "pauses": 0, "errors": 0},
                          "last": {"state": "ready", "reason": "initialized", "retryable": False}}
            if self.status.exists():
                if self.status.stat().st_size > 65536:
                    raise ValueError("saved status exceeds bound")
                self.state = json.loads(self.status.read_bytes())
                if type(self.state) is not dict or set(self.state) != {"binding", "pending", "counts", "last"}:
                    raise ValueError("invalid saved status schema")
                if self.state["binding"] != self.binding:
                    raise ValueError("status belongs to another source or configuration")
                counts = self.state["counts"]
                if (type(counts) is not dict or set(counts) != {"stored", "duplicates", "pauses", "errors"} or
                        any(type(value) is not int or value < 0 for value in counts.values())):
                    raise ValueError("invalid saved outcome counts")
                if (type(self.state["last"]) is not dict or self.state["last"].get("state") not in ("ready", "staged", "paused", "stopped") or
                        type(self.state["last"].get("retryable")) is not bool):
                    raise ValueError("invalid saved status outcome")
                if self.state["pending"] is not None:
                    pending = self.state["pending"]
                    if type(pending) is not dict or set(pending) != {"record", "staged_at_utc"}:
                        raise ValueError("invalid pending checkpoint")
                    if normalize(kind, pending["record"]) != pending["record"] or datetime.fromisoformat(pending["staged_at_utc"]).tzinfo is None:
                        raise ValueError("invalid pending payload or staging time")
        except BaseException:
            self.database.close()
            raise

    def close(self):
        self.database.close()

    def _persist(self):
        try:
            durable_status(self.status, self.state)
        except StatusPersistenceError:
            self.poisoned = True
            raise

    def submit(self, record):
        if self.poisoned:
            raise StatusPersistenceError("writer stopped after checkpoint failure; reopen and inspect saved state")
        if self.state["pending"] is not None:
            raise ValueError("pending event must be resolved before reading/submitting new input")
        record = normalize(self.kind, record)
        self.state["pending"] = {"record": record, "staged_at_utc": datetime.now(timezone.utc).isoformat()}
        self.state["last"] = {"state": "staged", "reason": "pending_destination_commit", "retryable": True}
        self._persist()  # Never write source before replayable input is staged.
        return self.retry()

    def _space_available(self):
        for directory in {self.source.parent, self.status.parent}:
            free = self.space_probe(directory)
            if type(free) is not int or free < 0:
                raise ValueError("free-space probe returned invalid data")
            if free < self.reserve_bytes:
                raise PauseWrite("low_disk_space")

    def _write(self, record):
        db = self.database
        db.execute("BEGIN IMMEDIATE")
        try:
            identity, kind = db.execute("SELECT identity,kind FROM delivery_source WHERE id=1").fetchone()
            if (identity, kind) != (self.binding["identity"], self.kind):
                raise ValueError("source identity changed")
            if self.kind == "tcp":
                row = db.execute("SELECT details FROM tcp_observations WHERE event_id=?", (record["event_id"],)).fetchone()
                existing = json.loads(row[0]) if row else None
            else:
                row = db.execute("SELECT event_id,timestamp,source_ip,target_host FROM failures WHERE event_id=?", (record["event_id"],)).fetchone()
                existing = dict(zip(("event_id", "timestamp", "source_ip", "target_host"), row)) if row else None
                if existing is not None:
                    existing["outcome"] = "failure"
            if existing is not None:
                if canonical(existing) != canonical(record):
                    raise ValueError("event ID conflicts with saved evidence")
                db.commit()
                return "duplicate"
            # This advisory sample cannot reserve space against other processes.
            self._space_available()
            if self.kind == "tcp":
                db.execute("INSERT INTO tcp_observations VALUES (?,?,?,?)", (record["event_id"], record["timestamp"], int(time.time()), canonical(record)))
            else:
                save_failure(db, record)
            db.commit()
            return "stored"
        except BaseException:
            db.rollback()
            raise

    def retry(self, operator_reviewed=False):
        if self.poisoned:
            raise StatusPersistenceError("writer stopped after checkpoint failure; reopen and inspect saved state")
        if self.state["pending"] is None:
            raise ValueError("no pending event to retry")
        if self.state["last"]["state"] == "stopped" and not operator_reviewed:
            raise ValueError("non-retryable error needs operator review before another attempt")
        record = self.state["pending"]["record"]
        sqlite_code = None
        try:
            result = self._write(record)
        except PauseWrite as error:
            state, reason, retryable = "paused", str(error), True
        except sqlite3.Error as error:
            sqlite_code = getattr(error, "sqlite_errorcode", 0)
            code = sqlite_code & 255
            if "queue backlog budget reached" in str(error):
                state, reason, retryable = "paused", "queue_budget_reached", True
            elif code in (sqlite3.SQLITE_FULL, sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
                state, reason, retryable = "paused", {sqlite3.SQLITE_FULL: "storage_full", sqlite3.SQLITE_BUSY: "database_busy", sqlite3.SQLITE_LOCKED: "database_busy"}[code], True
            else:
                state, reason, retryable = "stopped", "database_error", False
        except OSError:
            state, reason, retryable = "paused", "disk_probe_failed", True
        except (ValueError, TypeError, KeyError):
            state, reason, retryable = "stopped", "invalid_or_conflicting_source", False
        else:
            self.state["counts"]["stored" if result == "stored" else "duplicates"] += 1
            self.state["pending"] = None
            self.state["last"] = {"state": "ready", "reason": result, "event_id": record["event_id"], "retryable": False}
            self._persist()
            return dict(self.state["last"])
        self.state["counts"]["pauses" if state == "paused" else "errors"] += 1
        self.state["last"] = {"state": state, "reason": reason, "event_id": record["event_id"], "retryable": retryable}
        if sqlite_code is not None:
            self.state["last"]["sqlite_errorcode"] = sqlite_code
        self._persist()
        return dict(self.state["last"])

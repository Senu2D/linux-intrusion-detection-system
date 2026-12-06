"""Persist experimental receipt state atomically across same-boot process restarts."""

import argparse
import hashlib
import json
import math
import os
import sqlite3
import sys
import time
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

from live_receipt_processor import LiveReceiptProcessor, decode_event, emit
from paired_capture_evidence import verify_protocol


SCHEMA = (
    "CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS snapshot (singleton INTEGER PRIMARY KEY CHECK(singleton=1), details TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS observations (event_id TEXT PRIMARY KEY, payload TEXT NOT NULL, receipt_monotonic REAL NOT NULL)",
    "CREATE TABLE IF NOT EXISTS decisions (retention_seconds INTEGER NOT NULL, incident_id TEXT NOT NULL, details TEXT NOT NULL, PRIMARY KEY(retention_seconds, incident_id))",
)


def canonical(value) -> str:
    return json.dumps(value, sort_keys=True, allow_nan=False)


def payload_digest(payload: str) -> str:
    """A digest marker is distinguishable from a serialized JSON object."""
    return "sha256:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()


def matches_payload(stored: str, proposed: str) -> bool:
    return stored == proposed or stored == payload_digest(proposed)


def checkpoint(processor: LiveReceiptProcessor) -> dict:
    """Store ordinary JSON, preserving receipt ages and already-emitted identities."""
    states = {}
    for seconds, state in processor.states.items():
        cached = []
        for item in state["cache"]:
            record = asdict(item["event"])
            record["timestamp"] = item["event"].timestamp.isoformat()
            if item["kind"] == "tcp":
                record["event_type"] = "tcp_syn"
            cached.append({"kind": item["kind"], "record": record, "received": item["received"]})
        states[str(seconds)] = {"cache": cached, "emitted": sorted(state["emitted"]),
                                "detected": state["detected"]}
    return {"states": states, "seen": sorted(processor.seen), "last_receipt": processor.last_receipt}


def restore(details: dict, target_host: str, settings: dict) -> LiveReceiptProcessor:
    processor = LiveReceiptProcessor(target_host, settings)
    processor.seen = set(details["seen"])
    processor.last_receipt = details["last_receipt"]
    for seconds in processor.states:
        state = details["states"][str(seconds)]
        processor.states[seconds] = {
            "cache": [{"kind": item["kind"], "event": decode_event(item["kind"], item["record"]),
                       "received": item["received"]} for item in state["cache"]],
            "emitted": set(state["emitted"]), "detected": state["detected"],
        }
    return processor


class DurableReceiptProcessor:
    """SQLite owns the state; every accepted observation is one transaction."""

    def __init__(self, database: Path, target_host: str, settings: dict, boot_id: str,
                 *, active_limit: int | None = None, max_pages: int | None = None,
                 previous_boot: str | None = None):
        if not target_host.strip() or not boot_id.strip():
            raise ValueError("target host and boot identity are required")
        self.target_host = target_host
        self.settings = dict(settings)
        if active_limit is not None and (type(active_limit) is not int or active_limit < 1):
            raise ValueError("active receipt limit must be a positive integer")
        if max_pages is not None and (type(max_pages) is not int or not 1 <= max_pages <= 4294967294):
            raise ValueError("invalid SQLite page budget")
        if previous_boot is not None and (active_limit is None or not previous_boot or previous_boot == boot_id):
            raise ValueError("boot recovery requires sustained mode and a different prior boot identity")
        self.active_limit = active_limit
        binding = {"version": 1, "target_host": target_host, "settings": settings,
                   "boot_id": boot_id, "retention_seconds": [30, 120]}
        if active_limit is not None:
            binding.update(version=2, active_limit=active_limit)
        self.binding = canonical(binding)
        self.database = sqlite3.connect(database, isolation_level=None, timeout=5)
        self.database.execute("PRAGMA synchronous=FULL")
        try:
            if max_pages is not None:
                applied = self.database.execute(f"PRAGMA max_page_count={max_pages}").fetchone()[0]
                if applied != max_pages:
                    raise ValueError("receipt database already exceeds the requested page budget")
            self.database.execute("BEGIN IMMEDIATE")
            for statement in SCHEMA:
                self.database.execute(statement)
            row = self.database.execute("SELECT value FROM metadata WHERE key='binding'").fetchone()
            if previous_boot is not None:
                old_binding = canonical({**binding, "boot_id": previous_boot})
                if row is None or row[0] != old_binding:
                    raise ValueError("previous boot, host, or detector configuration does not match")
                processor = self.load()
                # Monotonic receipt ages cannot be compared across boots. Keep
                # durable identities and decisions, and clear working caches.
                processor.last_receipt = None
                for state in processor.states.values():
                    state["cache"].clear()
                self.database.execute("UPDATE metadata SET value=? WHERE key='binding'", (self.binding,))
                self.database.execute("UPDATE snapshot SET details=? WHERE singleton=1",
                                      (canonical(checkpoint(processor)),))
            elif row is not None and row[0] != self.binding:
                raise ValueError("database belongs to a different boot, host, or detector configuration")
            if row is None:
                self.database.execute("INSERT INTO metadata VALUES ('binding', ?)", (self.binding,))
                empty = checkpoint(LiveReceiptProcessor(target_host, settings))
                self.database.execute("INSERT INTO snapshot VALUES (1, ?)", (canonical(empty),))
            self.database.commit()
        except BaseException:
            self.database.rollback()
            self.database.close()
            raise

    def load(self) -> LiveReceiptProcessor:
        row = self.database.execute("SELECT details FROM snapshot WHERE singleton=1").fetchone()
        if row is None:
            raise ValueError("receipt state snapshot is missing")
        return restore(json.loads(row[0]), self.target_host, self.settings)

    def accept(self, message: dict, received_monotonic: float, received_utc: str) -> dict:
        # Validate even duplicate delivery timestamps; replay changes send time but
        # must never change the original event payload or refresh its receipt age.
        sent = message["sent_monotonic"]
        if (type(sent) not in (int, float) or not math.isfinite(sent)
                or not math.isfinite(received_monotonic) or sent > received_monotonic):
            raise ValueError("invalid delivery monotonic timestamps")
        event = decode_event(message["kind"], message["record"])
        payload = canonical({"kind": message["kind"], "record": message["record"]})
        self.database.execute("BEGIN IMMEDIATE")
        try:
            processor = self.load()
            if processor.last_receipt is not None and received_monotonic < processor.last_receipt:
                raise ValueError("receipt clock precedes the saved snapshot")
            existing = self.database.execute("SELECT payload FROM observations WHERE event_id=?", (event.event_id,)).fetchone()
            if existing is not None:
                if not matches_payload(existing[0], payload):
                    raise ValueError("replayed event ID conflicts with its committed payload")
                self.database.commit()
                return {"type": "duplicate", "event_id": event.event_id,
                        "new_observations": 0, "new_decisions": 0, "receipt_age_refreshed": False}
            receipt = processor.accept(
                message, received_monotonic, received_utc, active_limit=self.active_limit,
                decision_exists=self.decision_exists if self.active_limit is not None else None,
            )
            self.database.execute("INSERT INTO observations VALUES (?, ?, ?)", (event.event_id, payload, received_monotonic))
            for seconds, state in receipt["policies"].items():
                for decision in state["new_decisions"]:
                    self.database.execute("INSERT INTO decisions VALUES (?, ?, ?)",
                                          (int(seconds), decision["incident_id"], canonical(decision)))
            self.database.execute("UPDATE snapshot SET details=? WHERE singleton=1", (canonical(checkpoint(processor)),))
            self.database.commit()  # Never acknowledge before state and decisions are durable.
            receipt["committed_before_acknowledgement"] = True
            return receipt
        except BaseException:
            self.database.rollback()
            raise

    def decision_exists(self, seconds: int, incident_id: str) -> bool:
        return self.database.execute(
            "SELECT 1 FROM decisions WHERE retention_seconds=? AND incident_id=?", (seconds, incident_id)
        ).fetchone() is not None

    def summary(self) -> dict:
        # Keep snapshot and row counts on the same read transaction even when
        # another connection commits a new observation at the same time.
        self.database.execute("BEGIN")
        try:
            processor = self.load()
            result = processor.summary()
            result["stored_observations"] = self.database.execute("SELECT COUNT(*) FROM observations").fetchone()[0]
            result["stored_policy_decisions"] = self.database.execute("SELECT COUNT(*) FROM decisions").fetchone()[0]
            if self.active_limit is not None:
                result["observations_received"] = result["stored_observations"]
                result["active_limit"] = self.active_limit
                result["retained_counts"] = {str(seconds): len(state["cache"])
                                              for seconds, state in processor.states.items()}
                result["incident_counts"] = dict.fromkeys(result["incident_counts"], 0)
                for seconds, count in self.database.execute(
                    "SELECT retention_seconds, COUNT(*) FROM decisions GROUP BY retention_seconds"
                ):
                    result["incident_counts"][str(seconds)] = count
            self.database.commit()
            return result
        except BaseException:
            self.database.rollback()
            raise

    def close(self) -> None:
        self.database.close()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True, type=Path)
    parser.add_argument("--target-host", required=True)
    args = parser.parse_args()
    processor = None
    os.umask(0o077)
    try:
        # A process restart preserves this clock domain. A new Linux boot does not.
        boot_id = str(UUID(Path("/proc/sys/kernel/random/boot_id").read_text().strip()))
        protocol, _ = verify_protocol(Path(__file__).resolve().parent)
        processor = DurableReceiptProcessor(args.db, args.target_host, protocol["settings"], boot_id)
        emit({"type": "ready", "pid": os.getpid(), "restored": processor.summary()})
        while True:
            line = sys.stdin.readline(65537)
            received = time.monotonic()
            utc = datetime.now(timezone.utc).isoformat()
            if not line:
                break
            if len(line) > 65536 or not line.endswith("\n"):
                raise ValueError("input line exceeds the bounded message size")
            emit(processor.accept(json.loads(line), received, utc))
        emit(processor.summary())
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as error:
        parser.exit(1, f"Durable receipt error: {error}\n")
    finally:
        if processor is not None:
            processor.close()


if __name__ == "__main__":
    main()

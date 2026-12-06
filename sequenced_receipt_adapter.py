"""Deliver enrolled source queues to durable receipt state, then acknowledge.

This adapter requires source-owner write access for acknowledgement. It is a
bounded lab tool; it does not change installed collectors or their permissions.
"""

import argparse
import json
import os
import shutil
import sqlite3
import subprocess
import time
from contextlib import ExitStack, closing
from datetime import datetime, timezone
from ipaddress import IPv4Address
from pathlib import Path
from uuid import UUID

from collector_sequence import acknowledge, read_pending
from durable_receipt_processor import DurableReceiptProcessor, canonical, matches_payload
from live_receipt_processor import ReceiptCapacityPaused, decode_event
from paired_capture_evidence import verify_protocol


def setup(processor):
    with processor.database:
        processor.database.execute("CREATE TABLE IF NOT EXISTS sequence_sources (kind TEXT PRIMARY KEY, identity TEXT NOT NULL, delivered INTEGER NOT NULL)")
        processor.database.execute("CREATE TABLE IF NOT EXISTS sequence_receipts (kind TEXT NOT NULL, sequence INTEGER NOT NULL, event_id TEXT NOT NULL, payload TEXT NOT NULL, PRIMARY KEY(kind,sequence))")


def bind(processor, kind, batch):
    """Bind even an empty source before any delivery; reject unexplained progress."""
    UUID(batch["identity"])
    if batch["kind"] != kind:
        raise ValueError("source kind differs from configured input")
    db = processor.database
    db.execute("BEGIN IMMEDIATE")
    try:
        current = db.execute("SELECT identity,delivered FROM sequence_sources WHERE kind=?", (kind,)).fetchone()
        if current is None:
            if batch["after"] != 0:
                raise ValueError("new destination cannot enroll an already acknowledged source")
            db.execute("INSERT INTO sequence_sources VALUES (?,?,0)", (kind, batch["identity"]))
        elif current[0] != batch["identity"] or batch["after"] > current[1]:
            raise ValueError("source identity changed or acknowledgement exceeds durable progress")
        db.commit()
    except BaseException:
        db.rollback()
        raise


def matches_provenance(existing, row):
    return existing[0] == row["event_id"] and matches_payload(existing[1], row["payload"])


def record_delivery(processor, kind, identity, row):
    """Store source provenance only after its observation is durable."""
    db = processor.database
    db.execute("BEGIN IMMEDIATE")
    try:
        current = db.execute("SELECT identity,delivered FROM sequence_sources WHERE kind=?", (kind,)).fetchone()
        if current is None or current[0] != identity:
            raise ValueError("source binding changed during delivery")
        existing = db.execute("SELECT event_id,payload FROM sequence_receipts WHERE kind=? AND sequence=?", (kind, row["sequence"])).fetchone()
        expected = (row["event_id"], row["payload"])
        if existing is not None:
            if not matches_provenance(existing, row):
                raise ValueError("source sequence conflicts with durable provenance")
        else:
            if row["sequence"] != current[1] + 1:
                raise ValueError("source sequence would skip durable progress")
            db.execute("INSERT INTO sequence_receipts VALUES (?,?,?,?)", (kind, row["sequence"], *expected))
            db.execute("UPDATE sequence_sources SET delivered=? WHERE kind=?", (row["sequence"], kind))
        db.commit()
    except BaseException:
        db.rollback()
        raise


def poll(processor, sources, limit=4, hook=None, *, source_access=None):
    """One bounded pass. A hook lets labs interrupt real transaction boundaries."""
    setup(processor)
    result = {"new_observations": 0, "duplicates": 0, "acknowledged_batches": 0, "receipts": []}
    for kind in ("tcp", "ssh"):
        source = sources[kind] if source_access is None else None
        batch = read_pending(source, limit) if source_access is None else source_access.read(kind)
        records = []
        for row in batch["rows"]:
            if len(row["payload"]) > 65536:
                raise ValueError("queue payload exceeds 64 KiB")
            record = json.loads(row["payload"])
            event = decode_event(kind, record)
            if event.event_id != row["event_id"] or not IPv4Address(event.source_ip).is_loopback:
                raise ValueError("expected matching event ID and loopback source")
            if kind == "tcp" and (event.destination_ip != "127.0.0.1" or event.interface != "lo"):
                raise ValueError("lab adapter requires loopback TCP input")
            if kind == "ssh" and event.target_host != processor.target_host:
                raise ValueError("SSH event differs from configured target")
            records.append(record)
        bind(processor, kind, batch)
        for row, record in zip(batch["rows"], records):
            # Check existing source provenance before accepting any conflicting ID.
            existing = processor.database.execute("SELECT event_id,payload FROM sequence_receipts WHERE kind=? AND sequence=?", (kind, row["sequence"])).fetchone()
            if existing is not None and not matches_provenance(existing, row):
                raise ValueError("source sequence conflicts with durable provenance")
            now = time.monotonic()
            receipt = processor.accept({"kind": kind, "record": record, "sent_monotonic": now}, now, datetime.now(timezone.utc).isoformat())
            if hook:
                hook("after_accept", kind, row, receipt)
            record_delivery(processor, kind, batch["identity"], row)
            if hook:
                hook("after_provenance", kind, row, receipt)
            result["new_observations"] += receipt["type"] == "receipt"
            result["duplicates"] += receipt["type"] == "duplicate"
            result["receipts"].append({"source": kind, "sequence": row["sequence"], **receipt})
        if batch["rows"]:
            # Every target observation and provenance row must commit first.
            if source_access is None:
                acknowledge(source, batch)
            else:
                source_access.acknowledge(kind, batch)
            result["acknowledged_batches"] += 1
            if hook:
                hook("after_ack", kind, batch["rows"][-1], None)
    return {**result, "state": processor.summary()}


class ScopedQueueAccess:
    """Access each source only through its fixed read and ack sudo rules."""

    def __init__(self, helper, owners):
        self.helper = helper
        self.owners = owners

    def request(self, kind, action, payload=None):
        response = subprocess.run(
            ["/usr/bin/sudo", "-n", "-u", self.owners[kind], "--", "/usr/bin/python3",
             "-I", str(self.helper), kind, action],
            input="" if payload is None else canonical(payload), text=True,
            capture_output=True, timeout=15,
        )
        if response.returncode != 0:
            raise ValueError(f"scoped {kind} queue {action} failed: {response.stderr.strip()}")
        return json.loads(response.stdout)

    def read(self, kind):
        return self.request(kind, "read")

    def acknowledge(self, kind, batch):
        expected = {"acknowledged_through": batch["rows"][-1]["sequence"]}
        if self.request(kind, "ack", batch) != expected:
            raise ValueError("scoped acknowledgement returned an unexpected frontier")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tcp-db", type=Path)
    parser.add_argument("--ssh-db", type=Path)
    parser.add_argument("--scoped-helper", type=Path, help="use the fixed source-owner queue helper")
    parser.add_argument("--tcp-owner", default="networking-ids-tcp")
    parser.add_argument("--ssh-owner", default="networking-ids-ssh")
    parser.add_argument("--state-db", type=Path, required=True)
    parser.add_argument("--target-host", required=True)
    parser.add_argument("--active-limit", type=int, help="opt in to a bounded active cache for a new receipt database")
    parser.add_argument("--max-db-pages", type=int, help="SQLite main-file page budget for this run")
    parser.add_argument("--disk-reserve-bytes", type=int, default=0, help="pause when receiver filesystem free space falls below this reserve")
    parser.add_argument("--recover-previous-boot", type=UUID, help="explicitly start a new receipt clock after a matched backup")
    parser.add_argument("--lab-exit-after-first-commit", action="store_true", help="fault injection: exit 17 after first durable observation")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        destination = args.state_db.resolve()
        if args.scoped_helper is not None:
            if args.tcp_db is not None or args.ssh_db is not None:
                raise ValueError("scoped queue access takes no direct source paths")
            access = ScopedQueueAccess(args.scoped_helper.resolve(strict=True),
                                       {"tcp": args.tcp_owner, "ssh": args.ssh_owner})
            paths = {}
        else:
            if args.tcp_db is None or args.ssh_db is None:
                raise ValueError("both direct source paths or the scoped helper are required")
            paths = {"tcp": args.tcp_db.resolve(), "ssh": args.ssh_db.resolve()}
            if len(set(paths.values()) | {destination}) != 3:
                raise ValueError("both source databases and target state must be separate")
            access = None
        if args.disk_reserve_bytes < 0:
            raise ValueError("filesystem reserve cannot be negative")
        if shutil.disk_usage(destination.parent).free < args.disk_reserve_bytes:
            parser.exit(75, "Sequenced receipt paused: filesystem reserve reached\n")
        protocol, _ = verify_protocol(Path(__file__).resolve().parent)
        boot = str(UUID(Path("/proc/sys/kernel/random/boot_id").read_text().strip()))
        with ExitStack() as stack:
            sources = {kind: stack.enter_context(closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True))) for kind, path in paths.items()}
            if args.recover_previous_boot:
                with closing(sqlite3.connect(destination.as_uri() + "?mode=ro", uri=True)) as existing:
                    for kind in ("tcp", "ssh"):
                        position = read_pending(sources[kind], 1) if access is None else access.read(kind)
                        bound = existing.execute(
                            "SELECT identity,delivered FROM sequence_sources WHERE kind=?", (kind,)
                        ).fetchone()
                        if bound is None or bound[0] != position["identity"] or position["after"] > bound[1]:
                            raise ValueError("boot recovery requires the matching source databases")
            processor = DurableReceiptProcessor(destination, args.target_host, protocol["settings"], boot,
                                                 active_limit=args.active_limit, max_pages=args.max_db_pages,
                                                 previous_boot=str(args.recover_previous_boot) if args.recover_previous_boot else None)
            stack.callback(processor.close)
            def fault(stage, *_):
                if stage == "after_accept" and args.lab_exit_after_first_commit:
                    os._exit(17)  # Deliberately no graceful close: target committed, source not acknowledged.
            print(json.dumps(poll(processor, sources, hook=fault, source_access=access)))
    except ReceiptCapacityPaused as error:
        parser.exit(75, f"Sequenced receipt paused: {error}\n")
    except sqlite3.Error as error:
        if getattr(error, "sqlite_errorcode", 0) & 255 == sqlite3.SQLITE_FULL:
            parser.exit(75, f"Sequenced receipt paused: SQLite storage exhausted: {error}\n")
        parser.exit(1, f"Sequenced receipt error: {error}\n")
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Sequenced receipt error: {error}\n")


if __name__ == "__main__":
    main()

"""Deliver bounded collector batches to a private durable processor with checkpoints."""

import argparse
import json
import os
import socket
import sqlite3
import subprocess
import sys
import time
from datetime import datetime, timezone
from ipaddress import IPv4Address
from pathlib import Path
from uuid import UUID

from collector_batch_reader import digest, read_batch
from durable_receipt_processor import DurableReceiptProcessor, canonical
from live_receipt_processor import decode_event
from paired_capture_evidence import verify_protocol


PROJECT = Path(__file__).resolve().parent
INSTALLED = {"tcp": ("networking-ids-tcp", Path("/var/lib/networking-ids-tcp/tcp.sqlite3")),
             "ssh": ("networking-ids-ssh", Path("/var/lib/networking-ids-ssh/ssh.sqlite3"))}


def initialize_adapter(processor: DurableReceiptProcessor) -> None:
    with processor.database:
        processor.database.execute("CREATE TABLE IF NOT EXISTS adapter_checkpoints (source TEXT PRIMARY KEY, descriptor TEXT NOT NULL, cursor INTEGER NOT NULL, event_id TEXT NOT NULL, anchor_digest TEXT NOT NULL)")
        processor.database.execute("CREATE TABLE IF NOT EXISTS adapter_provenance (source TEXT NOT NULL, source_rowid INTEGER NOT NULL, event_id TEXT NOT NULL, source_details TEXT NOT NULL, PRIMARY KEY(source,source_rowid))")


def checkpoint(processor, kind: str) -> dict:
    row = processor.database.execute("SELECT descriptor,cursor,event_id,anchor_digest FROM adapter_checkpoints WHERE source=?", (kind,)).fetchone()
    if row is None:
        return {"descriptor": None, "cursor": 0, "event_id": "", "anchor_digest": ""}
    return dict(zip(("descriptor", "cursor", "event_id", "anchor_digest"), row))


def bind_source(processor, kind: str, descriptor: str, expected: int) -> None:
    """Enroll identity before delivery, including the commit-before-cursor gap."""
    processor.database.execute("BEGIN IMMEDIATE")
    try:
        current = checkpoint(processor, kind)
        if current["cursor"] != expected:
            raise ValueError("another adapter changed the checkpoint before delivery")
        if current["descriptor"] is None:
            processor.database.execute("INSERT INTO adapter_checkpoints VALUES (?,?,0,'','')", (kind, descriptor))
        elif current["descriptor"] != descriptor:
            raise ValueError("collector source identity or filter changed")
        processor.database.commit()
    except BaseException:
        processor.database.rollback()
        raise


def source_batch(path: Path, kind: str, source: str, limit: int, position: dict, installed_owners: bool) -> dict:
    if not installed_owners:
        return read_batch(path, kind, source, limit, position["cursor"], position["event_id"], position["anchor_digest"])
    account, fixed_path = INSTALLED[kind]
    if path != fixed_path:
        raise ValueError("installed-account reads support only the fixed installed database path")
    arguments = ["--db", str(path), "--kind", kind, "--source", source, "--limit", str(limit),
                 "--cursor", str(position["cursor"]), "--anchor-id", position["event_id"],
                 "--anchor-digest", position["anchor_digest"]]
    # Only the source owner reads its private database. SQLite is opened mode=ro;
    # no account memberships, services, or sudoers rules are changed.
    result = subprocess.run(["sudo", "-n", "-u", account, "--", "/usr/bin/python3", "-B", "-I", "-", *arguments],
                            input=(PROJECT / "collector_batch_reader.py").read_text(),
                            capture_output=True, text=True, encoding="utf-8", timeout=15)
    if result.returncode or result.stderr.strip():
        raise ValueError(result.stderr.strip() or "scoped source-owner read failed")
    return json.loads(result.stdout)


def advance(processor, kind: str, descriptor: str, previous: int, row: dict) -> None:
    processor.database.execute("BEGIN IMMEDIATE")
    try:
        current = checkpoint(processor, kind)
        if current["cursor"] != previous or (current["descriptor"] is not None and current["descriptor"] != descriptor):
            raise ValueError("another adapter changed the source checkpoint; retry with one adapter")
        processor.database.execute("INSERT INTO adapter_provenance VALUES (?,?,?,?)",
                                   (kind, row["rowid"], row["record"]["event_id"], canonical(row["provenance"])))
        processor.database.execute("INSERT INTO adapter_checkpoints VALUES (?,?,?,?,?) ON CONFLICT(source) DO UPDATE SET descriptor=excluded.descriptor,cursor=excluded.cursor,event_id=excluded.event_id,anchor_digest=excluded.anchor_digest",
                                   (kind, descriptor, row["rowid"], row["record"]["event_id"], row["digest"]))
        processor.database.commit()
    except BaseException:
        processor.database.rollback()
        raise


def poll(processor, paths: dict, source: str, limit: int = 4, installed_owners: bool = False,
         after_commit=None) -> dict:
    if not 1 <= limit <= 8 or not IPv4Address(source).is_loopback:
        raise ValueError("expected batch limit 1..8 and a controlled loopback source")
    initialize_adapter(processor)
    result = {"rows_read": 0, "new_observations": 0, "duplicates": 0, "new_policy_decisions": 0,
              "acknowledgements": [], "checkpoints": {}}
    for kind in ("tcp", "ssh"):
        position = checkpoint(processor, kind)
        batch = source_batch(paths[kind], kind, source, limit, position, installed_owners)
        descriptor = canonical(batch["descriptor"])
        if position["descriptor"] is not None and descriptor != position["descriptor"]:
            raise ValueError("collector source identity or filter changed")
        previous = position["cursor"]
        # Validate the whole bounded source batch before delivering any of its rows.
        for row in batch["rows"]:
            event = decode_event(kind, row["record"])
            if (type(row["rowid"]) is not int or row["rowid"] <= previous
                    or event.source_ip != source or row["digest"] != digest(row["provenance"])):
                raise ValueError("invalid collector batch identity/order/provenance")
            if kind == "tcp" and (event.destination_ip != "127.0.0.1" or event.interface != "lo"):
                raise ValueError("bounded adapter requires loopback TCP observations")
            if kind == "ssh" and event.target_host != processor.target_host:
                raise ValueError("collector host differs from the configured target")
            previous = row["rowid"]
        previous = position["cursor"]
        bind_source(processor, kind, descriptor, previous)
        for row in batch["rows"]:
            now = time.monotonic()
            ack = processor.accept({"kind": kind, "record": row["record"], "sent_monotonic": now},
                                   now, datetime.now(timezone.utc).isoformat())
            if after_commit is not None:
                after_commit(kind, row, ack)  # Lab fault injection after durability, before input progress.
            advance(processor, kind, descriptor, previous, row)
            previous = row["rowid"]
            result["rows_read"] += 1
            result["duplicates"] += ack["type"] == "duplicate"
            result["new_observations"] += ack["type"] == "receipt"
            result["new_policy_decisions"] += sum(len(state["new_decisions"]) for state in ack.get("policies", {}).values())
            result["acknowledgements"].append({"source": kind, "source_rowid": row["rowid"], **ack})
        result["checkpoints"][kind] = checkpoint(processor, kind)
    return {**result, "state": processor.summary()}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tcp-db", type=Path, required=True)
    parser.add_argument("--ssh-db", type=Path, required=True)
    parser.add_argument("--state-db", type=Path, required=True)
    parser.add_argument("--source", required=True)
    parser.add_argument("--target-host", default=socket.gethostname())
    parser.add_argument("--batch-size", type=int, default=4)
    parser.add_argument("--installed-owners", action="store_true")
    args = parser.parse_args()
    processor = None
    os.umask(0o077)
    try:
        protocol, _ = verify_protocol(PROJECT)
        boot = str(UUID(Path("/proc/sys/kernel/random/boot_id").read_text().strip()))
        paths = {"tcp": args.tcp_db.resolve(), "ssh": args.ssh_db.resolve()}
        if args.state_db.resolve() in paths.values():
            raise ValueError("adapter state must be separate from the collector databases")
        processor = DurableReceiptProcessor(args.state_db, args.target_host, protocol["settings"], boot)
        print(json.dumps(poll(processor, paths, str(IPv4Address(args.source)), args.batch_size, args.installed_owners)))
    except (OSError, ValueError, KeyError, sqlite3.Error, subprocess.SubprocessError) as error:
        parser.exit(1, f"Collector adapter error: {error}\n")
    finally:
        if processor is not None:
            processor.close()


if __name__ == "__main__":
    main()

"""Read an oldest-first, source-filtered batch from a collector SQLite file."""

import argparse
import hashlib
import json
import sqlite3
from contextlib import closing
from datetime import datetime
from ipaddress import IPv4Address
from pathlib import Path


TABLES = {"tcp": "tcp_observations", "ssh": "failures"}


def digest(value) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, allow_nan=False).encode()).hexdigest()


def entry(kind: str, row: tuple) -> dict:
    if kind == "tcp":
        position, event_id, observed, collector_receipt, raw = row
        if len(raw) > 65536:
            raise ValueError("collector record exceeds 64 KiB")
        record = json.loads(raw)
        if record["event_id"] != event_id:
            raise ValueError("collector key differs from its event payload")
        if datetime.fromisoformat(record["timestamp"]) != datetime.fromisoformat(observed):
            raise ValueError("collector storage time differs from its event payload")
        provenance = {"rowid": position, "event_id": event_id, "observed_at": observed,
                      "collector_received_at": collector_receipt, "raw_details": raw}
    else:
        position, event_id, observed, source, host = row
        record = {"event_id": event_id, "timestamp": observed, "source_ip": source,
                  "target_host": host, "outcome": "failure"}
        provenance = {"rowid": position, "event_id": event_id, "observed_at": observed,
                      "collector_received_at": None, "source_ip": source, "target_host": host}
    return {"rowid": position, "record": record, "provenance": provenance, "digest": digest(provenance)}


def read_batch(path: Path, kind: str, source: str, limit: int, cursor: int = 0,
               anchor_id: str = "", anchor_digest: str = "") -> dict:
    if kind not in TABLES or not 1 <= limit <= 8 or cursor < 0:
        raise ValueError("expected a known source, nonnegative cursor, and batch limit 1..8")
    address = str(IPv4Address(source))
    if not IPv4Address(address).is_loopback:
        raise ValueError("bounded adapter currently requires a controlled loopback source")
    path = path.resolve()
    before = path.stat()
    columns = ("rowid,event_id,observed_at,received_at,details" if kind == "tcp" else
               "rowid,event_id,timestamp,source_ip,target_host")
    where = ("json_extract(details,'$.source_ip')=? AND json_extract(details,'$.destination_ip')='127.0.0.1'"
             if kind == "tcp" else "source_ip=?")
    table = TABLES[kind]  # Identifier comes only from this fixed mapping.
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=5)) as database:
        database.execute("PRAGMA query_only=ON")
        database.execute("BEGIN")
        schema = database.execute(f"PRAGMA table_info({table})").fetchall()
        if not schema:
            raise ValueError("collector table is missing")
        namespace = None
        if kind == "ssh" and database.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='checkpoint'").fetchone():
            row = database.execute("SELECT unit FROM checkpoint WHERE id=1").fetchone()
            namespace = row[0] if row else None
        descriptor = {"kind": kind, "path": str(path), "device": before.st_dev, "inode": before.st_ino,
                      "schema_sha256": digest(schema), "source_ip": address, "journal_source": namespace}
        if cursor:
            row = database.execute(f"SELECT {columns} FROM {table} WHERE rowid=?", (cursor,)).fetchone()
            if row is None:
                raise ValueError("saved collector anchor disappeared; stop and review retention")
            anchor = entry(kind, row)
            if anchor["record"]["event_id"] != anchor_id or anchor["digest"] != anchor_digest:
                raise ValueError("saved collector anchor changed; stop and review source replacement")
        rows = database.execute(f"SELECT {columns} FROM {table} WHERE rowid>? AND {where} ORDER BY rowid LIMIT ?",
                                (cursor, address, limit)).fetchall()
        result = {"descriptor": descriptor, "rows": [entry(kind, row) for row in rows]}
        database.commit()
    after = path.stat()
    if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
        raise ValueError("collector source was replaced during the read")
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--kind", choices=TABLES, required=True)
    parser.add_argument("--source", required=True)
    parser.add_argument("--limit", type=int, default=4)
    parser.add_argument("--cursor", type=int, default=0)
    parser.add_argument("--anchor-id", default="")
    parser.add_argument("--anchor-digest", default="")
    args = parser.parse_args()
    try:
        print(json.dumps(read_batch(args.db, args.kind, args.source, args.limit, args.cursor,
                                    args.anchor_id, args.anchor_digest), allow_nan=False))
    except (OSError, ValueError, KeyError, sqlite3.Error) as error:
        parser.exit(1, f"Collector batch read error: {error}\n")


if __name__ == "__main__":
    main()

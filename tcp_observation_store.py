"""Store IPv4 TCP SYN observations as tcpdump emits them, or export saved records."""

import argparse
import json
import os
import sqlite3
import sys
import time
from contextlib import closing, nullcontext
from pathlib import Path

from tcp_connection_events import parse_observation


SCHEMA = """
CREATE TABLE IF NOT EXISTS tcp_observations (
    event_id TEXT PRIMARY KEY,
    observed_at TEXT NOT NULL,
    received_at INTEGER NOT NULL,
    details TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS tcp_observations_received ON tcp_observations(received_at);
CREATE INDEX IF NOT EXISTS tcp_observations_observed ON tcp_observations(observed_at, event_id);
"""


def verify_writer_access(status: str, uid: int) -> None:
    """Fail closed if the systemd writer inherited network capture privileges."""
    fields = dict(line.split(":", 1) for line in status.splitlines() if ":" in line)
    capabilities = ("CapInh", "CapPrm", "CapEff", "CapAmb")
    if (uid == 0 or fields.get("NoNewPrivs", "").strip() != "1" or
            any(int(fields.get(field, "1"), 16) != 0 for field in capabilities)):
        raise ValueError("TCP writer requires a normal UID, no active capabilities, and NoNewPrivileges")


def remove_expired(database: sqlite3.Connection, now: int, retention_seconds: int) -> int:
    cutoff = now - retention_seconds
    enrolled = database.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='delivery_source'"
    ).fetchone()
    if enrolled:
        # A pending row may be older than the retention window during a pause.
        # Leave it for delivery instead of aborting cleanup on the queue trigger.
        removed = database.execute(
            """DELETE FROM tcp_observations WHERE received_at <= ?
               AND NOT EXISTS (
                   SELECT 1 FROM delivery_events AS event, delivery_source AS source
                   WHERE event.event_id=tcp_observations.event_id
                     AND event.sequence>source.acknowledged
               )""", (cutoff,)
        )
    else:
        removed = database.execute("DELETE FROM tcp_observations WHERE received_at <= ?", (cutoff,))
    return removed.rowcount


def collect(database: sqlite3.Connection, lines, interface: str, retention_hours: int,
            service_mode: bool = False) -> dict:
    """Commit each valid observation so it survives an interrupted capture."""
    database.executescript(SCHEMA)
    retention_seconds = retention_hours * 3600
    with database:
        expired = remove_expired(database, int(time.time()), retention_seconds)
    if service_mode:
        print("TCP writer ready: normal UID and no active capabilities.", file=sys.stderr, flush=True)
    next_cleanup = time.monotonic() + 60
    stored = duplicates = 0
    try:
        for line_number, line in enumerate(lines, start=1):
            if not line.strip():
                continue
            try:
                event = parse_observation(line, interface)
            except (ValueError, OverflowError, OSError) as error:
                raise ValueError(f"capture line {line_number}: {error}") from error
            if event is None:
                continue

            now = int(time.time())
            with database:
                if time.monotonic() >= next_cleanup:
                    expired += remove_expired(database, now, retention_seconds)
                    next_cleanup = time.monotonic() + 60
                # The event ID is derived from capture metadata. Replays leave the first receipt time intact.
                inserted = database.execute(
                    "INSERT INTO tcp_observations VALUES (?, ?, ?, ?) ON CONFLICT(event_id) DO NOTHING",
                    (event["event_id"], event["timestamp"], now, json.dumps(event)),
                ).rowcount
            stored += inserted
            duplicates += 1 - inserted
    except KeyboardInterrupt:
        print("TCP observation collection interrupted.", file=sys.stderr)
    return {"stored": stored, "duplicates": duplicates, "expired": expired}


def export(database: sqlite3.Connection, limit: int) -> None:
    """Write the newest observations in chronological order for detector replay."""
    rows = database.execute(
        """SELECT details FROM (
               SELECT details, observed_at, event_id FROM tcp_observations
               ORDER BY observed_at DESC, event_id DESC LIMIT ?
           ) ORDER BY observed_at, event_id""",
        (limit,),
    )
    for (details,) in rows:
        print(details)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True, type=Path, help="SQLite file in a private directory")
    commands = parser.add_subparsers(dest="command", required=True)
    ingest = commands.add_parser("collect", help="save incoming tcpdump summaries")
    ingest.add_argument("capture", help="tcpdump text file, or - for live input on standard input")
    ingest.add_argument("--interface", required=True, help="interface that generated the capture")
    ingest.add_argument("--retention-hours", type=int, default=24, help="retention by receipt time (default: 24)")
    ingest.add_argument("--service-mode", action="store_true", help="verify Linux writer privileges at startup")
    emit = commands.add_parser("export", help="export observations as JSON Lines")
    emit.add_argument("--limit", type=int, default=1000, help="maximum records to export (default: 1000)")
    args = parser.parse_args()

    os.umask(0o077)
    try:
        if args.command == "collect":
            if not 1 <= args.retention_hours <= 720:
                parser.error("retention hours must be between 1 and 720")
            if not args.interface.strip():
                parser.error("interface must be nonempty")
            if args.service_mode:
                if not hasattr(os, "getuid"):
                    parser.error("service mode requires Linux")
                verify_writer_access(Path("/proc/self/status").read_text(encoding="utf-8"), os.getuid())
            capture = (nullcontext(sys.stdin) if args.capture == "-" else
                       Path(args.capture).open(encoding="utf-8"))
            with capture as lines, closing(sqlite3.connect(args.db)) as database:
                summary = collect(database, lines, args.interface, args.retention_hours, args.service_mode)
            print(json.dumps(summary))
        else:
            if not 1 <= args.limit <= 100_000:
                parser.error("export limit must be between 1 and 100000")
            uri = args.db.resolve().as_uri() + "?mode=ro"
            with closing(sqlite3.connect(uri, uri=True)) as database:
                export(database, args.limit)
    except (OSError, ValueError, sqlite3.Error) as error:
        parser.exit(1, f"TCP storage error: {error}\n")


if __name__ == "__main__":
    main()

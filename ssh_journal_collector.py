"""Poll one Linux SSH journal unit and save failures, alerts, and a restart cursor."""

import argparse
import json
import os
import re
import sqlite3
import subprocess
import sys
import time
from contextlib import closing
from datetime import datetime, timedelta
from pathlib import Path

from auth_events import AuthEvent, required_text
from ssh_detector import DEFAULT_THRESHOLD, DEFAULT_WINDOW_SECONDS, detect_failures
from ssh_journal_import import convert_entry


BATCH_SIZE = 100
SCOPED_READER = "/usr/local/sbin/ids-ssh-journal-reader"
SCHEMA = """
CREATE TABLE IF NOT EXISTS checkpoint (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    unit TEXT NOT NULL,
    cursor TEXT
);
CREATE TABLE IF NOT EXISTS failures (
    event_id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    target_host TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS failures_by_host_time
    ON failures (source_ip, target_host, timestamp);
CREATE TABLE IF NOT EXISTS alerts (
    trigger_id TEXT PRIMARY KEY,
    details TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS journal_backpressure (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    unit TEXT NOT NULL,
    blocked_cursor TEXT NOT NULL
);
"""


def read_batch(unit: str, cursor: str | None, lookback_seconds: int,
               sudo_journal: bool = False, namespace: str | None = None,
               scoped_journal: bool = False, invocation: str | None = None,
               *, include_cursor: bool = False) -> list[dict]:
    """Read oldest first so a busy journal cannot silently skip earlier records."""
    command = [
        "journalctl", "--no-pager", "--output=json",
        "--output-fields=MESSAGE,_HOSTNAME", f"--unit={unit}",
    ]
    if namespace is None:
        command.append("--system")
    else:
        # Named labs can write to a per-user journal file inside their namespace.
        command.append(f"--namespace={namespace}")
        if not sudo_journal:
            # An unprivileged test intentionally reads only its visible portion of the namespace.
            command.append("--quiet")
    if cursor is None:
        command += [f"--since=-{lookback_seconds}s", f"--lines=+{BATCH_SIZE}"]
    else:
        # Include the saved entry to detect when it has disappeared after rotation.
        command += [f"--cursor={cursor}", f"--lines=+{BATCH_SIZE + 1}"]

    if scoped_journal:
        selection = f"--cursor={cursor}" if cursor is not None else f"--lookback-seconds={lookback_seconds}"
        command = ["sudo", "-n", "--", SCOPED_READER, selection]
        if invocation is not None:
            command.append(f"--invocation={invocation}")
    elif sudo_journal:
        # For a manual lab, elevate only the journal read. Python and SQLite stay unprivileged.
        command = ["sudo", "-n", "--", *command]
    result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", timeout=15)
    if result.returncode or result.stderr.strip():
        raise RuntimeError(result.stderr.strip() or f"journalctl exited with status {result.returncode}")

    entries = []
    for line in result.stdout.splitlines():
        if not line.strip():
            continue
        entry = json.loads(line)
        if not isinstance(entry, dict):
            raise ValueError("journal output must contain one JSON object per line")
        required_text(entry, "__CURSOR")
        entries.append(entry)

    if cursor is not None:
        if not entries or entries[0]["__CURSOR"] != cursor:
            raise RuntimeError("saved journal cursor is no longer visible; check access and journal retention")
        return entries[:BATCH_SIZE] if include_cursor else entries[1:]
    return entries


def read_cursor(database: sqlite3.Connection, source: str) -> str | None:
    row = database.execute("SELECT unit, cursor FROM checkpoint WHERE id = 1").fetchone()
    if row is None:
        return None
    if row[0] != source:
        raise ValueError("this database belongs to another journal source; choose a different database")
    return row[1]


def save_failure(database: sqlite3.Connection, event: dict) -> tuple[int, int]:
    """Save one failure and evaluate it against the preceding events in its window."""
    timestamp = datetime.fromisoformat(event["timestamp"])
    timestamp_text = timestamp.isoformat(timespec="microseconds")
    window_start = timestamp - timedelta(seconds=DEFAULT_WINDOW_SECONDS)
    recent = database.execute(
        """SELECT event_id, timestamp FROM failures
           WHERE source_ip = ? AND target_host = ? AND timestamp BETWEEN ? AND ?
           ORDER BY timestamp DESC, rowid DESC LIMIT ?""",
        (event["source_ip"], event["target_host"], window_start.isoformat(timespec="microseconds"),
         timestamp_text, DEFAULT_THRESHOLD),
    ).fetchall()
    inserted = database.execute(
        """INSERT INTO failures VALUES (?, ?, ?, ?)
           ON CONFLICT(event_id) DO NOTHING""",
        (event["event_id"], timestamp_text, event["source_ip"], event["target_host"]),
    )
    if inserted.rowcount == 0:
        return 0, 0
    if len(recent) != DEFAULT_THRESHOLD - 1:
        return 1, 0

    # SQLite preserves the previous events even when they came from an earlier run.
    window = [AuthEvent(event_id, datetime.fromisoformat(when), event["source_ip"],
                        event["target_host"], "failure") for event_id, when in reversed(recent)]
    window.append(AuthEvent(event["event_id"], timestamp, event["source_ip"],
                            event["target_host"], "failure"))
    alert, = detect_failures(window, DEFAULT_THRESHOLD, DEFAULT_WINDOW_SECONDS)
    database.execute("INSERT INTO alerts VALUES (?, ?)", (event["event_id"], json.dumps(alert)))
    return 1, 1


def save_batch(database: sqlite3.Connection, source: str, cursor: str | None,
               entries: list[dict]) -> tuple[int, int]:
    """Commit evidence and the new journal position together, or roll both back."""
    failures, alerts, _ = commit_batch(database, source, cursor, entries)
    return failures, alerts


def read_blocked_cursor(database: sqlite3.Connection, source: str) -> str | None:
    row = database.execute("SELECT unit,blocked_cursor FROM journal_backpressure WHERE id=1").fetchone()
    if row is None:
        return None
    if row[0] != source:
        raise ValueError("blocked cursor belongs to another journal source")
    return row[1]


def commit_batch(database, source, cursor, entries, *, pause_at_capacity=False, blocked=None):
    """Commit the accepted prefix and preserve the first blocked journal cursor."""
    failures = alerts = 0
    last = None
    pending = None
    with database:
        database.execute("BEGIN IMMEDIATE")
        if read_cursor(database, source) != cursor:
            raise RuntimeError("another collector advanced this database; retry with one collector")
        if pause_at_capacity and read_blocked_cursor(database, source) != blocked:
            raise RuntimeError("another collector changed the blocked journal cursor")
        if blocked is not None and (not entries or required_text(entries[0], "__CURSOR") != blocked):
            raise RuntimeError("blocked journal entry is no longer visible")
        for entry in entries:
            identity = required_text(entry, "__CURSOR")
            event = convert_entry(entry)
            if event is not None:
                try:
                    added_failures, added_alerts = save_failure(database, event)
                except sqlite3.IntegrityError as error:
                    if not pause_at_capacity or str(error) != "queue backlog budget reached":
                        raise
                    # The SQLite ABORT trigger rolled back the failed insert only.
                    pending = identity
                    break
                failures += added_failures
                alerts += added_alerts
            last = identity
        if last is not None:
            database.execute(
                """INSERT INTO checkpoint VALUES (1, ?, ?)
                   ON CONFLICT(id) DO UPDATE SET cursor = excluded.cursor""",
                (source, last),
            )
        if pending is not None:
            database.execute(
                """INSERT INTO journal_backpressure VALUES (1, ?, ?)
                   ON CONFLICT(id) DO UPDATE SET unit=excluded.unit, blocked_cursor=excluded.blocked_cursor""",
                (source, pending),
            )
        elif blocked is not None:
            database.execute("DELETE FROM journal_backpressure WHERE id=1")
    return failures, alerts, pending


def collect(database: sqlite3.Connection, args: argparse.Namespace) -> None:
    database.executescript(SCHEMA)
    # Keep existing default-journal databases compatible and isolate named journal cursors.
    source = args.unit if args.namespace is None else f"{args.namespace}/{args.unit}"
    if args.invocation is not None:
        source = f"{source}/{args.invocation}"
    first_batch = True
    while True:
        if getattr(args, "maintain_queue", False):
            from collector_sequence import compact
            compact(database)
        cursor = read_cursor(database, source)
        blocked = read_blocked_cursor(database, source)
        entries = read_batch(args.unit, blocked if blocked is not None else cursor,
                             args.lookback_seconds, args.sudo_journal, args.namespace,
                             args.scoped_journal, args.invocation, include_cursor=blocked is not None)
        failures, alerts, pending = commit_batch(database, source, cursor, entries,
                                                  pause_at_capacity=True, blocked=blocked)
        # The first successful read is a startup signal even on a quiet host.
        if pending is not None and (first_batch or pending != blocked):
            print("SSH collection paused: queue budget reached; journal cursor retained.", file=sys.stderr, flush=True)
        if first_batch or failures or (entries and pending is None):
            print(f"Journal entries: {len(entries)} | New failures: {failures} | New alerts: {alerts}",
                  flush=True)
        first_batch = False
        if args.once:
            return
        if pending is not None or len(entries) < BATCH_SIZE:
            time.sleep(2)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--unit", default="ssh.service", help="exact systemd service name")
    parser.add_argument("--namespace", help="exact journal namespace (default: system journal)")
    parser.add_argument("--db", required=True, type=Path, help="SQLite file in a private directory")
    parser.add_argument("--lookback-seconds", type=int, default=300,
                        help="first-run history in seconds (default: 300)")
    parser.add_argument("--once", action="store_true", help="process one batch and exit")
    parser.add_argument("--maintain-queue", action="store_true",
                        help="reclaim acknowledged queue entries in an enrolled source")
    access = parser.add_mutually_exclusive_group()
    access.add_argument("--sudo-journal", action="store_true",
                        help="use cached sudo authorization for journalctl only (manual lab)")
    access.add_argument("--scoped-journal", action="store_true",
                        help="use the installed, restricted reader for ssh.service")
    parser.add_argument("--invocation", help="with --scoped-journal, read one run of ssh.service")
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9_.@-]+\.service", args.unit):
        parser.error("unit must be an exact .service name")
    if args.namespace is not None and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", args.namespace):
        parser.error("namespace must be a single name of up to 64 ASCII letters, digits, dots, dashes, or underscores")
    if args.scoped_journal and (args.unit != "ssh.service" or args.namespace is not None):
        parser.error("--scoped-journal supports ssh.service in the system journal only")
    if args.invocation is not None and (not args.scoped_journal or not re.fullmatch(r"[0-9a-f]{32}", args.invocation)):
        parser.error("--invocation requires --scoped-journal and a full 32-character invocation ID")
    if not 1 <= args.lookback_seconds <= 86_400:
        parser.error("lookback seconds must be between 1 and 86400")

    os.umask(0o077)
    try:
        with closing(sqlite3.connect(args.db)) as database:
            collect(database, args)
    except KeyboardInterrupt:
        print("Collector stopped.")
    except (OSError, RuntimeError, ValueError, OverflowError, sqlite3.Error,
            subprocess.TimeoutExpired) as error:
        parser.exit(1, f"Collector error: {error}\n")


if __name__ == "__main__":
    main()

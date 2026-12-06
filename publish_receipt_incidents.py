"""Publish verified durable receipt decisions into the existing incident store."""

import argparse
import hashlib
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from incident_correlation import SCAN_RULE, SSH_RULE, correlate_alerts, prepare_alerts
from incident_store import save_incidents, validate_incident, write_incidents
from live_receipt_processor import decode_event
from port_scan_detector import detect_port_scans
from ssh_detector import detect_failures


def reconstruct(database, decision, settings, host):
    """Replay just the preserved evidence and require the exact incident identity."""
    identities = decision["evidence_ids"]
    if not isinstance(identities, list) or not 1 <= len(identities) <= 1000 or len(set(identities)) != len(identities):
        raise ValueError("invalid durable decision evidence list")
    events = {"tcp": [], "ssh": []}
    for identity in identities:
        row = database.execute("SELECT payload FROM observations WHERE event_id=?", (identity,)).fetchone()
        if row is None or row[0].startswith("sha256:"):
            raise ValueError("durable decision evidence payload is missing")
        payload = json.loads(row[0])
        event = decode_event(payload["kind"], payload["record"])
        if event.event_id != identity:
            raise ValueError("durable evidence identity differs from its row")
        events[payload["kind"]].append(event)
    for records in events.values():
        records.sort(key=lambda event: (event.timestamp, event.event_id))
    scans = detect_port_scans(events["tcp"], settings["scan_threshold"], settings["scan_window_seconds"])
    failures = detect_failures(events["ssh"], settings["ssh_threshold"], settings["ssh_window_seconds"])
    incidents = correlate_alerts(prepare_alerts(scans, SCAN_RULE, "durable TCP evidence"),
                                 prepare_alerts(failures, SSH_RULE, "durable SSH evidence"),
                                 {"127.0.0.1": host}, settings["correlation_window_seconds"])
    for incident in incidents:
        actual = {item for alert in incident["alerts"] for item in alert["evidence_ids"]}
        if incident["incident_id"] == decision["incident_id"] and actual == set(identities):
            validate_incident(incident)
            return incident
    raise ValueError("preserved evidence did not reproduce the durable incident")


def validate_paths(receipts, incidents, limit):
    receipts, incidents = receipts.resolve(), incidents.resolve()
    if receipts == incidents or (incidents.exists() and receipts.samefile(incidents)):
        raise ValueError("receipt and dashboard databases must be separate")
    if type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError("expected a batch size from 1 to 100")
    return receipts, incidents


def read_binding(source):
    binding = source.execute("SELECT value FROM metadata WHERE key='binding'").fetchone()
    if binding is None:
        raise ValueError("receipt source has no configuration binding")
    return json.loads(binding[0])


def read_batch(source, binding, after, limit):
    rows = source.execute(
        "SELECT rowid,incident_id,details FROM decisions WHERE rowid>? ORDER BY rowid LIMIT ?", (after, limit)
    ).fetchall()
    results = {}
    for _, incident_id, raw in rows:
        decision = json.loads(raw)
        if decision["incident_id"] != incident_id:
            raise ValueError("durable decision identity differs from its row")
        incident = reconstruct(source, decision, binding["settings"], binding["target_host"])
        if results.setdefault(incident_id, incident) != incident:
            raise ValueError("retention policies reconstructed conflicting incident details")
    return rows, list(results.values())


def publish(receipts, incidents, *, after=0, limit=25):
    """Read one consistent batch. Repeating a batch is safe after a failed handoff."""
    receipts, incidents = validate_paths(receipts, incidents, limit)
    if type(after) is not int or after < 0:
        raise ValueError("expected a nonnegative cursor")
    with closing(sqlite3.connect(receipts.as_uri() + "?mode=ro", uri=True)) as source:
        source.execute("BEGIN")
        rows, results = read_batch(source, read_binding(source), after, limit)
    result = save_incidents(incidents, results)
    return {**result, "scanned_decisions": len(rows), "next_after": rows[-1][0] if rows else after}


def anchor(incident_id, details):
    return hashlib.sha256(json.dumps([incident_id, details]).encode("utf-8")).hexdigest()


def publish_tracked(receipts, incidents, *, limit=25):
    """Publish and advance the cursor in one transaction on the dashboard DB."""
    receipts, incidents = validate_paths(receipts, incidents, limit)
    with (closing(sqlite3.connect(receipts.as_uri() + "?mode=ro", uri=True)) as source,
          closing(sqlite3.connect(incidents)) as destination, destination):
        # Serialize publishers before opening the receipt snapshot.
        destination.execute("BEGIN IMMEDIATE")
        source.execute("BEGIN")
        binding = read_binding(source)
        source_ids = source.execute("SELECT kind,identity FROM sequence_sources ORDER BY kind").fetchall()
        if [kind for kind, _ in source_ids] != ["ssh", "tcp"]:
            raise ValueError("tracked publishing requires both sequenced source identities")
        config = {key: value for key, value in binding.items() if key != "boot_id"}
        source_key = json.dumps([str(receipts), source_ids, config], sort_keys=True)
        destination.execute("""
            CREATE TABLE IF NOT EXISTS receipt_publication (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                source_key TEXT NOT NULL, position INTEGER NOT NULL, anchor TEXT NOT NULL
            )""")
        cursor = destination.execute("SELECT source_key,position,anchor FROM receipt_publication").fetchone()
        position = 0
        if cursor is not None:
            stored_key, position, expected = cursor
            if source_key != stored_key:
                raise ValueError("receipt source identity or configuration changed")
            point = source.execute(
                "SELECT incident_id,details FROM decisions WHERE rowid=?", (position,)
            ).fetchone()
            if point is None or anchor(*point) != expected:
                raise ValueError("receipt history no longer matches the publication checkpoint")
        rows, results = read_batch(source, binding, position, limit)
        outcome = write_incidents(destination, results)
        if rows:
            position, incident_id, details = rows[-1]
            destination.execute("""
                INSERT INTO receipt_publication VALUES (1, ?, ?, ?)
                ON CONFLICT(singleton) DO UPDATE SET position=excluded.position, anchor=excluded.anchor
            """, (source_key, position, anchor(incident_id, details)))
    return {**outcome, "scanned_decisions": len(rows), "next_after": position}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipts", type=Path, required=True)
    parser.add_argument("--incidents", type=Path, required=True)
    position = parser.add_mutually_exclusive_group()
    position.add_argument("--after", type=int)
    position.add_argument("--tracked", action="store_true")
    parser.add_argument("--limit", type=int, default=25)
    args = parser.parse_args()
    try:
        if args.tracked:
            result = publish_tracked(args.receipts, args.incidents, limit=args.limit)
        else:
            result = publish(args.receipts, args.incidents, after=0 if args.after is None else args.after, limit=args.limit)
        print(json.dumps(result))
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as error:
        parser.exit(1, f"Receipt publishing failed: {error}\n")

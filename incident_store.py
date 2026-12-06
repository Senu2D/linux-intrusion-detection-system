"""Save, list, and retrieve correlated incidents in a local SQLite database."""

import argparse
import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path

from auth_events import required_text
from incident_correlation import SCAN_RULE, SSH_RULE, read_timestamp, stable_id


SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY,
    last_observed TEXT NOT NULL,
    details TEXT NOT NULL
)
"""


class IncidentCursorError(ValueError):
    """The incident used as a history position no longer exists."""


def validate_incident(incident: dict) -> None:
    """Verify the incident can be displayed with both of its alert references."""
    if not isinstance(incident, dict) or incident.get("rule") != "port_scan_then_ssh_failures":
        raise ValueError("expected a port_scan_then_ssh_failures incident")
    first = read_timestamp(incident, "first_observed")
    last = read_timestamp(incident, "last_observed")
    if first > last:
        raise ValueError("incident start comes after its end")
    for field in ("source_ip", "destination_ip", "target_host"):
        required_text(incident, field)
    window = incident.get("correlation_window_seconds")
    if type(window) is not int or window < 1:
        raise ValueError("correlation_window_seconds must be a positive integer")

    alerts = incident.get("alerts")
    if not isinstance(alerts, list) or len(alerts) != 2:
        raise ValueError("incident must contain a port-scan alert and an SSH alert")
    alert_ids = []
    for alert, rule in zip(alerts, (SCAN_RULE, SSH_RULE)):
        if not isinstance(alert, dict) or alert.get("rule") != rule:
            raise ValueError(f"expected an alert with rule {rule}")
        alert_ids.append(required_text(alert, "alert_id"))
        if read_timestamp(alert, "first_observed") > read_timestamp(alert, "last_observed"):
            raise ValueError("alert start comes after its end")
        evidence = alert.get("evidence_ids")
        if not isinstance(evidence, list) or not evidence or any(
            not isinstance(item, str) or not item.strip() for item in evidence
        ):
            raise ValueError("each alert must contain evidence IDs")

    if incident.get("incident_id") != stable_id("incident-", alert_ids):
        raise ValueError("incident ID does not match the two alert IDs")


def load_incidents(path: Path) -> list[dict]:
    incidents = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(incidents, list):
        raise ValueError("expected a JSON array of correlated incidents")
    for index, incident in enumerate(incidents, start=1):
        try:
            validate_incident(incident)
        except (ValueError, OverflowError) as error:
            raise ValueError(f"incident {index}: {error}") from error
    return incidents


def save_incidents(path: Path, incidents: list[dict]) -> dict:
    with closing(sqlite3.connect(path)) as database, database:
        return write_incidents(database, incidents)


def write_incidents(database: sqlite3.Connection, incidents: list[dict]) -> dict:
    """Write incidents inside the caller's transaction."""
    saved = 0
    database.execute(SCHEMA)
    for incident in incidents:
        incident_id = incident["incident_id"]
        last = read_timestamp(incident, "last_observed").isoformat(timespec="microseconds")
        result = database.execute(
            "INSERT INTO incidents VALUES (?, ?, ?) ON CONFLICT(incident_id) DO NOTHING",
            (incident_id, last, json.dumps(incident, allow_nan=False)),
        )
        if result.rowcount:
            saved += 1
            continue

        row = database.execute("SELECT details FROM incidents WHERE incident_id = ?",
                               (incident_id,)).fetchone()
        existing = json.loads(row[0])
        # A wider replay window can yield the same alert pair. Preserve the original setting.
        existing["correlation_window_seconds"] = incident["correlation_window_seconds"]
        if existing != incident:
            raise ValueError(f"incident {incident_id} conflicts with the stored record")
    return {"saved": saved, "already_present": len(incidents) - saved}


def list_incidents(database: sqlite3.Connection, limit: int = -1,
                   source: str = "", host: str = "", since: str = "", until: str = "",
                   before: str = "") -> list[dict]:
    boundary_time = boundary_id = ""
    if before:
        row = database.execute("SELECT last_observed FROM incidents WHERE incident_id = ?",
                               (before,)).fetchone()
        if row is None:
            raise IncidentCursorError("history position no longer exists; return to newest incidents")
        boundary_time, boundary_id = row[0], before
    # The ID breaks timestamp ties. Newer inserts cannot shift the next page's starting point.
    rows = database.execute(
        """SELECT details FROM incidents
           WHERE (? = '' OR json_extract(details, '$.source_ip') = ?)
             AND (? = '' OR json_extract(details, '$.target_host') = ?)
             AND (? = '' OR last_observed >= ?)
             AND (? = '' OR last_observed <= ?)
             AND (? = '' OR last_observed < ? OR (last_observed = ? AND incident_id > ?))
           ORDER BY last_observed DESC, incident_id LIMIT ?""",
        (source, source, host, host, since, since, until, until,
         boundary_id, boundary_time, boundary_time, boundary_id, limit),
    )
    fields = ("incident_id", "rule", "last_observed", "source_ip", "target_host")
    summaries = []
    for row in rows:
        incident = json.loads(row[0])
        summaries.append({field: incident[field] for field in fields})
    return summaries


def show_incident(database: sqlite3.Connection, incident_id: str) -> dict:
    row = database.execute("SELECT details FROM incidents WHERE incident_id = ?", (incident_id,)).fetchone()
    if row is None:
        raise ValueError(f"incident not found: {incident_id}")
    return json.loads(row[0])


def list_hosts(database: sqlite3.Connection) -> list[dict]:
    """Group saved incidents by host, including records beyond the first incident page."""
    rows = database.execute(
        """SELECT json_extract(details, '$.target_host') AS host,
                  count(*) AS incident_count, max(last_observed) AS latest_observed
           FROM incidents GROUP BY host
           ORDER BY latest_observed DESC, host LIMIT 100"""
    )
    return [{"host": host, "incident_count": count, "latest_observed": latest}
            for host, count, latest in rows]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True, type=Path, help="SQLite file in a private directory")
    commands = parser.add_subparsers(dest="command", required=True)
    save = commands.add_parser("save", help="import correlated incident JSON")
    save.add_argument("incidents", type=Path)
    commands.add_parser("list", help="list saved incident summaries")
    show = commands.add_parser("show", help="show an incident and both alerts")
    show.add_argument("incident_id")
    args = parser.parse_args()

    os.umask(0o077)
    try:
        if args.command == "save":
            result = save_incidents(args.db, load_incidents(args.incidents))
        else:
            # Reading a mistyped path must not create a new database.
            uri = args.db.resolve().as_uri() + "?mode=ro"
            with closing(sqlite3.connect(uri, uri=True)) as database:
                if args.command == "list":
                    result = list_incidents(database)
                else:
                    result = show_incident(database, args.incident_id)
    except (OSError, ValueError, OverflowError, sqlite3.Error) as error:
        parser.exit(1, f"Incident storage error: {error}\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

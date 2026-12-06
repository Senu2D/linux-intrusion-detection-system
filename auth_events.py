"""Read and validate normalized SSH events from a UTF-8 JSON Lines file."""

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path


@dataclass(frozen=True)
class AuthEvent:
    event_id: str
    timestamp: datetime
    source_ip: str
    target_host: str
    outcome: str


def required_text(record: dict, field: str) -> str:
    value = record.get(field)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a nonempty string")
    return value.strip()


def parse_event(line: str) -> AuthEvent:
    record = json.loads(line)
    if not isinstance(record, dict):
        raise ValueError("expected a JSON object")

    try:
        timestamp = datetime.fromisoformat(required_text(record, "timestamp"))
        if timestamp.tzinfo is None:
            raise ValueError("missing time zone")
        timestamp = timestamp.astimezone(timezone.utc)
    except (ValueError, OverflowError) as error:
        raise ValueError("timestamp must be an ISO 8601 date and time with a time zone") from error

    try:
        source_ip = str(ip_address(required_text(record, "source_ip")))
    except ValueError as error:
        raise ValueError("source_ip must be an IPv4 or IPv6 address") from error

    outcome = required_text(record, "outcome")
    if outcome not in {"failure", "success"}:
        raise ValueError("outcome must be failure or success")

    return AuthEvent(
        required_text(record, "event_id"), timestamp, source_ip,
        required_text(record, "target_host"), outcome,
    )


def load_events(path: Path) -> list[AuthEvent]:
    """Validate the full file before detection, so a bad row yields no partial report."""
    events_by_id = {}
    with path.open(encoding="utf-8") as event_file:
        for line_number, line in enumerate(event_file, start=1):
            if not line.strip():
                continue
            try:
                event = parse_event(line)
                previous = events_by_id.get(event.event_id)
                if previous is not None and previous != event:
                    raise ValueError("event_id is reused for different evidence")
                events_by_id[event.event_id] = event
            except ValueError as error:
                raise ValueError(f"line {line_number}: {error}") from error

    # Replay by event time even if the records arrived in a different order.
    return sorted(events_by_id.values(), key=lambda event: event.timestamp)

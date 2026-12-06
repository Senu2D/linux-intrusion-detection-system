"""Detect bursts of IPv4 TCP SYNs to distinct ports in saved network events."""

import argparse
import json
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timezone
from ipaddress import IPv4Address
from pathlib import Path

from auth_events import required_text

DEFAULT_THRESHOLD = 5
DEFAULT_WINDOW_SECONDS = 10


@dataclass(frozen=True)
class SynEvent:
    event_id: str
    timestamp: datetime
    interface: str
    source_ip: str
    source_port: int
    destination_ip: str
    destination_port: int


def read_port(record: dict, field: str) -> int:
    port = record.get(field)
    if type(port) is not int or not 0 <= port <= 65535:
        raise ValueError(f"{field} must be a TCP port from 0 through 65535")
    return port


def load_syn_events(path: Path) -> list[SynEvent]:
    events_by_id = {}
    with path.open(encoding="utf-8") as event_file:
        for line_number, line in enumerate(event_file, start=1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
                if not isinstance(record, dict) or record.get("event_type") != "tcp_syn":
                    raise ValueError("expected a tcp_syn event")
                timestamp = datetime.fromisoformat(required_text(record, "timestamp"))
                if timestamp.tzinfo is None:
                    raise ValueError("timestamp must include a time zone")
                event = SynEvent(
                    required_text(record, "event_id"), timestamp.astimezone(timezone.utc),
                    required_text(record, "interface"), str(IPv4Address(required_text(record, "source_ip"))),
                    read_port(record, "source_port"), str(IPv4Address(required_text(record, "destination_ip"))),
                    read_port(record, "destination_port"),
                )
                previous = events_by_id.get(event.event_id)
                if previous is not None and previous != event:
                    raise ValueError("event ID is reused for different evidence")
                events_by_id[event.event_id] = event
            except (ValueError, OverflowError) as error:
                raise ValueError(f"line {line_number}: {error}") from error
    return sorted(events_by_id.values(), key=lambda event: event.timestamp)


def detect_port_scans(events: list[SynEvent], threshold: int, window_seconds: int) -> list[dict]:
    """For each interface and IP pair, alert when the distinct port count reaches the threshold."""
    recent_by_pair = defaultdict(deque)
    counts_by_pair = defaultdict(Counter)
    alerts = []

    for event in events:
        pair = (event.interface, event.source_ip, event.destination_ip)
        recent = recent_by_pair[pair]
        port_counts = counts_by_pair[pair]

        # Keep exact window-boundary events. A port expires only after its last retry expires.
        while recent and (event.timestamp - recent[0].timestamp).total_seconds() > window_seconds:
            expired_port = recent.popleft().destination_port
            port_counts[expired_port] -= 1
            if port_counts[expired_port] == 0:
                del port_counts[expired_port]

        before = len(port_counts)
        recent.append(event)
        port_counts[event.destination_port] += 1
        if before >= threshold or len(port_counts) < threshold:
            continue

        # One observed SYN per distinct port is enough to explain this alert.
        evidence_by_port = {}
        for observation in recent:
            evidence_by_port.setdefault(observation.destination_port, observation.event_id)
        alerts.append({
            "rule": "tcp_distinct_port_scan_pattern",
            "interface": event.interface,
            "source_ip": event.source_ip,
            "destination_ip": event.destination_ip,
            "distinct_port_count": len(port_counts),
            "window_seconds": window_seconds,
            "first_observed": recent[0].timestamp.isoformat(),
            "last_observed": event.timestamp.isoformat(),
            "destination_ports": list(evidence_by_port),
            "evidence_ids": list(evidence_by_port.values()),
        })
    return alerts


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("events", type=Path, help="JSON Lines from tcp_connection_events.py")
    parser.add_argument("--threshold", type=int, default=DEFAULT_THRESHOLD,
                        help="distinct ports needed (default: %(default)s)")
    parser.add_argument("--window-seconds", type=int, default=DEFAULT_WINDOW_SECONDS,
                        help="window in seconds (default: %(default)s)")
    args = parser.parse_args()
    if args.threshold < 2 or args.window_seconds < 1:
        parser.error("threshold must be at least 2 and window seconds must be positive")

    try:
        events = load_syn_events(args.events)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Error reading network events: {error}\n")
    print(json.dumps(detect_port_scans(events, args.threshold, args.window_seconds), indent=2))


if __name__ == "__main__":
    main()

"""Detect repeated SSH failures in a small, saved batch of authentication events."""

import argparse
import json
from collections import defaultdict, deque
from pathlib import Path

from auth_events import AuthEvent, load_events

DEFAULT_THRESHOLD = 5
DEFAULT_WINDOW_SECONDS = 60


def detect_failures(events: list[AuthEvent], threshold: int, window_seconds: int) -> list[dict]:
    """Return an alert whenever a source and host reach the threshold from below."""
    failures_by_pair = defaultdict(deque)
    alerts = []

    for event in events:
        if event.outcome != "failure":
            continue

        recent = failures_by_pair[event.source_ip, event.target_host]
        # A failure exactly at the start of the window still counts.
        while recent and (event.timestamp - recent[0].timestamp).total_seconds() > window_seconds:
            recent.popleft()

        # Keep just enough evidence to detect the next threshold crossing.
        if len(recent) == threshold:
            recent.popleft()
            recent.append(event)
            continue

        recent.append(event)
        if len(recent) == threshold:
            failure_label = "failure" if threshold == 1 else "failures"
            second_label = "second" if window_seconds == 1 else "seconds"
            alerts.append({
                "rule": "repeated_ssh_failures",
                "message": f"{threshold} SSH {failure_label} within {window_seconds} {second_label}",
                "source_ip": event.source_ip,
                "target_host": event.target_host,
                "failure_count": len(recent),
                "window_seconds": window_seconds,
                "first_failure": recent[0].timestamp.isoformat(),
                "last_failure": event.timestamp.isoformat(),
                "evidence_ids": [failure.event_id for failure in recent],
            })

    return alerts


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("events", type=Path, help="UTF-8 SSH event file in JSON Lines format")
    parser.add_argument("--threshold", type=int, default=DEFAULT_THRESHOLD,
                        help="failures needed to alert (default: %(default)s)")
    parser.add_argument("--window-seconds", type=int, default=DEFAULT_WINDOW_SECONDS,
                        help="window in seconds (default: %(default)s)")
    args = parser.parse_args()
    if args.threshold < 1 or args.window_seconds < 1:
        parser.error("threshold and window seconds must be positive integers")

    try:
        events = load_events(args.events)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Error reading events: {error}\n")

    alerts = detect_failures(events, args.threshold, args.window_seconds)
    print(json.dumps(alerts, indent=2))


if __name__ == "__main__":
    main()

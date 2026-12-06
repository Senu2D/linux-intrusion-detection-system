"""Verify the default SSH rule against one controlled batch of lab events."""

import argparse
from ipaddress import ip_address
from pathlib import Path

from auth_events import load_events
from ssh_detector import DEFAULT_THRESHOLD, DEFAULT_WINDOW_SECONDS, detect_failures


def verify_burst(path: Path) -> None:
    events = load_events(path)
    if len(events) != DEFAULT_THRESHOLD:
        raise ValueError(f"expected {DEFAULT_THRESHOLD} unique events, got {len(events)}")

    first = events[0]
    for event in events:
        if event.outcome != "failure" or not ip_address(event.source_ip).is_loopback:
            raise ValueError("every event must be a failed SSH login from loopback")
        if event.source_ip != first.source_ip or event.target_host != first.target_host:
            raise ValueError("all failures must have the same source and target host")

    elapsed = events[-1].timestamp - first.timestamp
    if elapsed.total_seconds() > DEFAULT_WINDOW_SECONDS:
        raise ValueError(f"the attempts took longer than {DEFAULT_WINDOW_SECONDS} seconds")

    # Compare both cases from the same run so only the last failure changes.
    before = detect_failures(events[:-1], DEFAULT_THRESHOLD, DEFAULT_WINDOW_SECONDS)
    after = detect_failures(events, DEFAULT_THRESHOLD, DEFAULT_WINDOW_SECONDS)
    expected_ids = [event.event_id for event in events]
    if before or len(after) != 1 or after[0]["evidence_ids"] != expected_ids:
        raise ValueError("expected zero alerts before the last event and one alert with all evidence IDs")

    print(f"{len(events) - 1} failures -> {len(before)} alerts")
    print(f"{len(events)} failures -> {len(after)} alert with {len(expected_ids)} evidence IDs")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("events", type=Path, help="normalized JSON Lines from a fresh lab run")
    args = parser.parse_args()
    try:
        verify_burst(args.events)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Burst verification failed: {error}\n")


if __name__ == "__main__":
    main()

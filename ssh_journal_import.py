"""Convert failed SSH password entries from a journalctl JSON export to JSON Lines."""

import argparse
import json
import re
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import Path

from auth_events import required_text


FAILED_PASSWORD = re.compile(r"Failed password for .+ from (\S+) port [0-9]+(?: ssh2)?")
UTC_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def convert_entry(entry: dict) -> dict | None:
    """Convert the failure line and skip other messages from the connection."""
    message = entry.get("MESSAGE")
    if not isinstance(message, str):
        return None
    match = FAILED_PASSWORD.fullmatch(message)
    if match is None:
        return None

    # Journal timestamps are UTC microseconds. Integer conversion preserves precision.
    timestamp_text = required_text(entry, "__REALTIME_TIMESTAMP")
    if not timestamp_text.isascii() or not timestamp_text.isdecimal():
        raise ValueError("__REALTIME_TIMESTAMP must contain UTC epoch microseconds")
    timestamp = UTC_EPOCH + timedelta(microseconds=int(timestamp_text))
    return {
        "event_id": required_text(entry, "__CURSOR"),
        "timestamp": timestamp.isoformat(),
        "source_ip": str(ip_address(match.group(1))),
        "target_host": required_text(entry, "_HOSTNAME"),
        "outcome": "failure",
    }


def read_failures(path: Path) -> list[dict]:
    """Validate the batch before writing any normalized records."""
    failures = []
    with path.open(encoding="utf-8") as journal_file:
        for line_number, line in enumerate(journal_file, start=1):
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
                if not isinstance(entry, dict):
                    raise ValueError("expected a JSON object")
                event = convert_entry(entry)
                if event is not None:
                    failures.append(event)
            except (ValueError, OverflowError) as error:
                raise ValueError(f"line {line_number}: {error}") from error
    return failures


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("journal", type=Path, help="JSON output from journalctl for an SSH unit")
    args = parser.parse_args()
    try:
        failures = read_failures(args.journal)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Error reading journal: {error}\n")

    for event in failures:
        print(json.dumps(event))


if __name__ == "__main__":
    main()

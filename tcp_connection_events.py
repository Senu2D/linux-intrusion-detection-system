"""Read numeric tcpdump output and emit IPv4 TCP SYN observations as JSON Lines."""

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from ipaddress import IPv4Address
from pathlib import Path


TCP_LINE = re.compile(
    r"(?P<seconds>[0-9]+)\.(?P<fraction>[0-9]{1,6})\s+IP\s+"
    r"(?P<source>[0-9.]+) > (?P<destination>[0-9.]+): Flags \[(?P<flags>[^\]]+)\]"
    r"(?:,.*)?"
)


def parse_endpoint(endpoint: str) -> tuple[str, int]:
    address, _, port_text = endpoint.rpartition(".")
    port = int(port_text)
    if not 0 <= port <= 65535:
        raise ValueError("TCP port is outside 0 through 65535")
    return str(IPv4Address(address)), port


def parse_observation(line: str, interface: str) -> dict | None:
    """Keep opening SYNs, including SYNs that also advertise ECN support."""
    match = TCP_LINE.fullmatch(line.strip())
    if match is None:
        raise ValueError("expected an IPv4 TCP line from tcpdump -nn -tt")

    flags = match["flags"]
    if "S" not in flags or any(flag in flags for flag in ".FR"):
        return None

    source_ip, source_port = parse_endpoint(match["source"])
    destination_ip, destination_port = parse_endpoint(match["destination"])
    # Convert epoch seconds without a float so the capture's microseconds are preserved.
    timestamp = datetime.fromtimestamp(int(match["seconds"]), timezone.utc).replace(
        microsecond=int(match["fraction"].ljust(6, "0"))
    )
    event = {
        "event_type": "tcp_syn",
        "timestamp": timestamp.isoformat(timespec="microseconds"),
        "interface": interface,
        "source_ip": source_ip,
        "source_port": source_port,
        "destination_ip": destination_ip,
        "destination_port": destination_port,
    }
    # Replaying the same capture with the same interface label gives the same ID.
    identity = json.dumps(event, sort_keys=True).encode("utf-8")
    event["event_id"] = "tcp-syn-" + hashlib.sha256(identity).hexdigest()
    return event


def write_observations(lines, interface: str) -> None:
    for line_number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            event = parse_observation(line, interface)
        except (ValueError, OverflowError, OSError) as error:
            raise ValueError(f"line {line_number}: {error}") from error
        if event is not None:
            print(json.dumps(event))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", help="tcpdump text file, or - for standard input")
    parser.add_argument("--interface", required=True, help="interface that generated the capture")
    args = parser.parse_args()
    try:
        if args.capture == "-":
            write_observations(sys.stdin, args.interface)
        else:
            with Path(args.capture).open(encoding="utf-8") as capture:
                write_observations(capture, args.interface)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Capture import error: {error}\n")


if __name__ == "__main__":
    main()

"""Generate a bounded loopback workload and compare it with stored TCP observations."""

import argparse
import json
import re
import socket
import sqlite3
import time
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path


def generate_connections(port: int, count: int, rate: int) -> dict:
    """Record a source port only when both ends of a connection opened successfully."""
    source_ports = set()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", port))
        listener.listen(1)
        listener.settimeout(2)
        port = listener.getsockname()[1]
        started_at = datetime.now(timezone.utc).isoformat(timespec="microseconds")
        started = time.monotonic()
        for sequence in range(count):
            delay = started + sequence / rate - time.monotonic()
            if delay > 0:
                time.sleep(delay)
            # Choose an unused source port before connecting, so each SYN can be matched to one attempt.
            for _ in range(10):
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
                    client.bind(("127.0.0.1", 0))
                    source_port = client.getsockname()[1]
                    if source_port in source_ports:
                        continue
                    client.settimeout(2)
                    client.connect(("127.0.0.1", port))
                    with listener.accept()[0]:
                        source_ports.add(source_port)
                    break
            else:
                raise ValueError("could not allocate a fresh source port for the workload")
        elapsed = time.monotonic() - started
    return {"source_ports": sorted(source_ports), "destination_port": port,
            "started_at": started_at, "duration_seconds": round(elapsed, 3)}


def capture_count(log: str, label: str) -> int:
    matches = re.findall(rf"^([0-9]+) packets? {label}\s*$", log, flags=re.MULTILINE)
    if len(matches) != 1:
        raise ValueError(f"expected one tcpdump count for packets {label}")
    return int(matches[0])


def measure(database: Path, workload: dict, log: str, baseline_bytes: int) -> dict:
    expected_ports = set(workload["source_ports"])
    uri = database.resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as connection:
        rows = connection.execute("SELECT details FROM tcp_observations")
        stored = [json.loads(details) for (details,) in rows]

    # Comparing source ports catches a missing SYN even if another connection sent a retry.
    observed_ports = {event["source_port"] for event in stored
                      if event["source_ip"] == "127.0.0.1" and event["destination_ip"] == "127.0.0.1"
                      and event["destination_port"] == workload["destination_port"]
                      and event["interface"] == "lo"}
    final_bytes = database.stat().st_size
    return {
        "connections_opened": len(expected_ports),
        "workload_seconds": workload["duration_seconds"],
        "tcpdump_captured": capture_count(log, "captured"),
        "kernel_drops": capture_count(log, "dropped by kernel"),
        "observations_stored": len(stored),
        "connections_missing_from_database": len(expected_ports - observed_ports),
        "extra_observations": len(stored) - len(expected_ports & observed_ports),
        "database_baseline_bytes": baseline_bytes,
        "database_final_bytes": final_bytes,
        "database_growth_bytes": final_bytes - baseline_bytes,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    generate = commands.add_parser("generate")
    generate.add_argument("--port", required=True, type=int)
    generate.add_argument("--count", required=True, type=int)
    generate.add_argument("--rate", required=True, type=int)
    report = commands.add_parser("report")
    report.add_argument("folder", type=Path)
    report.add_argument("--baseline-bytes", required=True, type=int)
    args = parser.parse_args()

    try:
        if args.command == "generate":
            if not 0 <= args.port <= 65535 or not 1 <= args.count <= 1000 or not 1 <= args.rate <= 50:
                parser.error("use a valid TCP port, 1 to 1000 connections, and 1 to 50 per second")
            result = generate_connections(args.port, args.count, args.rate)
        else:
            workload = json.loads((args.folder / "workload.json").read_text(encoding="utf-8"))
            log = (args.folder / "tcpdump.log").read_text(encoding="utf-8")
            result = measure(args.folder / "tcp.sqlite3", workload, log, args.baseline_bytes)
    except (OSError, ValueError, sqlite3.Error) as error:
        parser.exit(1, f"TCP measurement error: {error}\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

"""Detect and save incidents from bounded TCP and SSH collector snapshots."""

import argparse
import json
import os
import sqlite3
from pathlib import Path

from incident_correlation import (DEFAULT_WINDOW_SECONDS, SCAN_RULE, SSH_RULE,
                                  correlate_alerts, prepare_alerts, read_alerts, read_host_map)
from incident_store import save_incidents
from port_scan_detector import DEFAULT_THRESHOLD
from port_scan_detector import DEFAULT_WINDOW_SECONDS as SCAN_WINDOW_SECONDS
from port_scan_detector import detect_port_scans, load_syn_events


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tcp", required=True, type=Path, help="exported network observations")
    parser.add_argument("--ssh", required=True, type=Path, help="exported SSH failure alerts")
    parser.add_argument("--host-map", required=True, type=Path)
    parser.add_argument("--db", required=True, type=Path, help="destination incident SQLite database")
    args = parser.parse_args()

    os.umask(0o077)
    try:
        tcp = load_syn_events(args.tcp)
        ssh = read_alerts(args.ssh, SSH_RULE)
        hosts = read_host_map(args.host_map)
        scan_records = detect_port_scans(tcp, DEFAULT_THRESHOLD, SCAN_WINDOW_SECONDS)
        scans = prepare_alerts(scan_records, SCAN_RULE, "port-scan detector")
        incidents = correlate_alerts(scans, ssh, hosts, DEFAULT_WINDOW_SECONDS)
        stored = save_incidents(args.db, incidents)
    except (OSError, ValueError, OverflowError, sqlite3.Error) as error:
        parser.exit(1, f"Stored incident pipeline error: {error}\n")

    print(json.dumps({"tcp_observations": len(tcp), "port_scan_alerts": len(scans),
                      "ssh_alerts": len(ssh), "matched_incidents": len(incidents), **stored}))


if __name__ == "__main__":
    main()

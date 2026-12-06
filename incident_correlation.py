"""Link saved port-scan and SSH failure alerts into offline incidents."""

import argparse
import hashlib
import json
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from ipaddress import IPv4Address, ip_address
from pathlib import Path

from auth_events import required_text


SCAN_RULE = "tcp_distinct_port_scan_pattern"
SSH_RULE = "repeated_ssh_failures"
DEFAULT_WINDOW_SECONDS = 120


@dataclass(frozen=True)
class Alert:
    alert_id: str
    rule: str
    source_ip: str
    target: str
    first: datetime
    last: datetime
    evidence_ids: tuple[str, ...]
    interface: str | None

    def evidence(self) -> dict:
        details = {
            "rule": self.rule,
            "first_observed": self.first.isoformat(),
            "last_observed": self.last.isoformat(),
            "evidence_ids": list(self.evidence_ids),
        }
        if self.interface is not None:
            details["interface"] = self.interface
        return {"alert_id": self.alert_id, **details}


def read_timestamp(record: dict, field: str) -> datetime:
    value = datetime.fromisoformat(required_text(record, field))
    if value.tzinfo is None:
        raise ValueError(f"{field} must include a time zone")
    return value.astimezone(timezone.utc)


def stable_id(prefix: str, fields: list) -> str:
    encoded = json.dumps(fields, separators=(",", ":")).encode("utf-8")
    return prefix + hashlib.sha256(encoded).hexdigest()


def parse_alert(record: dict, rule: str) -> Alert:
    if not isinstance(record, dict) or record.get("rule") != rule:
        raise ValueError(f"expected a {rule} alert")
    source = str(ip_address(required_text(record, "source_ip")))
    if rule == SCAN_RULE:
        target = str(IPv4Address(required_text(record, "destination_ip")))
        interface = required_text(record, "interface")
        first = read_timestamp(record, "first_observed")
        last = read_timestamp(record, "last_observed")
    else:
        target = required_text(record, "target_host")
        interface = None
        first = read_timestamp(record, "first_failure")
        last = read_timestamp(record, "last_failure")
    if first > last:
        raise ValueError("alert start comes after its end")

    evidence = record.get("evidence_ids")
    if not isinstance(evidence, list) or not evidence or any(
        not isinstance(item, str) or not item.strip() for item in evidence
    ):
        raise ValueError("evidence_ids must contain nonempty strings")
    if len(set(evidence)) != len(evidence):
        raise ValueError("evidence_ids must be unique within an alert")
    ids = tuple(sorted(evidence))
    # Sorting the IDs lets reordered copies of the same alert share an identity.
    alert_id = stable_id("alert-", [rule, source, target, interface, first.isoformat(), last.isoformat(), ids])
    return Alert(alert_id, rule, source, target, first, last, ids, interface)


def read_alerts(path: Path, rule: str) -> list[Alert]:
    records = json.loads(path.read_text(encoding="utf-8"))
    return prepare_alerts(records, rule, str(path))


def prepare_alerts(records, rule: str, source: str) -> list[Alert]:
    """Validate, deduplicate, and sort a batch from a file or a detector."""
    if not isinstance(records, list):
        raise ValueError(f"{source}: expected an array of alerts")
    unique = {}
    for index, record in enumerate(records, start=1):
        try:
            alert = parse_alert(record, rule)
        except (ValueError, OverflowError) as error:
            raise ValueError(f"{source}, alert {index}: {error}") from error
        unique[alert.alert_id] = alert
    return sorted(unique.values(), key=lambda alert: (alert.last, alert.alert_id))


def read_host_map(path: Path) -> dict[str, str]:
    """Read the explicit relationship between network destinations and SSH host names."""
    hosts = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(hosts, dict) or not hosts:
        raise ValueError("host map must be a nonempty JSON object of IPv4 addresses to host names")
    return {str(IPv4Address(address)): required_text(hosts, address) for address in hosts}


def correlate_alerts(scans: list[Alert], ssh_alerts: list[Alert], hosts: dict[str, str],
                     window_seconds: int) -> list[dict]:
    """Match validated alerts sorted by end time with duplicates removed."""
    scans_by_host = defaultdict(list)
    for scan in scans:
        host = hosts.get(scan.target)
        if host is not None:
            scans_by_host[scan.source_ip, host].append(scan)

    incidents = []
    for ssh in ssh_alerts:
        # Prefer the latest eligible scan, so several scans do not create duplicate incidents.
        for scan in reversed(scans_by_host[ssh.source_ip, ssh.target]):
            if scan.last > ssh.first:
                continue
            elapsed = (ssh.last - scan.last).total_seconds()
            if elapsed > window_seconds:
                break
            incidents.append({
                "incident_id": stable_id("incident-", [scan.alert_id, ssh.alert_id]),
                "rule": "port_scan_then_ssh_failures",
                "source_ip": ssh.source_ip,
                "destination_ip": scan.target,
                "target_host": ssh.target,
                "first_observed": scan.first.isoformat(),
                "last_observed": ssh.last.isoformat(),
                "correlation_window_seconds": window_seconds,
                "alerts": [scan.evidence(), ssh.evidence()],
            })
            break
    return incidents


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scans", required=True, type=Path, help="port-scan alert JSON array")
    parser.add_argument("--ssh", required=True, type=Path, help="SSH failure alert JSON array")
    parser.add_argument("--host-map", required=True, type=Path, help="JSON map of destination IPv4 to SSH host")
    parser.add_argument("--window-seconds", type=int, default=DEFAULT_WINDOW_SECONDS,
                        help="seconds from scan alert to last SSH failure (default: %(default)s)")
    args = parser.parse_args()
    if args.window_seconds < 1:
        parser.error("window seconds must be positive")

    try:
        scans = read_alerts(args.scans, SCAN_RULE)
        ssh_alerts = read_alerts(args.ssh, SSH_RULE)
        hosts = read_host_map(args.host_map)
    except (OSError, ValueError, OverflowError) as error:
        parser.exit(1, f"Correlation input error: {error}\n")
    print(json.dumps(correlate_alerts(scans, ssh_alerts, hosts, args.window_seconds), indent=2))


if __name__ == "__main__":
    main()

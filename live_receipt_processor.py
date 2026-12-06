"""Receive observations through stdin and timestamp real processor decisions."""

import argparse
import json
import math
import os
import sys
import time
from datetime import datetime, timezone
from ipaddress import IPv4Address
from pathlib import Path

from auth_events import parse_event, required_text
from incident_correlation import SCAN_RULE, SSH_RULE, correlate_alerts, prepare_alerts
from paired_capture_evidence import verify_protocol
from port_scan_detector import SynEvent, detect_port_scans, read_port
from ssh_detector import detect_failures


def decode_event(kind: str, record: dict):
    """Validate the received normalized record while preserving its original ID/time."""
    if kind == "ssh":
        return parse_event(json.dumps(record))
    if kind != "tcp" or record.get("event_type") != "tcp_syn":
        raise ValueError("expected tcp_syn or normalized SSH input")
    observed = datetime.fromisoformat(required_text(record, "timestamp"))
    if observed.tzinfo is None:
        raise ValueError("event timestamp must include a time zone")
    return SynEvent(required_text(record, "event_id"), observed.astimezone(timezone.utc),
                    required_text(record, "interface"), str(IPv4Address(required_text(record, "source_ip"))),
                    read_port(record, "source_port"), str(IPv4Address(required_text(record, "destination_ip"))),
                    read_port(record, "destination_port"))


class ReceiptCapacityPaused(ValueError):
    """The active cache is full and a later receipt can retry."""


class LiveReceiptProcessor:
    """Apply two retention policies to the same actual receipt stream."""

    def __init__(self, target_host: str, settings: dict):
        self.target_host = target_host
        self.settings = settings
        self.states = {seconds: {"cache": [], "emitted": set(), "detected": False} for seconds in (30, 120)}
        self.seen = set()
        self.last_receipt = None

    def accept(self, message: dict, received_monotonic: float, received_utc: str,
               *, active_limit: int | None = None, decision_exists=None) -> dict:
        """The worker supplies receipt times immediately after reading each line."""
        sent = message["sent_monotonic"]
        if (type(sent) not in (int, float) or not math.isfinite(sent)
                or not math.isfinite(received_monotonic) or sent > received_monotonic):
            raise ValueError("invalid producer/receiver monotonic timestamps")
        if self.last_receipt is not None and received_monotonic < self.last_receipt:
            raise ValueError("receipt monotonic clock moved backwards")
        kind = message["kind"]
        event = decode_event(kind, message["record"])
        if active_limit is None:
            if event.event_id in self.seen or len(self.seen) >= 32:
                raise ValueError("duplicate observation or bounded smoke-test limit exceeded")
            self.seen.add(event.event_id)
        else:
            # Durable callers own identity checks and may retry after the window expires.
            longest_window = max(self.states)
            retained = sum(received_monotonic - item["received"] <= longest_window
                           for item in self.states[longest_window]["cache"])
            if retained >= active_limit:
                raise ReceiptCapacityPaused("active receipt capacity reached; retry after retention expires")
        self.last_receipt = received_monotonic
        results = {}
        for seconds, state in self.states.items():
            expired = [item["event"].event_id for item in state["cache"]
                       if received_monotonic - item["received"] > seconds]
            state["cache"] = [item for item in state["cache"]
                              if received_monotonic - item["received"] <= seconds]
            state["cache"].append({"kind": kind, "event": event, "received": received_monotonic})
            tcp = sorted((item["event"] for item in state["cache"] if item["kind"] == "tcp"),
                         key=lambda item: (item.timestamp, item.event_id))
            ssh = sorted((item["event"] for item in state["cache"] if item["kind"] == "ssh"),
                         key=lambda item: (item.timestamp, item.event_id))
            scans = detect_port_scans(tcp, self.settings["scan_threshold"], self.settings["scan_window_seconds"])
            failures = detect_failures(ssh, self.settings["ssh_threshold"], self.settings["ssh_window_seconds"])
            incidents = correlate_alerts(prepare_alerts(scans, SCAN_RULE, "live scan"),
                                         prepare_alerts(failures, SSH_RULE, "live SSH"),
                                         {"127.0.0.1": self.target_host}, self.settings["correlation_window_seconds"])
            received_ids = {item["event"].event_id for item in state["cache"]}
            decisions = []
            for incident in incidents:
                incident_id = incident["incident_id"]
                if incident_id in state["emitted"] or (decision_exists and decision_exists(seconds, incident_id)):
                    continue
                ids = {identity for alert in incident["alerts"] for identity in alert["evidence_ids"]}
                if not ids <= received_ids:
                    raise ValueError("decision used evidence outside the received retained cache")
                decision_time = time.monotonic()
                if decision_time < received_monotonic:
                    raise ValueError("decision monotonic time precedes receipt")
                decisions.append({"incident_id": incident["incident_id"], "evidence_ids": sorted(ids),
                                  "decision_monotonic": decision_time,
                                  "decision_utc": datetime.now(timezone.utc).isoformat(),
                                  "receive_to_decision_seconds": decision_time - received_monotonic})
                if decision_exists is None:
                    state["emitted"].add(incident_id)
            state["detected"] = state["detected"] or bool(incidents)
            results[str(seconds)] = {"current_detected": bool(incidents), "ever_detected": state["detected"],
                                    "expired_ids": expired, "retained_count": len(state["cache"]),
                                    "new_decisions": decisions}
        return {"type": "receipt", "event_id": event.event_id, "kind": kind,
                "event_time": event.timestamp.isoformat(), "sent_monotonic": sent,
                "received_monotonic": received_monotonic, "received_utc": received_utc,
                "send_to_receive_seconds": received_monotonic - sent, "policies": results}

    def summary(self) -> dict:
        return {"type": "finished", "observations_received": len(self.seen),
                "detections": {str(seconds): state["detected"] for seconds, state in self.states.items()},
                "incident_counts": {str(seconds): len(state["emitted"]) for seconds, state in self.states.items()}}


def emit(value: dict) -> None:
    print(json.dumps(value, allow_nan=False), flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-host", required=True)
    args = parser.parse_args()
    try:
        protocol, _ = verify_protocol(Path(__file__).resolve().parent)
        processor = LiveReceiptProcessor(args.target_host, protocol["settings"])
        emit({"type": "ready", "pid": os.getpid()})
        while True:
            line = sys.stdin.readline(65537)
            received = time.monotonic()
            utc = datetime.now(timezone.utc).isoformat()
            if not line:
                break
            if len(line) > 65536 or not line.endswith("\n"):
                raise ValueError("input line exceeds the bounded message size")
            emit(processor.accept(json.loads(line), received, utc))
        emit(processor.summary())
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, f"Live receipt error: {error}\n")


if __name__ == "__main__":
    main()

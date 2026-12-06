"""Run three real-time pipe-delivery smoke cases against a separate processor."""

import argparse
import hashlib
import json
import os
import queue
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from evaluate_missing_evidence import validate_baseline, verified_json
from paired_capture_evidence import in_trial, verify_protocol, write_json


PROJECT = Path(__file__).resolve().parent
CONDITIONS = (("no_delay", 0, 0), ("tcp_delay_45s", 45, 0), ("ssh_delay_45s", 0, 45))


class Worker:
    """Use a bounded stdout queue so a stalled child cannot hang the driver."""

    def __init__(self, target_host: str, log):
        self.process = subprocess.Popen([sys.executable, "-B", str(PROJECT / "live_receipt_processor.py"),
                                         "--target-host", target_host], stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, stderr=log, text=True, encoding="utf-8", bufsize=1)
        self.messages = queue.Queue()
        self.reader = threading.Thread(target=self.read_output, daemon=True)
        self.reader.start()

    def read_output(self):
        try:
            for line in self.process.stdout:
                self.messages.put(line)
        finally:
            self.messages.put(None)

    def receive(self, expected: str) -> dict:
        try:
            line = self.messages.get(timeout=5)
        except queue.Empty as error:
            raise ValueError("worker did not acknowledge within five seconds") from error
        if line is None:
            raise ValueError("worker exited before its acknowledgement; inspect worker.log")
        message = json.loads(line)
        if message.get("type") != expected:
            raise ValueError("unexpected worker response")
        return message

    def stop(self) -> None:
        if self.process.stdin and not self.process.stdin.closed:
            try:
                self.process.stdin.close()
            except (BrokenPipeError, OSError):
                pass  # The child may already have exited after rejecting input.
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)
        self.reader.join(timeout=1)
        self.process.stdout.close()


def delivery_schedule(tcp: list[dict], ssh: list[dict], tcp_delay: int, ssh_delay: int) -> list[dict]:
    events = [(kind, record, datetime.fromisoformat(record["timestamp"]))
              for kind, records in (("tcp", tcp), ("ssh", ssh)) for record in records]
    if not events:
        raise ValueError("smoke test needs captured observations")
    origin = min(observed for _, _, observed in events)
    if (max(observed for _, _, observed in events) - origin).total_seconds() > 5:
        raise ValueError("smoke test requires the selected capture span to be at most five seconds")
    return sorted([{"kind": kind, "record": record,
                    "offset_seconds": (observed - origin).total_seconds() + (tcp_delay if kind == "tcp" else ssh_delay)}
                   for kind, record, observed in events],
                  key=lambda item: (item["offset_seconds"], item["record"]["timestamp"], item["kind"], item["record"]["event_id"]))


def run_case(folder: Path, target: str, scheduled: list[dict]) -> dict:
    receipts = []
    worker = None
    result = {"status": "incomplete", "receipts": receipts, "errors": []}
    try:
        with (folder / "worker.log").open("w", encoding="utf-8") as log:
            try:
                worker = Worker(target, log)
                result["worker"] = worker.receive("ready")
                origin = time.monotonic()
                result["started_utc"] = datetime.now(timezone.utc).isoformat()
                for item in scheduled:
                    deadline = origin + item["offset_seconds"]
                    # Sleep in short slices so Ctrl+C interrupts the real delay promptly.
                    while True:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            break
                        time.sleep(min(0.1, remaining))
                    sent = time.monotonic()
                    lateness = sent - deadline
                    if lateness > 2:
                        raise ValueError("producer scheduling lateness exceeded two seconds")
                    worker.process.stdin.write(json.dumps({"kind": item["kind"], "record": item["record"],
                                                           "sent_monotonic": sent}) + "\n")
                    worker.process.stdin.flush()
                    receipt = worker.receive("receipt")
                    if (receipt["event_id"] != item["record"]["event_id"] or receipt["kind"] != item["kind"]
                            or receipt["sent_monotonic"] != sent or receipt["received_monotonic"] < sent
                            or datetime.fromisoformat(receipt["event_time"]) != datetime.fromisoformat(item["record"]["timestamp"])):
                        raise ValueError("worker observation identity or actual receipt timing is invalid")
                    receipt.update(planned_offset_seconds=item["offset_seconds"],
                                   actual_send_offset_seconds=sent - origin, scheduling_lateness_seconds=lateness)
                    receipts.append(receipt)
                    write_json(folder / "receipts.json", receipts)
                worker.process.stdin.close()
                result["summary"] = worker.receive("finished")
                worker.process.wait(timeout=5)
                if worker.process.returncode != 0 or result["summary"]["observations_received"] != len(scheduled):
                    raise ValueError("worker completion count or exit status is invalid")
                result["elapsed_seconds"] = time.monotonic() - origin
                if result["elapsed_seconds"] < max(item["offset_seconds"] for item in scheduled):
                    raise ValueError("actual elapsed time is shorter than the planned delivery")
                result["status"] = "completed"
            finally:
                if worker is not None:
                    worker.stop()
    except (OSError, ValueError, subprocess.SubprocessError, KeyboardInterrupt) as error:
        result["errors"].append(str(error) or "interrupted")
    finally:
        write_json(folder / "result.json", result)
    return result


def run(capture: Path, output: Path) -> dict:
    protocol, freeze = verify_protocol(PROJECT)
    baseline = json.loads((capture / "result.json").read_bytes())
    validate_baseline(baseline, protocol, freeze)
    original = next(case for case in baseline["cases"] if case["trial_id"] == "r01-scan_then_ssh")
    source = capture / original["trial_id"]
    hashes = json.loads((source / "evidence_hashes.json").read_text())
    trial = verified_json(source, "trial_end.json", hashes)
    tcp = verified_json(source, "tcp.jsonl", hashes)
    ssh = verified_json(source, "ssh.jsonl", hashes)
    if (trial["trial_id"] != original["trial_id"] or trial["condition"]["labels"] != original["labels"]
            or not original["labels"]["ordered_episode"]):
        raise ValueError("expected the original positive smoke-test capture")
    if any(in_trial(record, trial, kind) for kind, records in (("tcp", tcp), ("ssh", ssh)) for record in records):
        raise ValueError("capture observations do not belong to the selected trial")
    output.mkdir(mode=0o700, exist_ok=False)
    method = {"kind": "real_time_pipe_delivery_smoke_test", "trial_id": original["trial_id"],
              "conditions": CONDITIONS, "retention_seconds": [30, 120], "maximum_capture_span_seconds": 5,
              "max_scheduling_lateness_seconds": 2, "acknowledgement_timeout_seconds": 5,
              "scope": "Real monotonic waits, pipe receipt, and processor decisions on historical normalized records; production collectors unchanged"}
    write_json(output / "method.json", method)
    write_json(output / "input.json", {"trial": trial, "tcp": tcp, "ssh": ssh})
    sources = ["run_live_delivery_test.py", "live_receipt_processor.py", "incident_correlation.py",
               "port_scan_detector.py", "ssh_detector.py", "auth_events.py", "paired_capture_evidence.py"]
    write_json(output / "source_hashes.json", {name: hashlib.sha256((PROJECT / name).read_bytes()).hexdigest() for name in sources})
    report = {"status": "incomplete", "method": method, "cases": [], "errors": [],
              "settings": protocol["settings"], "baseline_sha256": hashlib.sha256((capture / "result.json").read_bytes()).hexdigest()}
    try:
        for name, tcp_delay, ssh_delay in CONDITIONS:
            print(f"Live delivery: {name} (real waits)", flush=True)
            folder = output / name
            folder.mkdir(mode=0o700)
            case = run_case(folder, trial["target_host"], delivery_schedule(tcp, ssh, tcp_delay, ssh_delay))
            report["cases"].append({"condition": name, **case})
            if case["status"] != "completed":
                raise ValueError("live case incomplete; evidence retained")
            expected = {"30": name == "no_delay", "120": True}
            if case["summary"]["detections"] != expected:
                raise ValueError("live smoke-test detections differ from the bounded expected behaviour")
        report["status"] = "passed"
    except (OSError, ValueError, KeyboardInterrupt) as error:
        report["errors"].append(str(error) or "interrupted")
    finally:
        write_json(output / "result.json", report)
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture_directory", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        root = Path(tempfile.mkdtemp(prefix="ids-live-delivery.", dir=Path.home()))
        print(f"Live delivery files: {root}", flush=True)
        result = run(args.capture_directory.resolve(), root / "checks")
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, KeyboardInterrupt) as error:
        parser.exit(1, f"Live delivery error: {error}\n")
    print(f"Live delivery test {result['status']}: {len(result['cases'])} real-time streams, two retention policies.")
    print(f"Report: {root / 'checks' / 'result.json'}")
    raise SystemExit(0 if result["status"] == "passed" else 1)


if __name__ == "__main__":
    main()

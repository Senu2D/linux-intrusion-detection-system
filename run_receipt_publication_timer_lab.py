"""Check repeated tracked publication through a disposable systemd user timer."""

import json
import sqlite3
import subprocess
import sys
import tempfile
import time
from contextlib import closing
from pathlib import Path
from uuid import uuid4

from collector_sequence import initialize
from durable_receipt_processor import DurableReceiptProcessor
from paired_capture_evidence import verify_protocol
from run_collector_adapter_lab import create_sources
from sequenced_receipt_adapter import poll


PROJECT = Path(__file__).resolve().parent


def check(condition, message):
    if not condition:
        raise ValueError(message)


def run(folder):
    fixture = PROJECT / "evaluation/paired_baseline/kali_collector_adapter/input.json"
    captured = json.loads(fixture.read_bytes())
    settings = verify_protocol(PROJECT)[0]["settings"]
    receipts = folder / "receipts.sqlite3"
    incidents = folder / "incidents.sqlite3"
    paths = create_sources(folder, captured["tcp"], captured["ssh"])
    with (closing(sqlite3.connect(paths["tcp"])) as tcp, closing(sqlite3.connect(paths["ssh"])) as ssh,
          closing(DurableReceiptProcessor(receipts, captured["trial"]["target_host"], settings,
                                           "timer-lab", active_limit=16)) as receiver):
        initialize(tcp, "tcp")
        initialize(ssh, "ssh")
        while poll(receiver, {"tcp": tcp, "ssh": ssh})["receipts"]:
            pass
        check(receiver.summary()["stored_policy_decisions"] == 2, "expected two durable fixture decisions")

    unit = "ids-receipt-publication-lab-" + uuid4().hex[:12]

    def properties(suffix, *names):
        command = ["systemctl", "--user", "show", f"{unit}.{suffix}"]
        for name in names:
            command.extend(["-p", name])
        reply = subprocess.run(command, capture_output=True, text=True, timeout=5, check=True)
        return dict(line.split("=", 1) for line in reply.stdout.splitlines() if "=" in line)

    invocations = set()
    started = False
    try:
        subprocess.run([
            "systemd-run", "--user", "--unit", unit, "--on-active=1s",
            "--on-unit-inactive=2s", "--timer-property=AccuracySec=100ms",
            "--property=Type=oneshot", "--property=TimeoutStartSec=10s",
            "--property=NoNewPrivileges=yes", sys.executable, "-B",
            str(PROJECT / "publish_receipt_incidents.py"), "--tracked",
            "--receipts", str(receipts), "--incidents", str(incidents), "--limit", "1",
        ], capture_output=True, text=True, timeout=10, check=True)
        started = True
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            state = properties("service", "ActiveState", "Result", "ExecMainExitTimestampMonotonic")
            check(state["ActiveState"] != "failed", "publication service failed")
            finished = state["ExecMainExitTimestampMonotonic"]
            if state["ActiveState"] == "inactive" and state["Result"] == "success" and finished != "0":
                invocations.add(finished)
            if len(invocations) >= 3:
                break
            time.sleep(0.15)
        check(len(invocations) >= 3, "did not observe three automatic publication passes")
        with closing(sqlite3.connect(incidents.as_uri() + "?mode=ro", uri=True)) as db:
            check(db.execute("SELECT COUNT(*) FROM incidents").fetchone() == (1,), "publication duplicated the incident")
            check(db.execute("SELECT position FROM receipt_publication").fetchone() == (2,), "publication checkpoint differs")
    finally:
        if started:
            subprocess.run(["systemctl", "--user", "stop", f"{unit}.timer"],
                           capture_output=True, text=True, timeout=10, check=True)
            # The manager can unload the completed oneshot when its timer stops.
            if properties("service", "ActiveState")["ActiveState"] not in ("inactive", "failed"):
                subprocess.run(["systemctl", "--user", "stop", f"{unit}.service"],
                               capture_output=True, text=True, timeout=10, check=True)
    check(properties("timer", "ActiveState")["ActiveState"] == "inactive", "temporary timer is still active")
    return {"status": "passed", "automatic_passes": len(invocations),
            "published_incidents": 1, "checkpoint": 2, "timer_stopped": True}


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="ids-publication-timer-") as directory:
        try:
            print(json.dumps(run(Path(directory)), indent=2))
        except subprocess.CalledProcessError as error:
            raise SystemExit(error.stderr.strip() or str(error)) from error

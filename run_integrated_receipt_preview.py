"""Rehearse the full receipt path with a recorded capture and user systemd timers."""

import argparse
import base64
import hashlib
import json
import sqlite3
import subprocess
import sys
import tempfile
import time
from contextlib import closing
from http.client import HTTPConnection
from pathlib import Path
from threading import Thread
from uuid import uuid4

from collector_sequence import initialize
from incident_dashboard import DashboardServer
from run_collector_adapter_lab import create_sources
from tcp_connection_events import parse_observation
from verify_tcp_capture_handoff import require


PROJECT = Path(__file__).resolve().parent
BASELINE = PROJECT / "evaluation" / "paired_baseline"


def run(folder, capture):
    raw_input = (BASELINE / "kali_collector_adapter" / "input.json").read_bytes()
    review = json.loads((BASELINE / "collector_adapter_review.json").read_bytes())
    require(review["status"] == "passed"
            and hashlib.sha256(raw_input).hexdigest() == review["output_sha256"]["input.json"],
            "reviewed fixture hash differs")
    fixture = json.loads(raw_input)
    with capture.open("rb") as stream:
        raw = stream.read(65537)
    require(len(raw) <= 65536, "capture exceeds the preview bound")
    lines = [line for line in raw.decode("ascii").splitlines() if line.strip()]
    observed = [parse_observation(line, "lo") for line in lines]
    require(observed == fixture["tcp"], "capture does not match the reviewed normalized TCP evidence")

    spool = folder / "capture.db"
    receipts = folder / "receipt.db"
    incidents = folder / "incidents.db"
    paths = create_sources(folder, [], fixture["ssh"])
    with closing(sqlite3.connect(paths["ssh"])) as ssh:
        initialize(ssh, "ssh")
    paths["tcp"].unlink()  # Replace only the new empty fixture with the staged spool source.

    def command(module, *args):
        return [sys.executable, "-B", str(PROJECT / module), *map(str, args)]

    def call(args, **options):
        return subprocess.run(args, capture_output=True, text=True, timeout=12, check=True, **options)

    spool_tool = "tcp_capture_spool.py"
    call(command(spool_tool, spool, "init", "--max-rows", "16", "--max-bytes", "65536"))
    call(command(spool_tool, paths["tcp"], "init-source", "--max-rows", "2", "--max-bytes", "65536"))
    restricted = ["/usr/bin/setpriv", "--inh-caps=-all", "--ambient-caps=-all", "--no-new-privs"]
    call(["systemd-run", "--user", "--wait", "--pipe", "--collect", *restricted,
          *command(spool_tool, spool, "capture", "--service-mode")], input="".join(line + "\n" for line in lines))

    prefix = "ids-integrated-preview-" + uuid4().hex[:12]
    timers = []

    def start_timer(label, delay, program, *properties):
        name = f"{prefix}-{label}"
        call(["systemd-run", "--user", "--unit", name, f"--on-active={delay}",
              "--on-unit-inactive=1s", "--timer-property=AccuracySec=100ms",
              "--property=Type=oneshot", "--property=TimeoutStartSec=10s",
              *properties, *restricted, *program])
        timers.append(name)

    try:
        start_timer("drain", "1s", command(spool_tool, spool, "drain", "--source", paths["tcp"],
                                            "--checkpoint", folder / "admission.json",
                                            "--maintain-source", "--service-mode"), "--property=SuccessExitStatus=75")
        start_timer("receiver", "2s", command("sequenced_receipt_adapter.py", "--tcp-db", paths["tcp"],
                                               "--ssh-db", paths["ssh"], "--state-db", receipts,
                                               "--target-host", fixture["trial"]["target_host"],
                                               "--active-limit", "16"))
        start_timer("publisher", "4s", command("publish_receipt_incidents.py", "--tracked",
                                                "--receipts", receipts, "--incidents", incidents))
        deadline = time.monotonic() + 22
        while time.monotonic() < deadline:
            if incidents.exists():
                with closing(sqlite3.connect(incidents)) as store:
                    if store.execute("SELECT 1 FROM sqlite_master WHERE name='receipt_publication'").fetchone():
                        cursor = store.execute("SELECT position FROM receipt_publication").fetchone()
                        if cursor == (2,):
                            acknowledged = {}
                            for kind, path in paths.items():
                                with closing(sqlite3.connect(path)) as source:
                                    acknowledged[kind] = source.execute(
                                        "SELECT acknowledged FROM delivery_source"
                                    ).fetchone()[0]
                            if acknowledged == {"tcp": 7, "ssh": 6}:
                                break
            time.sleep(0.2)
        else:
            raise ValueError("integrated preview did not publish both retention decisions")
    finally:
        for name in reversed(timers):
            call(["systemctl", "--user", "stop", f"{name}.timer"])
        for name in reversed(timers):
            state = call(["systemctl", "--user", "show", f"{name}.service", "--value", "-p", "ActiveState"])
            if state.stdout.strip() not in ("inactive", "failed"):
                call(["systemctl", "--user", "stop", f"{name}.service"])
    require(all(call(["systemctl", "--user", "show", f"{name}.timer", "--value", "-p", "ActiveState"])
                .stdout.strip() == "inactive" for name in timers), "preview timer remained active")

    with closing(sqlite3.connect(receipts)) as db:
        require(db.execute("SELECT COUNT(*) FROM observations").fetchone() == (13,), "durable observation count differs")
        require(dict(db.execute("SELECT kind,delivered FROM sequence_sources")) == {"tcp": 7, "ssh": 6},
                "durable delivery frontiers differ")
        incident_id, = db.execute("SELECT DISTINCT incident_id FROM decisions").fetchone()
    with closing(sqlite3.connect(spool)) as db:
        require(db.execute("SELECT COUNT(*) FROM pending").fetchone() == (0,), "capture spool did not drain")
    with closing(sqlite3.connect(incidents)) as db:
        require(db.execute("SELECT incident_id FROM incidents").fetchall() == [(incident_id,)],
                "preview incident store differs from the durable receipt decisions")

    with DashboardServer(incidents, b"disposable-test-password", port=0) as server:
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            with closing(HTTPConnection("127.0.0.1", server.server_port, timeout=3)) as client:
                authorization = "Basic " + base64.b64encode(b"ids:disposable-test-password").decode()
                client.request("GET", f"/incidents/{incident_id}", headers={"Authorization": authorization})
                response = client.getresponse()
                body = response.read().decode()
                require(response.status == 200 and "Port scan evidence" in body and "SSH failure evidence" in body,
                        "authenticated dashboard did not show both evidence sections")
        finally:
            server.shutdown()
            thread.join()
    return {"status": "passed", "durable_observations": 13, "published_incidents": 1,
            "publication_checkpoint": 2, "dashboard_evidence_sections": 2, "timers_stopped": len(timers)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path, help="tcpdump.txt from the reviewed positive capture")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="ids-integrated-preview-") as directory:
        try:
            print(json.dumps(run(Path(directory), args.capture), indent=2))
        except (OSError, ValueError, KeyError, sqlite3.Error, subprocess.SubprocessError) as error:
            parser.exit(1, f"Integrated preview failed: {getattr(error, 'stderr', '') or error}\n")

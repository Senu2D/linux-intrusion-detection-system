"""Exercise the integrated receipt pipeline across disposable system accounts."""

import base64
import hashlib
import json
import os
import sqlite3
import subprocess
from contextlib import closing
from http.client import HTTPConnection
from pathlib import Path
from threading import Thread

from collector_sequence import initialize
from incident_dashboard import DashboardServer
from run_collector_adapter_lab import create_sources
from tcp_connection_events import parse_observation
from verify_tcp_capture_handoff import require


PROJECT = Path(__file__).resolve().parent


def preview_inputs(capture):
    baseline = PROJECT / "evaluation" / "paired_baseline"
    raw = (baseline / "kali_collector_adapter" / "input.json").read_bytes()
    review = json.loads((baseline / "collector_adapter_review.json").read_bytes())
    require(review["status"] == "passed" and hashlib.sha256(raw).hexdigest() == review["output_sha256"]["input.json"],
            "reviewed fixture hash differs")
    fixture = json.loads(raw)
    with capture.open("rb") as stream:
        original = stream.read(65537)
    require(len(original) <= 65536, "capture exceeds preview limit")
    lines = [line for line in original.decode("ascii").splitlines() if line.strip()]
    require([parse_observation(line, "lo") for line in lines] == fixture["tcp"], "capture differs from reviewed input")
    return fixture, "\n".join(lines) + "\n"


def run(folder, stage, owners, client, publisher, helper, fixed, capture, root):
    fixture, transcript = preview_inputs(capture)
    inputs = folder / "preview-inputs"
    inputs.mkdir()
    paths = create_sources(inputs, [], fixture["ssh"])
    with closing(sqlite3.connect(paths["ssh"])) as ssh:
        initialize(ssh, "ssh")
    root("rm", "--", fixed["tcp"])  # Only the completed disposable permission-check copy.
    root("install", "-o", owners["ssh"], "-g", owners["ssh"], "-m", "600", paths["ssh"], fixed["ssh"])
    (inputs / "capture.txt").write_text(transcript, encoding="ascii")
    raw_path = stage / "capture.txt"
    root("install", "-o", "root", "-g", owners["tcp"], "-m", "640", inputs / "capture.txt", raw_path)
    spool = stage / "tcp/capture.sqlite3"
    pending = stage / "tcp/admission.json"
    receiver_dir, publisher_dir = stage / "receiver", stage / "publisher"
    receipt, incident = receiver_dir / "receipts.sqlite3", publisher_dir / "incidents.sqlite3"
    root("install", "-d", "-o", client, "-g", publisher, "-m", "750", receiver_dir)
    root("install", "-d", "-o", publisher, "-g", publisher, "-m", "700", publisher_dir)

    def unit(user, module, *arguments, properties=(), privileged_helper=False):
        # Only the receiver can run the exact sudo helper commands for its source owners.
        sandbox = () if privileged_helper else ("--property=NoNewPrivileges=yes", "--property=CapabilityBoundingSet=")
        return root("systemd-run", "--wait", "--pipe", "--collect", "--quiet",
                    f"--uid={user}", "--property=Type=oneshot", "--property=TimeoutStartSec=12s",
                    *sandbox, *properties, "/usr/bin/python3", "-B", "-E", str(PROJECT / module), *arguments)

    tcp_app = "tcp_capture_spool.py"
    unit(owners["tcp"], tcp_app, spool, "init", "--max-rows", "16", "--max-bytes", "65536")
    unit(owners["tcp"], tcp_app, fixed["tcp"], "init-source", "--max-rows", "8", "--max-bytes", "65536")
    unit(owners["tcp"], tcp_app, spool, "capture", "--service-mode", "--input", raw_path)
    drained = json.loads(unit(owners["tcp"], tcp_app, spool, "drain", "--source", fixed["tcp"],
                              "--checkpoint", pending, "--maintain-source", "--service-mode"))
    require(drained == {"consumed": 7, "waiting": 0, "paused": None}, "spool did not drain seven captured events")

    deliveries = []
    for _ in range(4):
        result = json.loads(unit(client, "sequenced_receipt_adapter.py",
                                 "--scoped-helper", helper, "--tcp-owner", owners["tcp"], "--ssh-owner", owners["ssh"],
                                 "--state-db", receipt, "--target-host", fixture["trial"]["target_host"],
                                 "--active-limit", "16", privileged_helper=True))
        deliveries.append(result)
        if not result["receipts"]:
            break
    require(sum(p["new_observations"] for p in deliveries) == 13 and not deliveries[-1]["receipts"],
            "scoped receiver did not acknowledge all 13 observations")
    require(deliveries[-1]["state"]["stored_policy_decisions"] == 2, "receiver did not save both decisions")

    # Give the publisher read-only access to just the quiescent receipt database.
    root("chgrp", publisher, receipt)
    root("chmod", "640", receipt)
    for private in (*fixed.values(), receipt):
        try:
            root("sudo", "-n", "-u", publisher, "--", "/usr/bin/test", "-w" if private == receipt else "-r", private)
        except subprocess.CalledProcessError as error:
            require(error.returncode == 1 and not error.stderr, "publisher permission probe failed")
        else:
            raise ValueError("publisher received unexpected access")
    publishes = [json.loads(unit(publisher, "publish_receipt_incidents.py", "--tracked", "--receipts", receipt,
                                 "--incidents", incident, properties=(f"--property=ReadOnlyPaths={receiver_dir}",)))
                 for _ in range(2)]
    require([(x["saved"], x["scanned_decisions"]) for x in publishes] == [(1, 2), (0, 0)],
            "separate publisher did not save exactly one incident")

    results = {}
    for name, original in (("receipts", receipt), ("incidents", incident)):
        copied = folder / f"integrated-{name}.sqlite3"
        root("cp", "--", original, copied)
        root("chown", f"{os.getuid()}:{os.getgid()}", copied)
        results[name] = copied
    with closing(sqlite3.connect(results["incidents"].as_uri() + "?mode=ro", uri=True)) as database:
        incident_id, = database.execute("SELECT incident_id FROM incidents").fetchone()
    with DashboardServer(results["incidents"], b"preview-only", port=0) as server:
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            with closing(HTTPConnection("127.0.0.1", server.server_port, timeout=3)) as connection:
                credential = base64.b64encode(b"ids:preview-only").decode()
                connection.request("GET", "/incidents/" + incident_id,
                                   headers={"Authorization": "Basic " + credential})
                response = connection.getresponse()
                body = response.read().decode()
                require(response.status == 200 and "Port scan evidence" in body and "SSH failure evidence" in body,
                        "dashboard did not render the separate publisher's incident")
        finally:
            server.shutdown()
            thread.join()
    return {"durable_observations": 13, "published_incidents": 1, "evidence_sections": 2,
            "receiver_passes": deliveries, "publisher_passes": publishes, "publisher_access_restricted": True}

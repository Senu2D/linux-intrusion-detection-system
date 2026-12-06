"""Verify durable sequenced handoff for one exported loopback SYN."""

import argparse
import json
import sqlite3
import subprocess
import sys
import tempfile
from contextlib import closing
from pathlib import Path

from admission_control import AdmissionWriter
from collector_sequence import compact
from paired_capture_evidence import verify_protocol
from queue_backlog import install_limits
from run_backlog_health_lab import create


PROJECT = Path(__file__).resolve().parent


def require(condition, explanation):
    if not condition:
        raise ValueError(explanation)


def verify(export_path, folder):
    verify_protocol(PROJECT)
    with export_path.open("rb") as stream:
        raw = stream.read(32769)
    require(len(raw) <= 32768 and len(raw.splitlines()) == 1, "expected one bounded capture record")
    observation = json.loads(raw)
    require(isinstance(observation, dict), "expected a TCP observation object")
    require(all(observation.get(key) == value for key, value in {
        "source_ip": "127.0.0.1", "destination_ip": "127.0.0.1",
        "interface": "lo", "destination_port": 2223, "event_type": "tcp_syn",
    }.items()), "expected the controlled loopback SYN")

    tcp = folder / "tcp.sqlite3"
    ssh = folder / "ssh.sqlite3"
    target = folder / "receipts.sqlite3"
    with closing(create(tcp, "tcp")) as source:
        install_limits(source, 1, 65536)
    with closing(create(ssh, "ssh")):
        pass
    with closing(AdmissionWriter(tcp, folder / "pending.json", "tcp")) as writer:
        require(writer.submit(observation)["reason"] == "stored", "capture was not queued")

    command = [sys.executable, "-B", str(PROJECT / "sequenced_receipt_adapter.py"),
               "--tcp-db", str(tcp), "--ssh-db", str(ssh), "--state-db", str(target),
               "--target-host", "lab-kali"]
    interrupted = subprocess.run([*command, "--lab-exit-after-first-commit"],
                                 capture_output=True, timeout=20)
    require(interrupted.returncode == 17 and not interrupted.stdout and not interrupted.stderr,
            "worker did not exit at the expected commit boundary")
    event_id = observation["event_id"]
    with closing(sqlite3.connect(target.as_uri() + "?mode=ro", uri=True)) as db:
        first = db.execute("SELECT event_id, receipt_monotonic FROM observations").fetchall()
        require(len(first) == 1 and first[0][0] == event_id, "first commit differs from capture")
        require(db.execute("SELECT COUNT(*) FROM sequence_receipts").fetchone() == (0,),
                "sequence provenance appeared before the interruption boundary")

    with closing(sqlite3.connect(tcp)) as source:
        require(source.execute("SELECT acknowledged FROM delivery_source").fetchone() == (0,),
                "source acknowledged before durable provenance")
        replay = json.loads(subprocess.check_output(command, timeout=20))
        require((replay["new_observations"], replay["duplicates"], replay["acknowledged_batches"]) == (0, 1, 1),
                "restart did not deduplicate and acknowledge exactly once")
        require(compact(source) == 1, "acknowledgement did not permit compaction")
    with closing(sqlite3.connect(target.as_uri() + "?mode=ro", uri=True)) as db:
        require(db.execute("SELECT event_id, receipt_monotonic FROM observations").fetchall() == first,
                "restart changed the captured event or its receipt age")
        require(db.execute("SELECT kind, sequence, event_id FROM sequence_receipts").fetchall()
                == [("tcp", 1, event_id)], "durable sequence provenance differs")
    require(json.loads(subprocess.check_output(command, timeout=20))["receipts"] == [],
            "acknowledged event was delivered again")
    return {"status": "passed", "durable_observations": 1, "duplicate_after_restart": 1,
            "acknowledged_after_durable_provenance": True, "final_receipts": 0}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture_export", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="ids-tcp-handoff-") as directory:
        print(json.dumps(verify(args.capture_export, Path(directory)), indent=2))

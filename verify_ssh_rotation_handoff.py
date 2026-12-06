"""Verify cursor and durable delivery across the disposable SSH rotation lab."""

import argparse
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from durable_receipt_processor import DurableReceiptProcessor
from paired_capture_evidence import verify_protocol
from run_backlog_health_lab import create
from sequenced_receipt_adapter import poll


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify(folder, phase):
    settings, _ = verify_protocol(Path(__file__).resolve().parent)
    ssh_path = folder / "ssh.sqlite3"
    tcp_path = folder / "tcp.sqlite3"
    if phase == "setup":
        require(not ssh_path.exists() and not tcp_path.exists(), "lab sources must be new")
        with closing(create(ssh_path, "ssh")), closing(create(tcp_path, "tcp")):
            return None

    expected = {"before": (4, 4, 0), "after": (5, 1, 4), "replay": (5, 0, 5)}
    total, new, previous_ack = expected[phase]
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    with (
        closing(sqlite3.connect(ssh_path.as_uri() + "?mode=rw", uri=True)) as ssh,
        closing(sqlite3.connect(tcp_path.as_uri() + "?mode=rw", uri=True)) as tcp,
    ):
        failures = ssh.execute("SELECT event_id, target_host FROM failures ORDER BY rowid").fetchall()
        require(len(failures) == total and len({row[1] for row in failures}) == 1,
                "unexpected failure count or journal hosts")
        cursors = [row[0] for row in failures]
        cursor = ssh.execute("SELECT cursor FROM checkpoint WHERE id=1").fetchone()
        require(cursor == (cursors[-1],), "checkpoint differs from the last controlled failure")
        saved_path = folder / "cursor-proof.json"
        if phase != "before":
            saved = json.loads(saved_path.read_bytes())
            require(saved["first_four"] == cursors[:4], "rotation changed recorded failure identities")
            if phase == "replay":
                require(saved["after_rotation"] == cursor[0], "replay changed the journal checkpoint")
        require(ssh.execute("SELECT acknowledged FROM delivery_source").fetchone() == (previous_ack,),
                "source acknowledgement advanced before the delivery pass")
        with closing(DurableReceiptProcessor(folder / "receipts.sqlite3", failures[0][1],
                                             settings["settings"], boot)) as receiver:
            delivery = poll(receiver, {"tcp": tcp, "ssh": ssh})
            require((delivery["new_observations"], delivery["duplicates"]) == (new, 0),
                    "incorrect delivery count after checkpoint recovery")
            provenance = receiver.database.execute(
                "SELECT sequence,event_id FROM sequence_receipts WHERE kind='ssh' ORDER BY sequence"
            ).fetchall()
            require(provenance == list(enumerate(cursors, start=1)), "durable sequences differ from journal cursors")
            require(receiver.summary()["stored_observations"] == total, "durable observation count differs")
        require(ssh.execute("SELECT acknowledged FROM delivery_source").fetchone() == (total,),
                "source acknowledgement differs from durable sequences")
        if phase != "replay":
            saved_path.write_text(json.dumps({"first_four": cursors[:4], "after_rotation": cursor[0]}))
    return {"status": "passed", "phase": phase, "durable_observations": total,
            "new_observations": new, "duplicates": 0, "acknowledged": total}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("phase", choices=("setup", "before", "after", "replay"))
    args = parser.parse_args()
    result = verify(args.folder.resolve(), args.phase)
    if result is not None:
        print(json.dumps(result))

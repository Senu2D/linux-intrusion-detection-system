"""Stage and finish a disposable receipt check across a real Kali reboot."""

import argparse
import json
import sqlite3
import subprocess
import sys
import tempfile
from contextlib import closing
from pathlib import Path

from collector_sequence import compact, read_pending
from run_admission_lab import example
from run_backlog_health_lab import create
from verify_tcp_capture_handoff import require


PROJECT = Path(__file__).resolve().parent
LIMIT = "8"


def current_boot():
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def deliver(folder, *options):
    return subprocess.run(
        [sys.executable, "-B", str(PROJECT / "sequenced_receipt_adapter.py"),
         "--tcp-db", str(folder / "tcp.sqlite3"), "--ssh-db", str(folder / "ssh.sqlite3"),
         "--state-db", str(folder / "receipt.sqlite3"), "--target-host", "lab-kali",
         "--active-limit", LIMIT, "--max-db-pages", "128", *options],
        capture_output=True, text=True, timeout=15,
    )


def stage():
    folder = Path(tempfile.mkdtemp(prefix="ids-receipt-reboot-", dir=Path.home()))
    with closing(create(folder / "ssh.sqlite3", "ssh")):
        pass
    with closing(create(folder / "tcp.sqlite3", "tcp")) as tcp:
        def append(number):
            event = example("tcp", number)
            with tcp:
                tcp.execute("INSERT INTO tcp_observations VALUES (?,?,?,?)",
                            (event["event_id"], event["timestamp"], 0, json.dumps(event)))

        append(1)
        response = deliver(folder)
        require(response.returncode == 0, response.stderr)
        require(json.loads(response.stdout)["new_observations"] == 1 and compact(tcp) == 1,
                "initial delivery did not acknowledge")
        append(2)
        require(read_pending(tcp, 1)["rows"][0]["sequence"] == 2, "second observation not pending")
    (folder / "stage.json").write_text(json.dumps({"boot": current_boot(), "pending_sequence": 2}))
    print(f"Staged reboot check: {folder}")


def verify(folder):
    manifest = json.loads((folder / "stage.json").read_bytes())
    prior = manifest["boot"]
    require(prior != current_boot(), "Kali has not rebooted since staging")
    target = folder / "receipt.sqlite3"
    with closing(sqlite3.connect(target.as_uri() + "?mode=ro", uri=True)) as db:
        original = db.execute("SELECT receipt_monotonic FROM observations WHERE event_id=?",
                              (example("tcp", 1)["event_id"],)).fetchone()
        binding = json.loads(db.execute("SELECT value FROM metadata WHERE key='binding'").fetchone()[0])
    require(original is not None, "pre-reboot durable observation is missing")
    if binding["boot_id"] == prior:
        default = deliver(folder)
        require(default.returncode == 1 and "different boot" in default.stderr, "default worker accepted old boot")
        response = deliver(folder, "--recover-previous-boot", prior)
        require(response.returncode == 0, response.stderr)
        require(json.loads(response.stdout)["new_observations"] == 1, "recovery did not deliver pending observation")
    else:
        require(binding["boot_id"] == current_boot(), "unexpected receipt boot identity")
        retry = deliver(folder)
        require(retry.returncode == 0, retry.stderr)
    replay = deliver(folder)
    require(replay.returncode == 0 and not json.loads(replay.stdout)["receipts"], "restart re-delivered a sequence")
    with (closing(sqlite3.connect(target.as_uri() + "?mode=ro", uri=True)) as db,
          closing(sqlite3.connect((folder / "tcp.sqlite3").as_uri() + "?mode=ro", uri=True)) as tcp):
        require(db.execute("SELECT receipt_monotonic FROM observations WHERE event_id=?",
                           (example("tcp", 1)["event_id"],)).fetchone() == original, "original receipt age changed")
        require(db.execute("SELECT sequence FROM sequence_receipts WHERE kind='tcp' ORDER BY sequence").fetchall()
                == [(1,), (2,)], "unexpected durable sequences")
        require(read_pending(tcp, 1)["after"] == 2, "source did not acknowledge pending sequence")
    result = {"status": "passed", "actual_boot_changed": True, "durable_sequences": [1, 2], "acknowledged": 2}
    (folder / "result.json").write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", type=Path, help="continue a staged lab after reboot")
    args = parser.parse_args()
    try:
        if args.verify is None:
            stage()
        else:
            verify(args.verify.resolve())
    except (OSError, ValueError, KeyError, sqlite3.Error, subprocess.SubprocessError) as error:
        parser.exit(1, f"Reboot check incomplete: {error}\n")

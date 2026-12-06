"""Verify and drain each stage of the disposable journal-capacity lab."""

import argparse
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from collector_sequence import compact, read_pending
from durable_receipt_processor import DurableReceiptProcessor
from paired_capture_evidence import verify_protocol
from queue_backlog import install_limits
from run_backlog_health_lab import create
from sequenced_receipt_adapter import poll
from verify_tcp_capture_handoff import require


def verify(folder, count, check_only=False, final=False):
    ssh_path = folder / "ssh.sqlite3"
    tcp_path = folder / "tcp.sqlite3"
    if count == 0:
        with closing(create(ssh_path, "ssh")) as ssh, closing(create(tcp_path, "tcp")):
            install_limits(ssh, 1, 8192)
        return None

    settings = verify_protocol(Path(__file__).resolve().parent)[0]["settings"]
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    with closing(sqlite3.connect(ssh_path)) as ssh, closing(sqlite3.connect(tcp_path)) as tcp:
        failures = ssh.execute("SELECT event_id,target_host FROM failures ORDER BY rowid").fetchall()
        require(len(failures) == count, "collector skipped or duplicated a journal event")
        ids = [event for event, _ in failures]
        blocked = ssh.execute("SELECT blocked_cursor FROM journal_backpressure").fetchone()
        require((blocked is not None) == (count < 5), "unexpected blocked journal position")
        if blocked is not None:
            require(blocked[0] not in ids, "blocked event already appeared in the source store")
        if check_only:
            require(len(read_pending(ssh, 1)["rows"]) == 1, "source queue was not full before the fifth event")
            return None
        with closing(DurableReceiptProcessor(folder / "receipts.sqlite3", failures[0][1],
                                             settings, boot)) as receiver:
            result = poll(receiver, {"ssh": ssh, "tcp": tcp})
            require(result["new_observations"] == (0 if final else 1) and result["duplicates"] == 0,
                    "expected exact bounded delivery")
            require(compact(ssh) == (0 if final else 1), "source queue compaction differs")
            require(read_pending(ssh, 1)["after"] == count, "source acknowledgement differs")
            require(receiver.database.execute(
                "SELECT sequence,event_id FROM sequence_receipts WHERE kind='ssh' ORDER BY sequence"
            ).fetchall() == list(enumerate(ids, 1)), "durable journal sequences differ")
    if final:
        return {"status": "passed", "queue_limit": 1, "durable_observations": 5,
                "acknowledged": 5, "remaining_receipts": 0, "journal_pause_cleared": True}
    return None


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("count", type=int, choices=range(6))
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check-only", action="store_true")
    mode.add_argument("--final", action="store_true")
    args = parser.parse_args()
    result = verify(args.folder, args.count, args.check_only, args.final)
    if result is not None:
        print(json.dumps(result))

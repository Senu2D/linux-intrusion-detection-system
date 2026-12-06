"""Verify sustained receipt backpressure using the actual monotonic clock."""

import json
import tempfile
import time
from contextlib import closing
from pathlib import Path

from collector_sequence import compact, read_pending
from durable_receipt_processor import DurableReceiptProcessor
from live_receipt_processor import ReceiptCapacityPaused
from paired_capture_evidence import verify_protocol
from run_admission_lab import example
from run_backlog_health_lab import create
from sequenced_receipt_adapter import poll
from verify_tcp_capture_handoff import require


def run(folder):
    protocol, _ = verify_protocol(Path(__file__).resolve().parent)
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    path = folder / "receipt.sqlite3"
    limit = 64

    def receiver():
        return DurableReceiptProcessor(path, "lab-kali", protocol["settings"], boot, active_limit=limit)

    with (closing(create(folder / "tcp.sqlite3", "tcp")) as tcp,
          closing(create(folder / "ssh.sqlite3", "ssh")) as ssh):
        sources = {"tcp": tcp, "ssh": ssh}
        with closing(receiver()) as target:
            for index in range(1, limit + 2):
                observation = example("tcp", index)
                with tcp:
                    tcp.execute("INSERT INTO tcp_observations VALUES (?, ?, ?, ?)",
                                (observation["event_id"], observation["timestamp"], 0, json.dumps(observation)))
                if index <= limit:
                    outcome = poll(target, sources, limit=1)
                    require(outcome["new_observations"] == 1 and compact(tcp) == 1,
                            "initial sequence did not deliver and compact")
            first = target.database.execute(
                "SELECT MIN(receipt_monotonic) FROM observations"
            ).fetchone()[0]
            require(target.summary()["retained_counts"]["120"] == limit, "long window did not reach capacity")
            try:
                poll(target, sources, limit=1)
            except ReceiptCapacityPaused:
                paused = time.monotonic()
            else:
                raise ValueError("65th sequence should pause before expiry")
            require(target.summary()["stored_observations"] == limit, "pause changed destination count")
            pending = read_pending(tcp, 1)
            require(pending["after"] == limit and pending["rows"][0]["sequence"] == limit + 1,
                    "paused sequence was acknowledged or lost")

        # Strict expiry keeps records at exactly 120 seconds. Wait beyond that boundary.
        delay = first + 120.2 - time.monotonic()
        require(0 < delay <= 121, "unexpected measured wait before expiry")
        print(f"Paused at sequence 65; waiting about {delay:.0f} seconds for expiry.", flush=True)
        time.sleep(delay)
        with closing(receiver()) as target:
            outcome = poll(target, sources, limit=1)
            require(outcome["new_observations"] == 1 and compact(tcp) == 1,
                    "paused sequence did not resume and acknowledge")
            receipt = outcome["receipts"][0]
            require(example("tcp", 1)["event_id"] in receipt["policies"]["120"]["expired_ids"],
                    "resumed receipt did not expire oldest evidence")
            require(not poll(target, sources, limit=1)["receipts"], "source still has pending receipts")
            require(outcome["state"]["stored_observations"] == limit + 1, "durable count differs")
            require(target.database.execute(
                "SELECT sequence FROM sequence_receipts WHERE kind='tcp' ORDER BY sequence"
            ).fetchall() == [(n,) for n in range(1, limit + 2)], "durable sequences differ")
            require(read_pending(tcp, 1)["after"] == limit + 1, "source acknowledgement differs")
    return {"status": "passed", "clock": "actual monotonic", "observations": limit + 1,
            "active_limit": limit, "pending_at_pause": 1, "remaining_receipts": 0,
            "first_to_resumed_receipt_seconds": round(receipt["received_monotonic"] - first, 3),
            "pause_to_resumed_receipt_seconds": round(receipt["received_monotonic"] - paused, 3)}


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="ids-realtime-receipt-") as directory:
        print(json.dumps(run(Path(directory)), indent=2))

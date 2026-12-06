"""Exercise the bounded receipt mode with disposable sources and a logical clock."""

import json
import tempfile
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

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
    path = folder / "receipt.sqlite3"
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    cache_limit = 4
    receipt_time = 0
    peak = 0

    def receiver():
        return DurableReceiptProcessor(path, "lab-kali", protocol["settings"], boot, active_limit=cache_limit)

    def database_bytes(database):
        return database.execute("PRAGMA page_count").fetchone()[0] * database.execute("PRAGMA page_size").fetchone()[0]

    with (closing(create(folder / "tcp.sqlite3", "tcp")) as tcp,
          closing(create(folder / "ssh.sqlite3", "ssh")) as ssh):
        sources = {"tcp": tcp, "ssh": ssh}
        # Only the adapter receipt clock is simulated. SQLite commits and reopen operations are real.
        with patch("sequenced_receipt_adapter.time.monotonic", side_effect=lambda: receipt_time):
            with closing(receiver()) as target:
                baseline_bytes = database_bytes(target.database)
                for index in range(1, 6):
                    event = example("tcp", index)
                    with tcp:
                        tcp.execute("INSERT INTO tcp_observations VALUES (?, ?, ?, ?)",
                                    (event["event_id"], event["timestamp"], 0, json.dumps(event)))
                    if index <= 4:
                        delivered = poll(target, sources, limit=1)
                        peak = max(peak, delivered["state"]["retained_counts"]["120"])
                        require(compact(tcp) == 1, "first records did not acknowledge")
                try:
                    poll(target, sources, limit=1)
                except ReceiptCapacityPaused:
                    require(read_pending(tcp, 1)["after"] == 4, "pause advanced source acknowledgement")
                else:
                    raise ValueError("expected active capacity pause")

            receipt_time = 121
            with closing(receiver()) as target:
                require(poll(target, sources, limit=1)["new_observations"] == 1, "pending event did not resume")
                require(compact(tcp) == 1, "recovered observation did not acknowledge")
                original = example("tcp", 1)
                retry = target.accept({"kind": "tcp", "record": original, "sent_monotonic": receipt_time},
                                      receipt_time, "2026-01-01T00:00:00Z")
                require(retry["type"] == "duplicate" and not retry["receipt_age_refreshed"],
                        "expired identity was not deduplicated")
                for index in range(6, 65):
                    receipt_time += 41
                    event = example("tcp", index)
                    with tcp:
                        tcp.execute("INSERT INTO tcp_observations VALUES (?, ?, ?, ?)",
                                    (event["event_id"], event["timestamp"], 0, json.dumps(event)))
                    delivered = poll(target, sources, limit=1)
                    peak = max(peak, delivered["state"]["retained_counts"]["120"])
                    require(delivered["new_observations"] == 1 and compact(tcp) == 1,
                            "sustained delivery did not advance")
                result = poll(target, sources, limit=1)
                require(not result["receipts"], "source retained pending deliveries")
                require(result["state"]["stored_observations"] == 64 and peak <= cache_limit,
                        "unexpected lifetime or active count")
                require(target.database.execute(
                    "SELECT COUNT(*) FROM sequence_receipts WHERE kind='tcp'"
                ).fetchone() == (64,), "missing durable sequence provenance")
                final_bytes = database_bytes(target.database)
        require(read_pending(tcp, 1)["after"] == 64, "source acknowledgement did not reach 64")
    return {"status": "passed", "timing": "logical receipt clock", "observations": 64,
            "peak_active_observations_per_policy": peak, "active_limit": cache_limit,
            "resumed_after_pause": True, "deduplicated_expired_observation": True,
            "sqlite_bytes_before": baseline_bytes, "sqlite_bytes_after": final_bytes}


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="ids-sustained-receipt-") as directory:
        print(json.dumps(run(Path(directory)), indent=2))

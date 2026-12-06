"""Verify the receipt limit and partial-batch recovery in disposable databases."""

import json
import tempfile
from contextlib import closing
from pathlib import Path

from collector_sequence import read_pending
from durable_receipt_processor import DurableReceiptProcessor
from paired_capture_evidence import verify_protocol
from run_admission_lab import example
from run_backlog_health_lab import create
from sequenced_receipt_adapter import poll
from verify_tcp_capture_handoff import require


def run(folder):
    protocol, _ = verify_protocol(Path(__file__).resolve().parent)
    path = folder / "receipts.sqlite3"
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    with closing(create(folder / "tcp.sqlite3", "tcp")) as tcp, closing(create(folder / "ssh.sqlite3", "ssh")) as ssh:
        with tcp:
            for index in range(1, 34):
                event = example("tcp", index)
                tcp.execute("INSERT INTO tcp_observations VALUES (?, ?, ?, ?)",
                            (event["event_id"], event["timestamp"], 0, json.dumps(event)))
        sources = {"tcp": tcp, "ssh": ssh}
        with closing(DurableReceiptProcessor(path, "lab-kali", protocol["settings"], boot)) as receiver:
            for _ in range(10):
                require(poll(receiver, sources, limit=3)["new_observations"] == 3,
                        "first 30 observations should drain in ten batches")

        for expected_types in (["receipt", "receipt"], ["duplicate", "duplicate"]):
            outcomes = []

            def record_outcome(stage, _kind, _row, receipt):
                if stage == "after_accept":
                    outcomes.append(receipt["type"])

            with closing(DurableReceiptProcessor(path, "lab-kali", protocol["settings"], boot)) as receiver:
                try:
                    poll(receiver, sources, limit=3, hook=record_outcome)
                except ValueError as error:
                    require("bounded smoke-test limit exceeded" in str(error), str(error))
                else:
                    raise ValueError("expected the 33rd observation to hit the receipt limit")
                require(outcomes == expected_types, "unexpected partial batch delivery")
                require(receiver.summary()["stored_observations"] == 32, "unexpected durable observation count")
                require(receiver.database.execute(
                    "SELECT delivered FROM sequence_sources WHERE kind='tcp'"
                ).fetchone() == (32,), "durable delivery frontier differs")
            pending = read_pending(tcp, 3)
            require(pending["after"] == 30 and [row["sequence"] for row in pending["rows"]] == [31, 32, 33],
                    "failed batch must remain pending")
    return {"status": "passed", "durable_observations": 32, "rejected_sequence": 33,
            "source_acknowledged": 30, "pending_sequences": [31, 32, 33], "duplicates_on_restart": 2}


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="ids-receipt-limit-") as directory:
        print(json.dumps(run(Path(directory)), indent=2))

"""Check durable handoff and queue pause recovery with reviewed Kali observations."""

import argparse
import hashlib
import json
import tempfile
from contextlib import ExitStack, closing
from pathlib import Path

from admission_control import AdmissionWriter
from collector_sequence import compact
from durable_receipt_processor import DurableReceiptProcessor
from paired_capture_evidence import verify_protocol
from queue_backlog import install_limits
from run_backlog_health_lab import create
from sequenced_receipt_adapter import poll


PROJECT = Path(__file__).resolve().parent
BASELINE = PROJECT / "evaluation" / "paired_baseline"


def require(condition, explanation):
    if not condition:
        raise ValueError(explanation)


def run(folder):
    raw = (BASELINE / "kali_collector_adapter" / "input.json").read_bytes()
    review = json.loads((BASELINE / "collector_adapter_review.json").read_bytes())
    digest = hashlib.sha256(raw).hexdigest()
    require(review["status"] == "passed" and digest == review["output_sha256"]["input.json"],
            "reviewed capture input hash differs")
    captured = json.loads(raw)
    protocol, _ = verify_protocol(PROJECT)
    boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    state_path = folder / "receipts.sqlite3"
    result = {"scope": "historical Kali capture", "input_sha256": digest, "sources": {}}
    with ExitStack() as stack:
        sources = {}
        for kind in ("tcp", "ssh"):
            database = stack.enter_context(closing(create(folder / f"{kind}.sqlite3", kind)))
            install_limits(database, 1, 65536)
            sources[kind] = database

        def deliver():
            with closing(DurableReceiptProcessor(state_path, captured["trial"]["target_host"],
                                                 protocol["settings"], boot_id)) as receiver:
                return poll(receiver, sources)

        for kind, database in sources.items():
            source = folder / f"{kind}.sqlite3"
            status = folder / f"{kind}.json"
            first, second, *unsubmitted = captured[kind]
            with closing(AdmissionWriter(source, status, kind)) as writer:
                require(writer.submit(first)["reason"] == "stored", "first event was not stored")
                pause = writer.submit(second)
                require(pause["state"] == "paused" and pause["reason"] == "queue_budget_reached",
                        "second event did not pause at the queue budget")
                require(writer.state["pending"]["record"]["event_id"] == second["event_id"],
                        "pending checkpoint refers to a different event")
            require(deliver()["new_observations"] == 1, "first delivery count differs")
            require(compact(database) == 1, "first acknowledgement did not permit compaction")
            with closing(AdmissionWriter(source, status, kind)) as writer:
                require(writer.retry()["reason"] == "stored", "pending event did not recover")
                require(writer.state["pending"] is None, "pending checkpoint was not cleared")
            require(deliver()["new_observations"] == 1, "recovered delivery count differs")
            require(compact(database) == 1, "second acknowledgement did not permit compaction")
            require(deliver()["receipts"] == [], "acknowledged observations reappeared")
            with closing(DurableReceiptProcessor(state_path, captured["trial"]["target_host"],
                                                 protocol["settings"], boot_id)) as receiver:
                receipts = receiver.database.execute(
                    "SELECT sequence, event_id FROM sequence_receipts WHERE kind=? ORDER BY sequence",
                    (kind,),
                ).fetchall()
            require(receipts == [(1, first["event_id"]), (2, second["event_id"])],
                    "durable provenance differs from captured input")
            result["sources"][kind] = {"durable_observations": len(receipts),
                                        "capacity_pause": True, "pending_recovered": True,
                                        "later_records_left_upstream": len(unsubmitted)}
    return result


if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args()
    with tempfile.TemporaryDirectory(prefix="ids-capacity-handoff-") as temporary:
        print(json.dumps(run(Path(temporary)), indent=2))

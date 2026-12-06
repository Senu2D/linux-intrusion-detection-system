"""Rehearse receipt payload compaction, retry, and growth on disposable Kali copies."""

import json
import resource
import sqlite3
import subprocess
import sys
import tempfile
import time
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from collector_sequence import compact, initialize, read_pending
from durable_receipt_processor import DurableReceiptProcessor
from live_receipt_processor import ReceiptCapacityPaused
from paired_capture_evidence import verify_protocol
from receipt_retention import compact_payloads
from run_admission_lab import example
from run_collector_adapter_lab import create_sources
from sequenced_receipt_adapter import poll, record_delivery
from verify_tcp_capture_handoff import require


def run(folder):
    project = Path(__file__).resolve().parent
    protocol, _ = verify_protocol(project)
    inputs = json.loads((project / "evaluation/paired_baseline/kali_collector_adapter/input.json").read_bytes())
    paths = create_sources(folder, inputs["tcp"], inputs["ssh"])
    destination = folder / "receipts.sqlite3"
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    clock = 0
    cap = 16
    pauses = compacted = peak_queue = peak_cache = 0
    start, cpu_start = time.perf_counter(), time.process_time()

    def open_receiver():
        return DurableReceiptProcessor(destination, inputs["trial"]["target_host"],
                                       protocol["settings"], boot, active_limit=cap)

    with (closing(sqlite3.connect(paths["tcp"])) as tcp, closing(sqlite3.connect(paths["ssh"])) as ssh,
          patch("sequenced_receipt_adapter.time.monotonic", side_effect=lambda: clock)):
        sources = {"tcp": tcp, "ssh": ssh}
        initialize(tcp, "tcp")
        initialize(ssh, "ssh")
        with closing(open_receiver()) as target:
            while poll(target, sources)["receipts"]:
                pass
            require(target.summary()["stored_policy_decisions"] == 2, "expected positive control decisions")
            for source in sources.values():
                compact(source)
        initial_bytes = destination.stat().st_size
        clock = 121
        first = example("tcp", 1)
        first_row = None
        for offset in range(0, 300, 20):
            with tcp:
                for number in range(offset + 1, offset + 21):
                    item = example("tcp", number)
                    tcp.execute("INSERT INTO tcp_observations VALUES (?,?,?,?)",
                                (item["event_id"], item["timestamp"], 0, json.dumps(item)))
            if first_row is None:
                first_row = read_pending(tcp, 1)["rows"][0]
            peak_queue = max(peak_queue, tcp.execute("SELECT COUNT(*) FROM delivery_events").fetchone()[0])
            with closing(open_receiver()) as target:
                while True:
                    try:
                        outcome = poll(target, sources, limit=4)
                    except ReceiptCapacityPaused:
                        peak_cache = max(peak_cache, target.summary()["retained_counts"]["120"])
                        pauses += 1
                        clock += 121
                        continue
                    peak_cache = max(peak_cache, outcome["state"]["retained_counts"]["120"])
                    compact(tcp)
                    if not outcome["receipts"]:
                        break
                compacted += compact_payloads(target, sources)
                clock += 121

        # Age out the last workload records before rehearsing an interrupted compaction.
        extra = example("tcp", 301)
        with tcp:
            tcp.execute("INSERT INTO tcp_observations VALUES (?,?,?,?)",
                        (extra["event_id"], extra["timestamp"], 0, json.dumps(extra)))

        with closing(open_receiver()) as target:
            require(poll(target, sources)["new_observations"] == 1, "final event did not advance")
            compact(tcp)
            before = target.database.execute("SELECT COUNT(*) FROM observations WHERE payload LIKE 'sha256:%'").fetchone()[0]
        # Exit the child after SQL updates without running Python cleanup.
        child = subprocess.run([sys.executable, "-B", "-c", """
import os, sqlite3, sys
from pathlib import Path
from durable_receipt_processor import DurableReceiptProcessor
from paired_capture_evidence import verify_protocol
from receipt_retention import compact_payloads
folder, host, boot, limit = sys.argv[1:]
folder = Path(folder)
settings = verify_protocol(Path.cwd())[0]["settings"]
paths = {kind: folder / f"{kind}.sqlite3" for kind in ("tcp", "ssh")}
sources = {kind: sqlite3.connect(path.as_uri() + "?mode=ro", uri=True) for kind, path in paths.items()}
processor = DurableReceiptProcessor(folder / "receipts.sqlite3", host, settings, boot, active_limit=int(limit))
compact_payloads(processor, sources, before_commit=lambda: os._exit(17))
""", str(folder), inputs["trial"]["target_host"], boot, str(cap)],
                               cwd=project, capture_output=True, timeout=15)
        require(child.returncode == 17 and not child.stderr, "compaction worker did not exit at commit boundary")
        with closing(open_receiver()) as target:
            after = target.database.execute("SELECT COUNT(*) FROM observations WHERE payload LIKE 'sha256:%'").fetchone()[0]
            require(before == after, "partial compaction survived rollback")
            require(compact_payloads(target, sources) > 0, "compaction did not resume after reopen")
            old = target.database.execute("SELECT payload FROM observations WHERE event_id=?", (first["event_id"],)).fetchone()[0]
            require(old.startswith("sha256:"), "eligible historical payload was not compacted")
            message = {"kind": "tcp", "record": first, "sent_monotonic": clock}
            require(target.accept(message, clock, first["timestamp"])["type"] == "duplicate",
                    "compacted event did not deduplicate")
            try:
                target.accept({**message, "record": {**first, "destination_port": 2224}}, clock, first["timestamp"])
            except ValueError as error:
                require("conflicts" in str(error), str(error))
            else:
                raise ValueError("changed payload was accepted against a compacted identity")
            record_delivery(target, "tcp", read_pending(tcp, 1)["identity"], first_row)
            evidence = {event_id for row in target.database.execute("SELECT details FROM decisions")
                        for event_id in json.loads(row[0])["evidence_ids"]}
            require(len(evidence) == 10, "positive control evidence count changed")
            require(all(not target.database.execute("SELECT payload FROM observations WHERE event_id=?",
                                                    (event_id,)).fetchone()[0].startswith("sha256:")
                        for event_id in evidence), "incident evidence lost its original payload")
            require(target.summary()["stored_observations"] == 314, "unexpected durable count")
            require(not poll(target, sources)["receipts"], "source has pending work")
            total_digests = target.database.execute("SELECT COUNT(*) FROM observations WHERE payload LIKE 'sha256:%'").fetchone()[0]
            require(total_digests > compacted, "final retention pass did not add digests")
            require(target.database.execute("PRAGMA integrity_check").fetchone() == ("ok",), "database failed integrity")
        try:
            with closing(DurableReceiptProcessor(destination, inputs["trial"]["target_host"],
                                                 protocol["settings"], "different-boot", active_limit=cap)):
                raise ValueError("receipt state reopened across a changed boot identity")
        except ValueError as error:
            require("different boot" in str(error), str(error))
    return {"status": "passed", "observations": 314, "compacted_payloads": total_digests,
            "protected_evidence": len(evidence), "capacity_pauses": pauses, "peak_pending_rows": peak_queue,
            "peak_active_cache": peak_cache, "database_bytes_before_workload": initial_bytes,
            "database_bytes_after_workload": destination.stat().st_size,
            "wall_seconds": round(time.perf_counter() - start, 3),
            "parent_cpu_seconds": round(time.process_time() - cpu_start, 3),
            "process_peak_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            "clock": "logical receipt clock"}


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="ids-receipt-retention-") as directory:
        print(json.dumps(run(Path(directory)), indent=2))

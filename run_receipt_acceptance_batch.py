"""Check disk pauses, boot recovery semantics, timed delivery and matched restore."""

import json
import resource
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from contextlib import closing
from pathlib import Path
from uuid import uuid4

from collector_sequence import compact, read_pending
from durable_receipt_processor import DurableReceiptProcessor
from paired_capture_evidence import verify_protocol
from rehearsal_storage import backup_file, validate_set
from run_admission_lab import example
from run_backlog_health_lab import create
from sequenced_receipt_adapter import poll
from verify_tcp_capture_handoff import require


PROJECT = Path(__file__).resolve().parent
TOTAL = 80


def run(folder):
    paths = {kind: folder / f"{kind}.sqlite3" for kind in ("tcp", "ssh")}
    target = folder / "receipt.sqlite3"
    settings = verify_protocol(PROJECT)[0]["settings"]
    prior_boot = str(uuid4())
    active_limit = 128
    budget = 28

    def worker(sources, destination, *options, pages=512):
        command = [sys.executable, "-B", str(PROJECT / "sequenced_receipt_adapter.py"),
                   "--tcp-db", str(sources["tcp"]), "--ssh-db", str(sources["ssh"]),
                   "--state-db", str(destination), "--target-host", "lab-kali",
                   "--active-limit", str(active_limit), "--max-db-pages", str(pages), *options]
        return subprocess.run(command, capture_output=True, text=True, timeout=15)

    def checkpoint(source, destination):
        with (closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)) as src,
              closing(sqlite3.connect(destination.as_uri() + "?mode=ro", uri=True)) as dst):
            after = read_pending(src, 1)["after"]
            stored = dst.execute("SELECT COUNT(*) FROM observations").fetchone()[0]
            delivered = dst.execute("SELECT delivered FROM sequence_sources WHERE kind='tcp'").fetchone()
            return after, stored, delivered[0] if delivered else 0

    def append(db, number):
        event = {**example("tcp", number), "fixture_padding": "x" * 3000}
        with db:
            db.execute("INSERT INTO tcp_observations VALUES (?,?,?,?)",
                       (event["event_id"], event["timestamp"], 0, json.dumps(event)))

    for kind, path in paths.items():
        with closing(create(path, kind)):
            pass
    # Seed the snapshot under another boot identity without rebooting the host.
    with (closing(DurableReceiptProcessor(target, "lab-kali", settings, prior_boot,
                                            active_limit=active_limit)) as receiver,
          closing(sqlite3.connect(paths["tcp"])) as tcp):
        append(tcp, 1)
        with closing(sqlite3.connect(paths["ssh"])) as ssh:
            require(poll(receiver, {"tcp": tcp, "ssh": ssh})["new_observations"] == 1, "boot fixture did not commit")
        compact(tcp)
        for number in range(2, 13):
            append(tcp, number)
    require(worker(paths, target).returncode == 1, "changed boot was unexpectedly accepted")
    reserve = str(shutil.disk_usage(folder).free + 16 * 1024 * 1024)
    reserve_stop = worker(paths, target, "--disk-reserve-bytes", reserve)
    require(reserve_stop.returncode == 75 and "filesystem reserve" in reserve_stop.stderr,
            "reserve check did not pause before opening the receiver")
    require(checkpoint(paths["tcp"], target) == (1, 1, 1), "preflight changed source or destination")
    recovered = worker(paths, target, "--recover-previous-boot", prior_boot, pages=budget)
    if recovered.returncode == 0:
        for _ in range(4):
            recovered = worker(paths, target, pages=budget)
            if recovered.returncode != 0:
                break
    require(recovered.returncode == 75 and "SQLite storage exhausted" in recovered.stderr,
            recovered.stderr or "page budget did not cause a pause")
    paused = checkpoint(paths["tcp"], target)
    require(1 <= paused[0] <= paused[2] <= paused[1] < 12, "unexpected state at storage pause")
    with closing(sqlite3.connect(target)) as db:
        page_bytes = db.execute("PRAGMA page_size").fetchone()[0]
        require(db.execute("PRAGMA page_count").fetchone()[0] <= budget, "main database exceeded its page budget")
    require(target.stat().st_size <= budget * page_bytes, "main SQLite file exceeded its budget")

    restore = folder / "restore"
    restore.mkdir()
    backup_paths = {kind: restore / path.name for kind, path in paths.items()}
    backup_target = restore / target.name
    before_restore = validate_set({**paths, "target": target})
    for original, copy in (*zip(paths.values(), backup_paths.values()), (target, backup_target)):
        backup_file(original, copy)
    require(validate_set({**backup_paths, "target": backup_target}) == before_restore,
            "restored set differs from quiescent source and destination state")
    require(checkpoint(backup_paths["tcp"], backup_target) == paused, "matched restore changed paused state")

    def drain(source_paths, receiver_path):
        start = time.monotonic()
        for _ in range(25):
            response = worker(source_paths, receiver_path)
            require(response.returncode == 0, response.stderr or "worker failed")
            outcome = json.loads(response.stdout)
            if not outcome["receipts"]:
                return time.monotonic() - start
        raise ValueError("source did not drain within its lab bound")

    recovery_seconds = drain(backup_paths, backup_target)
    require(checkpoint(backup_paths["tcp"], backup_target) == (12, 12, 12),
            "restored receiver did not drain each pending sequence exactly once")
    require(checkpoint(paths["tcp"], target) == paused, "restoring the copy changed the source")
    drain(paths, target)
    workload_start = time.monotonic()
    peak_queue = 0
    with closing(sqlite3.connect(paths["tcp"])) as tcp:
        compact(tcp)
        for start in range(13, TOTAL + 1, 4):
            for number in range(start, min(start + 4, TOTAL + 1)):
                append(tcp, number)
                time.sleep(0.025)
            peak_queue = max(peak_queue, len(read_pending(tcp, 4)["rows"]))
            result = worker(paths, target)
            require(result.returncode == 0, result.stderr or "timed worker failed")
            compact(tcp)
    elapsed = time.monotonic() - workload_start
    require(checkpoint(paths["tcp"], target) == (TOTAL, TOTAL, TOTAL), "timed workload lost durable progress")
    with closing(sqlite3.connect(target)) as final:
        require(final.execute("SELECT sequence FROM sequence_receipts WHERE kind='tcp' ORDER BY sequence").fetchall()
                == [(number,) for number in range(1, TOTAL + 1)], "sequence gap or duplicate")
        require(final.execute("PRAGMA integrity_check").fetchone() == ("ok",), "final integrity check failed")
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return {"status": "passed", "acknowledged": TOTAL, "main_db_page_budget": budget,
            "paused_acknowledged": paused[0], "paused_durable": paused[1], "reserve_pause": True,
            "matched_restore": True, "simulated_boot_identity_recovery": True,
            "restore_recovery_seconds": round(recovery_seconds, 3), "timed_input_observations": TOTAL - 12,
            "timed_input_seconds": round(elapsed, 3), "peak_timed_queue_rows": peak_queue,
            "child_cpu_seconds": round(usage.ru_utime + usage.ru_stime, 3),
            "largest_child_peak_rss_kib": usage.ru_maxrss, "final_main_db_bytes": target.stat().st_size}


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="ids-receipt-acceptance-") as directory:
        print(json.dumps(run(Path(directory)), indent=2))

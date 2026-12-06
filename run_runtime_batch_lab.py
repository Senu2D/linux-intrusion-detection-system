"""One batch: writer ownership, immutable replay, combined health and evidence copy."""

import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from contextlib import closing
from pathlib import Path

from collector_runtime import ReplaySession, combined_health
from collector_sequence import acknowledge, compact, read_pending
from queue_backlog import install_limits
from run_admission_lab import example
from run_backlog_health_lab import create


PROJECT = Path(__file__).resolve().parent


def export_evidence(folder, destination):
    """Copy closed evidence without overwriting a run, then verify every file."""
    shutil.copytree(folder,destination)
    for path in folder.iterdir():
        if not path.is_file():
            raise ValueError("unexpected nested or special evidence entry")
        copied = destination/path.name
        if hashlib.sha256(path.read_bytes()).digest() != hashlib.sha256(copied.read_bytes()).digest():
            raise ValueError("shared evidence hash differs: " + path.name)


def exercise(folder, kind):
    source, status, inputs = (folder / f"{kind}{suffix}" for suffix in (".sqlite3", ".status.json", ".input.jsonl"))
    with closing(create(source, kind)) as db:
        install_limits(db, 2, 8192)
    inputs.write_text("".join(json.dumps(example(kind, n)) + "\n" for n in range(1, 4)), encoding="utf-8")
    command = [sys.executable, "-B", str(PROJECT / "collector_runtime.py"), "probe", "--source", str(source),
               "--status", str(status), "--kind", kind, "--reserve-bytes", "4096"]
    with ReplaySession(source, status, kind, inputs, reserve_bytes=4096, space_probe=lambda path: 0) as session:
        paused = session.pump()
        assert paused["state"] == "paused" and paused["position"] == 0
        low_health = combined_health(source, status)
        busy = subprocess.run(command, capture_output=True, text=True, timeout=20)
        assert busy.returncode == 1 and json.loads(busy.stdout) == {"state": "busy"} and not busy.stderr
        low_cursor = json.loads(session.cursor_path.read_bytes())
    crashed = subprocess.run([*command, "--lab-exit-after-lock"], capture_output=True, text=True, timeout=20)
    assert crashed.returncode == 17 and not crashed.stdout and not crashed.stderr
    available = subprocess.run(command, capture_output=True, text=True, timeout=20)
    assert available.returncode == 0 and json.loads(available.stdout) == {"state": "available"} and not available.stderr
    with ReplaySession(source, status, kind, inputs, reserve_bytes=4096) as session:
        queue_pause = session.pump()
        assert queue_pause["state"] == "paused" and queue_pause["position"] == 2
        assert queue_pause["reason"] == "queue_budget_reached"
        full_health = combined_health(source, status)
        full_cursor = json.loads(session.cursor_path.read_bytes())
    with closing(sqlite3.connect(source)) as db:
        batch = read_pending(db)
        assert len(batch["rows"]) == 2
        with closing(sqlite3.connect(folder / f"{kind}.sink.sqlite3")) as sink:
            sink.execute("CREATE TABLE received(event_id TEXT PRIMARY KEY,payload TEXT NOT NULL)")
            with sink:
                sink.executemany("INSERT INTO received VALUES (?,?)", [(r["event_id"],r["payload"]) for r in batch["rows"]])
        acknowledge(db, batch)
        assert compact(db) == 2
        table = "tcp_observations" if kind == "tcp" else "failures"
        with db:
            db.execute(f"DELETE FROM {table}")
    with ReplaySession(source, status, kind, inputs, reserve_bytes=4096) as session:
        finished = session.pump()
        assert finished["state"] == "finished" and finished["position"] == 3
        assert session.pump()["completed_this_pass"] == 0
        final_health = combined_health(source, status)
        final_cursor = json.loads(session.cursor_path.read_bytes())
        assert final_health["state"] == "healthy" and not final_health["admission"]["pending"]
        assert final_health["admission"]["counts"] == {"stored":3,"duplicates":0,"pauses":2,"errors":0}
    return {"probe_busy": json.loads(busy.stdout), "abrupt_owner_exit": crashed.returncode,
            "probe_after_exit": json.loads(available.stdout), "paused":paused,"queue_pause":queue_pause,"finished":finished,
            "cursors":{"low_space":low_cursor,"queue_full":full_cursor,"finished":final_cursor},
            "health":{"low_space":low_health,"queue_full":full_health,"finished":final_health},
            "scope":"Synthetic immutable JSONL replay; injected zero-space guard, real owner process exit; no installed changes"}


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    os.umask(0o077)
    folder = Path(tempfile.mkdtemp(prefix="ids-runtime-batch.", dir=Path.home()))
    result = {"status":"incomplete","sources":{}}
    try:
        for kind in ("tcp","ssh"):
            result["sources"][kind] = exercise(folder, kind)
        result["source_hashes"] = {name: hashlib.sha256((PROJECT/name).read_bytes()).hexdigest() for name in (
            "collector_runtime.py","run_runtime_batch_lab.py","admission_control.py","collector_sequence.py",
            "queue_backlog.py","run_admission_lab.py","run_backlog_health_lab.py")}
        result["status"] = "passed"
    except (OSError,ValueError,RuntimeError,AssertionError,sqlite3.Error,subprocess.SubprocessError) as error:
        result["error"] = str(error)
    finally:
        (folder/"result.json").write_text(json.dumps(result,indent=2)+"\n",encoding="utf-8")
    print(f"Report: {folder/'result.json'}")
    destination = PROJECT/"evaluation/paired_baseline"/("kali_runtime_batch_"+folder.name.split(".")[-1])
    try:
        export_evidence(folder,destination)
    except (OSError,ValueError) as error:
        raise SystemExit(f"Evidence copy failed; keep the local report: {error}")
    print(f"Shared evidence: {destination}")
    if result["status"] != "passed":
        raise SystemExit("Runtime batch incomplete; inspect the copied evidence.")
    print("Runtime batch passed: exclusive writer, crash-released locks, replay cursors 0/2/3, and combined health for TCP and SSH.")


if __name__ == "__main__":
    main()

"""Review a complete shared runtime batch without modifying its evidence."""

import argparse
import hashlib
import json
import re
import sqlite3
import tempfile
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

from collector_sequence import read_pending
from queue_backlog import health
from run_admission_lab import example
from run_runtime_batch_lab import exercise


PROJECT = Path(__file__).resolve().parent


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def readonly(path):
    db = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
    db.execute("PRAGMA query_only=ON")
    assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    return db


def review(folder):
    before = {p.name: sha(p) for p in folder.iterdir() if p.is_file()}
    report = json.loads((folder / "result.json").read_bytes())
    assert report["status"] == "passed" and set(report["sources"]) == {"tcp", "ssh"}
    assert set(report["source_hashes"]) == {"collector_runtime.py","run_runtime_batch_lab.py","admission_control.py","collector_sequence.py","queue_backlog.py","run_admission_lab.py","run_backlog_health_lab.py"}
    for name, expected in report["source_hashes"].items():
        assert sha(PROJECT/name) == expected, f"implementation differs: {name}"
    identities = set()
    with tempfile.TemporaryDirectory(prefix="ids-runtime-review.") as temporary:
        for kind in ("tcp","ssh"):
            saved = report["sources"][kind]
            reproduced = exercise(Path(temporary),kind)
            identity = saved["cursors"]["low_space"]["binding"]["source_identity"]
            UUID(identity)
            identities.add(identity)
            raw = (folder/f"{kind}.input.jsonl").read_bytes()
            expected_input = "".join(json.dumps(example(kind,n))+"\n" for n in range(1,4)).encode("utf-8")
            assert raw == expected_input
            # Windows recreation writes CRLF; normalize only that documented difference.
            assert (Path(temporary)/f"{kind}.input.jsonl").read_bytes().replace(b"\r\n",b"\n") == raw
            for name in ("probe_busy","abrupt_owner_exit","probe_after_exit","paused","queue_pause","finished","scope"):
                assert saved[name] == reproduced[name], f"batch outcome differs: {kind}/{name}"
            binding = saved["cursors"]["low_space"]["binding"]
            assert binding["input_sha256"] == hashlib.sha256(raw).hexdigest() and binding["kind"] == kind
            assert re.fullmatch(r"/home/kali/ids-runtime-batch\.[A-Za-z0-9_\-]+/"+kind+r"\.input\.jsonl",binding["input_path"])
            times=[]
            for label, position in (("low_space",0),("queue_full",2),("finished",3)):
                assert saved["cursors"][label] == {"binding":binding,"position":position}
                actual, expected = reproduced["health"][label], saved["health"][label]
                actual["queue"]["identity"] = identity
                actual["queue"]["checked_at_utc"] = expected["queue"]["checked_at_utc"]
                assert actual == expected, f"combined health differs: {kind}/{label}"
                times.append(datetime.fromisoformat(expected["queue"]["checked_at_utc"]))
                assert "record" not in json.dumps(expected)
            assert all(t.tzinfo is not None for t in times) and times == sorted(times)
            cursor = json.loads((folder/f"{kind}.status.json.replay.json").read_bytes())
            assert cursor == saved["cursors"]["finished"]
            status = json.loads((folder/f"{kind}.status.json").read_bytes())
            local_status = json.loads((Path(temporary)/f"{kind}.status.json").read_bytes())
            assert status["binding"]["identity"] == identity and status["binding"]["kind"] == kind
            assert status["binding"]["source"] == binding["input_path"].removesuffix(".input.jsonl")+".sqlite3"
            local_status["binding"] = status["binding"]
            assert local_status == status and status["pending"] is None
            for suffix in (".sqlite3.admission.lock",".status.json.admission.lock"):
                assert (folder/(kind+suffix)).read_bytes() == b"0"
            for suffix in (".sqlite3",".sink.sqlite3"):
                filename=kind+suffix
                with closing(readonly(folder/filename)) as copied, closing(readonly(Path(temporary)/filename)) as local:
                    schema="SELECT name,type,sql FROM sqlite_master ORDER BY name"
                    assert copied.execute(schema).fetchall() == local.execute(schema).fetchall()
                    for (table,) in local.execute("SELECT name FROM sqlite_master WHERE type='table'"):
                        assert re.fullmatch(r"[a-z_]+",table)
                        expected_rows=local.execute(f"SELECT * FROM {table} ORDER BY rowid").fetchall()
                        actual_rows=copied.execute(f"SELECT * FROM {table} ORDER BY rowid").fetchall()
                        if table=="delivery_source":
                            expected_rows=[(row[0],identity,*row[2:]) for row in expected_rows]
                        if table=="tcp_observations":
                            assert len(actual_rows)==len(expected_rows)==1
                            received=actual_rows[0][2]
                            assert type(received) is int and int(times[1].timestamp()) <= received <= int(times[2].timestamp())
                            expected_rows=[(r[0],r[1],received,r[3]) for r in expected_rows]
                        assert actual_rows==expected_rows, f"database state differs: {filename}/{table}"
                    if suffix==".sqlite3":
                        snapshot=health(copied)
                        snapshot["checked_at_utc"]=saved["health"]["finished"]["queue"]["checked_at_utc"]
                        assert snapshot==saved["health"]["finished"]["queue"]
                        pending=read_pending(copied)
                        assert pending["after"]==2 and len(pending["rows"])==1 and pending["rows"][0]["sequence"]==3
                        assert pending["rows"][0]["event_id"]==example(kind,3)["event_id"]
                    else:
                        assert copied.execute("SELECT COUNT(*) FROM received").fetchone()==(2,)
    assert len(identities)==2
    assert before=={p.name:sha(p) for p in folder.iterdir() if p.is_file()}, "review changed shared evidence"
    result={"status":"passed","verified_completion_date_asia_colombo":"2026-11-23",
            "reviewed_at_utc":datetime.now(timezone.utc).isoformat(),"features":{"ownership":"passed","immutable_replay":"passed","combined_health":"passed"},
            "database_integrity_checks":4,"health_snapshots_verified":6,"replay_positions_per_kind":[0,2,3],
            "preserved_events_per_kind":3,"output_sha256":before,
            "checks":["seven implementation hashes","exact synthetic inputs and original hash bindings; LF-only normalization for Windows recreation",
                      "reported busy/abrupt-exit/available probes agree with fresh local child-process reproduction",
                      "all cursor/combined-health snapshots and final checkpoint fields match reproduction after binding/time normalization",
                      "four read-only integrity checks and exact logical schemas/triggers/source/queue/sink records",
                      "three records per kind preserved across sink and source, finished cursor and no staged pending input",
                      "copied evidence unchanged"],
            "scope":"Saved state reviewed independently. Original Linux probe/transaction history is supported by matching driver and report, not per-operation traces or a new Linux execution. Local reproduction uses host locking/filesystem semantics. No installed migration, live capture/journal rotation, cross-boot or physical-disk-limit claim."}
    output=folder.parent/(folder.name+"_review.json")
    output.write_text(json.dumps(result,indent=2)+"\n",encoding="utf-8")
    print("Runtime batch review passed: all three features; four databases, six health snapshots, replay 0/2/3 and three preserved events per kind; evidence unchanged.")


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder",type=Path)
    review(parser.parse_args().folder.resolve())

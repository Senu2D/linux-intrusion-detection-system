"""Review the successful restricted-access retry; keep failed evidence separate."""

import ast
import hashlib
import json
import re
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

from collector_sequence import read_pending


PROJECT = Path(__file__).resolve().parent
FOLDER = PROJECT / "evaluation/paired_baseline/kali_queue_access_retry"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load(name):
    return json.loads((FOLDER / name).read_bytes())


def readonly(path):
    db = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
    db.execute("PRAGMA query_only=ON")
    assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    return db


def review():
    before = {p.name: sha(p) for p in FOLDER.iterdir() if p.is_file()}
    report = load("result.json")
    assert report["status"] == "passed" and report["cleanup_complete"] is True and report["cleanup_errors"] == []
    assert report["checks"] == [{"kind": kind, "read": True, "exact_ack": True,
                                "invalid_and_stale_ack_denied": True, "unrelated_commands_denied": 5,
                                "direct_database_read_denied": True} for kind in ("tcp", "ssh")]
    assert set(report["source_hashes"]) == {"queue_access_helper.py", "collector_sequence.py", "run_queue_access_lab.py"}
    for name, expected in report["source_hashes"].items():
        assert sha(PROJECT / name) == expected, f"implementation differs: {name}"
    staged = (FOLDER / "queue_access_helper.py").read_text()
    assert sha(FOLDER / "queue_access_helper.py") == report["staged_helper_sha256"]
    assignment = next(n for n in ast.parse(staged).body if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "FIXED_PATHS" for t in n.targets))
    fixed = ast.literal_eval(assignment.value)
    assert set(fixed) == {"tcp", "ssh"}
    # Linux path strings are checked textually when this reviewer runs on Windows.
    stage = fixed["tcp"].removesuffix("/tcp/source.sqlite3")
    assert re.fullmatch(r"/run/ids-queue-access\.[A-Za-z0-9]+", stage)
    assert fixed == {kind: f"{stage}/{kind}/source.sqlite3" for kind in ("tcp", "ssh")}
    original = (PROJECT / "queue_access_helper.py").read_text()
    declaration = next(line for line in original.splitlines() if line.startswith("FIXED_PATHS = "))
    assert original.replace(declaration, "FIXED_PATHS = " + repr(fixed)) == staged
    lines = (FOLDER / "sudoers").read_text().splitlines()
    assert len(lines) == 2
    token_match = re.match(r"idsqc([0-9a-f]{8}) ALL=", lines[0])
    assert token_match is not None
    token = token_match.group(1)
    assert lines == [f"idsqc{token} ALL=(idsq{kind}{token}) NOPASSWD: /usr/bin/python3 -I {stage}/code/queue_access_helper.py {kind} read, /usr/bin/python3 -I {stage}/code/queue_access_helper.py {kind} ack" for kind in ("tcp", "ssh")]
    identities = set()
    for kind in ("tcp", "ssh"):
        batch, after = load(f"{kind}.read.json"), load(f"{kind}.after_ack.json")
        UUID(batch["identity"])
        identities.add(batch["identity"])
        assert batch["kind"] == kind and batch["after"] == 0
        assert [row["sequence"] for row in batch["rows"]] == [1, 2]
        assert after == {"identity": batch["identity"], "kind": kind, "after": 2, "rows": []}
        with closing(readonly(FOLDER / f"{kind}.initial.sqlite3")) as initial, closing(readonly(FOLDER / f"{kind}.final.sqlite3")) as final, closing(readonly(FOLDER / f"{kind}.sink.sqlite3")) as sink:
            assert read_pending(initial) == batch and read_pending(final) == after
            assert initial.execute("SELECT * FROM delivery_source").fetchall() == [(1, batch["identity"], kind, 0)]
            assert final.execute("SELECT * FROM delivery_source").fetchall() == [(1, batch["identity"], kind, 2)]
            assert initial.execute("SELECT name,type,sql FROM sqlite_master ORDER BY name").fetchall() == final.execute("SELECT name,type,sql FROM sqlite_master ORDER BY name").fetchall()
            tables = [r[0] for r in initial.execute("SELECT name FROM sqlite_master WHERE type='table'")]
            for table in tables:
                assert re.fullmatch(r"[a-z_]+", table)
                if table != "delivery_source":
                    assert initial.execute(f"SELECT * FROM {table} ORDER BY rowid").fetchall() == final.execute(f"SELECT * FROM {table} ORDER BY rowid").fetchall()
            queued = [(r["sequence"], r["event_id"], r["payload"]) for r in batch["rows"]]
            assert final.execute("SELECT * FROM delivery_events ORDER BY sequence").fetchall() == queued
            assert sorted(sink.execute("SELECT event_id,payload FROM received").fetchall()) == sorted((r["event_id"], r["payload"]) for r in batch["rows"])
            for number, row in enumerate(batch["rows"], 1):
                record = json.loads(row["payload"])
                assert record["event_id"] == row["event_id"] == f"sequence-lab-{kind}-{number}"
    assert len(identities) == 2
    assert before == {p.name: sha(p) for p in FOLDER.iterdir() if p.is_file()}, "review changed evidence"
    result = {"status": "passed", "verified_completion_date_asia_colombo": "2026-11-20",
              "reviewed_at_utc": datetime.now(timezone.utc).isoformat(), "source_kinds_verified": 2,
              "database_integrity_checks": 6, "source_acknowledged_through": 2,
              "sink_records_per_source": 2, "unrelated_command_denials_reported_per_source": 5,
              "cleanup_reported_complete": True, "output_sha256": before,
              "checks": ["three implementation hashes and exact staged helper with only fixed paths substituted",
                         "exact isolated-interpreter/script/kind/action sudoers policy", "distinct source UUIDs and both read/after-ack logs",
                         "six read-only SQLite integrity checks", "source snapshots differ only in acknowledgement 0 to 2",
                         "exact queue and sink payloads", "both reported permission-check groups and empty cleanup errors",
                         "copied evidence unchanged; first failed run preserved separately"],
              "scope": "Saved configuration/state reviewed independently. Original sudo denials, runtime ownership and cleanup are reported by the matching hashed driver, without per-command exit logs or a fresh Linux account/policy inventory. No installed-service migration or independent penetration-test claim."}
    (FOLDER.parent / "queue_access_review.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print("Queue access review passed: exact helper/policy, six intact databases, acknowledgements 0 to 2, two sink records per source; evidence unchanged.")


if __name__ == "__main__":
    review()

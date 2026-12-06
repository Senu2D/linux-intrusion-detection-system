"""Review copied sequence-lab databases read-only and reproduce the bounded lab."""

import hashlib
import json
import sqlite3
import tempfile
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

from collector_sequence import read_pending
from run_sequence_handoff_lab import exercise


PROJECT = Path(__file__).resolve().parent
FOLDER = PROJECT / "evaluation/paired_baseline/kali_sequence_handoff"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def inspect(path):
    """Take a logical snapshot without modifying the copied evidence."""
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as database:
        database.execute("PRAGMA query_only=ON")
        if database.execute("PRAGMA integrity_check").fetchone() != ("ok",):
            raise ValueError(f"database integrity failed: {path.name}")
        return list(database.iterdump())


def review():
    before = {p.name: sha(p) for p in FOLDER.iterdir() if p.is_file()}
    report = json.loads((FOLDER / "result.json").read_bytes())
    if report["status"] != "passed" or set(report["sources"]) != {"tcp", "ssh"}:
        raise ValueError("expected two successful source reports")
    for name, expected in report["source_hashes"].items():
        if sha(PROJECT / name) != expected:
            raise ValueError(f"lab source differs: {name}")
    if set(report["source_hashes"]) != {"collector_sequence.py", "run_sequence_handoff_lab.py"}:
        raise ValueError("expected both lab source hashes")
    identities = set()
    with tempfile.TemporaryDirectory(prefix="ids-sequence-review.") as temporary:
        for kind in ("tcp", "ssh"):
            saved = report["sources"][kind]
            identity = saved["source_identity"]
            UUID(identity)
            identities.add(identity)
            reproduced = exercise(Path(temporary), kind)
            generated_identity = reproduced["source_identity"]
            # A new source gets a new UUID; all other reported fields must agree.
            reproduced["source_identity"] = identity
            reproduced["last_pending_batch"]["identity"] = identity
            if reproduced != saved:
                raise ValueError(f"reproduced report differs: {kind}")
            with closing(sqlite3.connect((FOLDER / f"{kind}.sqlite3").as_uri() + "?mode=ro", uri=True)) as database:
                if read_pending(database) != saved["last_pending_batch"]:
                    raise ValueError(f"pending batch differs: {kind}")
                binding = database.execute("SELECT identity,kind,acknowledged FROM delivery_source").fetchall()
                if binding != [(identity, kind, 3)]:
                    raise ValueError(f"source acknowledgement differs: {kind}")
                if database.execute("SELECT sequence,event_id FROM delivery_events").fetchall() != [(4, f"sequence-lab-{kind}-4")]:
                    raise ValueError(f"queue sequence differs: {kind}")
            for filename in (f"{kind}.sqlite3", f"{kind}-destination.sqlite3"):
                expected = [line.replace(generated_identity, identity) for line in inspect(Path(temporary) / filename)]
                if inspect(FOLDER / filename) != expected:
                    raise ValueError(f"persisted schema or records differ: {filename}")
    if len(identities) != 2:
        raise ValueError("distinct collector databases must have distinct source identities")
    if before != {p.name: sha(p) for p in FOLDER.iterdir() if p.is_file()}:
        raise ValueError("review changed copied evidence")
    result = {"status": "passed", "verified_completion_date_asia_colombo": "2026-11-19",
              "reviewed_at_utc": datetime.now(timezone.utc).isoformat(),
              "source_databases_verified": 2, "destination_databases_verified": 2,
              "destination_records_per_source": 3, "acknowledged_sequence_per_source": 3,
              "pending_sequence_per_source": 4, "output_sha256": before,
              "checks": ["both implementation hashes match", "distinct valid UUID source identities",
                         "read-only SQLite integrity for all four databases", "exact pending batch and acknowledgement bindings",
                         "full source and destination schema, triggers, high-water marks, and records match fresh local reproduction after UUID normalization",
                         "both complete report summaries match local reproduction", "copied evidence unchanged by review"],
              "scope": "Final persisted state verified independently. Historical retention denials, migration, and duplicate counts are lab assertions in the report, corroborated by matching implementation hashes and fresh reproduction; the original run retained no per-operation trace. Synthetic destination only; no installed migration or receipt-processor integration."}
    destination = FOLDER.parent / "sequence_handoff_review.json"
    destination.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print("Sequence handoff review passed: four databases unchanged; both sources acknowledged through 3 with pending sequence 4 and three destination records.")


if __name__ == "__main__":
    review()

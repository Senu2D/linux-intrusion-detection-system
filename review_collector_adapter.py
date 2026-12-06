"""Review copied Kali adapter evidence without opening a database for writing."""

import hashlib
import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch
from uuid import UUID

from collector_batch_reader import TABLES, digest, entry
from durable_receipt_processor import canonical, checkpoint
from live_receipt_processor import LiveReceiptProcessor
from paired_capture_evidence import verify_protocol


PROJECT = Path(__file__).resolve().parent
FOLDER = PROJECT / "evaluation/paired_baseline/kali_collector_adapter"


def load(name):
    return json.loads((FOLDER / name).read_bytes())


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def review():
    protocol, _ = verify_protocol(PROJECT)
    before = {p.name: sha(p) for p in FOLDER.iterdir() if p.is_file()}
    report, inputs, method = load("result.json"), load("input.json"), load("method.json")
    original = json.loads((PROJECT / "evaluation/paired_baseline/kali_receipt_restart/input.json").read_bytes())
    assert inputs == original, "input differs from previously reviewed capture"
    assert report["status"] == "passed" and not report["errors"]
    assert method["batch_size_per_source"] == 4 and method["installed_reads_requested"] is True
    for name, expected in load("source_hashes.json").items():
        assert sha(PROJECT / name) == expected, f"source changed: {name}"
    passes = report["passes"]
    assert len(passes) == 3
    for index, batch in enumerate(passes, 1):
        assert load(f"pass-{index}.json") == batch
    assert [(p["rows_read"], p["new_observations"], p["duplicates"], p["new_policy_decisions"]) for p in passes] == [(8, 7, 1, 0), (5, 5, 0, 2), (0, 0, 0, 0)]
    assert report["commit_gap"]["checkpoint"]["cursor"] == 0
    assert report["commit_gap"]["state"]["stored_observations"] == 1
    assert report["commit_gap_duplicates"] == 1 and report["sources_unchanged"] is True
    rows, schemas = {}, {}
    for kind, table in TABLES.items():
        path = FOLDER / f"{kind}.sqlite3"
        assert sha(path) == report["source_hashes_before_after"][kind]
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
            db.execute("PRAGMA query_only=ON")
            assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
            schemas[kind] = digest(db.execute(f"PRAGMA table_info({table})").fetchall())
            columns = "rowid,event_id,observed_at,received_at,details" if kind == "tcp" else "rowid,event_id,timestamp,source_ip,target_host"
            rows[kind] = [entry(kind, r) for r in db.execute(f"SELECT {columns} FROM {table} ORDER BY rowid")]
        assert [r["record"] for r in rows[kind]] == inputs[kind]
        installed = report["installed_reads"][kind]
        assert installed["read_succeeded"] is True
        assert installed["matching_rows"] in (0, 1)
        assert installed["descriptor"]["schema_sha256"] == schemas[kind]
        assert installed["descriptor"]["source_ip"] == method["source_filter"]
        assert installed["descriptor"]["path"] == f"/var/lib/networking-ids-{kind}/{'tcp' if kind == 'tcp' else 'ssh'}.sqlite3"
    assert report["installed_reads_verified"] is True
    with closing(sqlite3.connect((FOLDER / "adapter.sqlite3").as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("PRAGMA query_only=ON")
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        binding = json.loads(db.execute("SELECT value FROM metadata WHERE key='binding'").fetchone()[0])
        UUID(binding["boot_id"])
        assert binding["settings"] == protocol["settings"]
        assert binding["target_host"] == inputs["trial"]["target_host"]
        assert binding["version"] == 1 and binding["retention_seconds"] == [30, 120]
        stored = {identity: (json.loads(payload), received) for identity, payload, received in db.execute("SELECT * FROM observations")}
        assert len(stored) == 13
        for kind in rows:
            positions = db.execute("SELECT descriptor,cursor,event_id,anchor_digest FROM adapter_checkpoints WHERE source=?", (kind,)).fetchone()
            saved = dict(zip(("descriptor", "cursor", "event_id", "anchor_digest"), positions))
            assert saved == passes[-1]["checkpoints"][kind]
            anchor = rows[kind][-1]
            assert saved["cursor"] == len(rows[kind]) and saved["event_id"] == anchor["record"]["event_id"] and saved["anchor_digest"] == anchor["digest"]
            descriptor = json.loads(saved["descriptor"])
            assert descriptor["schema_sha256"] == schemas[kind] and descriptor["source_ip"] == method["source_filter"]
            provenance = db.execute("SELECT source_rowid,event_id,source_details FROM adapter_provenance WHERE source=? ORDER BY source_rowid", (kind,)).fetchall()
            assert [(r["rowid"], r["record"]["event_id"], canonical(r["provenance"])) for r in rows[kind]] == provenance
            for row in rows[kind]:
                assert stored[row["record"]["event_id"]][0] == {"kind": kind, "record": row["record"]}
        acks = [a for p in passes for a in p["acknowledgements"]]
        duplicate = acks[0]
        assert duplicate["type"] == "duplicate" and duplicate["receipt_age_refreshed"] is False
        first_id = rows["tcp"][0]["record"]["event_id"]
        assert duplicate["event_id"] == first_id
        assert stored[first_id][1] < min(a["received_monotonic"] for a in acks if a["type"] == "receipt")
        assert [(a["source"], a["source_rowid"]) for a in acks] == [("tcp", i) for i in range(1, 5)] + [("ssh", i) for i in range(1, 5)] + [("tcp", i) for i in range(5, 8)] + [("ssh", i) for i in range(5, 7)]
        processor = LiveReceiptProcessor(binding["target_host"], protocol["settings"])
        processor.accept({**stored[first_id][0], "sent_monotonic": stored[first_id][1]}, stored[first_id][1], "review-initial-receipt")
        decisions = []
        for ack in acks[1:]:
            payload, received = stored[ack["event_id"]]
            assert ack["received_monotonic"] == received and ack["committed_before_acknowledgement"] is True
            recorded = {int(k): iter(v["new_decisions"]) for k, v in ack["policies"].items()}
            # Replay computation at the recorded receipt; use recorded decision clocks.
            times = [d["decision_monotonic"] for v in ack["policies"].values() for d in v["new_decisions"]]
            with patch("live_receipt_processor.time.monotonic", side_effect=times):
                actual = processor.accept({**payload, "sent_monotonic": received}, received, ack["received_utc"])
            for seconds, state in actual["policies"].items():
                for decision in state["new_decisions"]:
                    expected = next(recorded[int(seconds)])
                    decision["decision_utc"] = expected["decision_utc"]
                    decisions.append((int(seconds), decision["incident_id"], canonical(decision)))
                assert state == ack["policies"][seconds]
        assert sorted(decisions) == sorted(db.execute("SELECT * FROM decisions").fetchall())
        assert len(decisions) == 2
        assert checkpoint(processor) == json.loads(db.execute("SELECT details FROM snapshot").fetchone()[0])
        assert processor.summary() == {k: v for k, v in passes[-1]["state"].items() if k not in ("stored_observations", "stored_policy_decisions")}
    assert before == {p.name: sha(p) for p in FOLDER.iterdir() if p.is_file()}, "review changed copied evidence"
    result = {"status": "passed", "verified_completion_date_asia_colombo": "2026-11-19",
              "reviewed_at_utc": datetime.now(timezone.utc).isoformat(), "observations_verified": 13,
              "policy_decisions_verified": 2, "duplicate_retries_verified": 1,
              "passes_verified": 3, "installed_matching_rows": {k: report["installed_reads"][k]["matching_rows"] for k in rows},
              "output_sha256": before,
              "checks": ["source hashes and previously verified input", "three pass reports and ordered acknowledgements",
                         "read-only integrity of all three databases", "source hashes, all provenance rows, final checkpoints and anchors",
                         "durable payloads, preserved first receipt, recomputed policy outcomes and decisions, exact snapshot",
                         "installed owner read descriptors; SSH zero matches proves access only", "copied evidence unchanged by review"],
              "scope": "Collector-schema copies and installed read access only; no continuous installed-source delivery, lossless sequence, reboot, or scale guarantee."}
    destination = FOLDER.parent / "collector_adapter_review.json"
    destination.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print("Collector adapter evidence review passed: 13 observations, 2 policy decisions, 1 duplicate retry; all copied databases unchanged.")


if __name__ == "__main__":
    review()

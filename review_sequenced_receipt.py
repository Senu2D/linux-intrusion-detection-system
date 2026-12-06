"""Review copied sequenced-receipt evidence without writing its databases."""

import hashlib
import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch
from uuid import UUID

from collector_sequence import read_pending
from durable_receipt_processor import canonical, checkpoint
from live_receipt_processor import LiveReceiptProcessor
from paired_capture_evidence import verify_protocol


PROJECT = Path(__file__).resolve().parent
FOLDER = PROJECT / "evaluation/paired_baseline/kali_sequenced_receipt"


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
    protocol, _ = verify_protocol(PROJECT)
    before = {p.name: sha(p) for p in FOLDER.iterdir() if p.is_file()}
    report, inputs = load("result.json"), load("input.json")
    prior = json.loads((FOLDER.parent / "collector_adapter_review.json").read_bytes())
    assert before["input.json"] == prior["output_sha256"]["input.json"]
    assert report["status"] == "passed" and report["fault_exit_code"] == 17
    expected_files = {"collector_sequence.py", "sequenced_receipt_adapter.py", "durable_receipt_processor.py",
                      "live_receipt_processor.py", "run_sequenced_receipt_lab.py", "run_collector_adapter_lab.py"}
    assert set(report["source_hashes"]) == expected_files
    for name, expected in report["source_hashes"].items():
        assert sha(PROJECT / name) == expected, f"implementation hash differs: {name}"
    passes = report["passes"]
    assert len(passes) == 3
    assert [(p["new_observations"], p["duplicates"], p["acknowledged_batches"]) for p in passes] == [(7, 1, 2), (5, 0, 2), (0, 0, 0)]
    for index, batch in enumerate(passes, 1):
        assert batch == load(f"pass-{index}.json")
        assert (FOLDER / f"pass-{index}.stderr").read_bytes() == b""
    assert (FOLDER / "interruption.log").read_bytes() == b""
    bindings = {}
    for kind, count in (("tcp", 7), ("ssh", 6)):
        cleanup = report["source_cleanup"][kind]
        assert cleanup["compacted"] == count and cleanup["source_rows_deleted"] == count
        identity, bound_kind, acknowledged = cleanup["binding"]
        UUID(identity)
        assert bound_kind == kind and acknowledged == count
        with closing(readonly(FOLDER / f"{kind}.sqlite3")) as source:
            assert source.execute("SELECT identity,kind,acknowledged FROM delivery_source").fetchall() == [(identity, kind, count)]
            assert read_pending(source) == {"identity": identity, "kind": kind, "after": count, "rows": []}
            assert source.execute("SELECT seq FROM sqlite_sequence WHERE name='delivery_events'").fetchone() == (count,)
            table = "tcp_observations" if kind == "tcp" else "failures"
            assert source.execute(f"SELECT COUNT(*) FROM {table}").fetchone() == (0,)
            assert source.execute("SELECT COUNT(*) FROM delivery_events").fetchone() == (0,)
            triggers = {r[0] for r in source.execute("SELECT name FROM sqlite_master WHERE type='trigger'")}
            assert {"delivery_append", "delivery_pin", "delivery_immutable", "delivery_queue_pin", "delivery_queue_immutable"} <= triggers
        bindings[kind] = (identity, count)
    assert bindings["tcp"][0] != bindings["ssh"][0]
    with closing(readonly(FOLDER / "receipt.sqlite3")) as target:
        binding = json.loads(target.execute("SELECT value FROM metadata WHERE key='binding'").fetchone()[0])
        UUID(binding["boot_id"])
        assert binding["settings"] == protocol["settings"] and binding["target_host"] == inputs["trial"]["target_host"]
        assert binding["version"] == 1 and binding["retention_seconds"] == [30, 120]
        assert {kind: (identity, count) for kind, identity, count in target.execute("SELECT * FROM sequence_sources")} == bindings
        observations = {identity: (json.loads(payload), received) for identity, payload, received in target.execute("SELECT * FROM observations")}
        assert len(observations) == 13
        for kind, count in (("tcp", 7), ("ssh", 6)):
            provenance = target.execute("SELECT sequence,event_id,payload FROM sequence_receipts WHERE kind=? ORDER BY sequence", (kind,)).fetchall()
            assert len(provenance) == count
            for sequence, (position, event_id, raw) in enumerate(provenance, 1):
                record = inputs[kind][sequence - 1]
                assert position == sequence and event_id == record["event_id"] and json.loads(raw) == record
                assert observations[event_id][0] == {"kind": kind, "record": record}
        receipts = [r for batch in passes for r in batch["receipts"]]
        assert [(r["source"], r["sequence"]) for r in receipts] == [("tcp", n) for n in range(1, 5)] + [("ssh", n) for n in range(1, 5)] + [("tcp", n) for n in range(5, 8)] + [("ssh", n) for n in range(5, 7)]
        first_id, first_time = report["initial_committed_receipt"]
        assert first_id == inputs["tcp"][0]["event_id"] and observations[first_id][1] == first_time
        duplicate = receipts[0]
        assert duplicate["event_id"] == first_id and duplicate["type"] == "duplicate" and duplicate["receipt_age_refreshed"] is False
        assert first_time < receipts[1]["received_monotonic"]
        processor = LiveReceiptProcessor(binding["target_host"], protocol["settings"])
        processor.accept({**observations[first_id][0], "sent_monotonic": first_time}, first_time, "initial-reviewed-receipt")
        decisions = []
        for receipt in receipts[1:]:
            payload, received = observations[receipt["event_id"]]
            assert receipt["received_monotonic"] == received and receipt["sent_monotonic"] == received
            assert receipt["committed_before_acknowledgement"] is True and receipt["type"] == "receipt"
            times = [d["decision_monotonic"] for policy in receipt["policies"].values() for d in policy["new_decisions"]]
            with patch("live_receipt_processor.time.monotonic", side_effect=times):
                actual = processor.accept({**payload, "sent_monotonic": received}, received, receipt["received_utc"])
            assert actual["event_time"] == receipt["event_time"]
            for seconds, state in actual["policies"].items():
                saved = receipt["policies"][seconds]
                assert len(state["new_decisions"]) == len(saved["new_decisions"])
                for calculated, recorded in zip(state["new_decisions"], saved["new_decisions"]):
                    assert datetime.fromisoformat(recorded["decision_utc"]) >= datetime.fromisoformat(receipt["received_utc"])
                    calculated["decision_utc"] = recorded["decision_utc"]
                    decisions.append((int(seconds), calculated["incident_id"], canonical(calculated)))
                assert state == saved
        assert len(decisions) == 2 and sorted(decisions) == sorted(target.execute("SELECT * FROM decisions").fetchall())
        assert checkpoint(processor) == json.loads(target.execute("SELECT details FROM snapshot").fetchone()[0])
        assert processor.summary() == {k: v for k, v in passes[-1]["state"].items() if k not in ("stored_observations", "stored_policy_decisions")}
    assert before == {p.name: sha(p) for p in FOLDER.iterdir() if p.is_file()}, "review changed evidence"
    result = {"status": "passed", "verified_completion_date_asia_colombo": "2026-11-20",
              "reviewed_at_utc": datetime.now(timezone.utc).isoformat(), "observations_verified": 13,
              "source_provenance_rows_verified": 13, "policy_decisions_verified": 2,
              "duplicate_retries_verified": 1, "passes_verified": 3, "database_integrity_checks": 3,
              "source_acknowledged_sequences": {k: v[1] for k, v in bindings.items()}, "output_sha256": before,
              "checks": ["six implementation hashes and prior-reviewed input", "three pass reports, ordered receipt logs, and empty stderr",
                         "three read-only database integrity checks", "distinct UUID bindings and contiguous target provenance",
                         "all observation payloads and original first receipt age", "recomputed policy outcomes, evidence, decisions, and exact snapshot",
                         "source acknowledgement and retained sequence high-water marks after cleanup", "copied evidence unchanged"],
              "scope": "Same-boot bounded lab on one historical capture. Final durable state and receipt logs checked independently; original fault exit and transaction ordering are supported by the hashed driver/adapter and its checks, not an independent per-commit trace. No production deployment, cross-boot, packet-loss, or power-loss claim."}
    (FOLDER.parent / "sequenced_receipt_review.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print("Sequenced receipt review passed: 13 observations/provenance rows, 2 decisions, 1 retry; source acknowledgements 7/6; three databases unchanged.")


if __name__ == "__main__":
    review()

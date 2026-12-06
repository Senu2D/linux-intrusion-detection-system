"""Review every copied migration branch, manifest and saved receipt decision."""

import argparse
import hashlib
import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch
from uuid import UUID

from durable_receipt_processor import canonical, checkpoint
from live_receipt_processor import LiveReceiptProcessor
from paired_capture_evidence import verify_protocol
from rehearsal_storage import inspect, sha, validate_set


PROJECT=Path(__file__).resolve().parent
ROLES=("tcp","ssh","target")


def paths(folder):
    return {role:folder/(role+".sqlite3") for role in ROLES}


def readonly(path):
    db=sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True)
    db.execute("PRAGMA query_only=ON")
    return db


def verify_receipts(target,inputs,passes,settings):
    with closing(readonly(target)) as db:
        binding=json.loads(db.execute("SELECT value FROM metadata WHERE key='binding'").fetchone()[0])
        UUID(binding["boot_id"])
        assert binding["settings"]==settings and binding["target_host"]==inputs["trial"]["target_host"]
        assert binding["retention_seconds"]==[30,120] and binding["version"]==1
        observations={event_id:(json.loads(payload),received) for event_id,payload,received in db.execute("SELECT * FROM observations")}
        assert len(observations)==13
        for kind in ("tcp","ssh"):
            provenance=db.execute("SELECT sequence,event_id,payload FROM sequence_receipts WHERE kind=? ORDER BY sequence",(kind,)).fetchall()
            assert len(provenance)==len(inputs[kind])
            for number,(position,event_id,payload) in enumerate(provenance,1):
                assert position==number and event_id==inputs[kind][number-1]["event_id"]
                assert json.loads(payload)==inputs[kind][number-1]
                assert observations[event_id][0]=={"kind":kind,"record":inputs[kind][number-1]}
        receipts=[receipt for item in passes for receipt in item["receipts"]]
        assert len(receipts)==13
        assert [(r["source"],r["sequence"]) for r in receipts]==[("tcp",n) for n in range(1,5)]+[("ssh",n) for n in range(1,5)]+[("tcp",n) for n in range(5,8)]+[("ssh",n) for n in range(5,7)]
        processor=LiveReceiptProcessor(binding["target_host"],settings)
        decisions=[]
        for receipt in receipts:
            payload,received=observations[receipt["event_id"]]
            assert receipt["type"]=="receipt" and receipt["committed_before_acknowledgement"] is True
            assert receipt["received_monotonic"]==receipt["sent_monotonic"]==received
            times=[d["decision_monotonic"] for p in receipt["policies"].values() for d in p["new_decisions"]]
            with patch("live_receipt_processor.time.monotonic",side_effect=times):
                actual=processor.accept({**payload,"sent_monotonic":received},received,receipt["received_utc"])
            assert actual["event_time"]==receipt["event_time"]
            for seconds,state in actual["policies"].items():
                expected=receipt["policies"][seconds]
                assert len(state["new_decisions"])==len(expected["new_decisions"])
                for calculated,recorded in zip(state["new_decisions"],expected["new_decisions"]):
                    assert datetime.fromisoformat(recorded["decision_utc"])>=datetime.fromisoformat(receipt["received_utc"])
                    calculated["decision_utc"]=recorded["decision_utc"]
                    decisions.append((int(seconds),calculated["incident_id"],canonical(calculated)))
                assert state==expected
        assert len(decisions)==2 and sorted(decisions)==sorted(db.execute("SELECT * FROM decisions").fetchall())
        assert checkpoint(processor)==json.loads(db.execute("SELECT details FROM snapshot").fetchone()[0])
        assert processor.summary()=={k:v for k,v in passes[-1]["state"].items() if k not in ("stored_observations","stored_policy_decisions")}


def review(folder):
    before={str(p.relative_to(folder)):sha(p) for p in folder.rglob("*") if p.is_file()}
    report=json.loads((folder/"result.json").read_bytes())
    assert report["status"]=="passed"
    expected_sources={"rehearsal_storage.py","run_migration_batch_lab.py","collector_sequence.py","queue_backlog.py","durable_receipt_processor.py","sequenced_receipt_adapter.py","run_collector_adapter_lab.py"}
    assert set(report["source_hashes"])==expected_sources
    for name,digest in report["source_hashes"].items():
        assert sha(PROJECT/name)==digest, f"implementation differs: {name}"
    prior=json.loads((folder.parent/"collector_adapter_review.json").read_bytes())
    assert sha(folder/"input.json")==prior["output_sha256"]["input.json"]
    inputs=json.loads((folder/"input.json").read_bytes())
    protocol,_=verify_protocol(PROJECT)
    root=folder/"rehearsal"
    lab=json.loads((root/"lab.json").read_bytes())
    UUID(lab["identity"])
    assert lab["identity"]==report["workspace_identity"]
    databases=list(folder.rglob("*.sqlite3"))
    assert len(databases)==27
    summaries={str(p.relative_to(folder)):inspect(p) for p in databases}
    original=paths(root/"originals")
    baseline=validate_set(original)
    assert {role:sha(path) for role,path in original.items()}==report["original_hashes_unchanged"]
    snapshot_names=("legacy","pre_ack_interrupted","post_ack","after_retention")
    assert report["snapshots"]==[f"rehearsal/snapshots/{name}" for name in snapshot_names]
    for name in snapshot_names:
        snapshot=root/"snapshots"/name
        manifest=json.loads((snapshot/"manifest.json").read_bytes())
        assert manifest["version"]==1 and manifest["lab_identity"]==lab["identity"] and set(manifest["files"])==set(ROLES)
        state=validate_set(paths(snapshot))
        assert state==manifest["summaries"]
        for role in ROLES:
            assert sha(snapshot/(role+".sqlite3"))==manifest["files"][role]["sha256"]
            assert state[role]["logical_sha256"]==manifest["files"][role]["logical_sha256"]
    assert validate_set(paths(root/"snapshots/legacy"))==baseline
    assert validate_set(paths(root/"restores/pre_ack_rollback"))==baseline
    interrupted=paths(root/"restores/pre_ack_trial")
    interrupted_summary=validate_set(interrupted)
    assert interrupted_summary==validate_set(paths(root/"snapshots/pre_ack_interrupted"))
    assert all(interrupted_summary[k]["queue"]["acknowledged"]==0 for k in ("tcp","ssh"))
    assert interrupted_summary["target"]["counts"]["observations"]==1
    assert interrupted_summary["target"]["counts"]["sequence_receipts"]==0
    with closing(readonly(interrupted["target"])) as db:
        event_id,payload,received=db.execute("SELECT * FROM observations").fetchone()
        assert event_id==inputs["tcp"][0]["event_id"] and json.loads(payload)=={"kind":"tcp","record":inputs["tcp"][0]}
        reconstructed=LiveReceiptProcessor(inputs["trial"]["target_host"],protocol["settings"])
        reconstructed.accept({"kind":"tcp","record":inputs["tcp"][0],"sent_monotonic":received},received,"reviewed-first-receipt")
        assert checkpoint(reconstructed)==json.loads(db.execute("SELECT details FROM snapshot").fetchone()[0])
    assert report["pre_ack_interruption"]["interrupted_before_source_ack"] is True and report["pre_ack_interruption"]["state"]["stored_observations"]==1
    assert report["pre_ack_rollback_matches_baseline"] is True
    for kind,table in (("tcp","tcp_observations"),("ssh","failures")):
        with closing(readonly(original[kind])) as db, closing(readonly(root/"snapshots/post_ack"/(kind+".sqlite3"))) as enrolled:
            assert db.execute(f"SELECT * FROM {table} ORDER BY rowid").fetchall()==enrolled.execute(f"SELECT * FROM {table} ORDER BY rowid").fetchall()
            if kind=="tcp":
                assert [json.loads(r[0]) for r in db.execute("SELECT details FROM tcp_observations ORDER BY rowid")]==inputs[kind]
            else:
                rows=db.execute("SELECT event_id,timestamp,source_ip,target_host FROM failures ORDER BY rowid").fetchall()
                expected=[(r["event_id"],r["timestamp"],r["source_ip"],r["target_host"]) for r in inputs[kind]]
                assert rows==expected
    passes=report["migration"]["passes"]
    assert [(p["new_observations"],p["duplicates"],p["acknowledged_batches"]) for p in passes]==[(8,0,2),(5,0,2),(0,0,0)]
    post=paths(root/"snapshots/post_ack")
    verify_receipts(post["target"],inputs,passes,protocol["settings"])
    post_summary=validate_set(post)
    restored=paths(root/"restores/coordinated_rollback")
    assert validate_set(restored)==post_summary
    assert report["restored_set_matches_post_ack"] is True
    replay=report["coordinated_replay"]
    assert len(replay["passes"])==1 and not replay["passes"][0]["receipts"]
    assert replay["state"]==report["migration"]["state"]==passes[-1]["state"]
    retained=paths(root/"restores/migration_trial")
    assert validate_set(retained)==validate_set(paths(root/"snapshots/after_retention"))
    for kind,table in (("tcp","tcp_observations"),("ssh","failures")):
        count=len(inputs[kind])
        assert report["retention"][kind]=={"compacted":count,"source_rows_deleted":count}
        current=inspect(retained[kind])
        assert current["counts"][table]==current["counts"]["delivery_events"]==0
        assert current["queue"]==post_summary[kind]["queue"]
    assert inspect(retained["target"])==post_summary["target"]
    mixed={"old_sources_with_delivered_target":{**original,"target":restored["target"]},"acknowledged_sources_with_old_target":{**restored,"target":original["target"]}}
    assert report["partial_rollback_rejected"]==list(mixed)
    for cohort in mixed.values():
        try:
            validate_set(cohort)
        except ValueError:
            pass
        else:
            raise AssertionError("one-sided rollback not rejected on copied evidence")
    assert before=={str(p.relative_to(folder)):sha(p) for p in folder.rglob("*") if p.is_file()}, "review changed evidence"
    result={"status":"passed","verified_completion_date_asia_colombo":"2026-11-23","reviewed_at_utc":datetime.now(timezone.utc).isoformat(),
            "features":{"backup":"passed","copy_migration":"passed","rollback":"passed"},"database_integrity_checks":27,"snapshot_manifests_verified":4,
            "observations_verified":13,"policy_decisions_recomputed":2,"output_sha256":before,
            "checks":["seven implementation hashes and previously reviewed input","all four three-role manifests and file/logical checksums",
                      "all 27 read-only database integrity/logical consistency checks","unchanged original hashes and exact pre-ack rollback",
                      "source payloads retained by enrollment, exact provenance and ordered migration receipts",
                      "recomputed decisions and complete cache checkpoint","post-ack retention and matched restore equality including receipt ages",
                      "empty reported replay with unchanged restored state","both mixed rollback cohorts rejected from actual copied files","shared evidence unchanged"],
            "scope":"Quiescent private database copies only. Final states/manifests and rule decisions checked independently; original interruption/restore execution order is corroborated by matching driver/report without transaction traces. No live code/unit/policy/service or pending/replay/journal migration, power-loss or cross-boot claim."}
    (folder.parent/(folder.name+"_review.json")).write_text(json.dumps(result,indent=2)+"\n",encoding="utf-8")
    print("Migration batch review passed: 27 databases, four manifests, 13 observations, two recomputed decisions and both rollback boundaries; evidence unchanged.")


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder",type=Path)
    review(parser.parse_args().folder.resolve())

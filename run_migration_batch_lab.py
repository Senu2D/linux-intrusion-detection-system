"""One offline batch for backup, migration and coordinated rollback on copies."""

import argparse
import json
import os
import sqlite3
import tempfile
from contextlib import ExitStack, closing
from pathlib import Path
from uuid import UUID

from collector_sequence import compact, initialize
from durable_receipt_processor import DurableReceiptProcessor
from paired_capture_evidence import verify_protocol
from queue_backlog import install_limits
from rehearsal_storage import RehearsalStore, export_tree, inspect, sha, validate_set
from run_collector_adapter_lab import create_sources
from sequenced_receipt_adapter import poll


PROJECT=Path(__file__).resolve().parent


def enroll(paths):
    for kind in ("tcp","ssh"):
        with closing(sqlite3.connect(paths[kind])) as db:
            initialize(db,kind)
            install_limits(db,16,65536)


def process(paths,target_host,settings,boot_id,interrupt=False):
    with ExitStack() as stack:
        sources={kind:stack.enter_context(closing(sqlite3.connect(paths[kind]))) for kind in ("tcp","ssh")}
        processor=DurableReceiptProcessor(paths["target"],target_host,settings,boot_id)
        stack.callback(processor.close)
        if interrupt:
            def fault(stage,*_):
                if stage=="after_accept":
                    raise RuntimeError("controlled pre-ack interruption")
            try:
                poll(processor,sources,hook=fault)
            except RuntimeError as error:
                if str(error)!="controlled pre-ack interruption":
                    raise
                return {"interrupted_before_source_ack":True,"state":processor.summary()}
            raise ValueError("pre-ack fault was not exercised")
        passes=[]
        for _ in range(4):
            batch=poll(processor,sources)
            passes.append(batch)
            if not batch["receipts"]:
                break
        if passes[-1]["receipts"]:
            raise ValueError("bounded migration did not drain")
        return {"passes":passes,"state":processor.summary()}


def exercise(folder,inputs,settings,boot_id):
    store=RehearsalStore(folder/"rehearsal")
    original_dir=store.root/"originals"
    original_dir.mkdir()
    originals=create_sources(original_dir,inputs["tcp"],inputs["ssh"])
    originals["target"]=original_dir/"target.sqlite3"
    host=inputs["trial"]["target_host"]
    initial=DurableReceiptProcessor(originals["target"],host,settings,boot_id)
    initial.close()
    original_hashes={k:sha(p) for k,p in originals.items()}
    legacy=store.snapshot("legacy",originals)
    baseline=validate_set(originals)

    # Before acknowledgement, restore the complete old set into a new branch.
    interrupted_paths=store.restore("pre_ack_trial",legacy)
    enroll(interrupted_paths)
    interrupted=process(interrupted_paths,host,settings,boot_id,interrupt=True)
    assert interrupted["state"]["stored_observations"]==1
    assert all(inspect(interrupted_paths[k])["queue"]["acknowledged"]==0 for k in ("tcp","ssh"))
    interrupted_snapshot=store.snapshot("pre_ack_interrupted",interrupted_paths)
    pre_ack_rollback=store.restore("pre_ack_rollback",legacy)
    assert validate_set(pre_ack_rollback)==baseline

    # A separate fresh branch migrates/drains all retained capture records.
    migrated=store.restore("migration_trial",legacy)
    enroll(migrated)
    for kind,table in (("tcp","tcp_observations"),("ssh","failures")):
        assert inspect(migrated[kind])["counts"][table]==len(inputs[kind])
    migration=process(migrated,host,settings,boot_id)
    assert migration["state"]["stored_observations"]==13 and migration["state"]["stored_policy_decisions"]==2
    assert sum(p["duplicates"] for p in migration["passes"])==0
    post_ack=store.snapshot("post_ack",migrated)
    post_summaries=validate_set(migrated)
    cleanup={}
    for kind,table in (("tcp","tcp_observations"),("ssh","failures")):
        with closing(sqlite3.connect(migrated[kind])) as db:
            compacted=compact(db)
            with db:
                deleted=db.execute(f"DELETE FROM {table}").rowcount
            assert compacted==deleted==len(inputs[kind])
            cleanup[kind]={"compacted":compacted,"source_rows_deleted":deleted}
    after_retention=store.snapshot("after_retention",migrated)

    # Roll back sources and target together to the matched post-ack snapshot.
    restored=store.restore("coordinated_rollback",post_ack)
    assert validate_set(restored)==post_summaries
    replay=process(restored,host,settings,boot_id)
    assert len(replay["passes"])==1 and not replay["passes"][0]["receipts"]
    assert replay["state"]["stored_observations"]==13 and replay["state"]["stored_policy_decisions"]==2
    assert validate_set(restored)==post_summaries

    rejected=[]
    mixed_sets={"old_sources_with_delivered_target":{**originals,"target":restored["target"]},
                "acknowledged_sources_with_old_target":{**restored,"target":originals["target"]}}
    for label,paths in mixed_sets.items():
        try:
            validate_set(paths)
        except ValueError:
            rejected.append(label)
        else:
            raise ValueError("one-sided rollback was not rejected")
    assert original_hashes=={k:sha(p) for k,p in originals.items()}
    return {"status":"passed","workspace_identity":store.identity,"original_hashes_unchanged":original_hashes,
            "snapshots":[str(p.relative_to(folder)) for p in (legacy,interrupted_snapshot,post_ack,after_retention)],
            "pre_ack_interruption":interrupted,"pre_ack_rollback_matches_baseline":True,
            "migration":migration,"retention":cleanup,"coordinated_replay":replay,
            "partial_rollback_rejected":rejected,"restored_set_matches_post_ack":True,
            "scope":"Quiescent private copies of one reviewed capture; no installed databases/services or runtime checkpoints touched"}


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    os.umask(0o077)
    folder=Path(tempfile.mkdtemp(prefix="ids-migration-batch.",dir=Path.home()))
    result={"status":"incomplete"}
    try:
        protocol,_=verify_protocol(PROJECT)
        input_path=PROJECT/"evaluation/paired_baseline/kali_collector_adapter/input.json"
        review=json.loads((PROJECT/"evaluation/paired_baseline/collector_adapter_review.json").read_bytes())
        if review["status"]!="passed" or sha(input_path)!=review["output_sha256"]["input.json"]:
            raise ValueError("expected previously reviewed capture input")
        inputs=json.loads(input_path.read_bytes())
        if len(inputs["tcp"])!=7 or len(inputs["ssh"])!=6:
            raise ValueError("expected 13-event capture")
        (folder/"input.json").write_bytes(input_path.read_bytes())
        boot=str(UUID(Path("/proc/sys/kernel/random/boot_id").read_text().strip()))
        result=exercise(folder,inputs,protocol["settings"],boot)
        result["source_hashes"]={name:sha(PROJECT/name) for name in (
            "rehearsal_storage.py","run_migration_batch_lab.py","collector_sequence.py","queue_backlog.py",
            "durable_receipt_processor.py","sequenced_receipt_adapter.py","run_collector_adapter_lab.py")}
    except (OSError,ValueError,KeyError,RuntimeError,AssertionError,sqlite3.Error) as error:
        result={"status":"incomplete","error":str(error)}
    finally:
        (folder/"result.json").write_text(json.dumps(result,indent=2)+"\n",encoding="utf-8")
    print(f"Report: {folder/'result.json'}")
    destination=PROJECT/"evaluation/paired_baseline"/("kali_migration_batch_"+folder.name.split(".")[-1])
    try:
        export_tree(folder,destination)
    except (OSError,ValueError) as error:
        raise SystemExit(f"Evidence export failed; retain the local report: {error}")
    print(f"Shared evidence: {destination}")
    if result["status"]!="passed":
        raise SystemExit("Migration batch incomplete; inspect shared evidence.")
    print("Migration batch passed: consistent backups, 13 migrated observations, pre-ack rollback, coordinated post-ack restore, and partial-rollback rejection.")


if __name__=="__main__":
    main()

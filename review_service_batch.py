"""Read-only review of the credential-redacted disposable-service evidence."""

import argparse
import hashlib
import json
import re
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from admission_control import normalize
from durable_receipt_processor import checkpoint
from live_receipt_processor import LiveReceiptProcessor
from paired_capture_evidence import verify_protocol
from queue_backlog import health
from rehearsal_storage import inspect, sha, validate_set


PROJECT=Path(__file__).resolve().parent
ROLES=("tcp","ssh","processor","dashboard")


def load(path):
    return json.loads(path.read_bytes())


def readonly(path):
    db=sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True)
    db.execute("PRAGMA query_only=ON")
    return db


def databases(generation):
    return {role:generation/(role+".sqlite3") for role in ("tcp","ssh","target")}


def verify_target(path,inputs,settings):
    with closing(readonly(path)) as db:
        binding=json.loads(db.execute("SELECT value FROM metadata WHERE key='binding'").fetchone()[0])
        assert binding["settings"]==settings and binding["target_host"]==inputs["trial"]["target_host"]
        observations={key:(json.loads(payload),received) for key,payload,received in db.execute("SELECT * FROM observations")}
        assert len(observations)==13
        for kind in ("tcp","ssh"):
            rows=db.execute("SELECT sequence,event_id,payload FROM sequence_receipts WHERE kind=? ORDER BY sequence",(kind,)).fetchall()
            assert len(rows)==len(inputs[kind])
            for number,(sequence,event_id,payload) in enumerate(rows,1):
                record=normalize(kind,inputs[kind][number-1])
                assert sequence==number and event_id==record["event_id"] and json.loads(payload)==record
                assert observations[event_id][0]=={"kind":kind,"record":record}
        decisions=[(policy,key,json.loads(details)) for policy,key,details in db.execute("SELECT * FROM decisions ORDER BY retention_seconds")]
        assert len(decisions)==2
        ordered=sorted(observations.items(),key=lambda item:item[1][1])
        assert len({item[1][1] for item in ordered})==13
        processor=LiveReceiptProcessor(binding["target_host"],settings)
        recomputed=[]
        for index,(event_id,(payload,received)) in enumerate(ordered):
            next_time=ordered[index+1][1][1] if index+1<len(ordered) else float("inf")
            due=[(p,key,d) for p,key,d in decisions if received<=d["decision_monotonic"]<next_time]
            with patch("live_receipt_processor.time.monotonic",side_effect=[d["decision_monotonic"] for _,_,d in due]):
                receipt=processor.accept({**payload,"sent_monotonic":received},received,"review-only-receipt-UTC")
            for seconds,state in receipt["policies"].items():
                for actual in state["new_decisions"]:
                    expected=next(d for p,key,d in due if p==int(seconds) and key==actual["incident_id"])
                    assert datetime.fromisoformat(expected["decision_utc"]).tzinfo is not None
                    actual["decision_utc"]=expected["decision_utc"]
                    assert actual==expected
                    recomputed.append((int(seconds),actual["incident_id"],actual))
        assert recomputed==decisions
        assert checkpoint(processor)==json.loads(db.execute("SELECT details FROM snapshot").fetchone()[0])


def review(folder):
    before={p.relative_to(folder).as_posix():sha(p) for p in folder.rglob("*") if p.is_file()}
    exported=load(folder/"export_manifest.json")
    assert set(exported["files"])==set(before)-{"export_manifest.json"}
    for relative,digest in exported["files"].items():
        assert (folder/relative).resolve().is_relative_to(folder) and sha(folder/relative)==digest
    omissions={"dashboard.secret","checkpoint_bundle/dashboard.secret","restored/dashboard.secret"}
    assert set(exported["omitted_private_files"])==omissions and not list(folder.rglob("*.secret"))
    report=load(folder/"result.json")
    expected_checks={"automatic_restart_after_kill","automatic_transient_start","bundle_restore_pending_and_cursors","dashboard_authentication","empty_replay","explicit_restart","integrated_13_events","low_space_pause","normal_uid_no_capabilities","queue_pause","stopped_service_visible","two_policy_decisions"}
    assert report["status"]=="passed" and set(report["checks"])==expected_checks and all(report["checks"].values())
    assert all(report["preflight"].values()) and report["cleanup_complete"] and report["expiry_timer_inactive"] and not report["cleanup_errors"]
    assert report["installed_states_before"]==report["installed_states_after"] and report["installed_states_unchanged"]
    for name,digest in report["source_hashes"].items():
        assert sha(PROJECT/name)==digest and sha(folder/"code"/name)==digest
    prior=load(folder.parent/"collector_adapter_review.json")
    assert sha(folder/"input.json")==prior["output_sha256"]["input.json"]
    inputs=load(folder/"input.json")
    protocol,_=verify_protocol(PROJECT)
    verify_protocol(folder/"code")
    verify_protocol(folder/"checkpoint_bundle/code")
    verify_protocol(folder/"restored/code")
    old=load(folder/"checkpoint_bundle/config.json")
    new=report["final_config_redacted"]
    assert new==load(folder/"active_config.json")
    guest_root=old["generation"].removesuffix("/generation")
    assert re.fullmatch(r"/home/kali/ids-service-batch\.[A-Za-z0-9_\-]+",guest_root)
    modified={key for key in old if old[key]!=new[key]}
    assert modified=={"generation","code_dir","password_file","units"}
    assert old["generation"]==guest_root+"/generation" and new["generation"]==guest_root+"/restored/generation"
    assert new["code_dir"]==guest_root+"/restored/code" and new["password_file"]==guest_root+"/restored/dashboard.secret"
    for config in (old,new):
        assert set(config["units"])==set(ROLES) and config["settings"]==protocol["settings"]
        for role,unit in config["units"].items():
            assert re.fullmatch(r"ids-service-[0-9a-f]{8}-"+role+r"\.service",unit)
    recipes=load(folder/"service_recipes.json")
    uid,gid=recipes["uid"],recipes["gid"]
    assert uid>0 and gid>=0
    expected_properties=[f"User={uid}",f"Group={gid}","NoNewPrivileges=yes","ProtectSystem=strict","ProtectHome=read-only","PrivateTmp=yes",f"ReadWritePaths={guest_root}","Restart=on-failure","RestartSec=0.2","TimeoutStopSec=5","StartLimitIntervalSec=30","StartLimitBurst=3"]
    assert old["service_properties"]==new["service_properties"]==expected_properties
    all_units=set(old["units"].values())|set(new["units"].values())
    assert len(all_units)==8 and {r["unit"] for r in recipes["recipes"]}==all_units
    for recipe in recipes["recipes"]:
        assert recipe["properties"]==expected_properties and recipe["command"][:2]==["/usr/bin/python3","-B"]
        config=old if recipe["unit"] in old["units"].values() else new
        role=next(role for role,unit in config["units"].items() if unit==recipe["unit"])
        expected=["/usr/bin/python3","-B",config["code_dir"]+"/"+config["service_entrypoints"][role],"--config",guest_root+"/active_config.json"]
        if role!="dashboard":
            expected += ["--role",role]
        assert recipe["command"]==expected
    assert set(report["cleanup_services"])==all_units
    assert all(s["state"]=="inactive" and s["pid"]==0 for s in report["cleanup_services"].values())
    for key,reason in (("low_space_dashboard","low_disk_space"),("queue_full_dashboard","queue_budget_reached")):
        snapshot=report[key]
        assert snapshot["target"]["observations"]==0
        for kind in ("tcp","ssh"):
            assert snapshot["runtime"][kind]["state"]=="paused" and snapshot["runtime"][kind]["admission"]["reason"]==reason
            assert snapshot["runtime"][kind]["admission"]["pending"] is True
    assert report["stopped_dashboard"]["services"]["tcp"]["state"]!="active"
    assert report["restart_checks"]["tcp"]["pid"]!=report["queue_full_dashboard"]["services"]["tcp"]["pid"]
    assert report["restart_checks"]["ssh_automatic"]["restarts"]>=1
    assert report["restart_checks"]["ssh_automatic"]["pid"]!=report["queue_full_dashboard"]["services"]["ssh"]["pid"]
    bundle=folder/"checkpoint_bundle"
    manifest=load(bundle/"manifest.json")
    assert manifest["private_files"]==["dashboard.secret"]
    for relative,digest in manifest["files"].items():
        if relative=="dashboard.secret":
            assert re.fullmatch(r"[a-f0-9]{64}",digest)
        else:
            assert sha(bundle/relative)==digest
    observed=load(bundle/"observed_services.json")
    assert all(s["state"]=="inactive" and s["pid"]==0 for s in observed.values())
    assert validate_set(databases(bundle/"generation"))==manifest["databases"]
    assert validate_set(databases(folder/"generation"))==manifest["databases"]
    assert len(list(folder.rglob("*.sqlite3")))==9
    for path in folder.rglob("*.sqlite3"):
        inspect(path)
    rebind=load(folder/"restored/rebind_manifest.json")
    assert rebind["source_ids_counts_positions_reset"] is False and rebind["unit_names_remapped"] is True
    for kind in ("tcp","ssh"):
        initial=load(bundle/"generation"/(kind+".status.json"))
        cursor=load(bundle/"generation"/(kind+".status.json.replay.json"))
        assert initial==load(folder/"generation"/(kind+".status.json"))
        assert cursor==load(folder/"generation"/(kind+".status.json.replay.json")) and cursor["position"]==2
        input_file=folder/"restored/generation"/(kind+".input.jsonl")
        assert sha(input_file)==cursor["binding"]["input_sha256"]
        assert [json.loads(line) for line in input_file.read_bytes().splitlines()]==inputs[kind]
        assert initial["pending"]["record"]==normalize(kind,inputs[kind][2]) and initial["counts"]["stored"]==2
        change=rebind["path_changes"][kind]
        assert change=={"old_generation":old["generation"],"new_generation":new["generation"],"position":2,
                        "identity":initial["binding"]["identity"],"pending_preserved":True}
        final=load(folder/"restored/generation"/(kind+".status.json"))
        final_cursor=load(folder/"restored/generation"/(kind+".status.json.replay.json"))
        assert final["binding"]=={**initial["binding"],"source":new["generation"]+"/"+kind+".sqlite3"}
        assert final["pending"] is None and final["counts"]["stored"]==len(inputs[kind]) and final["counts"]["errors"]==0
        assert final["counts"]["pauses"]>=initial["counts"]["pauses"]
        assert final_cursor=={"binding":{**cursor["binding"],"input_path":new["generation"]+"/"+kind+".input.jsonl"},"position":len(inputs[kind])}
        with closing(readonly(folder/"restored/generation"/(kind+".sqlite3"))) as db:
            current=health(db)
            recorded=report["restored_finished_dashboard"]["runtime"][kind]["queue"]
            current["checked_at_utc"]=recorded["checked_at_utc"]
            assert current==recorded and current["pending_rows"]==0
            table="tcp_observations" if kind=="tcp" else "failures"
            assert db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()==(len(inputs[kind]),)
        assert report["restored_finished_dashboard"]["runtime"][kind]["admission"]["counts"]==final["counts"]
    for path in (folder/"code").rglob("*"):
        if path.is_file():
            relative=path.relative_to(folder/"code")
            assert sha(path)==sha(bundle/"code"/relative)==sha(folder/"restored/code"/relative)
    final_generation=folder/"restored/generation"
    assert validate_set(databases(final_generation))==report["final_database_summaries"]
    verify_target(final_generation/"target.sqlite3",inputs,protocol["settings"])
    assert report["restored_finished_dashboard"]["target"]=={"observations":13,"policy_decisions":2}
    replay=report["empty_replay_heartbeat"]
    assert replay["result"]["new_observations"]==0 and replay["result"]["target"]["stored_observations"]==13
    assert "low_disk_space" in (folder/"dashboard_low_space.html").read_text()
    assert "Runtime services" in (folder/"dashboard_recovered.html").read_text()
    assert not any(row["event_id"] in json.dumps(report[key]) for kind in ("tcp","ssh") for row in inputs[kind] for key in ("low_space_dashboard","queue_full_dashboard","stopped_dashboard","restored_finished_dashboard"))
    assert before=={p.relative_to(folder).as_posix():sha(p) for p in folder.rglob("*") if p.is_file()},"review changed shared evidence"
    result={"status":"passed","verified_completion_date_asia_colombo":"2026-11-23","reviewed_at_utc":datetime.now(timezone.utc).isoformat(),
            "features":{"services":"passed","dashboard_preview":"passed","runtime_bundle_recovery":"passed","preflight_cleanup":"passed"},
            "database_integrity_checks":9,"observations_verified":13,"policy_decisions_recomputed":2,"temporary_unit_names":8,
            "credential_files_omitted":3,"output_sha256":before,
            "checks":["export manifest and eight core source hashes","copied frozen inputs and unchanged code across bundle/restore",
                      "constrained same-UID unit recipes and reported startup/restart/privilege checks","all saved dashboard states, HTML and authentication result flags",
                      "quiescent bundle manifest and nine read-only database consistency checks","explicit path/unit remapping with preserved IDs/pending records/cursor 2",
                      "final cursors 7/6, all source/provenance payloads, target receipt ages and recomputed decisions/cache checkpoint",
                      "empty replay heartbeat, reported inactive units/timer and unchanged installed unit states","three credentials omitted; shared evidence unchanged"],
            "scope":"Actual saved configuration/state verified read-only. Original systemd/proc/HTTP/cleanup operations are supported by matching driver/result/journals, not new Linux execution or individual request/proc dumps. Credentials remain guest-local; their contents are not independently inspected. Same-user historical replay preview only; installed live services and boot configuration not upgraded."}
    (folder.parent/(folder.name+"_review.json")).write_text(json.dumps(result,indent=2)+"\n",encoding="utf-8")
    print("Service batch review passed: four features, nine databases, 13 observations, two recomputed decisions, preserved recovery and redacted cleanup evidence.")


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder",type=Path)
    review(parser.parse_args().folder.resolve())

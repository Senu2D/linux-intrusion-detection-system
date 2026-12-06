"""Preflight, temporary systemd integration, dashboard and full runtime recovery."""

import argparse
import base64
import http.client
import json
import os
import secrets
import shutil
import sqlite3
import subprocess
import tempfile
import time
from contextlib import closing
from pathlib import Path
from uuid import UUID

from admission_control import durable_status
from durable_receipt_processor import DurableReceiptProcessor
from paired_capture_evidence import verify_protocol
from queue_backlog import install_limits
from rehearsal_storage import sha, validate_set
from run_backlog_health_lab import create
from service_recovery import capture_bundle, database_paths, export_redacted, restore_bundle
from service_runtime_dashboard import service_state


PROJECT=Path(__file__).resolve().parent
ROLES=("tcp","ssh","processor","dashboard")
INSTALLED=("networking-ids-ssh.service","networking-ids-tcp.service","networking-ids-incidents.timer","networking-ids-traffic.timer","networking-ids-dashboard.service")


def root(*args,check=True):
    return subprocess.run(["sudo","-n","--",*map(str,args)],capture_output=True,text=True,timeout=15,check=check)


def wait_for(check,label,seconds=20):
    deadline=time.monotonic()+seconds
    last=None
    while time.monotonic()<deadline:
        try:
            last=check()
            if last:
                return last
        except (OSError,ValueError,KeyError,sqlite3.Error,http.client.HTTPException):
            pass
        time.sleep(0.2)
    raise RuntimeError("timed out: "+label)


def installed_states():
    result={}
    for unit in INSTALLED:
        response=subprocess.run(["/usr/bin/systemctl","show",unit,"--property=LoadState,ActiveState,UnitFileState"],capture_output=True,text=True,timeout=3)
        result[unit]=dict(line.split("=",1) for line in response.stdout.splitlines() if "=" in line)
    return result


def request(config,path="/runtime.json",authorized=True,host=None):
    ready=json.loads(Path(config["ready_file"]).read_bytes())
    headers={}
    if authorized:
        headers["Authorization"]="Basic "+base64.b64encode(b"ids:"+Path(config["password_file"]).read_bytes().strip()).decode()
    if host is not None:
        headers["Host"]=host
    connection=http.client.HTTPConnection("127.0.0.1",ready["port"],timeout=5)
    try:
        connection.request("GET",path,headers=headers)
        response=connection.getresponse()
        body=response.read().decode()
        return response.status,body
    finally:
        connection.close()


def run(folder,result):
    for binary in ("/usr/bin/systemctl","/usr/bin/systemd-run","/usr/bin/python3","/usr/bin/journalctl"):
        if not Path(binary).is_file():
            raise ValueError("missing Linux preflight binary: "+binary)
    if not Path("/run/systemd/system").is_dir() or os.getuid()==0:
        raise ValueError("run as normal Kali user under systemd")
    protocol,_=verify_protocol(PROJECT)
    if shutil.disk_usage(folder).free<64*1024*1024:
        raise ValueError("less than 64 MiB free for disposable service evidence")
    result["preflight"]={"systemd_present":True,"normal_user":True,"lab_headroom_available":True,"frozen_protocol_verified":True}
    reviewed=json.loads((PROJECT/"evaluation/paired_baseline/collector_adapter_review.json").read_bytes())
    input_path=PROJECT/"evaluation/paired_baseline/kali_collector_adapter/input.json"
    if reviewed["status"]!="passed" or sha(input_path)!=reviewed["output_sha256"]["input.json"]:
        raise ValueError("reviewed capture input differs")
    inputs=json.loads(input_path.read_bytes())
    (folder/"input.json").write_bytes(input_path.read_bytes())
    original_states=installed_states()
    result["installed_states_before"]=original_states
    boot=str(UUID(Path("/proc/sys/kernel/random/boot_id").read_text().strip()))
    code=folder/"code"
    code.mkdir()
    for path in PROJECT.iterdir():
        if path.is_file() and path.suffix in (".py",".css"):
            shutil.copyfile(path,code/path.name)
    (code/"evaluation").mkdir()
    for name in ("evaluation/paired_capture_protocol.json","evaluation/paired_capture_freeze.json","PAIRED_EVALUATION_PLAN.md"):
        shutil.copyfile(PROJECT/name,code/name)
    generation=folder/"generation"
    generation.mkdir()
    for kind in ("tcp","ssh"):
        with closing(create(generation/(kind+".sqlite3"),kind)) as db:
            install_limits(db,2,65536)
        (generation/(kind+".input.jsonl")).write_text("".join(json.dumps(row)+"\n" for row in inputs[kind]),encoding="utf-8")
    target=DurableReceiptProcessor(generation/"target.sqlite3",inputs["trial"]["target_host"],protocol["settings"],boot)
    target.close()
    durable_status(generation/"control.json",{"pause_disk":True,"consumer_enabled":False})
    secret=folder/"dashboard.secret"
    secret.write_text(secrets.token_urlsafe(24),encoding="ascii")
    tokens=[secrets.token_hex(4),secrets.token_hex(4)]
    unit_sets=[{role:f"ids-service-{token}-{role}.service" for role in ROLES} for token in tokens]
    all_units=[unit for group in unit_sets for unit in group.values()]
    expiry=f"ids-service-{tokens[0]}-expiry"
    if any(service_state(unit)["load"]!="not-found" for unit in all_units):
        raise ValueError("temporary unit name already exists")
    for unit in (expiry+".timer",expiry+".service"):
        observed=root("/usr/bin/systemctl","show",unit,"--property=LoadState",check=False).stdout
        if "LoadState=not-found" not in observed:
            raise ValueError("expiry unit name already exists")
    config={"generation":str(generation),"code_dir":str(code),"password_file":str(secret),"ready_file":str(folder/"dashboard.ready.json"),
            "units":unit_sets[0],"settings":protocol["settings"],"target_host":inputs["trial"]["target_host"],"reserve_bytes":4096}
    expected_properties=[f"User={os.getuid()}",f"Group={os.getgid()}","NoNewPrivileges=yes","ProtectSystem=strict","ProtectHome=read-only",
                         "PrivateTmp=yes",f"ReadWritePaths={folder}","Restart=on-failure","RestartSec=0.2","TimeoutStopSec=5",
                         "StartLimitIntervalSec=30","StartLimitBurst=3"]
    entrypoints={role:("service_runtime_dashboard.py" if role=="dashboard" else "service_runtime_worker.py") for role in ROLES}
    config.update(service_properties=expected_properties,service_entrypoints=entrypoints)
    config_path=folder/"active_config.json"
    durable_status(config_path,config)
    recipes=[]
    def start(role):
        unit=config["units"][role]
        state=service_state(unit)
        if state["load"]=="loaded":
            root("/usr/bin/systemctl","start",unit)
            return
        if config["service_properties"]!=expected_properties or config["service_entrypoints"]!=entrypoints:
            raise ValueError("restored unit recipe differs from constrained lab template")
        entry=config["service_entrypoints"][role]
        command=["/usr/bin/python3","-B",str(Path(config["code_dir"])/entry),"--config",str(config_path)]
        if role!="dashboard":
            command += ["--role",role]
        properties=config["service_properties"]
        recipe={"unit":unit,"command":command,"properties":properties}
        recipes.append(recipe)
        root("/usr/bin/systemd-run","--collect","--unit="+unit,*["--property="+p for p in properties],*command)
    def stop(units):
        root("/usr/bin/systemctl","stop",*units,check=False)
        wait_for(lambda:all(service_state(u)["state"] in ("inactive","failed") and service_state(u)["pid"]==0 for u in units),"temporary units stop")
    def dashboard():
        code_status,body=request(config)
        if code_status!=200:
            return None
        return json.loads(body)
    result["checks"]={}
    try:
        # Even an abruptly terminated runner leaves a bounded root stop timer.
        root("/usr/bin/systemd-run","--collect","--unit="+expiry,"--on-active=180s","--timer-property=AccuracySec=1s",
             "/usr/bin/systemctl","stop",*all_units)
        for role in ROLES:
            start(role)
        low=wait_for(lambda:(data if (data:=dashboard()) and all(data["runtime"][k].get("admission",{}).get("reason")=="low_disk_space" for k in ("tcp","ssh")) else None),"low-space service pause")
        result["low_space_dashboard"]=low
        assert request(config,authorized=False)[0]==401 and request(config,"/style.css",authorized=False)[0]==401
        assert request(config,host="invalid.example")[0]==400
        html_status,html=request(config,"/runtime")
        assert html_status==200 and "low_disk_space" in html and "Runtime services" in html
        (folder/"dashboard_low_space.html").write_text(html,encoding="utf-8")
        for role,unit in config["units"].items():
            state=wait_for(lambda:(s if (s:=service_state(unit))["state"]=="active" and s["pid"] else None),"active "+role)
            fields=dict(line.split(":",1) for line in Path(f"/proc/{state['pid']}/status").read_text().splitlines() if ":" in line)
            assert int(fields["Uid"].split()[1])==os.getuid() and int(fields["CapEff"].strip(),16)==0 and fields["NoNewPrivs"].strip()=="1"
        durable_status(generation/"control.json",{"pause_disk":False,"consumer_enabled":False})
        full=wait_for(lambda:(data if (data:=dashboard()) and all(data["runtime"][k].get("admission",{}).get("reason")=="queue_budget_reached" for k in ("tcp","ssh")) else None),"queue-capacity service pause")
        result["queue_full_dashboard"]=full
        assert full["target"]["observations"]==0
        old_pid=service_state(config["units"]["tcp"])["pid"]
        stop([config["units"]["tcp"]])
        stopped=dashboard()
        assert stopped["services"]["tcp"]["state"]!="active"
        result["stopped_dashboard"]=stopped
        start("tcp")
        restarted=wait_for(lambda:(s if (s:=service_state(config["units"]["tcp"]))["state"]=="active" and s["pid"] and s["pid"]!=old_pid else None),"explicit producer restart")
        ssh_pid=service_state(config["units"]["ssh"])["pid"]
        root("/usr/bin/systemctl","kill","--kill-whom=main","--signal=SIGKILL",config["units"]["ssh"])
        automatic=wait_for(lambda:(s if (s:=service_state(config["units"]["ssh"]))["state"]=="active" and s["pid"] and s["pid"]!=ssh_pid and s["restarts"]>=1 else None),"automatic producer restart")
        result["restart_checks"]={"tcp":restarted,"ssh_automatic":automatic}
        wait_for(lambda:all(json.loads((generation/(k+".status.json.replay.json")).read_bytes())["position"]==2 for k in ("tcp","ssh")),"saved producer cursors")
        stop(list(config["units"].values()))
        observed={role:service_state(unit) for role,unit in config["units"].items()}
        bundle=capture_bundle(folder,config,observed)
        durable_status(folder/"service_recipes.json",{"recipes":recipes,"uid":os.getuid(),"gid":os.getgid()})
        config=restore_bundle(folder,bundle,unit_sets[1])
        durable_status(config_path,config)
        Path(config["ready_file"]).unlink(missing_ok=True)
        new_generation=Path(config["generation"])
        durable_status(new_generation/"control.json",{"pause_disk":False,"consumer_enabled":True})
        for role in ROLES:
            start(role)
        finished=wait_for(lambda:(data if (data:=dashboard()) and data["target"]=={"observations":13,"policy_decisions":2} and
            all(not data["runtime"][k].get("admission",{}).get("pending",True) and data["runtime"][k].get("queue",{}).get("pending_rows",-1)==0 and
                json.loads((new_generation/(k+".status.json.replay.json")).read_bytes())["position"]==len(inputs[k]) for k in ("tcp","ssh")) else None),"restored integrated pipeline",seconds=30)
        result["restored_finished_dashboard"]=finished
        before=finished["target"]
        time.sleep(0.7)
        assert dashboard()["target"]==before
        replay_heartbeat=wait_for(lambda:(record if (record:=json.loads((new_generation/"processor.heartbeat.json").read_bytes()))["result"].get("new_observations")==0 and
            record["result"].get("target",{}).get("stored_observations")==13 else None),"empty processor replay")
        result["empty_replay_heartbeat"]=replay_heartbeat
        html_status,html=request(config,"/runtime")
        assert html_status==200 and "Runtime services" in html
        (folder/"dashboard_recovered.html").write_text(html,encoding="utf-8")
        result["checks"]={"automatic_transient_start":True,"normal_uid_no_capabilities":True,"dashboard_authentication":True,
                          "low_space_pause":True,"queue_pause":True,"stopped_service_visible":True,"explicit_restart":True,
                          "automatic_restart_after_kill":True,"bundle_restore_pending_and_cursors":True,"integrated_13_events":True,
                          "two_policy_decisions":True,"empty_replay":True}
        result["final_config_redacted"]=config
        result["final_database_summaries"]=validate_set(database_paths(new_generation))
        result["source_hashes"]={name:sha(PROJECT/name) for name in ("run_service_batch_lab.py","service_runtime_worker.py","service_runtime_dashboard.py","service_recovery.py",
            "collector_runtime.py","admission_control.py","sequenced_receipt_adapter.py","durable_receipt_processor.py")}
    finally:
        cleanup_errors=[]
        for action in ("stop","reset-failed"):
            try:
                root("/usr/bin/systemctl",action,*all_units,expiry+".timer",expiry+".service",check=False)
            except (OSError,subprocess.SubprocessError) as error:
                cleanup_errors.append(str(error))
        cleanup={}
        for unit in all_units:
            try:
                cleanup[unit]=service_state(unit)
            except (OSError,ValueError,subprocess.SubprocessError) as error:
                cleanup[unit]={"state":"unknown","pid":-1}
                cleanup_errors.append(str(error))
        result["cleanup_services"]=cleanup
        result["cleanup_complete"]=not cleanup_errors and all(v["state"] in ("inactive","failed") and v["pid"]==0 for v in cleanup.values())
        try:
            result["expiry_timer_inactive"]=root("/usr/bin/systemctl","is-active",expiry+".timer",check=False).stdout.strip() in ("inactive","failed")
            result["installed_states_after"]=installed_states()
            result["installed_states_unchanged"]=result["installed_states_after"]==original_states
        except (OSError,subprocess.SubprocessError) as error:
            cleanup_errors.append(str(error))
            result["expiry_timer_inactive"]=False
            result["installed_states_unchanged"]=False
        result["cleanup_errors"]=cleanup_errors
        logs={}
        for unit in all_units:
            try:
                logs[unit]=root("/usr/bin/journalctl","-u",unit,"-n","12","--no-pager",check=False).stdout[-3000:]
            except (OSError,subprocess.SubprocessError) as error:
                logs[unit]="Journal unavailable: "+str(error)
        durable_status(folder/"temporary_service_journals.json",logs)
        durable_status(folder/"service_recipes.json",{"recipes":recipes,"uid":os.getuid(),"gid":os.getgid()})
    if not result["cleanup_complete"] or not result["expiry_timer_inactive"] or not result["installed_states_unchanged"]:
        raise RuntimeError("cleanup or installed-state preservation failed")
    result["status"]="passed"


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    if not hasattr(os,"getuid") or os.getuid()==0:
        raise SystemExit("Run as your normal Kali user.")
    os.umask(0o077)
    folder=Path(tempfile.mkdtemp(prefix="ids-service-batch.",dir=Path.home()))
    result={"status":"incomplete","scope":"Temporary same-user services and private copies; no boot enablement or installed upgrade"}
    try:
        subprocess.run(["sudo","-v"],check=True,timeout=120)
        run(folder,result)
    except (OSError,ValueError,KeyError,RuntimeError,AssertionError,sqlite3.Error,subprocess.SubprocessError,KeyboardInterrupt) as error:
        result["error"]=(str(error) or "interrupted")+": "+(getattr(error,"stderr","") or "")
    finally:
        durable_status(folder/"result.json",result)
    print(f"Report: {folder/'result.json'}")
    destination=PROJECT/"evaluation/paired_baseline"/("kali_service_batch_"+folder.name.split(".")[-1])
    try:
        export_redacted(folder,destination)
    except (OSError,ValueError) as error:
        raise SystemExit(f"Evidence export failed; retain the local report: {error}")
    print(f"Shared evidence: {destination}")
    if result["status"]!="passed":
        raise SystemExit("Service batch incomplete; inspect shared report and cleanup state.")
    print("Service batch passed: temporary workers, authenticated dashboard, pauses/restarts, full runtime bundle recovery, and cleanup.")


if __name__=="__main__":
    main()

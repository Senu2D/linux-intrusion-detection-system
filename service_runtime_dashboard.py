"""Authenticated loopback preview of temporary-service runtime health."""

import argparse
import json
import re
import signal
import sqlite3
import subprocess
import threading
from contextlib import closing
from datetime import datetime, timezone
from html import escape
from http.server import ThreadingHTTPServer
from pathlib import Path

from admission_control import durable_status
from collector_runtime import combined_health
from incident_dashboard import DashboardHandler, CSS
from service_runtime_worker import load_config


def service_state(unit):
    if not re.fullmatch(r"ids-service-[0-9a-f]{8}-(tcp|ssh|processor|dashboard)\.service",unit):
        raise ValueError("unit outside temporary allowlist")
    result=subprocess.run(["/usr/bin/systemctl","show",unit,"--no-pager","--property=LoadState,ActiveState,SubState,MainPID,NRestarts"],capture_output=True,text=True,timeout=3)
    fields=dict(line.split("=",1) for line in result.stdout.splitlines() if "=" in line)
    return {"unit":unit,"load":fields.get("LoadState","unknown"),"state":fields.get("ActiveState","unknown"),
            "detail":fields.get("SubState","unknown"),"pid":int(fields.get("MainPID","0")),"restarts":int(fields.get("NRestarts","0"))}


def snapshot(config,reader=service_state):
    generation=Path(config["generation"])
    result={"services":{role:reader(unit) for role,unit in config["units"].items()},
            "runtime":{kind:combined_health(generation/(kind+".sqlite3"),generation/(kind+".status.json")) for kind in ("tcp","ssh")},
            "checked_at_utc":datetime.now(timezone.utc).isoformat(),"scope":"Temporary service preview; separate sampled states"}
    try:
        with closing(sqlite3.connect((generation/"target.sqlite3").as_uri()+"?mode=ro",uri=True,timeout=2)) as db:
            result["target"]={"observations":db.execute("SELECT COUNT(*) FROM observations").fetchone()[0],
                              "policy_decisions":db.execute("SELECT COUNT(*) FROM decisions").fetchone()[0]}
    except sqlite3.Error:
        result["target"]={"state":"unknown"}
    return result


def content(data):
    cards=[]
    for role,service in data["services"].items():
        cards.append(f'<section><h2>{escape(role)} service</h2><p>State: {escape(service["state"])} · {escape(service["detail"])}</p></section>')
    for kind,runtime in data["runtime"].items():
        admission=runtime.get("admission",{})
        queue=runtime.get("queue",{})
        cards.append(f'<section><h2>{escape(kind.upper())} admission</h2><p>State: {escape(runtime["state"])}</p>'
                     f'<p>Reason: {escape(str(admission.get("reason","unknown")))}</p>'
                     f'<p>Pending input: {escape(str(admission.get("pending","unknown")))} · Queued: {escape(str(queue.get("pending_rows","unknown")))}</p></section>')
    return '<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Runtime service lab</title><link rel="stylesheet" href="/style.css"><main class="shell"><h1>Runtime services</h1><p>Disposable instance. Service activity and data progress are separate readings.</p><a href="/runtime">Refresh</a> · <a href="/runtime.json">JSON status</a>'+"".join(cards)+"</main></html>"


class RuntimeHandler(DashboardHandler):
    def do_GET(self):
        if self.headers.get_all("Host",[])!=[self.server.host_header]:
            self.reply(400,"Use the loopback address.","text/plain")
            return
        if not self.authenticated():
            self.reply(401,"Sign in to view runtime health.","text/plain")
            return
        if self.path=="/style.css":
            self.reply(200,self.server.styles,"text/css")
            return
        if self.path not in ("/","/runtime","/runtime.json"):
            self.reply(404,"Not found","text/plain")
            return
        try:
            data=snapshot(load_config(self.server.config_path),self.server.reader)
            self.reply(200,json.dumps(data) if self.path.endswith(".json") else content(data),"application/json" if self.path.endswith(".json") else "text/html")
        except (OSError,ValueError,KeyError,subprocess.SubprocessError):
            self.reply(503,"Runtime status unavailable.","text/plain")


class RuntimeServer(ThreadingHTTPServer):
    def __init__(self,config_path,password,reader=service_state):
        if not 16<=len(password)<=128 or any(byte<33 or byte>126 for byte in password):
            raise ValueError("invalid preview credential")
        self.credentials=b"ids:"+password
        self.config_path=config_path
        self.reader=reader
        self.styles=CSS.read_text(encoding="utf-8")
        super().__init__(("127.0.0.1",0),RuntimeHandler)
        self.host_header=f"127.0.0.1:{self.server_port}"


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config",type=Path,required=True)
    args=parser.parse_args()
    config=load_config(args.config)
    with RuntimeServer(args.config,Path(config["password_file"]).read_bytes().strip()) as server:
        signal.signal(signal.SIGTERM,lambda *_:threading.Thread(target=server.shutdown,daemon=True).start())
        durable_status(Path(config["ready_file"]),{"port":server.server_port})
        server.serve_forever(poll_interval=0.1)


if __name__=="__main__":
    main()

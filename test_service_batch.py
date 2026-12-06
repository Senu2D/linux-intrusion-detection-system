"""Portable worker/recovery/dashboard checks; real systemd verification is Kali-only."""

import base64
import http.client
import json
import sqlite3
import tempfile
import threading
import time
import unittest
from contextlib import closing
from pathlib import Path

from admission_control import durable_status
from collector_runtime import ReplaySession
from durable_receipt_processor import DurableReceiptProcessor
from evaluate_detection import DEFAULT_SETTINGS
from queue_backlog import install_limits
from run_admission_lab import example
from run_backlog_health_lab import create
from service_recovery import capture_bundle, restore_bundle, export_redacted
from service_runtime_dashboard import RuntimeServer, snapshot
from service_runtime_worker import run_worker


class ServiceBatchTests(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root=Path(temporary.name)
        self.gen=self.root/"generation"
        self.gen.mkdir()
        code=self.root/"code"
        code.mkdir()
        (code/"example.py").write_text("value=1\n",encoding="utf-8")
        secret=self.root/"dashboard.secret"
        secret.write_text("test-only-credential-12345",encoding="ascii")
        for kind in ("tcp","ssh"):
            with closing(create(self.gen/(kind+".sqlite3"),kind)) as db:
                install_limits(db,1,8192)
            (self.gen/(kind+".input.jsonl")).write_text("".join(json.dumps(example(kind,n))+"\n" for n in range(1,4)),encoding="utf-8")
        target=DurableReceiptProcessor(self.gen/"target.sqlite3","lab-kali",DEFAULT_SETTINGS,"test-boot")
        target.close()
        durable_status(self.gen/"control.json",{"pause_disk":True,"consumer_enabled":False})
        units={role:f"ids-service-00000001-{role}.service" for role in ("tcp","ssh","processor","dashboard")}
        self.config={"generation":str(self.gen),"code_dir":str(code),"password_file":str(secret),"ready_file":str(self.root/"ready.json"),
                     "settings":DEFAULT_SETTINGS,"reserve_bytes":4096,"target_host":"lab-kali","units":units}
        self.observed={role:{"state":"inactive","pid":0} for role in units}

    def stage(self):
        for kind in ("tcp","ssh"):
            with ReplaySession(self.gen/(kind+".sqlite3"),self.gen/(kind+".status.json"),kind,self.gen/(kind+".input.jsonl"),reserve_bytes=4096,space_probe=lambda path:0) as session:
                session.pump()

    def test_bundle_preserves_pending_cursor_and_explicitly_rebinds_only_paths(self):
        self.stage()
        bundle=capture_bundle(self.root,self.config,self.observed)
        units={role:unit.replace("00000001","00000002") for role,unit in self.config["units"].items()}
        restored=restore_bundle(self.root,bundle,units)
        new=Path(restored["generation"])
        for kind in ("tcp","ssh"):
            original=json.loads((self.gen/(kind+".status.json")).read_bytes())
            after=json.loads((new/(kind+".status.json")).read_bytes())
            original["binding"]["source"]=str(new/(kind+".sqlite3"))
            self.assertEqual(original,after)
            with ReplaySession(new/(kind+".sqlite3"),new/(kind+".status.json"),kind,new/(kind+".input.jsonl"),reserve_bytes=4096,space_probe=lambda path:1000000) as session:
                self.assertEqual(session.pump(1)["position"],1)

    def test_running_units_and_tampered_bundle_are_refused(self):
        self.stage()
        with self.assertRaises(ValueError):
            capture_bundle(self.root,self.config,{**self.observed,"tcp":{"state":"active","pid":123}})
        bundle=capture_bundle(self.root,self.config,self.observed)
        (bundle/"generation/tcp.input.jsonl").write_text("changed",encoding="utf-8")
        with self.assertRaisesRegex(ValueError,"checksum"):
            restore_bundle(self.root,bundle,self.config["units"])

    def test_secret_redaction_and_non_overwriting_export(self):
        self.stage()
        capture_bundle(self.root,self.config,self.observed)
        destination=self.root.parent/(self.root.name+"-export")
        # Export is outside the source tree and removed with a separate temp parent.
        with tempfile.TemporaryDirectory() as output:
            destination=Path(output)/"shared"
            export_redacted(self.root,destination)
            self.assertFalse(list(destination.rglob("*.secret")))
            manifest=json.loads((destination/"export_manifest.json").read_bytes())
            self.assertEqual(len(manifest["omitted_private_files"]),2)
            with self.assertRaises(FileExistsError):
                export_redacted(self.root,destination)

    def test_producer_and_consumer_loops_recover_and_drain(self):
        stop=threading.Event()
        errors=[]
        def worker(role):
            try:
                run_worker(self.config,role,stop,"test-boot")
            except BaseException as error:
                errors.append(error)
        threads=[threading.Thread(target=worker,args=(role,)) for role in ("tcp","ssh","processor")]
        for thread in threads:
            thread.start()
        try:
            deadline=time.monotonic()+8
            while time.monotonic()<deadline and not all((self.gen/(kind+".status.json")).exists() for kind in ("tcp","ssh")):
                time.sleep(0.03)
            self.assertFalse(errors)
            durable_status(self.gen/"control.json",{"pause_disk":False,"consumer_enabled":True})
            count=0
            while time.monotonic()<deadline:
                with closing(sqlite3.connect(self.gen/"target.sqlite3")) as db:
                    count=db.execute("SELECT COUNT(*) FROM observations").fetchone()[0]
                if count==6:
                    break
                time.sleep(0.05)
            self.assertEqual(count,6,errors)
        finally:
            stop.set()
            for thread in threads:
                thread.join(5)
                self.assertFalse(thread.is_alive())
        self.assertFalse(errors)

    def test_preview_auth_host_guard_escaping_and_redaction(self):
        self.stage()
        path=self.root/"config.json"
        durable_status(path,self.config)
        def reader(unit):
            return {"unit":unit,"state":"inactive","detail":"<unsafe>","pid":0,"load":"loaded","restarts":0}
        server=RuntimeServer(path,b"test-only-credential-12345",reader)
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        try:
            def get(route,auth=True,host=None):
                headers={}
                if auth:
                    headers["Authorization"]="Basic "+base64.b64encode(b"ids:test-only-credential-12345").decode()
                if host:
                    headers["Host"]=host
                conn=http.client.HTTPConnection("127.0.0.1",server.server_port,timeout=3)
                try:
                    conn.request("GET",route,headers=headers)
                    response=conn.getresponse()
                    return response.status,response.read().decode()
                finally:
                    conn.close()
            self.assertEqual(get("/runtime",False)[0],401)
            self.assertEqual(get("/style.css",False)[0],401)
            self.assertEqual(get("/runtime",host="invalid.example")[0],400)
            status,body=get("/runtime")
            self.assertEqual(status,200)
            self.assertIn("&lt;unsafe&gt;",body)
            status,body=get("/runtime.json")
            self.assertEqual(status,200)
            self.assertNotIn("admission-tcp-1",body)
            self.assertEqual(json.loads(body)["runtime"]["tcp"]["state"],"paused")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(3)


if __name__=="__main__":
    unittest.main()

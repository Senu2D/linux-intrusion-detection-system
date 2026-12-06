"""Temporary producer/consumer service entrypoint for the integrated lab."""

import argparse
import json
import shutil
import signal
import sqlite3
import threading
import time
from contextlib import ExitStack, closing
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

from admission_control import durable_status
from collector_runtime import ReplaySession
from collector_sequence import compact
from durable_receipt_processor import DurableReceiptProcessor
from paired_capture_evidence import verify_protocol
from sequenced_receipt_adapter import poll


def load_config(path):
    if path.stat().st_size>65536:
        raise ValueError("service configuration exceeds bound")
    return json.loads(path.read_bytes())


def run_worker(config,role,stop,boot_id):
    generation=Path(config["generation"])
    heartbeat=generation/(role+".heartbeat.json")
    next_heartbeat=0.0
    with ExitStack() as stack:
        if role in ("tcp","ssh"):
            def space(path):
                control=load_config(generation/"control.json")
                return 0 if control["pause_disk"] else shutil.disk_usage(path).free
            session=stack.enter_context(ReplaySession(generation/(role+".sqlite3"),generation/(role+".status.json"),role,
                generation/(role+".input.jsonl"),reserve_bytes=config["reserve_bytes"],space_probe=space))
        else:
            sources={kind:stack.enter_context(closing(sqlite3.connect((generation/(kind+".sqlite3")).as_uri()+"?mode=rw",uri=True,timeout=2))) for kind in ("tcp","ssh")}
            processor=DurableReceiptProcessor(generation/"target.sqlite3",config["target_host"],config["settings"],boot_id)
            stack.callback(processor.close)
        while not stop.is_set():
            if role in ("tcp","ssh"):
                result=session.pump(1)
            else:
                control=load_config(generation/"control.json")
                if control["consumer_enabled"]:
                    batch=poll(processor,sources,limit=2)
                    for source in sources.values():
                        compact(source)
                    result={"state":"polling","new_observations":batch["new_observations"],"target":batch["state"]}
                else:
                    result={"state":"waiting_for_lab_control","target":processor.summary()}
            now=time.monotonic()
            if now>=next_heartbeat:
                durable_status(heartbeat,{"role":role,"checked_at_utc":datetime.now(timezone.utc).isoformat(),"result":result})
                next_heartbeat=now+0.5
            stop.wait(0.15)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config",type=Path,required=True)
    parser.add_argument("--role",choices=("tcp","ssh","processor"),required=True)
    args=parser.parse_args()
    config=load_config(args.config)
    protocol,_=verify_protocol(Path(__file__).resolve().parent)
    if config["settings"]!=protocol["settings"]:
        raise ValueError("service detector settings differ from frozen protocol")
    boot=str(UUID(Path("/proc/sys/kernel/random/boot_id").read_text().strip()))
    stop=threading.Event()
    signal.signal(signal.SIGTERM,lambda *_:stop.set())
    signal.signal(signal.SIGINT,lambda *_:stop.set())
    run_worker(config,args.role,stop,boot)


if __name__=="__main__":
    main()

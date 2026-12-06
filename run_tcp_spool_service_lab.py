"""Verify staged TCP spool service behavior using a disposable Kali user timer."""

import json
import sqlite3
import subprocess
import sys
import tempfile
import time
from contextlib import closing
from pathlib import Path
from uuid import uuid4

from collector_sequence import read_pending
from durable_receipt_processor import DurableReceiptProcessor
from paired_capture_evidence import verify_protocol
from run_backlog_health_lab import create
from sequenced_receipt_adapter import poll
from verify_tcp_capture_handoff import require


PROJECT = Path(__file__).resolve().parent


def run(folder):
    spool, source, status = (folder / name for name in ("capture.db", "tcp.db", "admission.json"))
    app = [sys.executable, "-B", str(PROJECT / "tcp_capture_spool.py")]
    restricted = ["/usr/bin/setpriv", "--inh-caps=-all", "--ambient-caps=-all", "--no-new-privs", *app]

    def call(command, **options):
        return subprocess.run(command, capture_output=True, text=True, timeout=12, check=True, **options)

    call([*app, str(spool), "init", "--max-rows", "2", "--max-bytes", "8192"])
    call([*app, str(source), "init-source", "--max-rows", "1", "--max-bytes", "8192"])
    fixture = "".join(
        f"176726160{n}.0 IP 127.0.0.1.{41000+n} > 127.0.0.1.2223: Flags [S], length 0\n"
        for n in (1, 2)
    )
    call(["systemd-run", "--user", "--wait", "--pipe", "--collect",
          "--property=NoNewPrivileges=yes", *restricted, str(spool), "capture", "--service-mode"], input=fixture)
    unit = "ids-tcp-spool-lab-" + uuid4().hex[:12]

    def wait_for(predicate, message):
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            if predicate():
                return
            time.sleep(0.1)
        raise ValueError(message)

    def paused():
        return status.exists() and json.loads(status.read_bytes())["last"]["reason"] == "queue_budget_reached"

    started = False
    try:
        call(["systemd-run", "--user", "--unit", unit, "--on-active=1s", "--on-unit-inactive=1s",
              "--timer-property=AccuracySec=100ms", "--property=Type=oneshot",
              "--property=NoNewPrivileges=yes", "--property=SuccessExitStatus=75",
              *restricted, str(spool), "drain", "--source", str(source), "--checkpoint", str(status),
              "--maintain-source", "--service-mode"])
        started = True
        wait_for(paused, "timer did not report the source queue pause")
        first_result = call(["systemctl", "--user", "show", f"{unit}.service", "--value", "-p", "Result"])
        require(first_result.stdout.strip() == "success", "timer treated backpressure as service failure")
        protocol, _ = verify_protocol(PROJECT)
        with (closing(sqlite3.connect(source)) as tcp,
              closing(create(folder / "ssh.db", "ssh")) as ssh,
              closing(DurableReceiptProcessor(folder / "receipts.db", "lab-kali", protocol["settings"],
                                               "timer-lab", active_limit=8)) as receiver):
            require(poll(receiver, {"tcp": tcp, "ssh": ssh})["new_observations"] == 1,
                    "first sequence did not acknowledge")
            wait_for(lambda: len(read_pending(tcp, 1)["rows"]) == 1,
                     "timer did not compact acknowledged queue and resume")
            require(poll(receiver, {"tcp": tcp, "ssh": ssh})["new_observations"] == 1,
                    "second sequence did not acknowledge")
            require(not poll(receiver, {"tcp": tcp, "ssh": ssh})["receipts"], "unexpected replay")
        with closing(sqlite3.connect(spool)) as database:
            wait_for(lambda: database.execute("SELECT COUNT(*) FROM pending").fetchone() == (0,),
                     "spool did not empty")
    finally:
        if started:
            call(["systemctl", "--user", "stop", f"{unit}.timer"])
            state = call(["systemctl", "--user", "show", f"{unit}.service", "--value", "-p", "ActiveState"])
            if state.stdout.strip() not in ("inactive", "failed"):
                call(["systemctl", "--user", "stop", f"{unit}.service"])
    status_result = call(["systemctl", "--user", "show", f"{unit}.timer", "--value", "-p", "ActiveState"])
    require(status_result.stdout.strip() == "inactive", "temporary timer is still active")
    return {"status": "passed", "queue_pause_observed": True, "durable_observations": 2,
            "spool_remaining": 0, "timer_stopped": True}


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="ids-tcp-spool-services-") as directory:
        try:
            print(json.dumps(run(Path(directory)), indent=2))
        except subprocess.CalledProcessError as error:
            raise SystemExit(error.stderr.strip() or str(error)) from error

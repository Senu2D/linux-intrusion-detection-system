"""Capture one unscored scan-to-SSH pilot inside Kali using temporary services."""

import argparse
import hashlib
import json
import os
import secrets
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from datetime import datetime, timezone
from ipaddress import IPv4Address
from pathlib import Path

from paired_capture_evidence import (check_acquisition, normalize_evidence, replay_evidence,
                                     select_condition, verify_protocol, write_json)


PROJECT = Path(__file__).resolve().parent


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def command(arguments: list[str], **kwargs):
    """Run explicit arguments, with bounded waits and no shell interpolation."""
    return subprocess.run(arguments, check=True, timeout=20, **kwargs)


def sudo(*arguments: str, **kwargs):
    return command(["sudo", "-n", *arguments], **kwargs)


def append_action(folder: Path, value: dict) -> None:
    with (folder / "actions.jsonl").open("a", encoding="utf-8") as output:
        output.write(json.dumps({"recorded_at": utc_now(), **value}) + "\n")
        output.flush()


def reserve_listeners(stack: ExitStack, count: int) -> list[socket.socket]:
    listeners = []
    for _ in range(count):
        listener = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(2)
        listeners.append(listener)
    return listeners


class TemporaryServices:
    """Track only this pilot's units so interruption cannot stop installed collectors."""

    def __init__(self, folder: Path):
        self.folder = folder
        self.prefix = f"ids-paired-{secrets.token_hex(6)}"
        self.units = []
        self.capture = None

    def stop(self) -> list[str]:
        errors = []
        for unit in reversed(self.units):
            try:
                sudo("systemctl", "stop", unit, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
                state = subprocess.run(["systemctl", "is-active", "--quiet", unit], timeout=10)
                if state.returncode not in (3, 4):
                    errors.append(f"temporary unit did not become inactive: {unit}")
            except (OSError, subprocess.SubprocessError) as error:
                errors.append(f"could not stop {unit}: {error}")
        self.units.clear()
        if self.capture is not None:
            try:
                self.capture.wait(timeout=10)
                if self.capture.returncode != 0:
                    errors.append(f"capture wrapper exited {self.capture.returncode}; inspect capture.log")
            except subprocess.TimeoutExpired:
                self.capture.kill()
                self.capture.wait(timeout=5)
                errors.append("capture wrapper did not finish after unit stop")
        return errors

    def start_ssh(self, port: int) -> str:
        unit = f"{self.prefix}-ssh.service"
        # Track before starting so a timeout after unit creation still triggers cleanup.
        self.units.append(unit)
        sudo("systemd-run", f"--unit={unit}", "--quiet", "--property=Type=exec",
             "--property=RuntimeDirectory=sshd", "--property=RuntimeMaxSec=120s",
             "/usr/sbin/sshd", "-D", "-e", "-f", "/dev/null", "-p", str(port),
             "-o", "ListenAddress=127.0.0.1", "-o", "DenyUsers=*",
             "-o", "PasswordAuthentication=yes", "-o", "KbdInteractiveAuthentication=no",
             "-o", "MaxAuthTries=7")
        expected = f"Server listening on 127.0.0.1 port {port}."
        for _ in range(30):
            output = sudo("journalctl", "-u", unit, "--no-pager", "-o", "cat",
                          stdout=subprocess.PIPE, text=True).stdout
            if expected in output.splitlines():
                return unit
            time.sleep(0.2)
        raise ValueError("temporary SSH listener did not report readiness")

    def start_capture(self, source: str, stack: ExitStack) -> None:
        tcpdump = shutil.which("tcpdump", path="/usr/sbin:/usr/bin:/sbin:/bin")
        if not tcpdump:
            raise ValueError("tcpdump is required")
        unit = f"{self.prefix}-tcp.service"
        self.units.append(unit)
        capture_filter = (f"ip and tcp and src host {source} and dst host 127.0.0.1 "
                          "and (tcp[tcpflags] & (tcp-syn|tcp-ack|tcp-fin|tcp-rst) = tcp-syn)")
        output = stack.enter_context((self.folder / "tcpdump.txt").open("w", encoding="utf-8"))
        errors = stack.enter_context((self.folder / "capture.log").open("w", encoding="utf-8"))
        # A normal UID and CAP_NET_RAW suffice; no file capability is installed.
        self.capture = subprocess.Popen([
            "sudo", "-n", "systemd-run", f"--unit={unit}", "--wait", "--pipe", "--collect", "--quiet",
            "--setenv=LC_ALL=C", f"--property=User={os.getuid()}", "--property=Type=exec",
            "--property=RuntimeMaxSec=120s", "--property=KillSignal=SIGINT",
            "--property=AmbientCapabilities=CAP_NET_RAW", "--property=CapabilityBoundingSet=CAP_NET_RAW",
            "--property=NoNewPrivileges=yes", tcpdump, "-p", "-i", "lo", "-nn", "-tt", "-l",
            "-s", "128", capture_filter], stdout=output, stderr=errors)
        for _ in range(40):
            if "listening on lo," in (self.folder / "capture.log").read_text():
                return
            if self.capture.poll() is not None:
                break
            time.sleep(0.2)
        raise ValueError("temporary TCP capture did not become ready; inspect capture.log")


def generate_steps(folder: Path, trial: dict, protocol: dict, listeners: list[socket.socket]) -> None:
    workload = protocol["workload"]
    for step in trial["condition"]["steps"]:
        action = {"step": step, "started_at": utc_now(), "start_monotonic": time.monotonic()}
        append_action(folder, {"phase": "start", **action})
        if step == "scan":
            for listener in listeners:
                port = listener.getsockname()[1]
                with socket.create_connection(("127.0.0.1", port), timeout=2,
                                               source_address=(trial["source_ip"], 0)) as client:
                    accepted, _ = listener.accept()
                    accepted.close()
                append_action(folder, {"phase": "probe_completed", "destination_port": port})
        elif step == "ssh":
            askpass = folder / "askpass"
            askpass.write_text("#!/bin/sh\nprintf '%s\\n' 'wrong-test-password'\n", encoding="utf-8")
            askpass.chmod(0o700)
            environment = {**os.environ, "SSH_ASKPASS": str(askpass), "SSH_ASKPASS_REQUIRE": "force",
                           "DISPLAY": ":ids-pilot"}
            try:
                with (folder / "ssh-client.log").open("w", encoding="utf-8") as log:
                    result = subprocess.run([
                        "ssh", "-F", "/dev/null", "-b", trial["source_ip"], "-p", str(trial["ssh_port"]),
                        "-o", f"UserKnownHostsFile={folder / 'known_hosts'}", "-o", "GlobalKnownHostsFile=/dev/null",
                        "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=5",
                        "-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no",
                        "-o", f"NumberOfPasswordPrompts={workload['rejected_password_count']}",
                        "ids-lab-test@127.0.0.1"], stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                        env=environment, timeout=35)
                action["client_returncode"] = result.returncode
            finally:
                askpass.unlink(missing_ok=True)
        elif step == "idle":
            time.sleep(workload["idle_observation_seconds"])
        else:
            raise ValueError(f"unsupported predefined step: {step}")
        action.update(ended_at=utc_now(), end_monotonic=time.monotonic())
        action["elapsed_seconds"] = action["end_monotonic"] - action["start_monotonic"]
        trial["actions"].append(action)
        append_action(folder, {"phase": "completed", **action})


def require_kali() -> None:
    """Check dependencies before creating temporary services."""
    if sys.platform != "linux" or os.getuid() == 0:
        raise ValueError("run as your normal Kali user; the runner requests scoped sudo commands")
    for executable in ("sudo", "systemd-run", "systemctl", "journalctl", "ssh"):
        if not shutil.which(executable):
            raise ValueError(f"required executable not found: {executable}")
    if not Path("/usr/sbin/sshd").is_file():
        raise ValueError("/usr/sbin/sshd is required")


def collect_trial(project: Path, folder: Path, protocol: dict, freeze: dict,
                  condition_id: str, source: str, scored: bool = False) -> dict:
    """Collect exactly one assigned trial; predictions never determine capture validity."""
    condition = select_condition(protocol, condition_id)
    if not IPv4Address(source).is_loopback:
        raise ValueError("trial source must be IPv4 loopback")
    result = {"status": "failed", "included_in_scored_evaluation": False, "errors": [],
              "condition_id": condition_id, "assigned_to_scored_evaluation": scored}
    if scored:
        # Recheck before every trial; a mid-run edit must not mix detector versions.
        current_protocol, current_freeze = verify_protocol(project)
        if current_protocol != protocol or current_freeze != freeze:
            raise ValueError("reviewed inputs changed during this evaluation")
    services = TemporaryServices(folder)
    trial = None
    try:
        with ExitStack() as resources:
            try:
                probes = reserve_listeners(resources, protocol["workload"]["probe_port_count"])
                # Reserve a separate ephemeral SSH port, then release only that reservation.
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
                    reservation.bind(("127.0.0.1", 0))
                    ssh_port = reservation.getsockname()[1]
                unit = services.start_ssh(ssh_port)
                services.start_capture(source, resources)
                trial = {"trial_id": folder.name, "mode": "scored" if scored else "unscored_pilot",
                         "condition": condition, "source_ip": source,
                         "target_host": socket.gethostname(), "destination_ip": "127.0.0.1",
                         "probe_ports": [listener.getsockname()[1] for listener in probes],
                         "ssh_port": ssh_port, "ssh_unit": unit, "settings": protocol["settings"],
                         "protocol_sha256": freeze["sha256"]["evaluation/paired_capture_protocol.json"],
                         "started_at": utc_now(), "actions": []}
                # This original label record is never overwritten with detector results.
                write_json(folder / "trial.json", trial)
                write_json(folder / "freeze.json", freeze)
                for name in ("paired_capture_protocol.json", "paired_capture_freeze.json"):
                    shutil.copyfile(project / "evaluation" / name, folder / name)
                write_json(folder / "runner_sources.json", {path: hashlib.sha256((project / path).read_bytes()).hexdigest()
                           for path in ("paired_capture_pilot.py", "paired_capture_evidence.py", "ssh_journal_import.py",
                                        "tcp_connection_events.py", "incident_store.py", "evaluate_detection.py")})
                generate_steps(folder, trial, protocol, probes)
                time.sleep(0.25)
                trial["ended_at"] = utc_now()
                write_json(folder / "trial_end.json", trial)
                sudo("journalctl", "--sync")
                with (folder / "journal.jsonl").open("w", encoding="utf-8") as output:
                    sudo("journalctl", "-u", unit, "--no-pager", "-o", "json",
                         "--output-fields=MESSAGE,_HOSTNAME", stdout=output)
            finally:
                result["cleanup_errors"] = services.stop()
        if result["cleanup_errors"]:
            raise ValueError("temporary service cleanup failed")
        events = normalize_evidence(folder, trial)
        acquisition = check_acquisition(events, trial, protocol, (folder / "capture.log").read_text())
        result["acquisition"] = acquisition
        if acquisition["status"] != "passed":
            raise ValueError("acquisition failed: " + "; ".join(acquisition["errors"]))
        result["replay"] = replay_evidence(folder, trial, protocol["settings"])
        if not scored and result["replay"]["incident_count"] != 1:
            raise ValueError("pilot replay did not produce one incident; evidence retained")
        result["status"] = "passed"
        result["included_in_scored_evaluation"] = scored
    except (OSError, ValueError, sqlite3.Error, subprocess.SubprocessError, KeyboardInterrupt) as error:
        result["errors"].append(str(error) or "interrupted")
        result["interrupted"] = isinstance(error, KeyboardInterrupt)
        append_action(folder, {"phase": "error", "error": result["errors"][-1]})
    finally:
        # Preserve even partial evidence and its hashes for failed acquisitions.
        result["finished_at"] = utc_now()
        write_json(folder / "evidence_hashes.json", {
            path.name: hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sorted(folder.iterdir()) if path.is_file() and path.name != "evidence_hashes.json"})
        write_json(folder / "result.json", result)
    return result


def fresh_source(used: set[str]) -> str:
    """Reserve a distinct loopback address in memory for every trial in this run."""
    while True:
        source = f"127.{1 + secrets.randbelow(253)}.{secrets.randbelow(256)}.{1 + secrets.randbelow(254)}"
        if source not in used:
            used.add(source)
            return source


def run_pilot(project: Path) -> int:
    protocol, freeze = verify_protocol(project)
    require_kali()
    os.umask(0o077)
    folder = Path(tempfile.mkdtemp(prefix="ids-paired-pilot.", dir=Path.home())).resolve()
    print(f"Lab files: {folder}", flush=True)
    subprocess.run(["sudo", "-v"], check=True, timeout=120)
    result = collect_trial(project, folder, protocol, freeze, "scan_then_ssh", fresh_source(set()))
    if result["status"] == "passed":
        print("Paired capture pilot passed: 6 probe SYNs, 6 SSH failures, 1 incident; replay added 0.")
        return 0
    print(f"Paired capture pilot failed; inspect {folder / 'result.json'}", file=sys.stderr)
    return 1


def interrupt_pilot(*_args) -> None:
    """Use the same finally blocks for SIGTERM and a keyboard interruption."""
    raise KeyboardInterrupt("interrupted")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pilot", required=True, action="store_true", help="one unscored trial only")
    parser.parse_args()
    signal.signal(signal.SIGTERM, interrupt_pilot)
    try:
        raise SystemExit(run_pilot(PROJECT))
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as error:
        parser.exit(1, f"Pilot error: {error}\n")


if __name__ == "__main__":
    main()

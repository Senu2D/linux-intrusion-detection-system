"""Test a root-owned fixed-command queue helper with disposable Linux accounts."""

import argparse
import copy
import hashlib
import json
import os
import secrets
import sqlite3
import subprocess
import tempfile
from contextlib import closing
from pathlib import Path

from collector_sequence import initialize
from run_sequence_handoff_lab import insert
from ssh_journal_collector import SCHEMA as SSH_SCHEMA
from tcp_observation_store import SCHEMA as TCP_SCHEMA


PROJECT = Path(__file__).resolve().parent


def root(*args):
    return subprocess.run(["sudo", "-n", "--", *map(str, args)], check=True, capture_output=True, text=True, timeout=20).stdout.strip()


def run(folder, result, check_receiver=False, integrated_capture=None):
    token = secrets.token_hex(4)
    client = "idsqc" + token
    publisher = "idsqp" + token
    owners = {kind: "idsq" + kind + token for kind in ("tcp", "ssh")}
    accounts = []
    stage = Path(root("mktemp", "-d", "/run/ids-queue-access.XXXXXX"))
    if stage.parent != Path("/run") or not stage.name.startswith("ids-queue-access."):
        raise ValueError("unexpected staging directory")
    helper = stage / "code/queue_access_helper.py"
    policy = Path("/etc/sudoers.d") / ("90-ids-queue-" + token)
    policy_installed = False
    result["checks"] = []
    try:
        root("chmod", "755", stage)
        root("mkdir", stage / "code")
        root("chmod", "755", stage / "code")
        for account in [client, *owners.values(), *([publisher] if integrated_capture is not None else [])]:
            root("useradd", "--system", "--user-group", "--no-create-home", "--shell", "/usr/sbin/nologin", account)
            accounts.append(account)
        fixed = {kind: str(stage / kind / "source.sqlite3") for kind in owners}
        for kind, owner in owners.items():
            root("install", "-d", "-o", owner, "-g", owner, "-m", "700", stage / kind)
            local = folder / f"{kind}.initial.sqlite3"
            with closing(sqlite3.connect(local)) as db:
                db.executescript(TCP_SCHEMA if kind == "tcp" else SSH_SCHEMA)
                with db:
                    insert(db, kind, 1)
                    insert(db, kind, 2)
                initialize(db, kind)
            root("install", "-o", owner, "-g", owner, "-m", "600", local, fixed[kind])
        original = (PROJECT / "queue_access_helper.py").read_text()
        literal = 'FIXED_PATHS = {"tcp": "/var/lib/networking-ids-tcp/tcp.sqlite3", "ssh": "/var/lib/networking-ids-ssh/ssh.sqlite3"}'
        if literal not in original:
            raise ValueError("helper fixed-path declaration changed; inspect before staging")
        staged = folder / "queue_access_helper.py"
        staged.write_text(original.replace(literal, "FIXED_PATHS = " + repr(fixed)), encoding="utf-8", newline="\n")
        root("install", "-o", "root", "-g", "root", "-m", "755", staged, helper)
        root("install", "-o", "root", "-g", "root", "-m", "644", PROJECT / "collector_sequence.py", stage / "code/collector_sequence.py")
        # /run may be mounted noexec. Execute the trusted interpreter with exact
        # fixed arguments; never grant the caller a general Python command.
        lines = [f"{client} ALL=({owner}) NOPASSWD: /usr/bin/python3 -I {helper} {kind} read, /usr/bin/python3 -I {helper} {kind} ack" for kind, owner in owners.items()]
        local_policy = folder / "sudoers"
        local_policy.write_text("\n".join(lines) + "\n", encoding="utf-8")
        root("install", "-o", "root", "-g", "root", "-m", "440", local_policy, stage / "sudoers")
        root("visudo", "-cf", stage / "sudoers")
        # Random unique policy name; never overwrite an existing rule.
        if subprocess.run(["sudo", "-n", "test", "-e", str(policy)]).returncode == 0:
            raise ValueError("temporary policy already exists")
        root("install", "-o", "root", "-g", "root", "-m", "440", stage / "sudoers", policy)
        policy_installed = True

        def consumer(owner, command, payload=None):
            return subprocess.run(["sudo", "-n", "-u", client, "--", "/usr/bin/sudo", "-n", "-u", owner, "--", *map(str, command)],
                                  input=json.dumps(payload) if payload is not None else "", capture_output=True, text=True, timeout=15)

        def helper_command(kind, action, *extra):
            return ["/usr/bin/python3", "-I", helper, kind, action, *extra]

        for kind, owner in owners.items():
            response = consumer(owner, helper_command(kind, "read"))
            if response.returncode or response.stderr:
                raise ValueError("scoped read failed: " + response.stderr)
            batch = json.loads(response.stdout)
            (folder / f"{kind}.read.json").write_text(json.dumps(batch, indent=2) + "\n", encoding="utf-8")
            if batch["after"] != 0 or len(batch["rows"]) != 2:
                raise ValueError("unexpected disposable source batch")
            # The acknowledgement caller is trusted to have committed its sink.
            # Here the lab commits an exact private sink before allowing real ack.
            with closing(sqlite3.connect(folder / f"{kind}.sink.sqlite3")) as sink:
                sink.execute("CREATE TABLE received(event_id TEXT PRIMARY KEY,payload TEXT NOT NULL)")
                with sink:
                    sink.executemany("INSERT INTO received VALUES (?,?)", [(r["event_id"], r["payload"]) for r in batch["rows"]])
            invalid = copy.deepcopy(batch)
            invalid["identity"] = "00000000-0000-0000-0000-000000000000"
            extra = {**batch, "path": "/etc/shadow"}
            for changed in (invalid, extra):
                if consumer(owner, helper_command(kind, "ack"), changed).returncode == 0:
                    raise ValueError("invalid acknowledgement was accepted")
            if json.loads(consumer(owner, helper_command(kind, "read")).stdout) != batch:
                raise ValueError("denied acknowledgement changed source progress")
            allowed = consumer(owner, helper_command(kind, "ack"), batch)
            if allowed.returncode or json.loads(allowed.stdout) != {"acknowledged_through": 2}:
                raise ValueError("exact acknowledgement failed")
            if consumer(owner, helper_command(kind, "ack"), batch).returncode == 0:
                raise ValueError("stale acknowledgement was accepted")
            empty = json.loads(consumer(owner, helper_command(kind, "read")).stdout)
            (folder / f"{kind}.after_ack.json").write_text(json.dumps(empty, indent=2) + "\n", encoding="utf-8")
            if empty["after"] != 2 or empty["rows"]:
                raise ValueError("acknowledged source did not drain")
            forbidden = [["/usr/bin/id"], ["/usr/bin/python3", "-c", "print('forbidden')"],
                         helper_command(kind, "compact"), helper_command(kind, "read", "/etc/shadow"),
                         helper_command("ssh" if kind == "tcp" else "tcp", "read")]
            for command in forbidden:
                if consumer(owner, command).returncode == 0:
                    raise ValueError("caller escaped the fixed helper command boundary")
            direct = subprocess.run(["sudo", "-n", "-u", client, "--", "/usr/bin/test", "-r", fixed[kind]])
            if direct.returncode == 0:
                raise ValueError("caller can directly read the private source database")
            final = folder / f"{kind}.final.sqlite3"
            root("cp", "--", fixed[kind], final)
            root("chown", f"{os.getuid()}:{os.getgid()}", final)
            result["checks"].append({"kind": kind, "read": True, "exact_ack": True, "invalid_and_stale_ack_denied": True,
                                     "unrelated_commands_denied": len(forbidden), "direct_database_read_denied": True})
        if check_receiver:
            # Reset only the disposable source copies for the real receiver test.
            for kind, owner in owners.items():
                root("install", "-o", owner, "-g", owner, "-m", "600",
                     folder / f"{kind}.initial.sqlite3", fixed[kind])
            receiver_dir = stage / "receiver"
            root("install", "-d", "-o", client, "-g", client, "-m", "700", receiver_dir)
            command = ["sudo", "-n", "-u", client, "--", "/usr/bin/python3", "-B", "-E",
                       str(PROJECT / "sequenced_receipt_adapter.py"), "--scoped-helper", str(helper),
                       "--tcp-owner", owners["tcp"], "--ssh-owner", owners["ssh"],
                       "--state-db", str(receiver_dir / "receipts.sqlite3"),
                       "--target-host", "lab-kali", "--active-limit", "8"]
            interrupted = subprocess.run([*command, "--lab-exit-after-first-commit"],
                                         capture_output=True, text=True, timeout=20)
            if interrupted.returncode != 17:
                raise ValueError("scoped receiver did not reach its commit boundary: " + interrupted.stderr)
            if json.loads(consumer(owners["tcp"], helper_command("tcp", "read")).stdout)["after"] != 0:
                raise ValueError("interrupted receiver advanced source acknowledgement")
            deliveries = []
            for _ in range(2):
                response = subprocess.run(command, capture_output=True, text=True, timeout=20, check=True)
                deliveries.append(json.loads(response.stdout))
            if ([(r["new_observations"], r["duplicates"], r["acknowledged_batches"]) for r in deliveries]
                    != [(3, 1, 2), (0, 0, 0)]
                    or deliveries[1]["state"]["stored_observations"] != 4):
                raise ValueError("scoped receiver did not recover and drain both sources")
            for kind, owner in owners.items():
                state = json.loads(consumer(owner, helper_command(kind, "read")).stdout)
                if state["after"] != 2 or state["rows"]:
                    raise ValueError("scoped receiver did not acknowledge both sequences for " + kind)
            database = folder / "scoped-receipts.sqlite3"
            root("cp", "--", receiver_dir / "receipts.sqlite3", database)
            root("chown", f"{os.getuid()}:{os.getgid()}", database)
            result["scoped_receiver"] = {"interrupted_exit": 17, "deliveries": deliveries}
        if integrated_capture is not None:
            from scoped_receipt_preview import run as integrated_preview
            result["integrated_system_preview"] = integrated_preview(
                folder, stage, owners, client, publisher, helper, fixed, integrated_capture, root)
        result["source_hashes"] = {name: hashlib.sha256((PROJECT / name).read_bytes()).hexdigest() for name in (
            "queue_access_helper.py", "collector_sequence.py", "run_queue_access_lab.py")}
        result["staged_helper_sha256"] = hashlib.sha256(staged.read_bytes()).hexdigest()
    finally:
        failures = []
        def cleanup(*args):
            try:
                root(*args)
            except subprocess.SubprocessError as error:
                failures.append(str(error) + ": " + (getattr(error, "stderr", "") or ""))
        if policy_installed:
            cleanup("rm", "-f", "--", policy)
        if (check_receiver or integrated_capture is not None) and (stage / "receiver").exists():
            for suffix in ("", "-journal", "-wal", "-shm"):
                cleanup("rm", "-f", "--", stage / "receiver" / ("receipts.sqlite3" + suffix))
            cleanup("rmdir", "--", stage / "receiver")
        if integrated_capture is not None:
            if (stage / "publisher").exists():
                for suffix in ("", "-journal", "-wal", "-shm"):
                    cleanup("rm", "-f", "--", stage / "publisher" / ("incidents.sqlite3" + suffix))
                cleanup("rmdir", "--", stage / "publisher")
            for name in ("capture.sqlite3", "capture.sqlite3-journal", "capture.sqlite3-wal", "capture.sqlite3-shm",
                         "admission.json", "admission.json.admission.lock", "source.sqlite3.admission.lock"):
                cleanup("rm", "-f", "--", stage / "tcp" / name)
            cleanup("rm", "-f", "--", stage / "capture.txt")
        for kind in owners:
            for suffix in ("", "-journal", "-wal", "-shm"):
                cleanup("rm", "-f", "--", stage / kind / ("source.sqlite3" + suffix))
            cleanup("rmdir", "--", stage / kind)
        for name in ("queue_access_helper.py", "collector_sequence.py"):
            cleanup("rm", "-f", "--", stage / "code" / name)
        cleanup("rmdir", "--", stage / "code")
        cleanup("rm", "-f", "--", stage / "sudoers")
        cleanup("rmdir", "--", stage)
        for account in reversed(accounts):
            cleanup("userdel", "--", account)
            if subprocess.run(["getent", "group", account], capture_output=True).returncode == 0:
                cleanup("groupdel", "--", account)
        result["cleanup_errors"] = failures
        result["cleanup_complete"] = not failures
    if result["cleanup_errors"] or len(result["checks"]) != 2:
        raise ValueError("lab checks or cleanup incomplete")
    result["status"] = "passed"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--check-receiver", action="store_true")
    modes.add_argument("--check-integrated", type=Path, metavar="REVIEWED_TCPDUMP")
    args = parser.parse_args()
    if not hasattr(os, "getuid") or os.getuid() == 0:
        raise SystemExit("Run as your normal Kali user.")
    os.umask(0o077)
    folder = Path(tempfile.mkdtemp(prefix="ids-queue-access.", dir=Path.home()))
    result = {"status": "incomplete", "scope": "Temporary accounts, fixed helper paths and sudoers only; installed services untouched"}
    try:
        subprocess.run(["sudo", "-v"], check=True, timeout=120)
        run(folder, result, check_receiver=args.check_receiver, integrated_capture=args.check_integrated)
    except (OSError, ValueError, KeyError, sqlite3.Error, subprocess.SubprocessError, KeyboardInterrupt) as error:
        result["error"] = (str(error) or "interrupted") + ": " + (getattr(error, "stderr", "") or "")
    finally:
        (folder / "result.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"Report: {folder / 'result.json'}")
    if result["status"] != "passed":
        raise SystemExit("Queue access lab incomplete; inspect report and cleanup errors.")
    print("Queue access lab passed: fixed reads and acknowledgements only; unrelated commands denied; temporary accounts and policy removed.")
    if args.check_receiver:
        print("Scoped receiver passed: four durable observations, one deduplicated restart, both sources acknowledged.")
    if args.check_integrated:
        print("Integrated system preview passed: 13 durable observations, one dashboard incident, temporary accounts removed.")


if __name__ == "__main__":
    main()

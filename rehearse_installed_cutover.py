"""Make quiescent backups of the installed databases and migrate only lab copies."""

import argparse
import json
import os
import signal
import sqlite3
import subprocess
import tempfile
from contextlib import closing
from pathlib import Path

from check_installed_cutover import DATABASES
from collector_sequence import initialize, read_pending
from durable_receipt_processor import DurableReceiptProcessor
from paired_capture_evidence import verify_protocol
from rehearsal_storage import backup_file, inspect, sha
from sequenced_receipt_adapter import poll


TIMER = "networking-ids-incidents.timer"
WRITERS = ("networking-ids-tcp.service", "networking-ids-ssh.service")
INCIDENT_JOB = "networking-ids-incidents.service"
MAX_RETAINED = 512


def require(condition, explanation):
    if not condition:
        raise ValueError(explanation)


def privileged(*args, stdout=subprocess.PIPE):
    return subprocess.run(["/usr/bin/sudo", "-n", "--", *map(str, args)], stdout=stdout,
                          stderr=subprocess.PIPE, timeout=25, check=True)


def active(unit):
    return subprocess.check_output(["systemctl", "show", unit, "-p", "ActiveState", "--value"],
                                   text=True, timeout=5).strip()


def backup_installed(folder):
    backups = folder / "baseline"
    backups.mkdir()
    subprocess.run(["/usr/bin/sudo", "-v"], timeout=120, check=True)
    previous = {unit: active(unit) for unit in (TIMER, *WRITERS)}
    require(all(state in ("active", "inactive") for state in previous.values()),
            "writers must be in stable active or inactive states before backup")
    staging = Path(privileged("/usr/bin/mktemp", "-d", "/run/ids-cutover.XXXXXXXX").stdout.decode().strip())
    require(staging.parent == Path("/run") and staging.name.startswith("ids-cutover."), "unexpected temporary directory")
    errors = []
    try:
        privileged("/usr/bin/systemctl", "stop", TIMER)
        privileged("/usr/bin/systemctl", "stop", *WRITERS, INCIDENT_JOB)
        require(all(active(unit) == "inactive" for unit in (TIMER, *WRITERS, INCIDENT_JOB)),
                "a database writer is still active")
        for kind, (_, installed, _) in DATABASES.items():
            staged = staging / f"{kind}.sqlite3"
            privileged("/usr/bin/sqlite3", "-readonly", "-batch", "-bail", installed, f".backup '{staged}'")
            with (backups / staged.name).open("xb") as output:
                privileged("/usr/bin/cat", "--", staged, stdout=output)
                output.flush()
                os.fsync(output.fileno())
    finally:
        for unit in (*WRITERS, TIMER):
            try:
                if active(unit) != previous[unit]:
                    privileged("/usr/bin/systemctl", "start" if previous[unit] == "active" else "stop", unit)
                require(active(unit) == previous[unit], f"{unit} did not return to {previous[unit]}")
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                errors.append(str(error))
        for kind in DATABASES:
            try:
                privileged("/usr/bin/rm", "-f", "--",
                           *(staging / f"{kind}.sqlite3{suffix}" for suffix in ("", "-journal", "-wal", "-shm")))
            except subprocess.SubprocessError as error:
                errors.append(str(error))
        try:
            privileged("/usr/bin/rmdir", "--", staging)
        except subprocess.SubprocessError as error:
            errors.append(str(error))
        if errors:
            raise ValueError("installed state restoration or temporary cleanup failed: " + "; ".join(errors))
    return backups, previous


def rehearse(baseline, workspace):
    workspace.mkdir()
    paths = {kind: baseline / f"{kind}.sqlite3" for kind in DATABASES}
    hashes = {kind: sha(path) for kind, path in paths.items()}
    inventory = {kind: inspect(path) for kind, path in paths.items()}
    require(all("queue" not in inventory[kind] for kind in ("tcp", "ssh")), "expected unenrolled baseline sources")
    counts = {kind: inventory[kind]["counts"][config[2]] for kind, config in DATABASES.items()}
    total = counts["tcp"] + counts["ssh"]
    require(total <= MAX_RETAINED, f"retained backlog exceeds this rehearsal's {MAX_RETAINED}-observation bound")
    copies = {kind: workspace / path.name for kind, path in paths.items()}
    for kind, path in paths.items():
        backup_file(path, copies[kind])
    protocol, _ = verify_protocol(Path(__file__).resolve().parent)
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    with (closing(sqlite3.connect(copies["tcp"])) as tcp, closing(sqlite3.connect(copies["ssh"])) as ssh):
        hosts = ssh.execute("SELECT DISTINCT target_host FROM failures").fetchall()
        require(len(hosts) == 1, "expected exactly one retained SSH target")
        original_cursor = ssh.execute("SELECT unit,cursor FROM checkpoint").fetchall()
        require(len(original_cursor) == 1 and original_cursor[0][1], "SSH cursor missing from baseline")
        initialize(tcp, "tcp")
        initialize(ssh, "ssh")
        sources = {"tcp": tcp, "ssh": ssh}
        with closing(DurableReceiptProcessor(workspace / "receipts.sqlite3", hosts[0][0],
                                             protocol["settings"], boot, active_limit=max(1, total))) as receiver:
            delivered = 0
            for _ in range(MAX_RETAINED // 4 + 2):
                result = poll(receiver, sources)
                delivered += result["new_observations"]
                if not result["receipts"]:
                    break
            require(delivered == total and receiver.summary()["stored_observations"] == total,
                    "migration did not account for all retained observations")
            for kind, source in sources.items():
                expected = source.execute("SELECT sequence,event_id,payload FROM delivery_events ORDER BY sequence").fetchall()
                received = receiver.database.execute(
                    "SELECT sequence,event_id,payload FROM sequence_receipts WHERE kind=? ORDER BY sequence", (kind,)
                ).fetchall()
                require(received == expected and len(received) == counts[kind], f"{kind} migration provenance differs")
                require(read_pending(source, 1)["after"] == counts[kind] and not read_pending(source, 1)["rows"],
                        f"{kind} migration acknowledgement differs")
            require(ssh.execute("SELECT unit,cursor FROM checkpoint").fetchall() == original_cursor,
                    "migration altered the preserved SSH cursor")
            require(not poll(receiver, sources)["receipts"], "migration replay was not empty")
    require(sha(copies["incidents"]) == hashes["incidents"]
            or inspect(copies["incidents"]) == inventory["incidents"], "incident history copy differs")
    require(hashes == {kind: sha(path) for kind, path in paths.items()}, "baseline files changed during rehearsal")
    return {"status": "passed", "retained_counts": counts, "durable_observations": total,
            "source_acknowledged": {"tcp": counts["tcp"], "ssh": counts["ssh"]},
            "ssh_cursor_preserved": True, "baseline_hashes_unchanged": True, "baseline_sha256": hashes}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backup-installed", action="store_true", required=True,
                        help="briefly stop and restore installed database writers")
    parser.parse_args()
    os.umask(0o077)
    folder = Path(tempfile.mkdtemp(prefix="ids-installed-cutover.", dir=Path.home()))
    print(f"Private rehearsal folder: {folder}", flush=True)
    def interrupt(_signal, _frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupt)
    try:
        baseline, previous = backup_installed(folder)
        result = rehearse(baseline, folder / "rehearsal")
        result["prior_service_states_restored"] = previous
    except (OSError, ValueError, KeyError, sqlite3.Error, subprocess.SubprocessError, KeyboardInterrupt) as error:
        error_output = getattr(error, "stderr", "") or ""
        if isinstance(error_output, bytes):
            error_output = error_output.decode(errors="replace")
        result = {"status": "incomplete", "error": error_output.strip() or str(error) or "interrupted"}
    (folder / "result.json").write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))
    if result["status"] != "passed":
        raise SystemExit(1)


if __name__ == "__main__":
    main()

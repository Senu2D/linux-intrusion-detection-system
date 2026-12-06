"""Install and smoke-check the separate Kali preview pipeline."""

import argparse
import re
import socket
import subprocess
import tempfile
import time
from pathlib import Path

from build_cutover_preview_package import UNITS, build


LIB = Path("/usr/local/lib/networking-ids-preview")
CONFIG = Path("/etc/networking-ids-preview")
POLICY = Path("/etc/sudoers.d/90-networking-ids-preview")
TCP = Path("/var/lib/networking-ids-tcp-preview")
SSH = Path("/var/lib/networking-ids-ssh-preview")
RECEIVER = Path("/var/lib/networking-ids-receiver")
BOARD = Path("/var/lib/networking-ids-receipt-preview")
CLIENT = "networking-ids-receiver"
PUBLISHER = "networking-ids-incidents"
PYTHON = "/usr/bin/python3"
START = ("networking-ids-ssh-preview.service", "networking-ids-tcp-spool-capture.service",
         "networking-ids-tcp-spool-drain.timer", "networking-ids-receiver.timer",
         "networking-ids-receipt-publication.timer")


def call(*args, checked=True):
    return subprocess.run(list(map(str, args)), text=True, capture_output=True, timeout=35, check=checked)


def root(*args, checked=True):
    return call("/usr/bin/sudo", "-n", "--", *args, checked=checked)


def install(target_host):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,252}", target_host):
        raise ValueError("provide the exact retained SSH hostname")
    subprocess.run(["/usr/bin/sudo", "-v"], check=True, timeout=120)
    unit_paths = [Path("/etc/systemd/system") / name for name in UNITS]
    for path in (LIB, CONFIG, POLICY, TCP, SSH, RECEIVER, BOARD, *unit_paths):
        if root("/usr/bin/test", "-e", path, checked=False).returncode == 0 or root(
                "/usr/bin/test", "-L", path, checked=False).returncode == 0:
            raise ValueError(f"preview destination already exists: {path}")
    if call("getent", "passwd", CLIENT, checked=False).returncode == 0:
        raise ValueError("preview receiver account already exists")
    for account in ("networking-ids-tcp", "networking-ids-ssh", PUBLISHER):
        call("getent", "passwd", account)

    policy_added = False
    started = []
    changed = False
    try:
        with tempfile.TemporaryDirectory(prefix="ids-preview-package-") as temporary:
            folder = Path(temporary) / "package"
            build(folder)
            env = folder / "receiver.env"
            env.write_text(f"IDS_TARGET_HOST={target_host}\n")
            call("/usr/sbin/visudo", "-cf", folder / "receiver.sudoers")
            call("systemd-analyze", "verify", *(folder / "units" / unit for unit in UNITS))
            root("/usr/sbin/useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin",
                 "-g", PUBLISHER, CLIENT)
            changed = True
            for directory in (LIB, LIB / "evaluation", CONFIG):
                root("/usr/bin/install", "-d", "-o", "root", "-g", "root", "-m", "755", directory)
            for path in sorted((folder / "lib").rglob("*")):
                if path.is_file():
                    root("/usr/bin/install", "-o", "root", "-g", "root", "-m", "644",
                         path, LIB / path.relative_to(folder / "lib"))
            for unit, destination in zip(UNITS, unit_paths):
                root("/usr/bin/install", "-o", "root", "-g", "root", "-m", "644",
                     folder / "units" / unit, destination)
            root("/usr/bin/install", "-o", "root", "-g", "root", "-m", "640", env, CONFIG / "receiver.env")
            for directory, user, group, mode in (
                (TCP, "networking-ids-tcp", "networking-ids-tcp", "700"),
                (SSH, "networking-ids-ssh", "networking-ids-ssh", "700"),
                (RECEIVER, CLIENT, PUBLISHER, "750"),
                (BOARD, PUBLISHER, PUBLISHER, "750"),
            ):
                root("/usr/bin/install", "-d", "-o", user, "-g", group, "-m", mode, directory)
            root("/usr/bin/install", "-o", CLIENT, "-g", PUBLISHER, "-m", "640",
                 "/dev/null", RECEIVER / "receipts.sqlite3")
            root("/usr/bin/install", "-o", "root", "-g", "root", "-m", "440",
                 folder / "receiver.sudoers", POLICY)
            policy_added = True
            root("/usr/sbin/visudo", "-c")
            for kind, directory in (("tcp", TCP), ("ssh", SSH)):
                owner = f"networking-ids-{kind}"
                root("/usr/bin/sudo", "-n", "-u", owner, "--", PYTHON, "-B",
                     LIB / "tcp_capture_spool.py", directory / f"{kind}.sqlite3", "init-source",
                     "--kind", kind, "--max-rows", "1024", "--max-bytes", "4194304")
            root("/usr/bin/sudo", "-n", "-u", "networking-ids-tcp", "--", PYTHON, "-B",
                 LIB / "tcp_capture_spool.py", TCP / "capture.sqlite3", "init",
                 "--max-rows", "1024", "--max-bytes", "4194304")
            for path in (TCP / "tcp.sqlite3", SSH / "ssh.sqlite3"):
                probe = root("/usr/bin/sudo", "-n", "-u", CLIENT, "--", "/usr/bin/test", "-r", path, checked=False)
                if probe.returncode != 1:
                    raise ValueError("receiver can directly read a private source or permission check failed")
            probe = root("/usr/bin/sudo", "-n", "-u", PUBLISHER, "--", "/usr/bin/test", "-w",
                         RECEIVER / "receipts.sqlite3", checked=False)
            if probe.returncode != 1:
                raise ValueError("publisher can modify the receipt file or permission check failed")
            root("/usr/bin/systemctl", "daemon-reload")
            for unit in START:
                started.append(unit)
                root("/usr/bin/systemctl", "start", unit)
            time.sleep(1)
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen(1)
                listener.settimeout(3)
                port = listener.getsockname()[1]
                with socket.create_connection(("127.0.0.1", port), timeout=3) as connection, listener.accept()[0]:
                    source_port = connection.getsockname()[1]
            command = ("/usr/bin/sudo", "-n", "-u", CLIENT, "--", "/usr/bin/sqlite3", "-readonly",
                       RECEIVER / "receipts.sqlite3")
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                result = root(*command,
                    f"SELECT count(*) FROM observations WHERE json_extract(payload,'$.record.destination_port')={port} AND json_extract(payload,'$.record.source_port')={source_port};",
                    checked=False)
                if result.returncode == 0 and result.stdout.strip() == "1" and root(
                    "/usr/bin/sudo", "-n", "-u", PUBLISHER, "--", "/usr/bin/sqlite3", "-readonly",
                    BOARD / "incidents.sqlite3", "SELECT count(*) FROM incidents;", checked=False
                ).returncode == 0:
                    break
                time.sleep(0.5)
            else:
                raise ValueError("preview did not deliver the live loopback observation and open the incident store")
            for unit in START:
                call("/usr/bin/systemctl", "is-active", unit)
    except (OSError, ValueError, subprocess.SubprocessError, KeyboardInterrupt):
        if changed:
            stopped = root("/usr/bin/systemctl", "stop", *reversed(UNITS), checked=False)
            if policy_added:
                removed = root("/usr/bin/rm", "-f", "--", POLICY, checked=False)
                if removed.returncode:
                    print("Preview sudo policy removal failed. Inspect the system before retrying.")
            if stopped.returncode and started:
                print("Preview unit cleanup reported an error. Inspect the system before retrying.")
            print("Preview installation incomplete. Its files were retained for diagnosis.")
        raise
    print("Live preview passed: scoped accounts, one loopback receipt and a readable preview incident store.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-host", required=True)
    args = parser.parse_args()
    try:
        install(args.target_host)
    except (OSError, ValueError, subprocess.SubprocessError, KeyboardInterrupt) as error:
        parser.exit(1, f"Preview installation failed: {getattr(error, 'stderr', '') or error}\n")

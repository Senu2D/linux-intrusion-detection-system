"""Switch the installed dashboard to the separate preview incident store."""

import argparse
import base64
import json
import subprocess
import tempfile
import time
from contextlib import closing
from http.client import HTTPConnection
from pathlib import Path

from install_cutover_preview_kali import LIB, call, root


DASHBOARD = "networking-ids-dashboard.service"
LEGACY_TIMER = "networking-ids-incidents.timer"
LEGACY_JOB = "networking-ids-incidents.service"
HISTORY = "/var/lib/networking-ids-incidents/incidents.sqlite3"
PREVIEW = "/var/lib/networking-ids-receipt-preview/incidents.sqlite3"
DROPIN = Path(f"/etc/systemd/system/{DASHBOARD}.d/90-receipt-preview.conf")
MERGER = LIB / "merge_dashboard_history.py"


def active(unit):
    return call("/usr/bin/systemctl", "is-active", unit, checked=False).stdout.strip()


def dashboard_override():
    return (
        "[Service]\n"
        "ExecStart=\n"
        "ExecStart=/usr/bin/python3 -B /usr/local/lib/networking-ids-dashboard/incident_dashboard.py"
        f" --db {PREVIEW} --password-file %d/dashboard-password\n"
        "ReadOnlyPaths=/var/lib/networking-ids-receipt-preview\n"
    )


def verify_dashboard(password):
    token = base64.b64encode(b"ids:" + password.encode()).decode("ascii")
    for _ in range(20):
        try:
            with closing(HTTPConnection("127.0.0.1", 8080, timeout=2)) as client:
                client.request("GET", "/")
                response = client.getresponse()
                response.read()
                if response.status != 401:
                    raise ValueError("dashboard did not require authentication")
                client.request("GET", "/", headers={"Authorization": "Basic " + token})
                response = client.getresponse()
                if response.status == 200 and b"Incidents" in response.read():
                    return
        except OSError:
            pass
        time.sleep(0.25)
    raise ValueError("dashboard did not serve authenticated incident history")


def switch():
    if active(DASHBOARD) != "active":
        raise ValueError("installed dashboard must be active before switching")
    prior_timer = active(LEGACY_TIMER)
    if prior_timer not in ("active", "inactive"):
        raise ValueError("legacy incident timer is not in a stable state")
    subprocess.run(["/usr/bin/sudo", "-v"], timeout=120, check=True)
    for path in (DROPIN, MERGER):
        for flag in ("-e", "-L"):
            probe = root("/usr/bin/test", flag, path, checked=False)
            if probe.returncode != 1 or probe.stderr.strip():
                raise ValueError(f"candidate file already exists or could not be checked: {path}")
    password = root("/usr/bin/cat", "/etc/networking-ids-dashboard/password").stdout.strip()
    changed = False
    staged_merger = False
    passed = False
    try:
        root("/usr/bin/systemctl", "stop", LEGACY_TIMER, LEGACY_JOB)
        if any(active(unit) != "inactive" for unit in (LEGACY_TIMER, LEGACY_JOB)):
            raise ValueError("legacy incident writer did not quiesce")
        root("/usr/bin/install", "-o", "root", "-g", "root", "-m", "644",
             Path(__file__).resolve().with_name("merge_dashboard_history.py"), MERGER)
        staged_merger = True
        merged = root("/usr/bin/sudo", "-n", "-u", "networking-ids-incidents", "--",
                      "/usr/bin/python3", "-B", "-E", "-s", MERGER,
                      "--history", HISTORY, "--preview", PREVIEW)
        history = json.loads(merged.stdout)
        with tempfile.TemporaryDirectory(prefix="ids-dashboard-switch-") as directory:
            override = Path(directory) / DROPIN.name
            override.write_text(dashboard_override())
            root("/usr/bin/install", "-d", "-o", "root", "-g", "root", "-m", "755", DROPIN.parent)
            root("/usr/bin/install", "-o", "root", "-g", "root", "-m", "644", override, DROPIN)
            changed = True
        root("/usr/bin/systemctl", "daemon-reload")
        root("/usr/bin/systemctl", "restart", DASHBOARD)
        effective = call("/usr/bin/systemctl", "show", DASHBOARD, "-p", "ExecStart", "--value").stdout
        if PREVIEW not in effective:
            raise ValueError("effective dashboard service does not use the preview store")
        verify_dashboard(password)
        passed = True
    finally:
        if staged_merger:
            root("/usr/bin/rm", "-f", "--", MERGER, checked=False)
        if not passed:
            commands = []
            if changed:
                commands.extend([
                    ("/usr/bin/rm", "-f", "--", DROPIN),
                    ("/usr/bin/systemctl", "daemon-reload"),
                    ("/usr/bin/systemctl", "restart", DASHBOARD),
                ])
            if prior_timer == "active":
                commands.append(("/usr/bin/systemctl", "start", LEGACY_TIMER))
            errors = []
            for command in commands:
                try:
                    root(*command)
                except (OSError, subprocess.SubprocessError) as error:
                    errors.append(str(error))
            if errors:
                raise ValueError("dashboard rollback was incomplete: " + "; ".join(errors))
    return {"status": "passed", "history": history, "dashboard_verified": True,
            "legacy_incident_timer": "inactive", "acceptance": "recorded evidence replay",
            "fresh_live_correlation": "pending"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--accept-replay", action="store_true", required=True,
                        help="switch using the verified replay while fresh live correlation remains pending")
    parser.parse_args()
    try:
        print(json.dumps(switch(), indent=2))
    except (OSError, ValueError, subprocess.SubprocessError, KeyboardInterrupt) as error:
        parser.exit(1, f"Dashboard switch incomplete: {getattr(error, 'stderr', '') or error}\n")

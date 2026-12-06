#!/usr/bin/env bash
# Update the installed dashboard files and roll back if verification fails.
set -euo pipefail

project_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
app_dir=/usr/local/lib/networking-ids-dashboard
unit=networking-ids-dashboard.service
files=(incident_dashboard.py incident_dashboard.css traffic_summary.py sensor_health.py)

sudo -v
systemctl is-active --quiet "$unit"

# Keep the original files in a private, root-owned directory.
backup=$(sudo mktemp -d /tmp/networking-ids-dashboard.XXXXXXXX)
changed=0
finish() {
    result=$?
    if (( result != 0 && changed == 1 )); then
        echo 'Analytics verification failed. Restoring the dashboard files.' >&2
        for file in "${files[@]}"; do
            if ! sudo cp -a -- "$backup/$file" "$app_dir/$file"; then
                echo "Restoration failed. Backup retained at $backup." >&2
                return 1
            fi
        done
        if ! sudo systemctl restart "$unit"; then
            echo "Dashboard restart failed. Backup retained at $backup." >&2
            return 1
        fi
    fi
    for file in "${files[@]}"; do
        sudo rm -f -- "$backup/$file" "$backup/new-$file"
    done
    sudo rmdir -- "$backup"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

for file in "${files[@]}"; do
    sudo cp -a -- "$app_dir/$file" "$backup/$file"
    sudo install -m 0644 -- "$project_dir/$file" "$backup/new-$file"
done

changed=1
for file in "${files[@]}"; do
    sudo install -m 0644 -- "$backup/new-$file" "$app_dir/$file"
done
sudo systemctl restart "$unit"

# Read the password through a pipe so it stays out of arguments and output.
sudo cat /etc/networking-ids-dashboard/password | python3 -B -c '
import base64
import sys
import time
from contextlib import closing
from http.client import HTTPConnection

authorization = "Basic " + base64.b64encode(
    b"ids:" + sys.stdin.buffer.read().strip()
).decode("ascii")

def get(path, signed_in=True):
    headers = {"Authorization": authorization} if signed_in else {}
    with closing(HTTPConnection("127.0.0.1", 8080, timeout=2)) as connection:
        connection.request("GET", path, headers=headers)
        response = connection.getresponse()
        return response.status, response.read().decode("utf-8")

for attempt in range(20):
    try:
        status, _ = get("/analytics", signed_in=False)
        break
    except (ConnectionError, TimeoutError):
        time.sleep(0.25)
else:
    sys.exit("Dashboard did not respond on loopback.")

if status != 401:
    sys.exit("Analytics did not require sign-in.")
status, body = get("/analytics?view1=table&view2=bar&limit1=5")
if status != 200 or any(marker not in body for marker in (
    "Traffic analytics", "Saved observations", "Snapshot",
    "Bar chart", "Apply settings", "\x22table\x22 selected",
)):
    sys.exit("Analytics did not render a configured traffic snapshot.")
if get("/analytics?view1=invalid")[0] != 400:
    sys.exit("Analytics accepted an invalid display option.")
for path, marker in (
    ("/", "incident-filters"), ("/hosts", "Hosts"),
    ("/health", "sensor-grid"), ("/traffic", "Customize in Analytics"),
):
    status, body = get(path)
    if status != 200 or marker not in body:
        sys.exit(f"Dashboard verification failed for {path}.")
if get("/style.css")[0] != 200:
    sys.exit("Dashboard route verification failed.")
'
echo 'Analytics update verified. Open http://127.0.0.1:8080/analytics in Kali.'

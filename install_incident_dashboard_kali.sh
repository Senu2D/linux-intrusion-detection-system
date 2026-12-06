#!/usr/bin/env bash
# Install the dashboard after the incident timer has saved a lab incident.
set -euo pipefail

project_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
app_dir=/usr/local/lib/networking-ids-dashboard
config_dir=/etc/networking-ids-dashboard
unit=networking-ids-dashboard.service
unit_file="/etc/systemd/system/$unit"
incident_db=/var/lib/networking-ids-incidents/incidents.sqlite3

if [[ $EUID == 0 ]]; then
    echo 'Run this installer as your normal Kali user.' >&2
    exit 1
fi
sudo -v
if ! sudo -u networking-ids-incidents test -r "$incident_db"; then
    echo 'Run the incident timer lab first so there is a readable incident database.' >&2
    exit 1
fi
if sudo systemctl cat "$unit" >/dev/null 2>&1; then
    echo "$unit is already installed." >&2
    exit 1
fi
for path in "$app_dir" "$config_dir" "$unit_file"; do
    if sudo test -e "$path" || sudo test -L "$path"; then
        echo "Installation path already exists: $path" >&2
        exit 1
    fi
done

app_created=0
config_created=0
unit_created=0
cleanup() {
    if [[ $unit_created == 1 ]]; then
        sudo systemctl stop "$unit" || true
        sudo rm -f -- "$unit_file"
        sudo systemctl daemon-reload
    fi
    if [[ $config_created == 1 ]]; then
        sudo rm -f -- "$config_dir/password"
        sudo rmdir -- "$config_dir"
    fi
    if [[ $app_created == 1 ]]; then
        sudo rm -f -- "$app_dir/"{incident_dashboard.py,incident_dashboard.css,incident_store.py,incident_correlation.py,auth_events.py,sensor_health.py,traffic_summary.py}
        sudo rmdir -- "$app_dir"
    fi
}
trap cleanup EXIT

sudo mkdir -m 0755 -- "$app_dir"
app_created=1
sudo install -m 0644 -- "$project_dir/"{incident_dashboard.py,incident_dashboard.css,incident_store.py,incident_correlation.py,auth_events.py,sensor_health.py,traffic_summary.py} "$app_dir/"
sudo mkdir -m 0700 -- "$config_dir"
config_created=1
sudo /usr/bin/python3 -B - "$config_dir/password" <<'PY'
import os
import secrets
import sys

os.umask(0o077)
with open(sys.argv[1], "x", encoding="ascii") as password_file:
    password_file.write(secrets.token_urlsafe(24) + "\n")
PY

unit_created=1
sudo install -m 0644 -- "$project_dir/deploy/$unit" "$unit_file"
sudo systemd-analyze verify "$unit_file"
sudo systemctl daemon-reload
sudo systemctl start "$unit"

# Pass the generated password through a pipe to the HTTP check, never as a command argument.
sudo cat "$config_dir/password" | /usr/bin/python3 -B -c '
import base64
from http.client import HTTPConnection
import re
import sys
import time

password = sys.stdin.buffer.read().strip()
credentials = base64.b64encode(b"ids:" + password).decode("ascii")

def get(path, headers):
    connection = HTTPConnection("127.0.0.1", 8080, timeout=2)
    try:
        connection.request("GET", path, headers=headers)
        response = connection.getresponse()
        return response.status, response.read().decode("utf-8")
    finally:
        connection.close()

for attempt in range(20):
    try:
        status, _ = get("/", {})
        break
    except ConnectionError:
        time.sleep(0.25)
else:
    sys.exit("Dashboard did not start.")

if status != 401:
    sys.exit("Dashboard did not require sign-in.")
headers = {"Authorization": "Basic " + credentials}
status, listing = get("/", headers)
link = re.search(r"href=\"(/incidents/incident-[0-9a-f]{64})\"", listing)
if status != 200 or link is None:
    sys.exit("Dashboard did not list a saved incident.")
status, detail = get(link[1], headers)
if status != 200 or "Port scan evidence" not in detail or "SSH failure evidence" not in detail:
    sys.exit("Dashboard did not show both evidence sections.")
'

trap - EXIT
echo 'Incident dashboard verified: sign-in required, saved incident opened, both evidence sections shown.'
echo 'Open http://127.0.0.1:8080 in Kali. Username: ids'
echo 'View the password locally with: sudo cat /etc/networking-ids-dashboard/password'

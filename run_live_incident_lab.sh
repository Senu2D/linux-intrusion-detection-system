#!/usr/bin/env bash
# Verify the running collectors produce one stored incident for a controlled loopback sequence.
set -euo pipefail
umask 077

show_id=false
if [[ ${1:-} == --print-incident-id && $# -eq 1 ]]; then
  show_id=true
elif (( $# != 0 )); then
  printf 'Usage: bash run_live_incident_lab.sh [--print-incident-id]\n' >&2
  exit 2
fi

project_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
for unit in networking-ids-tcp.service networking-ids-ssh.service; do
  if ! systemctl is-active --quiet "$unit"; then
    printf 'Expected the installed collector to be active: %s\n' "$unit" >&2
    exit 1
  fi
done
sudo -v
lab_dir=$(mktemp -d "$HOME/ids-live-incident.XXXXXX")
printf 'Lab files: %s\n' "$lab_dir"

# A fresh loopback source prevents a recent test from affecting the SSH failure threshold.
source_ip=$(python3 -B -c 'import secrets; print(f"127.{1 + secrets.randbelow(253)}.{secrets.randbelow(256)}.{1 + secrets.randbelow(254)}")')
python3 -B - "$source_ip" > "$lab_dir/tcp-probe.json" <<'PY'
import json
import socket
import sys
from contextlib import ExitStack

ports = []
with ExitStack() as listeners:
    sockets = []
    for _ in range(5):
        listener = listeners.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(2)
        sockets.append(listener)
    for listener in sockets:
        port = listener.getsockname()[1]
        with socket.create_connection(("127.0.0.1", port), timeout=2,
                                      source_address=(sys.argv[1], 0)), listener.accept()[0]:
            ports.append(port)
print(json.dumps(ports))
PY

bash "$project_dir/run_scoped_ssh_lab.sh" --source "$source_ip"

# Each export runs as its database owner with SQLite in read-only mode.
export_evidence() {
  local kind=$1 account=$2 database=$3
  sudo -n -u "$account" -- /usr/bin/python3 -B -I - "$kind" "$database" --source "$source_ip" \
    < "$project_dir/collector_evidence_export.py"
}
ready=false
for ((attempt = 1; attempt <= 30; attempt++)); do
  export_evidence tcp networking-ids-tcp /var/lib/networking-ids-tcp/tcp.sqlite3 > "$lab_dir/tcp.jsonl"
  export_evidence ssh networking-ids-ssh /var/lib/networking-ids-ssh/ssh.sqlite3 > "$lab_dir/ssh.json"
  if python3 -B - "$lab_dir" <<'PY'
import json
import sys
from pathlib import Path

folder = Path(sys.argv[1])
expected = set(json.loads((folder / "tcp-probe.json").read_text()))
records = (folder / "tcp.jsonl").read_text().splitlines()
destinations = {event["destination_port"] for event in map(json.loads, records)
                if event["interface"] == "lo" and event["destination_ip"] == "127.0.0.1"}
alerts = json.loads((folder / "ssh.json").read_text())
raise SystemExit(0 if expected <= destinations and len(alerts) == 1 else 1)
PY
  then
    ready=true
    break
  fi
  sleep 0.3
done
if [[ $ready == false ]]; then
  printf 'The running collectors did not record all five probe ports and one SSH alert.\n' >&2
  exit 1
fi

python3 -B -c 'import json, socket; print(json.dumps({"127.0.0.1": socket.gethostname()}))' > "$lab_dir/hosts.json"
pipeline=(python3 -B "$project_dir/stored_incident_pipeline.py" --tcp "$lab_dir/tcp.jsonl"
  --ssh "$lab_dir/ssh.json" --host-map "$lab_dir/hosts.json" --db "$lab_dir/incidents.sqlite3")
"${pipeline[@]}" | tee "$lab_dir/first.json"
"${pipeline[@]}" | tee "$lab_dir/replay.json"
python3 -B - "$lab_dir" "$show_id" <<'PY'
import json
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

folder = Path(sys.argv[1])
first = json.loads((folder / "first.json").read_text())
replay = json.loads((folder / "replay.json").read_text())
if (first["matched_incidents"], first["saved"], first["already_present"],
        replay["matched_incidents"], replay["saved"], replay["already_present"]) != (1, 1, 0, 1, 0, 1):
    raise SystemExit("Expected one saved incident and no duplicates on replay.")
with closing(sqlite3.connect((folder / "incidents.sqlite3").as_uri() + "?mode=ro", uri=True)) as database:
    rows = database.execute("SELECT details FROM incidents").fetchall()
if len(rows) != 1 or [len(alert["evidence_ids"]) for alert in json.loads(rows[0][0])["alerts"]] != [5, 5]:
    raise SystemExit("Expected one stored incident with five evidence IDs from each detector.")
if sys.argv[2] == "true":
    print(f"Incident ID: {json.loads(rows[0][0])['incident_id']}")
print("Live incident check passed: 1 incident saved, 0 added on replay.")
PY

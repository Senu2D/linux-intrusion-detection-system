#!/usr/bin/env bash
# Capture one IPv4 TCP SYN from a connection created inside Kali.
set -euo pipefail
umask 077

project_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
check_port_scan=false
check_storage=false
check_permissions=false
check_handoff=false
check_capacity=false
check_spool=false
packet_count=1
port_filter='dst port 2223'
if [[ ${1:-} == --check-port-scan && $# -eq 1 ]]; then
  check_port_scan=true
  packet_count=6
  port_filter='dst portrange 2223-2227'
elif [[ ${1:-} == --check-storage && $# -eq 1 ]]; then
  check_storage=true
elif [[ ${1:-} == --check-permissions && $# -eq 1 ]]; then
  check_storage=true
  check_permissions=true
elif [[ ${1:-} == --check-handoff && $# -eq 1 ]]; then
  check_storage=true
  check_permissions=true
  check_handoff=true
elif [[ ${1:-} == --check-capacity && $# -eq 1 ]]; then
  check_permissions=true
  check_capacity=true
  packet_count=3
elif [[ ${1:-} == --check-spool && $# -eq 1 ]]; then
  check_permissions=true
  check_capacity=true
  check_spool=true
  packet_count=3
elif (( $# != 0 )); then
  printf 'Usage: bash run_tcp_capture_lab.sh [--check-port-scan | --check-storage | --check-permissions | --check-handoff | --check-capacity | --check-spool]\n' >&2
  exit 2
fi
if ! command -v tcpdump >/dev/null; then
  printf 'tcpdump is required for the capture lab.\n' >&2
  exit 1
fi

sudo -v
lab_dir=$(mktemp -d "$HOME/ids-tcp-capture.XXXXXX")
printf 'Lab files: %s\n' "$lab_dir"
capture_unit="${lab_dir##*/}.service"
capture_tcp() {
  local filter="ip and tcp and dst host 127.0.0.1 and $port_filter and (tcp[tcpflags] & (tcp-syn|tcp-ack|tcp-fin|tcp-rst) = tcp-syn)"
  if [[ $check_permissions == true ]]; then
    # Grant the capture process only the capability needed to open its packet socket.
    local tcpdump_path
    tcpdump_path=$(PATH=/usr/bin:/usr/sbin:/bin:/sbin command -v tcpdump) || return 1
    sudo -n systemd-run --unit="$capture_unit" --wait --pipe --collect --quiet \
      --setenv=LC_ALL=C --property="User=$(id -u)" --property=Type=exec --property=RuntimeMaxSec=15s \
      --property=AmbientCapabilities=CAP_NET_RAW --property=CapabilityBoundingSet=CAP_NET_RAW \
      --property=NoNewPrivileges=yes \
      "$tcpdump_path" -p -i lo -nn -tt -l -s 128 -c "$packet_count" "$filter"
  else
    sudo -n env LC_ALL=C timeout --signal=INT 15s tcpdump -i lo -nn -tt -l -s 128 -c "$packet_count" "$filter"
  fi 2> "$lab_dir/capture.log"
}
if [[ $check_storage == true ]]; then
  # Feed the database writer while capture is running, and keep the text for replay.
  capture_tcp | tee "$lab_dir/tcpdump.txt" | \
    python3 -B "$project_dir/tcp_observation_store.py" --db "$lab_dir/tcp.sqlite3" collect - --interface lo \
      > "$lab_dir/collected.json" &
else
  capture_tcp > "$lab_dir/tcpdump.txt" &
fi
capture_pid=$!

# Wait for tcpdump to attach before generating the connection.
for ((attempt = 1; attempt <= 30; attempt++)); do
  if grep -q 'listening on lo,' "$lab_dir/capture.log"; then
    break
  fi
  if ! kill -0 "$capture_pid" 2>/dev/null; then
    break
  fi
  sleep 0.2
done
if ! grep -q 'listening on lo,' "$lab_dir/capture.log"; then
  wait "$capture_pid" || true
  cat "$lab_dir/capture.log" >&2
  printf 'Capture did not start on loopback.\n' >&2
  exit 1
fi

if [[ $check_permissions == true ]]; then
  capture_main_pid=$(systemctl show --property=MainPID --value "$capture_unit")
  python3 -B - "$capture_main_pid" <<'PY'
import os
import sys
from pathlib import Path

pid = int(sys.argv[1])
if pid <= 0:
    raise SystemExit("TCP permission check failed: capture service has no running process.")
status = dict(line.split(":", 1) for line in Path(f"/proc/{pid}/status").read_text().splitlines())
uids = {int(uid) for uid in status["Uid"].split()}
raw_socket_only = 1 << 13  # Linux CAP_NET_RAW is capability number 13.
if (os.getuid() == 0 or uids != {os.getuid()} or int(status["CapEff"], 16) != raw_socket_only
        or int(status["CapBnd"], 16) != raw_socket_only or status["NoNewPrivs"].strip() != "1"):
    raise SystemExit("TCP permission check failed: expected a normal UID and only CAP_NET_RAW.")
PY
fi

if [[ $check_capacity == true ]]; then
  lab=run_live_tcp_capacity_lab.py
  if [[ $check_spool == true ]]; then
    lab=run_live_tcp_spool_lab.py
  fi
  if ! python3 -B "$project_dir/$lab" "$lab_dir" | tee "$lab_dir/capacity.json"; then
    wait "$capture_pid" || true
    exit 1
  fi
  wait "$capture_pid"
  printf 'Live TCP capacity check passed.\n'
  exit 0
fi

python3 - "$check_port_scan" <<'PY'
import socket
import sys
from contextlib import ExitStack

ports = [2223, 2223, 2224, 2225, 2226, 2227] if sys.argv[1] == "true" else [2223]
with ExitStack() as sockets:
    listeners = {}
    for port in dict.fromkeys(ports):
        listener = sockets.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", port))
        listener.listen(1)
        listener.settimeout(3)
        listeners[port] = listener
    for port in ports:
        with socket.create_connection(("127.0.0.1", port), timeout=3), listeners[port].accept()[0]:
            pass
PY

if ! wait "$capture_pid"; then
  cat "$lab_dir/capture.log" >&2
  printf 'Capture did not complete.\n' >&2
  exit 1
fi
if [[ $check_storage == true ]]; then
  python3 -B "$project_dir/tcp_observation_store.py" --db "$lab_dir/tcp.sqlite3" \
    collect "$lab_dir/tcpdump.txt" --interface lo > "$lab_dir/replayed.json"
  python3 -B "$project_dir/tcp_observation_store.py" --db "$lab_dir/tcp.sqlite3" \
    export > "$lab_dir/events.jsonl"
else
  python3 -B "$project_dir/tcp_connection_events.py" --interface lo "$lab_dir/tcpdump.txt" \
    > "$lab_dir/events.jsonl"
fi
python3 -B - "$lab_dir/events.jsonl" "$project_dir" "$check_port_scan" <<'PY'
import json
import sys
from pathlib import Path

events = [json.loads(line) for line in Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()]
for event in events:
    if (event["event_type"], event["interface"], event["source_ip"], event["destination_ip"]) != (
            "tcp_syn", "lo", "127.0.0.1", "127.0.0.1"):
        raise SystemExit("Captured event does not match the loopback connections.")

ports = [event["destination_port"] for event in events]
if sys.argv[3] == "false":
    if ports != [2223]:
        raise SystemExit("Expected one loopback SYN to port 2223.")
    print("TCP capture check passed: 1 loopback SYN to port 2223.")
    raise SystemExit(0)

if ports != [2223, 2223, 2224, 2225, 2226, 2227]:
    raise SystemExit("Captured ports do not match the six controlled connections.")
sys.path.insert(0, sys.argv[2])
from port_scan_detector import DEFAULT_THRESHOLD, DEFAULT_WINDOW_SECONDS, detect_port_scans, load_syn_events

observations = load_syn_events(Path(sys.argv[1]))
before = detect_port_scans(observations[:-1], DEFAULT_THRESHOLD, DEFAULT_WINDOW_SECONDS)
after = detect_port_scans(observations, DEFAULT_THRESHOLD, DEFAULT_WINDOW_SECONDS)
if before or len(after) != 1 or after[0]["destination_ports"] != [2223, 2224, 2225, 2226, 2227]:
    raise SystemExit("Port-scan check failed. Expected one alert only after the fifth distinct port.")
print("4 distinct ports and 1 repeat -> 0 alerts")
print("5 distinct ports and 1 repeat -> 1 alert")
PY

if [[ $check_storage == true ]]; then
  python3 -B - "$lab_dir" <<'PY'
import json
import sys
from pathlib import Path

folder = Path(sys.argv[1])
collected = json.loads((folder / "collected.json").read_text(encoding="utf-8"))
replayed = json.loads((folder / "replayed.json").read_text(encoding="utf-8"))
if (collected["stored"], collected["duplicates"], replayed["stored"], replayed["duplicates"]) != (1, 0, 0, 1):
    raise SystemExit(f"TCP storage check failed: collected={collected}, replayed={replayed}")
print("TCP storage check passed: 1 stored live, 0 added on replay.")
PY
fi

if [[ $check_permissions == true ]]; then
  printf 'TCP permission check passed: normal UID, CAP_NET_RAW only, one observation stored.\n'
fi

if [[ $check_handoff == true ]]; then
  python3 -B "$project_dir/verify_tcp_capture_handoff.py" "$lab_dir/events.jsonl" | tee "$lab_dir/handoff.json"
fi

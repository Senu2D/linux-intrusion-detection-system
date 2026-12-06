#!/usr/bin/env bash
# Measure the TCP capture-to-SQLite path using traffic generated inside Kali.
set -euo pipefail
umask 077

project_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
port=2228
count=300
rate=10
if ! command -v tcpdump >/dev/null; then
  printf 'tcpdump is required for this lab.\n' >&2
  exit 1
fi

sudo -v
lab_dir=$(mktemp -d "$HOME/ids-tcp-sustained.XXXXXX")
database="$lab_dir/tcp.sqlite3"
printf 'Lab files: %s\n' "$lab_dir"
writer=(python3 -B "$project_dir/tcp_observation_store.py" --db "$database" collect - --interface lo)
"${writer[@]}" < /dev/null > /dev/null
baseline_bytes=$(stat -c %s -- "$database")

# Let the full workload finish even if a connection sends an extra SYN.
# Timeout sends SIGINT so tcpdump prints its final capture statistics.
sudo -n env LC_ALL=C timeout --preserve-status --signal=INT --kill-after=3s 45s \
  tcpdump -i lo -nn -tt -l -s 128 \
  "ip and tcp and dst host 127.0.0.1 and dst port $port and (tcp[tcpflags] & (tcp-syn|tcp-ack|tcp-fin|tcp-rst) = tcp-syn)" \
  2> "$lab_dir/tcpdump.log" | "${writer[@]}" > "$lab_dir/writer.json" &
capture_pid=$!

for ((attempt = 1; attempt <= 30; attempt++)); do
  if grep -q 'listening on lo,' "$lab_dir/tcpdump.log"; then
    break
  fi
  if ! kill -0 "$capture_pid" 2>/dev/null; then
    break
  fi
  sleep 0.2
done
if ! grep -q 'listening on lo,' "$lab_dir/tcpdump.log"; then
  wait "$capture_pid" || true
  cat "$lab_dir/tcpdump.log" >&2
  printf 'Capture did not start on loopback.\n' >&2
  exit 1
fi

printf 'Generating %s loopback connections at %s per second.\n' "$count" "$rate"
if ! python3 -B "$project_dir/tcp_capture_measurement.py" generate --port "$port" \
  --count "$count" --rate "$rate" > "$lab_dir/workload.json"; then
  wait "$capture_pid" || true
  exit 1
fi
if ! wait "$capture_pid"; then
  cat "$lab_dir/tcpdump.log" >&2
  printf 'Capture or storage exited with an error.\n' >&2
  exit 1
fi

python3 -B "$project_dir/tcp_capture_measurement.py" report "$lab_dir" \
  --baseline-bytes "$baseline_bytes" | tee "$lab_dir/report.json"

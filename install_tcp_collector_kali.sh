#!/usr/bin/env bash
# Install, start, and verify the loopback TCP collector as a systemd service.
set -euo pipefail
umask 077

project_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
account=networking-ids-tcp
unit="$account.service"
unit_path="/etc/systemd/system/$unit"
code_dir="/usr/local/lib/$account"
state_dir="/var/lib/$account"
database="$state_dir/tcp.sqlite3"
files=(tcp_observation_store.py tcp_connection_events.py tcp_collector_stream.sh)

if (( EUID == 0 || $# != 0 )); then
  printf 'Run bash install_tcp_collector_kali.sh as your normal Kali user.\n' >&2
  exit 1
fi
if [[ ! -x /usr/bin/tcpdump || ! -x /usr/bin/setpriv ]]; then
  printf 'This installer requires tcpdump and setpriv at /usr/bin.\n' >&2
  exit 1
fi
sudo -v
if getent passwd "$account" > /dev/null || getent group "$account" > /dev/null ||
    [[ $(systemctl show -p LoadState --value "$unit") != not-found ]]; then
  printf 'The TCP collector account, group, or unit already exists. Inspect it before retrying.\n' >&2
  exit 1
fi
for path in "$unit_path" "$code_dir" "$state_dir"; do
  if sudo -n test -e "$path" || sudo -n test -L "$path"; then
    printf 'Existing path requires review before install: %s\n' "$path" >&2
    exit 1
  fi
done

stage=$(sudo -n mktemp -d /run/networking-ids-tcp-install.XXXXXX)
account_created=false
code_created=false
state_created=false
unit_installed=false
installed=false
cleanup() {
  local failed=0 file
  if [[ $installed == false ]]; then
    if [[ $unit_installed == true ]]; then
      sudo -n systemctl stop "$unit" || failed=1
      sudo -n rm -f -- "$unit_path" || failed=1
      sudo -n systemctl daemon-reload || failed=1
    fi
    if [[ $state_created == true ]]; then
      sudo -n rm -f -- "$database" "$database-journal" "$database-wal" "$database-shm" || failed=1
      sudo -n rmdir -- "$state_dir" || failed=1
    fi
    if [[ $code_created == true ]]; then
      for file in "${files[@]}"; do
        sudo -n rm -f -- "$code_dir/$file" || failed=1
      done
      sudo -n rmdir -- "$code_dir" || failed=1
    fi
    if [[ $account_created == true ]]; then
      sudo -n userdel -- "$account" || failed=1
      if getent group "$account" > /dev/null; then
        sudo -n groupdel -- "$account" || failed=1
      fi
    fi
  fi
  sudo -n rm -f -- "$stage/$unit" || failed=1
  sudo -n rmdir -- "$stage" || failed=1
  if (( failed )); then
    printf 'TCP installer cleanup was incomplete. Inspect %s and its files before retrying.\n' "$unit" >&2
    return 1
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

sudo -n useradd --system --user-group --no-create-home --home-dir /nonexistent \
  --shell /usr/sbin/nologin -- "$account"
account_created=true
if [[ $(id -nG "$account") != "$account" ]]; then
  printf 'The TCP account has unexpected supplementary groups.\n' >&2
  exit 1
fi
sudo -n mkdir -m 0755 -- "$code_dir"
code_created=true
sudo -n install -o root -g root -m 0644 -- "$project_dir/tcp_observation_store.py" \
  "$project_dir/tcp_connection_events.py" "$project_dir/deploy/tcp_collector_stream.sh" "$code_dir/"
sudo -n mkdir -m 0700 -- "$state_dir"
state_created=true
sudo -n chown "$account:$account" -- "$state_dir"

sudo -n install -o root -g root -m 0644 -- "$project_dir/deploy/$unit" "$stage/$unit"
sudo -n systemd-analyze verify "$stage/$unit"
sudo -n install -o root -g root -m 0644 -- "$stage/$unit" "$unit_path"
unit_installed=true
sudo -n systemctl daemon-reload
sudo -n systemctl start "$unit"

wait_for_capture() {
  local attempt invocation messages
  for ((attempt = 1; attempt <= 40; attempt++)); do
    invocation=$(systemctl show -p InvocationID --value "$unit")
    if [[ $invocation =~ ^[0-9a-f]{32}$ ]] && systemctl is-active --quiet "$unit" &&
        messages=$(sudo -n journalctl --unit="$unit" --invocation="$invocation" --no-pager -o cat \
          --grep='(listening on lo,|^TCP writer ready:)'); then
      if [[ $messages == *'listening on lo,'* && $messages == *'TCP writer ready:'* ]]; then
        return 0
      fi
    fi
    sleep 0.2
  done
  sudo -n journalctl --unit="$unit" -n 12 --no-pager >&2 || true
  printf 'The capture and writer did not both report readiness.\n' >&2
  return 1
}

wait_for_observation() {
  local workload=$1 attempt
  for ((attempt = 1; attempt <= 30; attempt++)); do
    if sudo -n -u "$account" -- /usr/bin/python3 -B -E -s "$code_dir/tcp_observation_store.py" \
        --db "$database" export | python3 -B -c '
import json
import sys

workload = json.loads(sys.argv[1])
for line in sys.stdin:
    event = json.loads(line)
    if (event["source_ip"], event["destination_ip"], event["interface"]) != ("127.0.0.1", "127.0.0.1", "lo"):
        continue
    if (event["source_port"] in workload["source_ports"] and event["destination_port"] == workload["destination_port"]
            and event["timestamp"] >= workload["started_at"]):
        # Drain the pipe before exiting so the SQLite exporter can finish normally.
        sys.stdin.read()
        raise SystemExit(0)
raise SystemExit(1)
' "$workload"; then
      return 0
    fi
    sleep 0.2
  done
  printf 'Expected a stored observation for the loopback test connection.\n' >&2
  return 1
}

wait_for_capture
first=$(python3 -B "$project_dir/tcp_capture_measurement.py" generate --port 0 --count 1 --rate 1)
wait_for_observation "$first"
if [[ $(sudo -n stat -c '%U:%a' -- "$database") != "$account:600" ]]; then
  printf 'Expected a private database owned by the TCP service account.\n' >&2
  exit 1
fi
database_identity=$(sudo -n stat -c '%d:%i' -- "$database")

sudo -n systemctl restart "$unit"
wait_for_capture
if [[ $(sudo -n stat -c '%d:%i' -- "$database") != "$database_identity" ]]; then
  printf 'The TCP collector did not reuse the same database after restart.\n' >&2
  exit 1
fi
wait_for_observation "$first"
second=$(python3 -B "$project_dir/tcp_capture_measurement.py" generate --port 0 --count 1 --rate 1)
wait_for_observation "$second"

installed=true
trap - EXIT
cleanup
printf 'Persistent TCP collector started and verified: %s (boot start not enabled).\n' "$unit"

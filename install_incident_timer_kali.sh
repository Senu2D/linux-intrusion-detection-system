#!/usr/bin/env bash
# Install the bounded incident processor and verify two automatic timer passes.
set -euo pipefail
umask 077

project_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
account=networking-ids-incidents
service="$account.service"
timer="$account.timer"
code_dir="/usr/local/lib/$account"
state_dir="/var/lib/$account"
config_dir="/etc/$account"
database="$state_dir/incidents.sqlite3"
modules=(collector_evidence_export.py stored_incident_pipeline.py incident_correlation.py
  incident_store.py port_scan_detector.py auth_events.py)

if (( EUID == 0 || $# != 0 )); then
  printf 'Run bash install_incident_timer_kali.sh as your normal Kali user.\n' >&2
  exit 1
fi
for collector in networking-ids-ssh.service networking-ids-tcp.service; do
  if ! systemctl is-active --quiet "$collector"; then
    printf 'Start the installed collector first: %s\n' "$collector" >&2
    exit 1
  fi
done
sudo -v
if getent passwd "$account" > /dev/null || getent group "$account" > /dev/null; then
  printf 'The incident processor account or group already exists. Inspect it before retrying.\n' >&2
  exit 1
fi
for unit in "$service" "$timer"; do
  if [[ $(systemctl show -p LoadState --value "$unit") != not-found ]] ||
      sudo -n test -e "/etc/systemd/system/$unit" || sudo -n test -L "/etc/systemd/system/$unit"; then
    printf 'Existing unit requires review: %s\n' "$unit" >&2
    exit 1
  fi
done
for path in "$code_dir" "$state_dir" "$config_dir" "/run/$account"; do
  if sudo -n test -e "$path" || sudo -n test -L "$path"; then
    printf 'Existing path requires review: %s\n' "$path" >&2
    exit 1
  fi
done

stage=$(sudo -n mktemp -d /run/networking-ids-incidents-install.XXXXXX)
account_created=false
code_created=false
state_created=false
config_created=false
service_installed=false
timer_installed=false
installed=false
cleanup() {
  local failed=0 module
  if [[ $installed == false ]]; then
    if [[ $timer_installed == true ]]; then
      sudo -n systemctl stop "$timer" || failed=1
      sudo -n rm -f -- "/etc/systemd/system/$timer" || failed=1
    fi
    if [[ $service_installed == true ]]; then
      sudo -n systemctl stop "$service" || failed=1
      sudo -n rm -f -- "/etc/systemd/system/$service" || failed=1
    fi
    if [[ $service_installed == true || $timer_installed == true ]]; then
      sudo -n systemctl daemon-reload || failed=1
    fi
    if [[ $state_created == true ]]; then
      sudo -n rm -f -- "$database" "$database-journal" "$database-wal" "$database-shm" || failed=1
      sudo -n rmdir -- "$state_dir" || failed=1
    fi
    if [[ $config_created == true ]]; then
      sudo -n rm -f -- "$config_dir/hosts.json" || failed=1
      sudo -n rmdir -- "$config_dir" || failed=1
    fi
    if [[ $code_created == true ]]; then
      for module in "${modules[@]}" process_incident_snapshots.sh; do
        sudo -n rm -f -- "$code_dir/$module" || failed=1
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
  sudo -n rm -f -- "$stage/$service" "$stage/$timer" "$stage/hosts.json" || failed=1
  sudo -n rmdir -- "$stage" || failed=1
  if (( failed )); then
    printf 'Installer cleanup was incomplete. Inspect %s and %s.\n' "$service" "$timer" >&2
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
  printf 'The incident processor account has unexpected supplementary groups.\n' >&2
  exit 1
fi
sudo -n mkdir -m 0755 -- "$code_dir"
code_created=true
for module in "${modules[@]}"; do
  sudo -n install -o root -g root -m 0644 -- "$project_dir/$module" "$code_dir/$module"
done
sudo -n install -o root -g root -m 0644 -- "$project_dir/deploy/process_incident_snapshots.sh" "$code_dir/"
sudo -n mkdir -m 0700 -- "$state_dir"
state_created=true
sudo -n chown "$account:$account" -- "$state_dir"
sudo -n mkdir -m 0750 -- "$config_dir"
config_created=true
sudo -n chgrp "$account" -- "$config_dir"
python3 -B -c 'import json, socket; print(json.dumps({"127.0.0.1": socket.gethostname()}))' |
  sudo -n tee "$stage/hosts.json" > /dev/null
sudo -n install -o root -g "$account" -m 0640 -- "$stage/hosts.json" "$config_dir/hosts.json"

sudo -n install -o root -g root -m 0644 -- "$project_dir/deploy/$service" "$project_dir/deploy/$timer" "$stage/"
sudo -n systemd-analyze verify "$stage/$service" "$stage/$timer"
sudo -n install -o root -g root -m 0644 -- "$stage/$service" "/etc/systemd/system/$service"
service_installed=true
sudo -n install -o root -g root -m 0644 -- "$stage/$timer" "/etc/systemd/system/$timer"
timer_installed=true
sudo -n systemctl daemon-reload

if ! lab_report=$(bash "$project_dir/run_live_incident_lab.sh" --print-incident-id); then
  printf '%s\n' "$lab_report" >&2
  exit 1
fi
printf '%s\n' "$lab_report"
incident_id=$(awk '/^Incident ID: / {print $3}' <<< "$lab_report")
if [[ ! $incident_id =~ ^incident-[0-9a-f]{64}$ ]]; then
  printf 'Could not identify the controlled incident.\n' >&2
  exit 1
fi

count_expected_incident() {
  sudo -n -u "$account" -- /usr/bin/python3 -B -I -c '
import sqlite3
import sys
from pathlib import Path

path = Path(sys.argv[1])
if not path.is_file():
    raise SystemExit(1)
with sqlite3.connect(path.as_uri() + "?mode=ro", uri=True) as database:
    count, = database.execute("SELECT count(*) FROM incidents WHERE incident_id = ?", (sys.argv[2],)).fetchone()
print(count)
' "$database" "$incident_id"
}

sudo -n systemctl start "$timer"
printf 'Waiting for the timer to save the controlled incident.\n'
first_completed=
for ((attempt = 1; attempt <= 50; attempt++)); do
  if [[ $(systemctl show -p ActiveState --value "$service") == inactive ]] &&
      [[ $(systemctl show -p Result --value "$service") == success ]] &&
      saved=$(count_expected_incident) && [[ $saved == 1 ]]; then
    first_completed=$(systemctl show -p InactiveEnterTimestampMonotonic --value "$service")
    break
  fi
  sleep 0.5
done
if [[ ! $first_completed =~ ^[1-9][0-9]*$ ]]; then
  sudo -n journalctl -u "$service" -n 10 --no-pager >&2 || true
  printf 'The timer did not save the controlled incident.\n' >&2
  exit 1
fi

printf 'Waiting for a second timer pass to verify replay.\n'
for ((attempt = 1; attempt <= 50; attempt++)); do
  second_completed=$(systemctl show -p InactiveEnterTimestampMonotonic --value "$service")
  if [[ $second_completed =~ ^[1-9][0-9]*$ && $second_completed != "$first_completed" ]] &&
      [[ $(systemctl show -p ActiveState --value "$service") == inactive ]] &&
      [[ $(systemctl show -p Result --value "$service") == success ]] &&
      [[ $(count_expected_incident) == 1 ]] &&
      [[ $(sudo -n stat -c '%U:%a' -- "$database") == "$account:600" ]]; then
    installed=true
    trap - EXIT
    cleanup
    printf 'Incident timer started and verified: two automatic passes, one copy of the test incident (boot start not enabled).\n'
    exit 0
  fi
  sleep 0.5
done

sudo -n journalctl -u "$service" -n 10 --no-pager >&2 || true
printf 'Could not verify the second timer pass and private incident database.\n' >&2
exit 1

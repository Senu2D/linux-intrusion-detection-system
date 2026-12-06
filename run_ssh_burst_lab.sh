#!/usr/bin/env bash
# Generate and verify five failed-password entries on the Kali VM's loopback.
set -euo pipefail
umask 077

if (( $# > 1 )) || [[ $# -eq 1 && $1 != --check-collector ]]; then
  printf 'Usage: bash run_ssh_burst_lab.sh [--check-collector]\n' >&2
  exit 2
fi

project_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
sudo -v
lab_dir=$(mktemp -d "$HOME/ids-ssh-burst.XXXXXX")
# A fresh unit name separates this run from earlier journal entries.
lab_unit="${lab_dir##*/}.service"
printf 'Lab files: %s\n' "$lab_dir"

cat > "$lab_dir/askpass" <<'EOF'
#!/bin/sh
printf '%s\n' 'wrong-test-password'
EOF
chmod 700 "$lab_dir/askpass"

sudo -n systemd-run --unit="$lab_unit" \
  --property=RuntimeDirectory=sshd --property=RuntimeMaxSec=5min \
  /usr/sbin/sshd -D -e -f /dev/null \
  -o ListenAddress=127.0.0.1 -p 2222 \
  -o 'DenyUsers=*' -o PasswordAuthentication=yes -o MaxAuthTries=6

cleanup() {
  rm -f -- "$lab_dir/askpass"
  sudo -n systemctl stop "$lab_unit" || printf 'Check whether %s stopped.\n' "$lab_unit" >&2
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Wait for this unit to report the expected listener before sending test traffic.
listener_ready=false
for ((attempt = 1; attempt <= 10; attempt++)); do
  if message=$(sudo -n journalctl -u "$lab_unit" --no-pager -o cat \
      --grep='^Server listening on 127\.0\.0\.1 port 2222\.$' -n 1) &&
      [[ $message == 'Server listening on 127.0.0.1 port 2222.' ]]; then
    listener_ready=true
    break
  fi
  sleep 0.5
done
if [[ $listener_ready == false ]]; then
  printf 'The lab listener did not become ready. Check the journal for %s.\n' "$lab_unit" >&2
  exit 1
fi

ssh_status=0
SSH_ASKPASS="$lab_dir/askpass" SSH_ASKPASS_REQUIRE=force \
  timeout 45s ssh -F /dev/null -p 2222 \
  -o UserKnownHostsFile="$lab_dir/known_hosts" -o GlobalKnownHostsFile=/dev/null \
  -o StrictHostKeyChecking=accept-new -o ConnectTimeout=5 \
  -o PreferredAuthentications=password -o NumberOfPasswordPrompts=5 \
  ids-lab-test@127.0.0.1 </dev/null || ssh_status=$?
if [[ $ssh_status -ne 255 ]]; then
  printf 'Expected the SSH client to reject the login (exit 255). Got %s.\n' "$ssh_status" >&2
  exit 1
fi

# Exit 255 alone could be a connection error. The verifier requires five log events.
sudo -n journalctl --sync
sudo -n journalctl -u "$lab_unit" --no-pager -o json \
  --output-fields=MESSAGE,_HOSTNAME > "$lab_dir/journal.jsonl"
python3 "$project_dir/ssh_journal_import.py" "$lab_dir/journal.jsonl" > "$lab_dir/events.jsonl"
python3 "$project_dir/verify_ssh_burst.py" "$lab_dir/events.jsonl"

if [[ ${1:-} == --check-collector ]]; then
  # Use the same fresh unit and the same database in two separate Python processes.
  collector=(python3 -B "$project_dir/ssh_journal_collector.py" --unit "$lab_unit"
    --db "$lab_dir/ssh.sqlite3" --sudo-journal --once)
  printf 'Collector first run:\n'
  first_summary=$("${collector[@]}")
  printf '%s\n' "$first_summary"
  if [[ $first_summary != *' | New failures: 5 | New alerts: 1' ]]; then
    printf 'Collector check failed: expected five new failures and one new alert.\n' >&2
    exit 1
  fi

  printf 'Collector restart:\n'
  restart_summary=$("${collector[@]}")
  printf '%s\n' "$restart_summary"
  if [[ $restart_summary != *' | New failures: 0 | New alerts: 0' ]]; then
    printf 'Collector check failed: expected zero new failures and alerts on restart.\n' >&2
    exit 1
  fi
  printf 'Collector restart check passed.\n'
fi

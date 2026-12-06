#!/usr/bin/env bash
# Verify the scoped reader with real logs from the Kali ssh.service unit.
set -euo pipefail
umask 077

source_ip=127.0.0.1
if [[ $# -eq 2 && $1 == --source ]]; then
  source_ip=$(python3 -B -c '
import sys
from ipaddress import IPv4Address

address = IPv4Address(sys.argv[1])
if not address.is_loopback:
    raise SystemExit("The lab source must be a loopback IPv4 address.")
print(address)
' "$2")
elif (( $# != 0 )); then
  printf 'Usage: bash run_scoped_ssh_lab.sh [--source LOOPBACK_IP]\n' >&2
  exit 2
fi

project_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
reader=/usr/local/sbin/ids-ssh-journal-reader
dropin_dir=/run/systemd/system/ssh.service.d
dropin="$dropin_dir/90-ids-loopback-lab.conf"
if (( EUID == 0 )); then
  printf 'Run this lab as your normal Kali user.\n' >&2
  exit 1
fi
if [[ -L $reader ]] || ! cmp -s -- "$project_dir/ssh_scoped_journal_reader.py" "$reader" ||
    [[ $(stat -c '%u:%a' -- "$reader") != '0:755' ]]; then
  printf 'Install the current scoped journal reader using the README first.\n' >&2
  exit 1
fi
socket_state=$(systemctl show -p ActiveState --value ssh.socket 2>/dev/null || true)
if [[ $(systemctl show -p ActiveState --value ssh.service) != inactive ]] ||
    [[ -n $socket_state && $socket_state != inactive ]] ||
    [[ -n $(systemctl show -p DropInPaths --value ssh.service) ]]; then
  printf 'The lab requires an inactive SSH service and socket, with no existing service overrides.\n' >&2
  exit 1
fi
if [[ -n $(ss -H -ltn 'sport = :2222') ]]; then
  printf 'Port 2222 is already in use.\n' >&2
  exit 1
fi

sudo -v
lab_dir=$(mktemp -d "$HOME/ids-ssh-service.XXXXXX")
printf 'Lab files: %s\n' "$lab_dir"
if sudo -n "$reader" --lookback-seconds=1 --unit=other.service > /dev/null 2> "$lab_dir/rejected.log" ||
    ! grep -q 'unrecognized arguments: --unit=other.service' "$lab_dir/rejected.log"; then
  cat "$lab_dir/rejected.log" >&2
  printf 'The scoped reader did not reject an alternate unit as expected.\n' >&2
  exit 1
fi

# Refuse to take over an existing runtime override directory.
sudo -n mkdir -- "$dropin_dir"
started=false
cleanup() {
  local failed=0
  if [[ $started == true ]]; then
    sudo -n systemctl stop ssh.service || failed=1
  fi
  sudo -n rm -f -- "$dropin" || failed=1
  sudo -n rmdir -- "$dropin_dir" || failed=1
  sudo -n systemctl daemon-reload || failed=1
  rm -f -- "$lab_dir/askpass"
  if (( failed )); then
    printf 'Lab cleanup was incomplete. Check ssh.service and %s.\n' "$dropin" >&2
    return 1
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# The runtime override uses an empty SSH config, a loopback address, and rejects every account.
sudo -n tee "$dropin" > /dev/null <<'EOF'
[Service]
Type=exec
Restart=no
RuntimeDirectory=sshd
RuntimeMaxSec=75s
TimeoutStartSec=10s
ExecStartPre=
ExecStartPre=/usr/sbin/sshd -t -f /dev/null
ExecStart=
ExecStart=/usr/sbin/sshd -D -e -f /dev/null -o ListenAddress=127.0.0.1 -p 2222 -o DenyUsers=* -o PasswordAuthentication=yes -o MaxAuthTries=6
StandardError=journal
EOF
sudo -n systemctl daemon-reload
started=true
sudo -n systemctl start ssh.service
invocation=$(systemctl show -p InvocationID --value ssh.service)
if [[ ! $invocation =~ ^[0-9a-f]{32}$ ]]; then
  printf 'Could not read the SSH service invocation ID.\n' >&2
  exit 1
fi

for ((attempt = 1; attempt <= 30; attempt++)); do
  listener=$(ss -H -ltn 'sport = :2222')
  if [[ -n $listener ]]; then
    break
  fi
  sleep 0.2
done
if [[ $(awk '{print $4}' <<< "$listener") != '127.0.0.1:2222' ]]; then
  printf 'Expected exactly one SSH listener, bound to loopback port 2222.\n' >&2
  exit 1
fi

cat > "$lab_dir/askpass" <<'EOF'
#!/bin/sh
printf '%s\n' 'wrong-test-password'
EOF
chmod 700 "$lab_dir/askpass"
ssh_status=0
SSH_ASKPASS="$lab_dir/askpass" SSH_ASKPASS_REQUIRE=force \
  timeout 25s ssh -F /dev/null -b "$source_ip" -p 2222 \
    -o UserKnownHostsFile="$lab_dir/known_hosts" -o GlobalKnownHostsFile=/dev/null \
    -o StrictHostKeyChecking=accept-new -o ConnectTimeout=5 \
    -o PreferredAuthentications=password -o NumberOfPasswordPrompts=5 \
    ids-lab-test@127.0.0.1 </dev/null || ssh_status=$?
if [[ $ssh_status -ne 255 ]]; then
  printf 'Expected the test login to be denied.\n' >&2
  exit 1
fi

sudo -n journalctl --sync
collector=(python3 -B "$project_dir/ssh_journal_collector.py" --scoped-journal --invocation "$invocation" \
  --db "$lab_dir/ssh.sqlite3" --once)
first=$("${collector[@]}")
printf '%s\n' "$first"
if [[ $first != *' | New failures: 5 | New alerts: 1' ]] ||
    [[ $(stat -c %u -- "$lab_dir/ssh.sqlite3") != "$EUID" ]]; then
  printf 'Expected five failures, one alert, and a database owned by the normal user.\n' >&2
  exit 1
fi
restarted=$("${collector[@]}")
printf '%s\n' "$restarted"
if [[ $restarted != *' | New failures: 0 | New alerts: 0' ]]; then
  printf 'Expected no duplicate failures or alerts after restart.\n' >&2
  exit 1
fi
trap - EXIT
cleanup
printf 'Scoped ssh.service check passed: 5 failures, 1 alert, no duplicates on restart.\n'

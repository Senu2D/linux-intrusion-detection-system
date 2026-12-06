#!/usr/bin/env bash
# Verify non-interactive SSH collection with a disposable, narrowly authorized account.
set -euo pipefail
umask 077

project_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
account=ids-ssh-lab
reader=/usr/local/sbin/ids-ssh-journal-reader
modules=(ssh_journal_collector.py ssh_journal_import.py ssh_detector.py auth_events.py)

if (( EUID == 0 )); then
  printf 'Run this lab as your normal Kali user.\n' >&2
  exit 1
fi
if getent passwd "$account" > /dev/null || getent group "$account" > /dev/null; then
  printf 'The lab account or group already exists. Inspect it before running this lab.\n' >&2
  exit 1
fi

# Generate fresh regular-service evidence using the already verified loopback lab.
bash "$project_dir/run_scoped_ssh_lab.sh"
sudo -v
invocation=$(sudo -n journalctl --system --unit=ssh.service --invocation=0 --no-pager -o json \
  --grep='^Failed password for invalid user ids-lab-test ' -n 1 \
  --output-fields=_SYSTEMD_INVOCATION_ID | python3 -B -c '
import json
import sys

record = json.load(sys.stdin)
print(record["_SYSTEMD_INVOCATION_ID"])
')
if [[ ! $invocation =~ ^[0-9a-f]{32}$ ]]; then
  printf 'Could not identify the SSH lab invocation.\n' >&2
  exit 1
fi

lab_dir=$(sudo -n mktemp -d /run/networking-ids-ssh-lab.XXXXXX)
suffix=${lab_dir##*.}
sudoers_file="/etc/sudoers.d/90-networking-ids-ssh-lab-$suffix"
account_created=false
rule_installed=false
cleanup() {
  local failed=0 module
  if [[ $rule_installed == true ]]; then
    sudo -n rm -f -- "$sudoers_file" || failed=1
  fi
  if [[ $account_created == true ]]; then
    sudo -n userdel -- "$account" || failed=1
    if getent group "$account" > /dev/null; then
      sudo -n groupdel -- "$account" || failed=1
    fi
  fi
  sudo -n rm -f -- "$lab_dir/sudoers" "$lab_dir/state/ssh.sqlite3" \
    "$lab_dir/state/ssh.sqlite3-journal" "$lab_dir/state/ssh.sqlite3-shm" \
    "$lab_dir/state/ssh.sqlite3-wal" || failed=1
  for module in "${modules[@]}"; do
    sudo -n rm -f -- "$lab_dir/$module" || failed=1
  done
  if [[ -d $lab_dir/state ]]; then
    sudo -n rmdir -- "$lab_dir/state" || failed=1
  fi
  sudo -n rmdir -- "$lab_dir" || failed=1
  if (( failed )); then
    printf 'Unattended lab cleanup was incomplete. Inspect %s, %s, and %s.\n' \
      "$account" "$sudoers_file" "$lab_dir" >&2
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
  printf 'The lab account has unexpected supplementary groups.\n' >&2
  exit 1
fi

sudo -n chmod 0755 -- "$lab_dir"
for module in "${modules[@]}"; do
  sudo -n install -o root -g root -m 0644 -- "$project_dir/$module" "$lab_dir/$module"
done
sudo -n install -d -o "$account" -g "$account" -m 0700 -- "$lab_dir/state"

# Only the installed reader may run as root. Its own parser limits arguments and journal scope.
printf '%s ALL=(root) NOPASSWD: NOSETENV: %s\n' "$account" "$reader" | \
  sudo -n tee "$lab_dir/sudoers" > /dev/null
sudo -n chmod 0440 -- "$lab_dir/sudoers"
sudo -n visudo -cf "$lab_dir/sudoers"
if sudo -n test -e "$sudoers_file"; then
  printf 'The temporary sudoers path already exists.\n' >&2
  exit 1
fi
sudo -n install -o root -g root -m 0440 -- "$lab_dir/sudoers" "$sudoers_file"
rule_installed=true

as_account=(sudo -n -u "$account" -- /usr/bin/sudo -n --)
if "${as_account[@]}" /usr/bin/true || "${as_account[@]}" /usr/bin/journalctl --system --lines=0; then
  printf 'Permission check failed: the account can elevate an unrelated command.\n' >&2
  exit 1
fi
if reader_error=$("${as_account[@]}" "$reader" --lookback-seconds=1 --unit=other.service 2>&1); then
  printf 'Permission check failed: the reader accepted another service.\n' >&2
  exit 1
fi
if [[ $reader_error != *'unrecognized arguments: --unit=other.service'* ]]; then
  printf 'Expected the reader to reject the alternate unit. Got: %s\n' "$reader_error" >&2
  exit 1
fi

run_collector() {
  sudo -n systemd-run --quiet --wait --pipe --collect \
    --property="User=$account" --property="Group=$account" --property=Type=exec \
    --property=UMask=0077 --property=RuntimeMaxSec=25s \
    /usr/bin/python3 -B -E -s "$lab_dir/ssh_journal_collector.py" \
    --db "$lab_dir/state/ssh.sqlite3" --scoped-journal --invocation "$invocation" --once
}

first=$(run_collector)
printf '%s\n' "$first"
if [[ $first != *' | New failures: 5 | New alerts: 1' ]] ||
    [[ $(sudo -n stat -c '%U:%a' -- "$lab_dir/state/ssh.sqlite3") != "$account:600" ]]; then
  printf 'Expected five failures, one alert, and a private database owned by the lab account.\n' >&2
  exit 1
fi
restarted=$(run_collector)
printf '%s\n' "$restarted"
if [[ $restarted != *' | New failures: 0 | New alerts: 0' ]]; then
  printf 'Expected zero new failures and alerts on restart.\n' >&2
  exit 1
fi

trap - EXIT
cleanup
printf 'Unattended SSH check passed: scoped reader only, five failures, one alert, no duplicates.\n'

#!/usr/bin/env bash
# Install and start the SSH collector. Boot start remains a separate choice.
set -euo pipefail
umask 077

project_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
account=networking-ids-ssh
unit="$account.service"
unit_path="/etc/systemd/system/$unit"
code_dir="/usr/local/lib/$account"
state_dir="/var/lib/$account"
policy="/etc/sudoers.d/90-$account"
reader=/usr/local/sbin/ids-ssh-journal-reader
modules=(ssh_journal_collector.py ssh_journal_import.py ssh_detector.py auth_events.py)

if (( EUID == 0 || $# != 0 )); then
  printf 'Run bash install_ssh_collector_kali.sh as your normal Kali user.\n' >&2
  exit 1
fi
sudo -v
if [[ -L $reader ]] || ! cmp -s -- "$project_dir/ssh_scoped_journal_reader.py" "$reader" ||
    [[ $(stat -c '%u:%a' -- "$reader") != '0:755' ]]; then
  printf 'Install the current root-owned scoped reader using the README first.\n' >&2
  exit 1
fi
if getent passwd "$account" > /dev/null || getent group "$account" > /dev/null ||
    [[ $(systemctl show -p LoadState --value "$unit") != not-found ]]; then
  printf 'The service account, group, or systemd unit already exists. Inspect the existing installation.\n' >&2
  exit 1
fi
for path in "$unit_path" "$code_dir" "$state_dir" "$policy"; do
  if sudo -n test -e "$path" || sudo -n test -L "$path"; then
    printf 'Existing path requires review before install: %s\n' "$path" >&2
    exit 1
  fi
done

stage=$(sudo -n mktemp -d /run/networking-ids-ssh-install.XXXXXX)
account_created=false
code_created=false
policy_installed=false
unit_installed=false
state_created=false
installed=false
cleanup() {
  local failed=0 module
  if [[ $installed == false ]]; then
    if [[ $unit_installed == true ]]; then
      sudo -n systemctl stop "$unit" || failed=1
      sudo -n rm -f -- "$unit_path" || failed=1
      sudo -n systemctl daemon-reload || failed=1
    fi
    if [[ $policy_installed == true ]]; then
      sudo -n rm -f -- "$policy" || failed=1
    fi
    if [[ $state_created == true ]]; then
      sudo -n rm -f -- "$state_dir/ssh.sqlite3" "$state_dir/ssh.sqlite3-journal" \
        "$state_dir/ssh.sqlite3-shm" "$state_dir/ssh.sqlite3-wal" || failed=1
      sudo -n rmdir -- "$state_dir" || failed=1
    fi
    if [[ $code_created == true ]]; then
      for module in "${modules[@]}"; do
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
  sudo -n rm -f -- "$stage/sudoers" "$stage/$unit" || failed=1
  sudo -n rmdir -- "$stage" || failed=1
  if (( failed )); then
    printf 'Installer cleanup was incomplete. Inspect %s and its files before retrying.\n' "$unit" >&2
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
  printf 'The service account has unexpected supplementary groups.\n' >&2
  exit 1
fi

sudo -n mkdir -m 0755 -- "$code_dir"
code_created=true
for module in "${modules[@]}"; do
  sudo -n install -o root -g root -m 0644 -- "$project_dir/$module" "$code_dir/$module"
done
sudo -n mkdir -m 0700 -- "$state_dir"
state_created=true
sudo -n chown "$account:$account" -- "$state_dir"

printf '%s ALL=(root) NOPASSWD: NOSETENV: %s\n' "$account" "$reader" | \
  sudo -n tee "$stage/sudoers" > /dev/null
sudo -n chmod 0440 -- "$stage/sudoers"
sudo -n visudo -cf "$stage/sudoers"
sudo -n install -o root -g root -m 0440 -- "$stage/sudoers" "$policy"
policy_installed=true
sudo -n visudo -c

as_account=(sudo -n -u "$account" -- /usr/bin/sudo -n --)
"${as_account[@]}" "$reader" --lookback-seconds=1 > /dev/null
if "${as_account[@]}" /usr/bin/true || "${as_account[@]}" /usr/bin/journalctl --system --lines=0; then
  printf 'The service account can elevate an unrelated command. Installation stopped.\n' >&2
  exit 1
fi

sudo -n install -o root -g root -m 0644 -- "$project_dir/deploy/$unit" "$stage/$unit"
sudo -n systemd-analyze verify "$stage/$unit"
sudo -n install -o root -g root -m 0644 -- "$stage/$unit" "$unit_path"
unit_installed=true
sudo -n systemctl daemon-reload
sudo -n systemctl start "$unit"

wait_for_read() {
  local attempt invocation summary
  for ((attempt = 1; attempt <= 30; attempt++)); do
    invocation=$(systemctl show -p InvocationID --value "$unit")
    if [[ $invocation =~ ^[0-9a-f]{32}$ ]] && systemctl is-active --quiet "$unit" &&
        summary=$(sudo -n journalctl --unit="$unit" --invocation="$invocation" --no-pager \
          -o cat --grep='^Journal entries:' -n 1) && [[ $summary == 'Journal entries:'* ]]; then
      printf '%s\n' "$summary"
      return 0
    fi
    sleep 0.2
  done
  sudo -n journalctl --unit="$unit" -n 8 --no-pager >&2 || true
  printf 'The collector did not report a successful journal read.\n' >&2
  return 1
}

printf 'First service start:\n'
wait_for_read
if [[ $(sudo -n stat -c '%U:%a' -- "$state_dir/ssh.sqlite3") != "$account:600" ]]; then
  printf 'Expected a private database owned by the service account.\n' >&2
  exit 1
fi
database_identity=$(sudo -n stat -c '%d:%i' -- "$state_dir/ssh.sqlite3")
sudo -n systemctl restart "$unit"
printf 'After service restart:\n'
wait_for_read
if [[ $(sudo -n stat -c '%d:%i' -- "$state_dir/ssh.sqlite3") != "$database_identity" ]]; then
  printf 'Expected the restarted service to reuse its database file.\n' >&2
  exit 1
fi

installed=true
trap - EXIT
cleanup
printf 'Persistent SSH collector started and verified: %s (boot start not enabled).\n' "$unit"

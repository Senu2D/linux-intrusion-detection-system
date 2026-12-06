#!/usr/bin/env bash
# Check SSH collector restart across rotation in a dedicated journal namespace.
set -euo pipefail
umask 077

collector_access=(--sudo-journal)
check_unprivileged=false
check_handoff=false
check_capacity=false
if [[ ${1:-} == --check-unprivileged && $# -eq 1 ]]; then
  collector_access=()
  check_unprivileged=true
elif [[ ${1:-} == --check-handoff && $# -eq 1 ]]; then
  collector_access=()
  check_unprivileged=true
  check_handoff=true
elif [[ ${1:-} == --check-capacity && $# -eq 1 ]]; then
  collector_access=()
  check_unprivileged=true
  check_capacity=true
elif (( $# != 0 )); then
  printf 'Usage: bash run_ssh_rotation_lab.sh [--check-unprivileged | --check-handoff | --check-capacity]\n' >&2
  exit 2
fi

project_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
sudo -v
lab_dir=$(mktemp -d "$HOME/ids-ssh-rotation.XXXXXX")
namespace=${lab_dir##*/}
lab_unit="$namespace.service"
printf 'Lab files: %s\n' "$lab_dir"

cleanup() {
  if systemctl is-active --quiet "$lab_unit"; then
    sudo -n systemctl stop "$lab_unit" || true
  fi
  sudo -n systemctl stop "systemd-journald@$namespace.socket" \
    "systemd-journald-varlink@$namespace.socket" "systemd-journald@$namespace.service" || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

handoff=(python3 -B "$project_dir/verify_ssh_rotation_handoff.py" "$lab_dir")
if [[ $check_handoff == true ]]; then
  "${handoff[@]}" setup
fi

# Emit synthetic OpenSSH-style messages as the current user, through a real journal service.
sudo -n systemd-run --collect --unit="$lab_unit" \
  --property="LogNamespace=$namespace" --property="User=$(id -u)" \
  --property=Type=exec --property=RuntimeMaxSec=55s --property=StandardOutput=journal \
  /bin/bash -c '
    for port in 41000 41001 41002 41003; do
      printf "Failed password for invalid user ids-rotation-test from 127.0.0.1 port %s ssh2\n" "$port"
    done
    while [[ ! -f "$1/emit-fifth" ]]; do sleep 0.1; done
    printf "Failed password for invalid user ids-rotation-test from 127.0.0.1 port 41004 ssh2\n"
  ' bash "$lab_dir"

wait_for_failures() {
  local expected=$1 count attempt
  for ((attempt = 1; attempt <= 40; attempt++)); do
    count=$(sudo -n journalctl --namespace="$namespace" --unit="$lab_unit" --no-pager -o cat \
      --grep='^Failed password for invalid user ids-rotation-test ' | grep -c '^Failed password ' || true)
    if [[ $count == "$expected" ]]; then
      return 0
    fi
    sleep 0.2
  done
  printf 'Expected %s lab journal failures, saw %s.\n' "$expected" "${count:-0}" >&2
  return 1
}

collector=(python3 -B "$project_dir/ssh_journal_collector.py" --unit "$lab_unit" --namespace "$namespace"
  --db "$lab_dir/ssh.sqlite3" --once "${collector_access[@]}")
check_collector() {
  local expected=$1 summary
  if ! summary=$("${collector[@]}"); then
    printf 'Journal read failed. Check the collector error above.\n' >&2
    return 1
  fi
  printf '%s\n' "$summary"
  if [[ $summary != *" | $expected" ]]; then
    printf 'Expected collector counts: %s\n' "$expected" >&2
    return 1
  fi
}

wait_for_failures 4
if [[ $check_capacity == true ]]; then
  capacity=(python3 -B "$project_dir/verify_ssh_journal_capacity.py" "$lab_dir")
  "${capacity[@]}" 0
  check_collector 'New failures: 1 | New alerts: 0'
  "${capacity[@]}" 1 --check-only
  # Keep the queue full until the fifth journal entry has really arrived.
  touch "$lab_dir/emit-fifth"
  wait_for_failures 5
  "${capacity[@]}" 1
  for index in 2 3 4; do
    check_collector 'New failures: 1 | New alerts: 0'
    "${capacity[@]}" "$index"
  done
  check_collector 'New failures: 1 | New alerts: 1'
  "${capacity[@]}" 5
  check_collector 'New failures: 0 | New alerts: 0'
  "${capacity[@]}" 5 --final | tee "$lab_dir/ssh-capacity.json"
  printf 'SSH journal capacity check passed.\n'
  exit 0
fi
printf 'Before rotation:\n'
check_collector 'New failures: 4 | New alerts: 0'
if [[ $check_handoff == true ]]; then
  "${handoff[@]}" before
fi
# Keep the archived journal available so the collector can find its exact checkpoint.
sudo -n journalctl --namespace="$namespace" --rotate
touch "$lab_dir/emit-fifth"
wait_for_failures 5
printf 'After rotation and restart:\n'
check_collector 'New failures: 1 | New alerts: 1'
if [[ $check_handoff == true ]]; then
  "${handoff[@]}" after
fi
printf 'Second restart:\n'
check_collector 'New failures: 0 | New alerts: 0'
if [[ $check_handoff == true ]]; then
  "${handoff[@]}" replay | tee "$lab_dir/handoff.json"
fi
printf 'SSH journal rotation check passed.\n'
if [[ $check_unprivileged == true ]]; then
  printf 'SSH permission check passed: collector read the isolated journal without sudo.\n'
fi

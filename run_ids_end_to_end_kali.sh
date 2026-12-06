#!/usr/bin/env bash
# Reuse the existing controlled loopback lab, then verify the installed timer and dashboard.
set -euo pipefail
umask 077
project_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if [[ $EUID == 0 ]]; then
    echo 'Run this check as your normal Kali user.' >&2
    exit 1
fi
for unit in networking-ids-ssh.service networking-ids-tcp.service networking-ids-incidents.timer networking-ids-traffic.timer networking-ids-dashboard.service; do
    if ! systemctl is-active --quiet "$unit"; then
        echo "Start the installed component first: $unit" >&2
        exit 1
    fi
done
sudo -v
lab_dir=$(mktemp -d "$HOME/ids-acceptance.XXXXXX")
echo "Acceptance report directory: $lab_dir"
bash "$project_dir/run_live_incident_lab.sh" --print-incident-id | tee "$lab_dir/live-lab.log"
sudo cat /etc/networking-ids-dashboard/password |
    python3 -B "$project_dir/verify_ids_end_to_end.py" --lab-output "$lab_dir/live-lab.log" --report "$lab_dir/result.json"
echo 'IDS end-to-end check passed: live evidence, automatic incident, dashboard, JSON export, and replay.'
echo "Report: $lab_dir/result.json"

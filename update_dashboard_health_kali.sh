#!/usr/bin/env bash
# Update the existing dashboard while preserving its password and service configuration.
set -euo pipefail
project_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
app_dir=/usr/local/lib/networking-ids-dashboard
unit=networking-ids-dashboard.service
if [[ $EUID == 0 ]]; then
    echo 'Run this script as your normal Kali user.' >&2
    exit 1
fi
sudo -v
sudo systemctl is-active --quiet "$unit"
sudo test -f "$app_dir/incident_dashboard.py"
backup=$(sudo mktemp -d /run/ids-dashboard-update.XXXXXX)
had_health=0
had_traffic=0
if sudo test -f "$app_dir/traffic_summary.py"; then
    had_traffic=1
    sudo cp -- "$app_dir/traffic_summary.py" "$backup/"
fi
if sudo test -f "$app_dir/sensor_health.py"; then
    had_health=1
    sudo cp -- "$app_dir/sensor_health.py" "$backup/"
fi
sudo cp -- "$app_dir/incident_dashboard.py" "$backup/"
sudo cp -- "$app_dir/incident_store.py" "$backup/"
restore() {
    sudo cp -- "$backup/incident_dashboard.py" "$app_dir/"
    sudo cp -- "$backup/incident_store.py" "$app_dir/"
    if [[ $had_traffic == 1 ]]; then
        sudo cp -- "$backup/traffic_summary.py" "$app_dir/"
    else
        sudo rm -f -- "$app_dir/traffic_summary.py"
    fi
    if [[ $had_health == 1 ]]; then
        sudo cp -- "$backup/sensor_health.py" "$app_dir/"
    else
        sudo rm -f -- "$app_dir/sensor_health.py"
    fi
    sudo systemctl restart "$unit"
}
cleanup() {
    sudo rm -f -- "$backup/incident_dashboard.py" "$backup/incident_store.py" "$backup/sensor_health.py" "$backup/traffic_summary.py"
    sudo rmdir -- "$backup"
}
trap 'restore; cleanup' EXIT
sudo install -m 0644 -- "$project_dir/incident_dashboard.py" "$project_dir/incident_store.py" "$project_dir/sensor_health.py" "$project_dir/traffic_summary.py" "$app_dir/"
sudo systemctl restart "$unit"
sudo cat /etc/networking-ids-dashboard/password | python3 -B "$project_dir/verify_dashboard_health.py"
trap cleanup EXIT
echo 'Dashboard health check passed: TCP active -> inactive -> active; SSH collector and incident timer active.'

#!/usr/bin/env bash
# Add a periodic aggregate exporter to an existing Kali dashboard installation.
set -euo pipefail
project_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
app_dir=/usr/local/lib/networking-ids-dashboard
if [[ $EUID == 0 ]]; then
    echo 'Run this script as your normal Kali user.' >&2
    exit 1
fi
sudo -v
sudo systemctl is-active --quiet networking-ids-dashboard.service
sudo systemctl is-active --quiet networking-ids-tcp.service
sudo -u networking-ids-tcp test -r /var/lib/networking-ids-tcp/tcp.sqlite3

# Validate imports before replacing the installed dashboard.
cd -- "$project_dir"
python3 -B -c 'import incident_dashboard, traffic_summary'
sudo install -m 0644 -- "$project_dir/traffic_summary.py" "$project_dir/sensor_health.py" "$project_dir/incident_dashboard.py" "$project_dir/incident_store.py" "$project_dir/incident_dashboard.css" "$app_dir/"
sudo install -m 0644 -- "$project_dir/deploy/networking-ids-traffic.service" "$project_dir/deploy/networking-ids-traffic.timer" /etc/systemd/system/
sudo systemd-analyze verify /etc/systemd/system/networking-ids-traffic.service /etc/systemd/system/networking-ids-traffic.timer
sudo systemctl daemon-reload
sudo systemctl start networking-ids-traffic.service
sudo systemctl start networking-ids-traffic.timer
sudo systemctl restart networking-ids-dashboard.service
sudo cat /etc/networking-ids-dashboard/password | python3 -B "$project_dir/verify_dashboard_traffic.py"
echo 'Dashboard traffic check passed: controlled SYNs counted; source, destination port, and latest observation displayed.'

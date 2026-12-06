#!/usr/bin/env bash
# Update the dashboard and store reader together so their function arguments match.
set -euo pipefail
if [[ $# -gt 1 || (${1:-} != "" && ${1:-} != "--check-history" && ${1:-} != "--check-export" && ${1:-} != "--check-hosts") ]]; then
    echo 'Usage: bash update_dashboard_filters_kali.sh [--check-history|--check-export|--check-hosts]' >&2
    exit 1
fi
project_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
app_dir=/usr/local/lib/networking-ids-dashboard
if [[ $EUID == 0 ]]; then
    echo 'Run this script as your normal Kali user.' >&2
    exit 1
fi
sudo -v
sudo systemctl is-active --quiet networking-ids-dashboard.service
backup=$(sudo mktemp -d /run/ids-filter-update.XXXXXX)
files=(incident_dashboard.py incident_store.py incident_dashboard.css)
for file in "${files[@]}"; do
    sudo cp -- "$app_dir/$file" "$backup/"
done
rollback() {
    for file in "${files[@]}"; do
        sudo cp -- "$backup/$file" "$app_dir/"
    done
    sudo systemctl restart networking-ids-dashboard.service
}
cleanup() {
    for file in "${files[@]}"; do
        sudo rm -f -- "$backup/$file"
    done
    sudo rmdir -- "$backup"
}
trap 'rollback; cleanup' EXIT
for file in "${files[@]}"; do
    sudo install -m 0644 -- "$project_dir/$file" "$app_dir/"
done
sudo systemctl restart networking-ids-dashboard.service
sudo cat /etc/networking-ids-dashboard/password | python3 -B "$project_dir/verify_dashboard_filters.py" "$@"
if [[ ${1:-} == "--check-history" ]]; then
    # Test multiple pages in a temporary database, keeping the real incident history intact.
    (
        cd -- "$project_dir"
        python3 -B -m unittest -q test_incident_dashboard.DashboardTests.test_history_pages_keep_tied_timestamps_and_survive_new_inserts
    )
fi
trap cleanup EXIT
echo 'Dashboard filter check passed: source, host, combined filters, empty results, and incident details.'
if [[ ${1:-} == "--check-history" ]]; then
    echo 'Dashboard history check passed: live UTC time filters and isolated older-page navigation.'
fi
if [[ ${1:-} == "--check-export" || ${1:-} == "--check-hosts" ]]; then
    echo 'Dashboard export check passed: authenticated JSON download, both evidence sets, stable replay.'
fi
if [[ ${1:-} == "--check-hosts" ]]; then
    echo 'Dashboard hosts check passed: saved host, incident count, host link, and authenticated access.'
fi

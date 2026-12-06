#!/usr/bin/env bash
# Point the existing traffic exporter at the same TCP pipeline as the dashboard.
set -euo pipefail

unit=networking-ids-traffic.service
source_db=/var/lib/networking-ids-tcp-preview/tcp.sqlite3
dropin_dir="/etc/systemd/system/$unit.d"
dropin="$dropin_dir/90-receipt-preview.conf"
staged=$(mktemp)
changed=0
verified=0

finish() {
    local status=$?
    rm -f -- "$staged"
    if (( changed && ! verified )); then
        if ! sudo -n rm -f -- "$dropin" ||
           ! sudo -n systemctl daemon-reload ||
           ! sudo -n systemctl restart "$unit"; then
            printf 'Traffic exporter rollback failed. Inspect %s and %s.\n' "$dropin" "$unit" >&2
            return 1
        fi
    fi
    return "$status"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

sudo -v
if sudo -n test -e "$dropin" || sudo -n test -L "$dropin"; then
    printf 'Traffic exporter override already exists. Inspect it before proceeding.\n' >&2
    exit 1
fi
systemctl show networking-ids-dashboard.service -p ExecStart --value |
    grep -Fq -- '--db /var/lib/networking-ids-receipt-preview/incidents.sqlite3'
sudo -n -u networking-ids-tcp -- /usr/bin/test -r "$source_db"

cat > "$staged" <<'EOF'
[Unit]
After=networking-ids-tcp-spool-drain.service

[Service]
ExecStart=
ExecStart=/usr/bin/python3 -B /usr/local/lib/networking-ids-dashboard/traffic_summary.py --db /var/lib/networking-ids-tcp-preview/tcp.sqlite3 --output /var/lib/networking-ids-traffic/summary.json
ReadOnlyPaths=/var/lib/networking-ids-tcp-preview
EOF

sudo -n install -d -o root -g root -m 0755 "$dropin_dir"
changed=1
sudo -n install -o root -g root -m 0644 "$staged" "$dropin"
sudo -n systemctl daemon-reload
started=$(date +%s)
sudo -n systemctl restart "$unit"
systemctl show "$unit" -p ExecStart --value | grep -Fq -- "--db $source_db"
sudo -n -u networking-ids-incidents -- /usr/bin/python3 -B - "$started" <<'PY'
import json
import sys
from datetime import datetime
from pathlib import Path

snapshot = json.loads(Path("/var/lib/networking-ids-traffic/summary.json").read_bytes())
generated = datetime.fromisoformat(snapshot["generated_at"])
if generated.tzinfo is None or generated.timestamp() < int(sys.argv[1]):
    raise SystemExit("Traffic exporter did not produce a new snapshot")
if type(snapshot["total"]) is not int or snapshot["total"] < 0:
    raise SystemExit("Traffic snapshot has an invalid retained total")
print("Traffic exporter verified: preview TCP source and fresh readable snapshot.")
PY
verified=1

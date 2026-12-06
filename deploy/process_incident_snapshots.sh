#!/usr/bin/env bash
# Root arranges private handoff files; each Python process runs under its own account.
set -euo pipefail
umask 077

code=/usr/local/lib/networking-ids-incidents
host_map=/etc/networking-ids-incidents/hosts.json
database=/var/lib/networking-ids-incidents/incidents.sqlite3
account=networking-ids-incidents

# systemd creates and removes the root-owned runtime directory for each run.
snapshot_dir=$(/usr/bin/mktemp -d /run/networking-ids-incidents/snapshot.XXXXXX)

as_account() {
  local user=$1
  shift
  /usr/bin/setpriv --reuid="$user" --regid="$user" --clear-groups --no-new-privs -- "$@"
}

as_account networking-ids-tcp /usr/bin/python3 -B -E -s "$code/collector_evidence_export.py" \
  tcp /var/lib/networking-ids-tcp/tcp.sqlite3 > "$snapshot_dir/tcp.jsonl"
as_account networking-ids-ssh /usr/bin/python3 -B -E -s "$code/collector_evidence_export.py" \
  ssh /var/lib/networking-ids-ssh/ssh.sqlite3 > "$snapshot_dir/ssh.json"

# The processor can read the exports but cannot replace the root-owned handoff files.
/usr/bin/chgrp -- "$account" "$snapshot_dir" "$snapshot_dir/tcp.jsonl" "$snapshot_dir/ssh.json"
/usr/bin/chmod 0640 -- "$snapshot_dir/tcp.jsonl" "$snapshot_dir/ssh.json"
/usr/bin/chmod 0750 -- "$snapshot_dir"
/usr/bin/chgrp -- "$account" /run/networking-ids-incidents
/usr/bin/chmod 0710 -- /run/networking-ids-incidents

as_account "$account" /usr/bin/python3 -B -E -s "$code/stored_incident_pipeline.py" \
  --tcp "$snapshot_dir/tcp.jsonl" --ssh "$snapshot_dir/ssh.json" --host-map "$host_map" --db "$database"

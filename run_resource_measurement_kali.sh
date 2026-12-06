#!/usr/bin/env bash
# Read existing kernel counters while the installed IDS handles a bounded loopback workload.
set -euo pipefail
umask 077
project_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
report_dir=$(mktemp -d "$HOME/ids-resource-measurement.XXXXXX")
echo "Resource report directory: $report_dir"
python3 -B "$project_dir/measure_ids_resources.py" --output-dir "$report_dir"

#!/usr/bin/env bash
# Profile short jobs to completion while temporarily pausing their original timers.
set -euo pipefail
umask 077
project_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
exec 9>"$HOME/.ids-periodic-measurement.lock"
if ! flock -n 9; then
    echo 'A periodic-job measurement is already running.' >&2
    exit 1
fi
sudo -v
report_dir=$(mktemp -d "$HOME/ids-periodic-measurement.XXXXXX")
python3 -B "$project_dir/measure_periodic_jobs.py" --output-dir "$report_dir"

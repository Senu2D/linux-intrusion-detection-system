#!/usr/bin/env bash
# Compare explicit offline settings against identical labelled synthetic data.
set -euo pipefail
umask 077
project_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
report_dir=$(mktemp -d "$HOME/ids-detection-comparison.XXXXXX")
python3 -B "$project_dir/compare_detection_settings.py" --output "$report_dir/result.json"

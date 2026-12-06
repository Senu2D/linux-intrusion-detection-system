#!/usr/bin/env bash
# Evaluate saved synthetic activity using the normal Python parsers and rules.
set -euo pipefail
umask 077
project_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
report_dir=$(mktemp -d "$HOME/ids-detection-evaluation.XXXXXX")
python3 -B "$project_dir/evaluate_detection.py" --output "$report_dir/result.json"

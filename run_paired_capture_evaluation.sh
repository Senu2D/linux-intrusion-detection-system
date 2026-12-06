#!/usr/bin/env bash
# Collect and score the frozen six-condition experiment in Kali.
set -euo pipefail
umask 077
if (( $# != 0 )); then
  printf 'Usage: bash run_paired_capture_evaluation.sh\n' >&2
  exit 2
fi
project_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
exec python3 -B "$project_dir/paired_capture_evaluation.py"

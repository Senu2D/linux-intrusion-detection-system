#!/usr/bin/env bash
# Run only the unscored pilot; Python handles cleanup and private evidence files.
set -euo pipefail
umask 077
if (( $# != 0 )); then
  printf 'Usage: bash run_paired_capture_pilot.sh\n' >&2
  exit 2
fi
project_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
exec python3 -B "$project_dir/paired_capture_pilot.py" --pilot

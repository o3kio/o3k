#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
source "$ROOT_DIR/tests/ea-qualification/data-disk-serial.sh"

declare -A seen=()
for letter in a b c d; do
  serial="$(o3k_ea_data_disk_serial ea-run-2026 "$letter")"
  [[ "$serial" =~ ^[a-d][0-9a-f]{19}$ ]] || {
    echo "serial is not exactly 20 lowercase hexadecimal bytes: $serial" >&2
    exit 1
  }
  [[ -z "${seen[$serial]:-}" ]] || {
    echo "two host identities generated the same data-disk serial" >&2
    exit 1
  }
  seen[$serial]="$letter"
  [[ "$serial" == "$(o3k_ea_data_disk_serial ea-run-2026 "$letter")" ]] || {
    echo "data-disk serial is not deterministic" >&2
    exit 1
  }
  [[ "$serial" != "$(o3k_ea_data_disk_serial ea-run-2027 "$letter")" ]] || {
    echo "data-disk serial did not bind the run identity" >&2
    exit 1
  }
done

long_run_id="$(printf '%064d' 0)"
[[ "$(o3k_ea_data_disk_serial "$long_run_id" d)" =~ ^d[0-9a-f]{19}$ ]] || {
  echo "maximum-length run ID did not produce a valid virtio serial" >&2
  exit 1
}
if o3k_ea_data_disk_serial "${long_run_id}0" d >/dev/null 2>&1; then
  echo "overlength run identity was accepted" >&2
  exit 1
fi

if o3k_ea_data_disk_serial ea-run-2026 e >/dev/null 2>&1; then
  echo "unsupported host identity was accepted" >&2
  exit 1
fi
if o3k_ea_data_disk_serial ../unsafe a >/dev/null 2>&1; then
  echo "unsafe run identity was accepted" >&2
  exit 1
fi

echo 'EA data-disk serial: PASS (stable, run/host-bound, unique, virtio-sized)'

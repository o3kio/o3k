#!/usr/bin/env bash
set -Eeuo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
lab_script="$root/tests/ea-qualification/ea-testlab.sh"
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
functions="$(sed -n '/^ea_capacity_budget()/,/^validate_domain_uuid_plan()/p' "$lab_script" | sed '$d')"
[[ -n "$functions" ]] || { echo 'could not extract capacity admission helpers' >&2; exit 1; }
grep -Fq 'df --output=avail -k "$(storage_capacity_path)"' "$lab_script"
cat >"$tmp/run.sh" <<EOF
set -Eeuo pipefail
EA_LVM_DISK_GIB=24
EA_MIN_FREE_GIB=20
EA_IMAGE_ROOT="$tmp/image"
EA_POOL_ROOT="$tmp/image/run"
$functions
mkdir -p "$tmp/image/run"
[[ "\$(storage_capacity_path)" == "\$EA_POOL_ROOT" ]]
rmdir "$tmp/image/run"
[[ "\$(storage_capacity_path)" == "\$EA_IMAGE_ROOT" ]]
printf 'single=%s\n' "\$(ea_capacity_budget 1)"
printf 'three=%s\n' "\$(ea_capacity_budget 3)"
admit_capacity 1 45056 9216 83886080
admit_capacity 3 59392 23552 176160768
if admit_capacity 3 59391 23552 176160768; then exit 51; fi
if admit_capacity 3 59392 23551 176160768; then exit 52; fi
if admit_capacity 3 59392 23552 176160767; then exit 53; fi
EOF
output="$(bash "$tmp/run.sh" 2>&1)" || rc=$?
rc="${rc:-0}"
[[ "$rc" -eq 0 ]] || { printf '%s\n' "$output" >&2; exit "$rc"; }
grep -Fq 'single=45056 9216 80' <<<"$output"
grep -Fq 'three=59392 23552 168' <<<"$output"
[[ "$(grep -c 'capacity admission PASS' <<<"$output")" == 2 ]]
[[ "$(grep -c 'capacity admission FAIL' <<<"$output")" == 3 ]]
echo 'EA host capacity reserve admission: PASS'

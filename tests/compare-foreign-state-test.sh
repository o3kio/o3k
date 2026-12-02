#!/usr/bin/env bash
set -Eeuo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
printf '%s\n' 'lvm=sentinel' 'db=sentinel' 'dump=create table sentinel;' >"$tmp/before"
cp -- "$tmp/before" "$tmp/after"
python3 "$root/tests/compare-foreign-state.py" "$tmp/before" "$tmp/after" >/dev/null
printf '%s\n' 'changed' >>"$tmp/after"
if python3 "$root/tests/compare-foreign-state.py" "$tmp/before" "$tmp/after" >/dev/null 2>&1; then
  echo 'changed foreign state was accepted' >&2
  exit 1
fi
echo 'foreign-state comparison test: PASS'

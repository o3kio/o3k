#!/usr/bin/env bash
set -Eeuo pipefail
[[ $# -eq 3 ]] || { echo 'usage: storage-locality.sh POOL POOL_UUID POOL_ROOT' >&2; exit 2; }
pool=$1; expected_uuid=$2; expected_root=$3
[[ $pool =~ ^[A-Za-z0-9_.-]+$ && $expected_uuid =~ ^[0-9a-fA-F-]{36}$ && $expected_root =~ ^/[A-Za-z0-9._/-]+$ ]] || exit 2
[[ -d $expected_root && ! -L $expected_root ]] || { echo 'campaign pool root is not a real directory' >&2; exit 1; }
command -v virsh >/dev/null
actual_uuid=$(virsh pool-uuid "$pool")
[[ $actual_uuid == "$expected_uuid" ]] || { echo 'pool UUID mismatch' >&2; exit 1; }
virsh pool-info "$pool" >/dev/null
virsh pool-list --name | awk -v wanted="$pool" '$0 == wanted { found=1 } END { exit !found }' || {
  echo 'storage pool is not active' >&2
  exit 1
}
actual_root=$(virsh pool-dumpxml "$pool" | python3 -c 'import sys,xml.etree.ElementTree as E
r=E.parse(sys.stdin).getroot(); p=[n.text for n in r.findall("./target/path")]
print(p[0] if len(p)==1 and p[0] is not None else "")')
[[ $actual_root =~ ^/[A-Za-z0-9._/-]+$ && -d $actual_root && ! -L $actual_root ]] || { echo 'pool target is not a real directory' >&2; exit 1; }
canonical_expected=$(realpath -e -- "$expected_root")
canonical_actual=$(realpath -e -- "$actual_root")
[[ $canonical_actual == "$canonical_expected" ]] || { echo 'pool root mismatch' >&2; exit 1; }
printf '%s\n' "{\"status\":\"verified\",\"pool\":\"$pool\",\"pool_uuid\":\"$actual_uuid\",\"pool_root\":\"$canonical_actual\"}"

#!/usr/bin/env bash
set -Eeuo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
script="$root/tests/ea-qualification/ea-three-host-qualification.sh"
bash -n "$script"
grep -Fq 'resource provider list' "$script"
grep -Fq 'compute service list' "$script"
grep -Fq 'endpoint list' "$script"
grep -Fq 'EA_EXPECTED_PROVIDERS' "$script"
grep -Fq 'EA_EXPECTED_HOSTS' "$script"
grep -Fq 'verify_compute_topology' "$script"
grep -Fq 'EA_PLACEMENT_ROOT_PROVIDER_ID' "$script"
grep -Fq 'exactly the expected two compute providers' "$script"
grep -Fq 'exactly two expected compute providers are required for the RC2 topology' "$script"
grep -Fq 'length == 2' "$script"
grep -Fq '"nova-compute"' "$script"
grep -Fq 'expected provider identities must be distinct' "$script"
grep -Fq 'Placement provider inventory is missing an identity or generation' "$script"
grep -Fq 'missing or duplicating an expected canonical ID' "$script"
grep -Fq 'resource provider inventory list' "$script"
grep -Fq 'resource provider usage show' "$script"
grep -Fq 'usage-' "$script"
if grep -Eq 'exactly three expected providers|length >= 3|length >= 2|fewer than three enabled/up compute|fewer than three distinct enabled/up compute' "$script"; then
  echo 'RC2 evidence must match the accepted one-controller/two-compute topology' >&2
  exit 1
fi
grep -Fq 'EA_REQUIRED_RESOURCE_CLASSES' "$script"
grep -Fq 'invalid, zero, or malformed inventory' "$script"
grep -Fq 'missing, invalid, or over-capacity usage' "$script"
if grep -Eq 'server (create|delete)|volume (create|delete)|resource provider (set|delete)|compute service (set|delete)' "$script"; then
  echo 'three-host qualification must remain read-only' >&2
  exit 1
fi
echo 'three-host qualification contract passed'

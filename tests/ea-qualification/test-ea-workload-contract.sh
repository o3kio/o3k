#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
script="$root/tests/ea-qualification/ea-workload.sh"
bash -n "$script"
grep -Fq 'O3K_CINDER_ENDPOINT' "$script"
grep -Fq 'EA_ATTACHMENT_RACE' "$script"
grep -Fq 'X-Auth-Token' "$script"
if grep -Eq 'openstack volume (create|show|delete|list)' "$script"; then exit 1; fi
if grep -Eq 'token issue[^;]*\.json' "$script"; then exit 1; fi
echo 'EA workload contract: PASS'

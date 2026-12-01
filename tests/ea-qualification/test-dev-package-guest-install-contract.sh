#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
script="$root/tests/ea-qualification/dev-package-guest-install.sh"
bash -n "$script"
grep -Fq 'installation-identity.json' "$script"
grep -Fq 'remote_user=${EA_GUEST_USER:-eaoperator}' "$script"
grep -Fq 'invalid target or SSH user' "$script"
grep -Fq '"$remote_user@$target"' "$script"
grep -Fq '  - name: eaoperator' "$root/tests/ea-qualification/ea-testlab.sh"
grep -Fq 'systemctl is-active --quiet o3kd.service' "$script"
grep -Fq 'systemctl is-active --quiet o3k-compute.service' "$script"
grep -Fq 'systemctl is-active --quiet o3k-storage.service' "$script"
grep -Fq "runuser -u o3k -- psql" "$script"
grep -Fq '_sqlx_migrations' "$script"
grep -Fq 'o3k_storage_' "$script"
grep -Fq 'o3k_pool_' "$script"
grep -Fq 'doctor.json' "$script"
grep -Fq -- '--user USER' "$script"
grep -Fq '"$remote_user@$target"' "$script"
grep -Fq 'bundle manifest digest mismatch' "$script"
grep -Fq "re.fullmatch(r'[0-9a-f]{64}'" "$script"
if grep -Fq "overall_status" "$script"; then echo 'doctor aggregate status must not gate EA install' >&2; exit 1; fi
echo 'EA guest install direct readiness contract: PASS'

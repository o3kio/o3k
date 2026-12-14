#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
script="$root/tests/ea-qualification/dev-package-guest-install.sh"
bash -n "$script"
grep -Fq 'installation-identity.json' "$script"
grep -Fq 'remote_user=${EA_GUEST_USER:-eaoperator}' "$script"
grep -Fq 'invalid target or SSH user' "$script"
grep -Fq "invalid storage device" "$script"
grep -Fq 'invalid storage VG or thin pool' "$script"
grep -Fq 'invalid public-key digest' "$script"
grep -Fq '"$storage_device" =~ ^/dev/' "$script"
grep -Fq 'verify-campaign-storage-device.sh" "$domain" "$storage_device"' "$script"
grep -Fq 'usermod, -aG, libvirt, eaoperator' "$root/tests/ea-qualification/ea-testlab.sh"
if grep -Fq 'usermod, -aG, libvirt, ea]' "$root/tests/ea-qualification/ea-testlab.sh"; then
  echo 'cloud-init must grant libvirt access to the provisioned account' >&2
  exit 1
fi
grep -Fq '"$storage_vg" =~ ^[A-Za-z0-9_.+~-]+$' "$script"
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
grep -Fq -- '--source-sha SHA --tree-id SHA' "$script"
grep -Fq '"$remote_user@$target"' "$script"
grep -Fq 'bundle manifest digest mismatch' "$script"
grep -Fq 'bundle manifest source binding mismatch' "$script"
grep -Fq "m.get('source_commit') != sys.argv[3]" "$script"
grep -Fq "m.get('source_tree') != sys.argv[4]" "$script"
grep -Fq "s['source_sha'] != sys.argv[3] or s['tree_id'] != sys.argv[4]" "$script"
grep -Fq "re.fullmatch(r'[0-9a-f]{64}'" "$script"
if grep -Fq "overall_status" "$script"; then echo 'doctor aggregate status must not gate EA install' >&2; exit 1; fi
# A failed attempt must clean up only the PostgreSQL cluster its own apt step
# created, or the next retry dies at ea-preflight on that side effect.
grep -Fq 'ea_pg_side_effect=1' "$script"
grep -Fq 'rc != 0 && ea_pg_side_effect == 1' "$script"
grep -Fq 'pg_dropcluster --stop' "$script"
grep -Fq 'select datname from pg_database order by datname' "$script"
echo 'EA guest install direct readiness contract: PASS'

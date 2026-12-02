#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
script="$root/tests/ea-qualification/dev-package-guest-install.sh"
bash -n "$script"
grep -Fq 'installation-identity.json' "$script"
grep -Fq 'cloud-init status --wait' "$script"
grep -Fq "cloud-init provisioning failed" "$script"
grep -Fq 'timeout --foreground --signal=TERM --kill-after=30s 30m cloud-init status --wait' "$script"
grep -Fq 'cloud-init provisioning timed out; guest retained for diagnosis' "$script"
grep -Fq 'seq 1 180' "$script"
grep -Fq -- '--connect-timeout 2 --max-time 10' "$script"
grep -Fq 'readiness failed after 360 seconds' "$script"
cloud_wait_line=$(grep -nF 'cloud-init status --wait' "$script" | head -1 | cut -d: -f1)
apt_line=$(grep -nF 'apt-get update' "$script" | head -1 | cut -d: -f1)
[[ "$cloud_wait_line" =~ ^[0-9]+$ && "$apt_line" =~ ^[0-9]+$ && "$cloud_wait_line" -lt "$apt_line" ]] || {
  echo 'cloud-init must settle before apt operations' >&2
  exit 1
}
grep -Fq 'systemctl is-active --quiet o3kd.service' "$script"
grep -Fq 'systemctl is-active --quiet o3k-compute.service' "$script"
grep -Fq 'systemctl is-active --quiet o3k-storage.service' "$script"
grep -Fq "runuser -u o3k -- psql" "$script"
grep -Fq '_sqlx_migrations' "$script"
grep -Fq 'o3k_storage_' "$script"
grep -Fq 'o3k_pool_' "$script"
grep -Fq 'doctor.json' "$script"
grep -Fq -- '--user USER' "$script"
grep -Fq '"$ssh_user@$target"' "$script"
grep -Fq 'bundle manifest digest mismatch' "$script"
grep -Fq "re.fullmatch(r'[0-9a-f]{64}'" "$script"
if grep -Fq "overall_status" "$script"; then echo 'doctor aggregate status must not gate EA install' >&2; exit 1; fi
echo 'EA guest install direct readiness contract: PASS'

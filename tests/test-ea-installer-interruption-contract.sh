#!/usr/bin/env bash
set -Eeuo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
script="$root/tests/ea-installer-interruption-prereq.sh"
installer="$root/packaging/install.sh"
grep -Fq 'verify-release-bundle.sh' "$script"
grep -Fq 'authorized_disposable=true' "$script"
grep -Fq 'canonical_device=' "$script"
grep -Fq 'stable_id=' "$script"
grep -Fq 'existing_vg_uuid=' "$installer"
grep -Fq 'existing_pool_uuid=' "$installer"
grep -Fq 'refusing ambiguous resume' "$installer"
grep -Fq 'unbound storage state at disk-selected' "$installer"
grep -Fq 'unbound PV at disk-selected' "$installer"
payload_line=$(grep -n 'o3k_install_fault payload-core-complete' "$installer" | cut -d: -f1)
compute_line=$(grep -n 'o3k_install_fault compute-network-payload-complete' "$installer" | cut -d: -f1)
storage_line=$(grep -n 'o3k_install_fault storage-binaries-complete' "$installer" | cut -d: -f1)
storage_config_line=$(grep -n 'o3k_install_fault storage-helper-config-complete' "$installer" | cut -d: -f1)
storage_ownership_line=$(grep -n 'o3k_install_fault storage-ownership-config-complete' "$installer" | cut -d: -f1)
manifest_line=$(grep -n 'o3k_install_fault manifest' "$installer" | cut -d: -f1)
service_line=$(grep -n 'o3k_install_fault service-activation-decisions' "$installer" | cut -d: -f1)
[[ "$payload_line" -lt "$manifest_line" && "$compute_line" -gt "$payload_line" && "$storage_line" -gt "$compute_line" && "$storage_config_line" -gt "$storage_line" && "$storage_ownership_line" -gt "$storage_config_line" && "$service_line" -gt "$storage_ownership_line" ]]
grep -Fq 'O3K_INSTALL_FAULT_INJECTION' "$installer"
grep -Fq 'storage_fault_phase() { o3k_install_fault' "$installer"
grep -Fq 'if [[ "$PROFILE" == libvirt ]]; then' "$installer"
grep -Fq 'o3k_install_fault ownership-tags-before-transaction-record' "$installer"
grep -Fq 'completion-marker-before' "$installer"
grep -Fq 'completion-marker-after' "$installer"
echo 'EA installer interruption admission contract: PASS'

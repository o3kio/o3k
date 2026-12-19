#!/usr/bin/env bash
set -Eeuo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
script="$root/tests/ea-installer-interruption-prereq.sh"
installer="$root/packaging/install.sh"
guest_helper="$root/tests/ea-qualification/dev-package-guest-install.sh"
# The optional compute/network and native-storage tiers are source-ordered
# here; installer conditionals determine whether each hook applies.
grep -Fq 'verify-release-bundle.sh' "$script"
grep -Fq 'authorized_disposable=true' "$script"
grep -Fq 'canonical_device=' "$script"
grep -Fq 'stable_id=' "$script"
# The guest helper must pass a verified blank device to the installer.  LVM
# publication belongs to the install transaction so interruption/resume can
# validate its durable UUIDs; the helper must never precreate/adopt a VG.
grep -Fq 'export O3K_STORAGE_DEVICE=' "$guest_helper"
! grep -Fq 'pvcreate ' "$guest_helper"
! grep -Fq 'vgcreate ' "$guest_helper"
! grep -Fq 'lvcreate ' "$guest_helper"
identity_verify_line=$(grep -n 'interrupted Early Access installation-local identity verification failed before payload publication' "$installer" | cut -d: -f1)
payload_install_line=$(grep -n 'install_owned_file "\$BINARY" "\$PREFIX/bin/o3kd"' "$installer" | cut -d: -f1)
[[ "$identity_verify_line" -lt "$payload_install_line" ]]
grep -Fq 'o3k_storage_transaction_execute "$CONFIG_DIR" "$O3K_STORAGE_DEVICE"' "$installer"
grep -Fq 'o3k_storage_transaction_own "$storage_tx_dir"' "$installer"
grep -Fq 'o3k_storage_scope_projection_publish "$CONFIG_DIR" "$storage_transaction" "$storage_namespace"' "$installer"
grep -Fq 'o3k_check_lvm_pre_admission "$storage_admission_mode"' "$installer"
grep -Fq 'o3k_check_raw_storage_device "$O3K_STORAGE_DEVICE"' "$installer"
grep -Fq 'storage transaction failed closed; deterministic clean rebuild is required' "$installer"
payload_line=$(grep -n 'o3k_install_fault payload-core-complete' "$installer" | cut -d: -f1)
compute_line=$(grep -n 'o3k_install_fault compute-network-payload-complete' "$installer" | cut -d: -f1)
storage_line=$(grep -n 'o3k_install_fault storage-binaries-complete' "$installer" | cut -d: -f1)
storage_config_line=$(grep -n 'o3k_install_fault storage-helper-config-complete' "$installer" | cut -d: -f1)
storage_ownership_line=$(grep -n 'o3k_install_fault storage-ownership-config-complete' "$installer" | cut -d: -f1)
storage_projection_line=$(grep -n 'o3k_install_fault storage-scope-projection-publication' "$installer" | cut -d: -f1)
manifest_line=$(grep -n 'o3k_install_fault manifest' "$installer" | cut -d: -f1)
service_line=$(grep -n 'o3k_install_fault service-activation-decisions' "$installer" | cut -d: -f1)
[[ "$payload_line" -lt "$manifest_line" && "$manifest_line" -lt "$compute_line" && "$compute_line" -lt "$storage_line" && "$storage_line" -lt "$storage_config_line" && "$storage_config_line" -lt "$storage_ownership_line" && "$storage_ownership_line" -lt "$storage_projection_line" && "$storage_projection_line" -lt "$service_line" ]]
grep -Fq 'O3K_INSTALL_FAULT_INJECTION' "$installer"
grep -Fq 'storage_fault_phase() { o3k_install_fault' "$installer"
grep -Fq 'if [[ "$PROFILE" == libvirt ]]; then' "$installer"
grep -Fq 'o3k_install_fault ownership-tags-before-transaction-record' "$installer"
grep -Fq 'o3k_install_fault ownership-ledger-publication' "$installer"
ledger_line=$(grep -n 'o3k_install_fault ownership-ledger-publication' "$installer" | cut -d: -f1)
ledger_write_line=$(grep -n 'mv -f -- "\$ledger_tmp" "\$CONFIG_FILE_LEDGER"' "$installer" | cut -d: -f1)
[[ "$ledger_write_line" -lt "$ledger_line" ]]
grep -Fq 'completion-marker-before' "$installer"
grep -Fq 'completion-marker-after' "$installer"
echo 'EA installer interruption admission contract: PASS'

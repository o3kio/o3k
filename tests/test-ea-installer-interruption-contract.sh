#!/usr/bin/env bash
set -Eeuo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
script="$root/tests/ea-installer-interruption-prereq.sh"
installer="$root/packaging/install.sh"
storage_admission="$root/packaging/ea-storage-admission.sh"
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
grep -Fq 'existing_vg_uuid=' "$storage_admission"
grep -Fq 'existing_pool_uuid=' "$storage_admission"
grep -Fq 'o3k_validate_storage_transaction' "$storage_admission"
grep -Fq 'o3k_storage_attempts_validate' "$storage_admission"
grep -Fq 'o3k_check_raw_storage_device "$raw_device"' "$storage_admission"
# The disk-selected phase re-proves a blank disk immediately before any
# mutation; any signature present after selection fails closed.
grep -Fq 'if [[ "$storage_phase" == disk-selected ]]; then' "$storage_admission"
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
# The source-bound guest boundary harness drives the production installer
# through the seven guarded publication seams. Each seam is inert unless both
# explicit test guards are armed.
python3 - "$installer" "$root/packaging/installer-transaction.sh" <<'PY'
from pathlib import Path
import sys
installer = Path(sys.argv[1]).read_text()
transaction_helper = Path(sys.argv[2]).read_text()
payload = installer.index('o3k_test_fault_boundary payload')
for boundary in ('payload', 'identity', 'storage', 'manifest', 'ownership', 'activation', 'completion'):
    assert f'o3k_test_fault_boundary {boundary}' in installer, boundary
seams = ['payload', 'identity', 'storage', 'manifest', 'ownership', 'activation', 'completion']
positions = [installer.index(f'o3k_test_fault_boundary {boundary}') for boundary in seams]
assert all(i < j for i, j in zip(positions, positions[1:])), positions
# Ownership-record publication: final mode before atomic rename, with explicit
# before/after fault boundaries around the rename.
manifest_chmod = installer.index('chmod 0644 "$MANIFEST_TEMP"')
manifest_before = installer.index('o3k_install_fault ownership-manifest-publication-before')
manifest_rename = installer.index('mv -f -- "$MANIFEST_TEMP" "$INSTALL_MANIFEST"')
manifest_after = installer.index('o3k_install_fault ownership-manifest-publication-after')
manifest_seam = installer.index('o3k_test_fault_boundary manifest')
assert manifest_chmod < manifest_before < manifest_rename < manifest_after < manifest_seam
# Release manifest publication is atomic in EA mode with before/after hooks;
# the legacy 'manifest' hook remains the after-publication ordering anchor.
release_before = installer.index('o3k_install_fault release-manifest-publication-before')
release_rename = installer.index('mv -f -- "$RELEASE_MANIFEST_TEMP" "$PREFIX/share/o3k/release-manifest.json"')
release_manifest_hook = installer.index('o3k_install_fault manifest\n')
release_after = installer.index('o3k_install_fault release-manifest-publication-after')
assert release_before < release_rename < release_manifest_hook < release_after
# Configuration ownership ledger: final mode before atomic rename, with
# before/after hooks and the ownership seam after publication.
ledger_chmod = installer.index('chmod 0600 "$ledger_tmp"')
ledger_before = installer.index('o3k_install_fault config-ledger-publication-before')
ledger_rename = installer.index('mv -f -- "$ledger_tmp" "$CONFIG_FILE_LEDGER"')
ledger_after = installer.index('o3k_install_fault config-ledger-publication-after')
ledger_seam = installer.index('o3k_test_fault_boundary ownership')
assert ledger_chmod < ledger_before < ledger_rename < ledger_after < ledger_seam
# Storage ownership key/environment are staged with final permissions and
# atomic rename; orphan temporaries are rejected at admission.
for marker in (
    'ownership-key-publication-before',
    'ownership-key-publication-after',
    'storage-env-publication-before',
    'storage-env-publication-after',
):
    assert f'o3k_install_fault {marker}' in installer, marker
admission_reject = installer.index(
    'o3k_transaction_reject_installer_publication_temps "$PREFIX" "$CONFIG_DIR"'
)
admission_end = installer.index('unpublished Early Access state requires deterministic clean rebuild', admission_reject)
assert admission_reject < admission_end
# The publication-temp guard runs before every EA state branch and mutation.
for marker in (
    'if [[ -e "$INSTALLED_RELEASE" || -e "$INSTALLED_LEDGER" ]]; then',
    'if [[ "$EA_INSTALL_STATE" == fresh && -e "$INSTALL_TRANSACTION" ]]; then',
    'if [[ "$EA_INSTALL_STATE" == fresh ]]; then',
    'o3k_transaction_begin',
    'o3k_storage_transaction_execute "$CONFIG_DIR"',
    'install_owned_file "$BINARY" "$PREFIX/bin/o3kd"',
):
    assert admission_reject < installer.index(marker), marker
# Every sibling-publication target in the installer is guarded.
for target in (
    '"$prefix/share/o3k/.o3k-install-transaction"',
    '"$prefix/share/o3k/.o3k-installed"',
    '"$prefix/share/o3k/release-manifest.json"',
    '"$config_dir/.o3k-config-files"',
    '"$config_dir/installation-identity.json"',
    '"$config_dir/installation-local.key"',
    '"$config_dir/storage/ownership.key"',
    '"$config_dir/storage/o3k-storage.env"',
    '"$config_dir/storage/o3k-storage-scope-v1.json"',
    '"$config_dir/storage/.transaction"',
    '"$config_dir/storage/.transaction/o3k-storage-transaction"',
    '"$config_dir/o3kd.env"',
    '"$config_dir/o3k-compute.env"',
    '"$config_dir/o3k-network.env"',
    '"$config_dir/doctor-profile.json"',
    '"$config_dir/ea/compute-client-ca.pem"',
    '"$lvm_dropin"',
):
    assert target in transaction_helper, target
PY
echo 'EA installer interruption admission contract: PASS'

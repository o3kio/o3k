#!/usr/bin/env bash
# Shared candidate and host admission checks for EA guest lifecycle runners.
# Functions intentionally use the caller's variables and set the documented
# outputs below; they do not allocate guests or mutate storage.

ea_guest_validate_host_prereqs() {
  local command_name
  for command_name in virt-install virsh qemu-img genisoimage ssh ssh-keygen virt-customize uuidgen; do
    command -v "$command_name" >/dev/null || { echo "NOT_RUN: $command_name unavailable" >&2; return 78; }
  done
  [[ "$O3K_EA_POOL_TARGET" == /* && "$O3K_EA_POOL_TARGET" != *..* ]] || { echo 'NOT_RUN: invalid pool target' >&2; return 78; }
  local pool_state pool_target_actual
  pool_state="$(virsh -c qemu:///system pool-info images 2>/dev/null | awk -F: '$1 ~ /^[[:space:]]*State[[:space:]]*$/ {gsub(/[[:space:]]/, "", $2); print tolower($2)}')"
  [[ "$pool_state" == running ]] || { echo 'NOT_RUN: images pool is not active' >&2; return 78; }
  pool_target_actual="$(virsh -c qemu:///system pool-dumpxml images | sed -n 's:.*<path>\(.*\)</path>.*:\1:p' | head -1)"
  [[ -n "$pool_target_actual" && "$pool_target_actual" == "$O3K_EA_POOL_TARGET" ]] || { echo 'NOT_RUN: images pool target mismatch' >&2; return 78; }
  [[ -d "$pool_target_actual" && ! -L "$pool_target_actual" ]] || { echo 'NOT_RUN: images pool target is not a real directory' >&2; return 78; }
  [[ "$(realpath -e -- "$pool_target_actual")" == "$(realpath -e -- "$O3K_EA_POOL_TARGET")" ]] || { echo 'NOT_RUN: images pool target canonical path mismatch' >&2; return 78; }
}

ea_guest_validate_candidate() {
  : "${O3K_EA_GUEST_IMAGE:?}" "${O3K_EA_ARTIFACT:?}" "${O3K_EA_STATEMENT:?}" "${O3K_EA_SIGNATURE:?}" "${O3K_EA_PUBLIC_KEY:?}"
  [[ -f "$O3K_EA_GUEST_IMAGE" && -f "$O3K_EA_ARTIFACT" && -f "$O3K_EA_STATEMENT" && -f "$O3K_EA_SIGNATURE" && -f "$O3K_EA_PUBLIC_KEY" ]] || { echo 'NOT_RUN: guest image or authenticated artifact missing' >&2; return 78; }
  [[ "$O3K_EA_GUEST_IMAGE_SHA256" =~ ^[0-9a-fA-F]{64}$ ]] || { echo 'NOT_RUN: expected guest image digest is malformed' >&2; return 78; }
  guest_image_sha="$(sha256sum "$O3K_EA_GUEST_IMAGE" | awk '{print $1}')"
  [[ "$guest_image_sha" == "${O3K_EA_GUEST_IMAGE_SHA256,,}" ]] || { echo 'NOT_RUN: guest image digest mismatch' >&2; return 78; }
  [[ "$O3K_EA_EXPECTED_SHA256" =~ ^[0-9a-fA-F]{64}$ && "$O3K_EA_SOURCE_SHA" =~ ^[0-9a-fA-F]{40,64}$ && "$O3K_EA_TREE_SHA" =~ ^[0-9a-fA-F]{40,64}$ ]] || { echo 'NOT_RUN: source-bound digest/source/tree inputs are malformed' >&2; return 78; }
  source_root="$(git -C "$(dirname "$(realpath -e -- "$0")")" rev-parse --show-toplevel 2>/dev/null)" || { echo 'NOT_RUN: source checkout unavailable' >&2; return 78; }
  [[ "$(git -C "$source_root" rev-parse HEAD)" == "$O3K_EA_SOURCE_SHA" && "$(git -C "$source_root" rev-parse 'HEAD^{tree}')" == "$O3K_EA_TREE_SHA" ]] || { echo 'NOT_RUN: source checkout does not match candidate' >&2; return 78; }
  local migration_digest_helper="$source_root/tests/derive-ea-migration-digest.py"
  [[ -f "$migration_digest_helper" && ! -L "$migration_digest_helper" ]] || { echo 'NOT_RUN: migration helper missing or unsafe' >&2; return 78; }
  O3K_EA_EXPECTED_MIGRATIONS_SHA256="$(python3 "$migration_digest_helper" "$source_root/crates/o3k-store/migrations_postgres")" || return 78
  [[ "$O3K_EA_EXPECTED_MIGRATIONS_SHA256" =~ ^[0-9a-f]{64}$ ]] || return 78
  [[ "$O3K_EA_VERIFY_SCRIPT_SHA256" =~ ^[0-9a-fA-F]{64}$ && "$O3K_EA_VALIDATE_SCRIPT_SHA256" =~ ^[0-9a-fA-F]{64}$ ]] || return 78
  [[ -f "$O3K_EA_VERIFY_SCRIPT" && ! -L "$O3K_EA_VERIFY_SCRIPT" && -x "$O3K_EA_VERIFY_SCRIPT" && "$(stat -c '%u:%a' "$O3K_EA_VERIFY_SCRIPT")" == "$(id -u):700" ]] || return 78
  [[ -f "$O3K_EA_VALIDATE_SCRIPT" && ! -L "$O3K_EA_VALIDATE_SCRIPT" && -x "$O3K_EA_VALIDATE_SCRIPT" && "$(stat -c '%u:%a' "$O3K_EA_VALIDATE_SCRIPT")" == "$(id -u):700" ]] || return 78
  [[ "$(sha256sum "$O3K_EA_VERIFY_SCRIPT" | awk '{print $1}')" == "$O3K_EA_VERIFY_SCRIPT_SHA256" && "$(sha256sum "$O3K_EA_VALIDATE_SCRIPT" | awk '{print $1}')" == "$O3K_EA_VALIDATE_SCRIPT_SHA256" ]] || return 78
  actual_sha="$(sha256sum "$O3K_EA_ARTIFACT" | awk '{print $1}')"
  [[ "$actual_sha" == "$O3K_EA_EXPECTED_SHA256" ]] || return 78
  openssl pkeyutl -verify -pubin -inkey "$O3K_EA_PUBLIC_KEY" -rawin -in "$O3K_EA_STATEMENT" -sigfile "$O3K_EA_SIGNATURE" >/dev/null 2>&1 || return 78
  "$O3K_EA_VERIFY_SCRIPT" "$O3K_EA_ARTIFACT" "$O3K_EA_SOURCE_SHA" "$O3K_EA_TREE_SHA" "$O3K_EA_STATEMENT" "$O3K_EA_SIGNATURE" "$O3K_EA_PUBLIC_KEY" || return 78
  expected_bundle_manifest_sha256="$(python3 - "$O3K_EA_STATEMENT" <<'PY'
import json,sys
print(json.load(open(sys.argv[1]))['bundle_manifest_sha256'])
PY
)"
}

# Cleanup is deliberately exact-identity scoped. Callers provide DOMAIN,
# EXPECTED_UUID, DISK, STORAGE_DISK, SEED and (for successful runs) FIXTURE_DISK
# as globals. Unknown or ambiguous domains are preserved.
ea_guest_cleanup_partial_owned() {
  local status=$?
  if [[ "${provision_phase:-}" == prepared && "$status" != 0 ]]; then
    DOMAIN="${name:-}" EXPECTED_UUID="${expected_uuid:-}" DISK="${disk:-}" \
      STORAGE_DISK="${storage_disk:-}" SEED="${seed:-}" \
      o3k_guest_cleanup_partial
  fi
  return "$status"
}

ea_guest_cleanup_success_owned() {
  [[ "${campaign_success:-0}" == 1 ]] || return 0
  local current
  current="$(virsh -c qemu:///system domuuid "$name" 2>/dev/null || true)"
  [[ -n "$current" && "$current" == "$guest_uuid" ]] || return 0
  virsh -c qemu:///system destroy "$name" >/dev/null 2>&1 || true
  virsh -c qemu:///system undefine "$name" --nvram >/dev/null 2>&1 || \
    virsh -c qemu:///system undefine "$name" >/dev/null 2>&1 || true
  rm -f -- "$disk" "$storage_disk" "$fixture_disk" "$seed"
}

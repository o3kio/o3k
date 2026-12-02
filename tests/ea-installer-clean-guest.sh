#!/usr/bin/env bash
set -Eeuo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$here/ea-installer-guest-primitives.sh"
source "$here/ea-installer-guest-lifecycle.sh"
die_not_run() { echo "NOT_RUN: $*" >&2; exit 78; }
[[ "${O3K_EA_ALLOW_DISPOSABLE_GUEST:-0}" == 1 ]] || die_not_run 'disposable guest authorization required'
[[ "${O3K_EA_CLEAN_INSTALL:-0}" == 1 ]] || die_not_run 'clean-install mode not selected'
[[ -z "${O3K_INSTALLER_FAULT_BOUNDARY:-}" ]] || die_not_run 'clean-install forbids fault injection'
[[ -z "${O3K_EA_BOUNDARY:-}" ]] || die_not_run 'clean-install requires a new transaction'
ea_guest_validate_host_prereqs || exit $?
ea_guest_validate_candidate || exit $?
root_base="${O3K_EA_EVIDENCE_DIR:-$PWD/ea-installer-clean-evidence}"
mkdir -p -- "$root_base"
root="$(mktemp -d "$root_base/run-XXXXXX")"
name="o3kclean-1268-${RANDOM}-${RANDOM}"
expected_uuid="$(uuidgen)"
disk="$O3K_EA_POOL_TARGET/$name.qcow2"
storage_disk="$O3K_EA_POOL_TARGET/$name-storage.qcow2"
fixture_disk="$O3K_EA_POOL_TARGET/$name-foreign.qcow2"
seed="$root/$name-seed.iso"
o3k_guest_assert_unique_paths "$disk" "$storage_disk" "$fixture_disk" "$seed" || die_not_run 'clean-run paths already exist'
printf 'mode=clean-install\nname=%s\nuuid=%s\nartifact_sha256=%s\n' "$name" "$expected_uuid" "$actual_sha" >"$root/README"
for hook in ea_guest_provision ea_guest_wait_ssh ea_guest_prepare_storage ea_guest_admit_artifact ea_guest_capture_state; do
  declare -F "$hook" >/dev/null || die_not_run "shared lifecycle hook $hook is not available"
done
echo 'NOT_RUN: clean-install lifecycle hooks are not yet wired to host execution' >&2
exit 78

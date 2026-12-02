#!/usr/bin/env bash
set -Eeuo pipefail
root="$(mktemp -d)"
trap 'rm -rf -- "$root"' EXIT
source "$(dirname "${BASH_SOURCE[0]}")/ea-installer-guest-primitives.sh"
DOMAIN=test-domain EXPECTED_UUID=expected DISK="$root/disk" STORAGE_DISK="$root/storage" FIXTURE_DISK="$root/fixture" SEED="$root/seed"
touch "$DISK" "$STORAGE_DISK" "$FIXTURE_DISK" "$SEED"
virsh() { [[ "$*" == *'domuuid test-domain'* ]] && { printf '%s\n' expected; return 0; }; return 0; }
o3k_guest_cleanup_partial
[[ ! -e "$DISK" && ! -e "$STORAGE_DISK" && ! -e "$FIXTURE_DISK" && ! -e "$SEED" ]]
touch "$DISK" "$STORAGE_DISK" "$FIXTURE_DISK" "$SEED"
virsh() { [[ "$*" == *'domuuid test-domain'* ]] && { printf '%s\n' foreign; return 0; }; return 0; }
o3k_guest_cleanup_partial
[[ -e "$DISK" && -e "$STORAGE_DISK" && -e "$FIXTURE_DISK" && -e "$SEED" ]]
o3k_guest_assert_unique_paths "$root/new-disk"
touch "$root/new-disk"
if o3k_guest_assert_unique_paths "$root/new-disk"; then exit 1; fi
digest="$(printf x | sha256sum | awk '{print $1}')"
o3k_guest_assert_new_transaction "$digest" "$digest"
if o3k_guest_assert_new_transaction "$digest" "other"; then exit 1; fi
echo 'EA guest primitive scope tests: PASS'

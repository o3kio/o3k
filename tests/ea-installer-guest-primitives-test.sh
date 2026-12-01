#!/usr/bin/env bash
set -Eeuo pipefail
root="$(mktemp -d)"
trap 'rm -rf -- "$root"' EXIT
source "$(dirname "${BASH_SOURCE[0]}")/ea-installer-guest-primitives.sh"
DOMAIN=test-domain EXPECTED_UUID=expected DISK="$root/disk" STORAGE_DISK="$root/storage" SEED="$root/seed"
touch "$DISK" "$STORAGE_DISK" "$SEED"
virsh() { [[ "$*" == *'domuuid test-domain'* ]] && { printf '%s\n' expected; return 0; }; return 0; }
o3k_guest_cleanup_partial
[[ ! -e "$DISK" && ! -e "$STORAGE_DISK" && ! -e "$SEED" ]]
touch "$DISK" "$STORAGE_DISK" "$SEED"
virsh() { [[ "$*" == *'domuuid test-domain'* ]] && { printf '%s\n' foreign; return 0; }; return 0; }
o3k_guest_cleanup_partial
[[ -e "$DISK" && -e "$STORAGE_DISK" && -e "$SEED" ]]
echo 'EA guest primitive scope tests: PASS'

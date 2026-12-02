#!/usr/bin/env bash
set -Eeuo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
bash -n "$here/ea-installer-guest-lifecycle.sh"
source "$here/ea-installer-guest-lifecycle.sh"
for name in ea_guest_validate_host_prereqs ea_guest_validate_candidate ea_guest_cleanup_partial_owned ea_guest_cleanup_success_owned; do
  declare -F "$name" >/dev/null || { echo "missing lifecycle function: $name" >&2; exit 1; }
done
if grep -Fq 'virsh .* destroy' "$here/ea-installer-guest-lifecycle.sh"; then
  echo 'candidate lifecycle admission must not mutate guests' >&2
  exit 1
fi
if grep -Fq 'pvcreate\|vgcreate\|lvcreate' "$here/ea-installer-guest-lifecycle.sh"; then
  echo 'candidate lifecycle admission must not mutate storage' >&2
  exit 1
fi
echo 'EA guest lifecycle contract: PASS'

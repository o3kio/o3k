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
grep -Fq 'printf '\''%s %s\n'\'' "$ip" "$(cat "$root/$name-hostkey.pub")"' "$here/ea-installer-guest-lifecycle.sh"
! grep -Fq 'printf '\''%s ssh-ed25519 %s\n'\'' "$ip"' "$here/ea-installer-guest-lifecycle.sh"
! grep -Fq '|| cat "$key.pub"' "$here/ea-installer-guest-lifecycle.sh"
grep -Fq 'ssh-keygen -y -f "$root/$name-hostkey" >"$root/$name-hostkey.pub" 2>/dev/null || return 1' "$here/ea-installer-guest-lifecycle.sh"
echo 'EA guest lifecycle contract: PASS'

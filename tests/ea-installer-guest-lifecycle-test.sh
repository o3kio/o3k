#!/usr/bin/env bash
set -Eeuo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
bash -n "$here/ea-installer-guest-lifecycle.sh"
source "$here/ea-installer-guest-lifecycle.sh"
for name in ea_guest_validate_host_prereqs ea_guest_validate_candidate ea_guest_cleanup_partial_owned ea_guest_cleanup_success_owned; do
  declare -F "$name" >/dev/null || { echo "missing lifecycle function: $name" >&2; exit 1; }
done
declare -F ea_guest_preserve_exact >/dev/null || { echo 'missing evidence guest preservation function' >&2; exit 1; }
grep -Fq 'O3K_EA_PRESERVE_GUEST:-1' "$here/ea-installer-guest-lifecycle.sh"
grep -Fq 'virsh -c qemu:///system suspend "$1"' "$here/ea-installer-guest-lifecycle.sh"
grep -Fq 'ea_guest_preserve_exact "$name" "$guest_uuid" && return 0' "$here/ea-installer-guest-lifecycle.sh"
preserve_log="$(mktemp)"
virsh() {
  printf '%s\n' "$*" >>"$preserve_log"
  case "$*" in
    *'domuuid evidence-guest'*) printf 'evidence-uuid\n' ;;
    *'domstate evidence-guest'*) printf 'running\n' ;;
    *'suspend evidence-guest'*) return 0 ;;
    *) return 1 ;;
  esac
}
rm() { printf 'unexpected rm %s\n' "$*" >>"$preserve_log"; }
name=evidence-guest guest_uuid=evidence-uuid campaign_success=1
ea_guest_cleanup_success_owned
grep -Fq 'suspend evidence-guest' "$preserve_log"
! grep -Eq 'destroy|undefine|unexpected rm' "$preserve_log"
printf '' >"$preserve_log"
name=evidence-guest guest_uuid=evidence-uuid campaign_success=0
ea_guest_cleanup_success_owned
grep -Fq 'suspend evidence-guest' "$preserve_log"
! grep -Eq 'destroy|undefine|unexpected rm' "$preserve_log"
printf '' >"$preserve_log"
name=evidence-guest expected_uuid=evidence-uuid provision_phase=running
if ea_guest_cleanup_partial_owned 78; then
  echo 'partial cleanup must preserve the failing status' >&2
  exit 1
else
  [[ "$?" == 78 ]]
fi
grep -Fq 'suspend evidence-guest' "$preserve_log"
! grep -Eq 'destroy|undefine|unexpected rm' "$preserve_log"
command rm -f -- "$preserve_log"
if grep -Eq 'virsh[[:space:]]+.*destroy' "$here/ea-installer-guest-lifecycle.sh"; then
  echo 'candidate lifecycle admission must not destroy guests' >&2
  exit 1
fi
if grep -Eq '(^|[^[:alnum:]_])(pvcreate|vgcreate|lvcreate)([^[:alnum:]_]|$)' "$here/ea-installer-guest-lifecycle.sh"; then
  echo 'candidate lifecycle admission must not mutate storage' >&2
  exit 1
fi
if grep -Eq '/dev/vdb.*(pvcreate|vgcreate|lvcreate)|(pvcreate|vgcreate|lvcreate).*/dev/vdb' "$here/ea-installer-guest-lifecycle.sh"; then
  echo 'candidate lifecycle admission must leave /dev/vdb blank for the installer' >&2
  exit 1
fi
grep -Fq 'printf '\''%s %s\n'\'' "$ip" "$(cat "$root/$name-hostkey.pub")"' "$here/ea-installer-guest-lifecycle.sh"
grep -Fq 'O3K_STORAGE_DEVICE' "$here/ea-installer-clean-guest.sh"
! grep -Fq 'printf '\''%s ssh-ed25519 %s\n'\'' "$ip"' "$here/ea-installer-guest-lifecycle.sh"
! grep -Fq '|| cat "$key.pub"' "$here/ea-installer-guest-lifecycle.sh"
grep -Fq 'ssh-keygen -y -f "$root/$name-hostkey" >"$root/$name-hostkey.pub" 2>/dev/null || return 1' "$here/ea-installer-guest-lifecycle.sh"
echo 'EA guest lifecycle contract: PASS'

#!/usr/bin/env bash
# Real-installer interruption campaign entrypoint for #1268.
# This deliberately does not emulate LVM: when run as root on a disposable
# guest, the caller supplies an authenticated EA bundle and a disposable raw
# disk via O3K_TEST_BUNDLE/O3K_TEST_DEVICE.  Without those prerequisites the
# result is NOT_RUN, never a fabricated pass.
set -Eeuo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
bundle="${O3K_TEST_BUNDLE:-}"
device="${O3K_TEST_DEVICE:-}"
if [[ "$EUID" != 0 || -z "$bundle" || ! -f "$bundle" || -z "$device" || ! -b "$device" ]] ||
   ! command -v pvcreate >/dev/null 2>&1 || ! command -v vgcreate >/dev/null 2>&1 ||
   ! command -v lvcreate >/dev/null 2>&1; then
  echo 'EA installer interruption campaign: NOT_RUN (requires root, authenticated bundle, and disposable raw block device)' >&2
  exit 77
fi
[[ "$device" == /dev/* && "$device" != */..* ]] || { echo 'invalid disposable device' >&2; exit 2; }
udevadm info --query=property --name "$(readlink -f -- "$device")" |
  grep -Eq '^(ID_SERIAL|ID_WWN)=[^[:space:]]+$' || {
    echo 'EA installer interruption campaign: NOT_RUN (device lacks stable identity)' >&2
    exit 77
  }
# The full campaign is intentionally host-owned: it must arrange the signed
# bundle, TLS/bootstrap inputs, PostgreSQL and an Ubuntu guest before invoking
# install.sh. Keep the executable entrypoint explicit until that TestLab
# fixture is provisioned; static checks below ensure all required hooks remain
# wired in the actual installer.
grep -Fq 'O3K_INSTALL_FAULT_PHASE' "$root/packaging/install.sh"
for phase in disk-selected pv-created vg-created pool-created owned; do
  grep -Fq "storage_fault_phase $phase" "$root/packaging/install.sh"
done
echo 'EA installer interruption campaign: NOT_RUN (authenticated disposable guest fixture not supplied)' >&2
exit 77

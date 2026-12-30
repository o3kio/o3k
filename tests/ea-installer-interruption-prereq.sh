#!/usr/bin/env bash
# Real-installer interruption campaign prerequisite check for #1268.
# This deliberately does not emulate LVM: when run as root on a disposable
# guest, the caller supplies an authenticated EA bundle and a disposable raw
# disk via O3K_TEST_BUNDLE/O3K_TEST_DEVICE.  Without those prerequisites the
# result is NOT_RUN, never a fabricated pass.
set -Eeuo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
bundle="${O3K_TEST_BUNDLE:-}"
device="${O3K_TEST_DEVICE:-}"
attestation="${O3K_TEST_DEVICE_ATTESTATION:-}"
if [[ "$EUID" != 0 || -z "$bundle" || ! -d "$bundle" || -z "$device" || ! -b "$device" ]] ||
   ! command -v pvcreate >/dev/null 2>&1 || ! command -v vgcreate >/dev/null 2>&1 ||
   ! command -v lvcreate >/dev/null 2>&1; then
  echo 'EA installer interruption campaign: NOT_RUN (requires root, verified bundle, and disposable raw block device)' >&2
  exit 77
fi
[[ "$device" == /dev/* && "$device" != */..* ]] || { echo 'invalid disposable device' >&2; exit 2; }
canonical_device="$(readlink -f -- "$device")"
stable_id="$(udevadm info --query=property --name "$canonical_device" | awk -F= '/^(ID_SERIAL|ID_WWN)=/{print $2; exit}')"
[[ -n "$stable_id" ]] || { echo 'EA installer interruption campaign: NOT_RUN (device lacks stable identity)' >&2; exit 77; }
[[ -f "$attestation" && ! -L "$attestation" ]] || { echo 'disposable-device attestation is required' >&2; exit 2; }
grep -Fxq 'authorized_disposable=true' "$attestation" || { echo 'device is not explicitly authorized as disposable' >&2; exit 2; }
grep -Fxq "canonical_device=$canonical_device" "$attestation" || { echo 'device attestation does not bind canonical device' >&2; exit 2; }
grep -Fxq "stable_id=$stable_id" "$attestation" || { echo 'device attestation does not bind stable identity' >&2; exit 2; }
"$root/packaging/verify-release-bundle.sh" "$bundle" --integrity-only >/dev/null || { echo 'bundle checksum admission failed' >&2; exit 2; }
# The full campaign is intentionally host-owned: it must arrange the signed
# bundle, TLS/bootstrap inputs, PostgreSQL and an Ubuntu guest before invoking
# install.sh. This script is only an admission prerequisite check.
grep -Fq 'O3K_INSTALL_FAULT_PHASE' "$root/packaging/install.sh"
grep -Fq 'storage_fault_phase() { o3k_install_fault "$1"; }' "$root/packaging/install.sh"
# The phase machine now lives in the admission helper; the deterministic fault
# seam is invoked through the install.sh-defined hook at every phase boundary.
for phase in disk-selected pv-created vg-created pool-created owned; do
  grep -Fq "o3k_storage_fault $phase" "$root/packaging/ea-storage-admission.sh"
done
echo 'EA installer interruption campaign: NOT_RUN (prerequisite-only gate; run tests/ea-installer-lvm-interruption-guest.sh on a fresh disposable guest per phase)' >&2
exit 77

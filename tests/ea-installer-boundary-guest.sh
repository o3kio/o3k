#!/usr/bin/env bash
set -Eeuo pipefail

# Real-host driver for #1268. It intentionally refuses to allocate a guest
# unless the operator explicitly authorizes disposable TestLab resources.
: "${O3K_EA_GUEST_IMAGE:?set O3K_EA_GUEST_IMAGE to an Ubuntu 24.04 image}"
: "${O3K_EA_ARTIFACT:?set O3K_EA_ARTIFACT to the source-bound installer artifact}"
[[ "${O3K_EA_ALLOW_DISPOSABLE_GUEST:-0}" == 1 ]] || {
  echo 'NOT_RUN: set O3K_EA_ALLOW_DISPOSABLE_GUEST=1 to authorize a disposable guest' >&2
  exit 78
}
command -v virt-install >/dev/null || { echo 'NOT_RUN: virt-install unavailable' >&2; exit 78; }
command -v virsh >/dev/null || { echo 'NOT_RUN: virsh unavailable' >&2; exit 78; }
command -v qemu-img >/dev/null || { echo 'NOT_RUN: qemu-img unavailable' >&2; exit 78; }
[[ -f "$O3K_EA_GUEST_IMAGE" && -f "$O3K_EA_ARTIFACT" ]] || {
  echo 'NOT_RUN: guest image or authenticated artifact missing' >&2; exit 78;
}

root="${O3K_EA_EVIDENCE_DIR:-$PWD/ea-installer-boundary-evidence}"
mkdir -p -- "$root"
name="o3k-ea-1268-${RANDOM}-${RANDOM}"
disk="$root/$name.qcow2"
cleanup() {
  virsh destroy "$name" >/dev/null 2>&1 || true
  virsh undefine "$name" --remove-all-storage >/dev/null 2>&1 || true
}
trap cleanup EXIT
qemu-img create -f qcow2 -F qcow2 -b "$O3K_EA_GUEST_IMAGE" "$disk" >/dev/null
virt-install --name "$name" --memory 4096 --vcpus 2 --disk "$disk" \
  --import --network network=default --noautoconsole --wait -1 \
  >"$root/$name.virt-install.log" 2>&1 || {
    echo 'NOT_RUN: guest provisioning failed; evidence retained' >&2; exit 78;
  }
printf 'guest=%s\nartifact=%s\n' "$name" "$O3K_EA_ARTIFACT" >"$root/README"
echo 'NOT_RUN: guest provisioned, but SSH/bootstrap credentials and installer transfer are not configured' >&2
exit 78

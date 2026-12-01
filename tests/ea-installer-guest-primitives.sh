#!/usr/bin/env bash
# Shared, exact-identity guest lifecycle primitives for EA TestLab runners.
# Callers must set DOMAIN, EXPECTED_UUID, DISK, STORAGE_DISK and SEED.

o3k_guest_cleanup_partial() {
  local observed_uuid
  observed_uuid="$(virsh -c qemu:///system domuuid "$DOMAIN" 2>/dev/null || true)"
  [[ "$observed_uuid" == "$EXPECTED_UUID" ]] || return 0
  virsh -c qemu:///system destroy "$DOMAIN" >/dev/null 2>&1 || true
  virsh -c qemu:///system undefine "$DOMAIN" >/dev/null 2>&1 || true
  rm -f -- "$DISK" "$STORAGE_DISK" "$SEED"
}


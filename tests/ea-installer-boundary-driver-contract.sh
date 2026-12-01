#!/usr/bin/env bash
set -Eeuo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
driver="$root/tests/ea-installer-boundary-guest.sh"
grep -Fq 'O3K_EA_BOUNDARY="$requested_boundary"' "$driver"
grep -Fq 'for boundary in "$O3K_EA_BOUNDARY"' "$driver"
grep -Fq 'virt-install --connect qemu:///system' "$driver"
grep -Fq 'state-before-retry.tgz' "$driver"
grep -Fq 'state-after-retry.tgz' "$driver"
grep -Fq 'provision_phase=prepared' "$driver"
grep -Fq 'virsh -c qemu:///system undefine "$name"' "$driver"
grep -Fq 'provision_phase=running' "$driver"
grep -Fq 'expected_uuid=' "$driver"
grep -Fq 'virt-install --connect qemu:///system --name "$name" --uuid "$expected_uuid"' "$driver"
grep -Fq 'observed_uuid="$(virsh -c qemu:///system domuuid "$name"' "$driver"
echo 'EA installer boundary driver contract: PASS'

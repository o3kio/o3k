#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKFLOW="${ROOT_DIR}/.github/workflows/real-host-validation.yml"
SCRIPT="${ROOT_DIR}/scripts/real-libvirt-guest-abi-gate.sh"
SELFTEST="${ROOT_DIR}/tests/real-libvirt-guest-abi-selftest.sh"

for path in "${WORKFLOW}" "${SCRIPT}" "${SELFTEST}"; do
    test -f "${path}"
done
bash -n "${SCRIPT}" "${SELFTEST}"

python3 - "${WORKFLOW}" <<'PY'
import pathlib
import sys

text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
for needle in (
    "workflow_dispatch:",
    "environment: o3k-real-host-validation",
    "runs-on: [self-hosted, linux, x64, kvm, libvirt, o3k-testlab]",
    "github.repository == 'o3kio/o3k'",
    "github.event_name == 'workflow_dispatch'",
    "actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02",
    '"$workspace/target/libvirt-abi-guest-artifacts"',
    "target/libvirt-abi-guest-artifacts/libvirt-abi-cirros-result.json",
    "Run real-libvirt guest CPU and q35 ABI gate",
    "scripts/real-libvirt-guest-abi-gate.sh",
    "O3K_LIBVIRT_ABI_RUN_ID: ${{ github.run_id }}",
    "O3K_LIBVIRT_ABI_IMAGE_KIND: cirros",
    "O3K_LIBVIRT_ABI_STATE_BASE: /var/lib/o3k-libvirt-abi-testlab",
    "O3K_LIBVIRT_ABI_ARTIFACT_DIR: target/libvirt-abi-guest-artifacts",
    'O3K_LIBVIRT_ABI_IMAGE_PATH="${O3K_LVM_GUEST_IMAGE_PATH}"',
    'O3K_LIBVIRT_ABI_SSH_PRIVATE_KEY="${O3K_LVM_GUEST_SSH_PRIVATE_KEY}"',
    'O3K_LIBVIRT_ABI_SSH_USER="${O3K_LVM_GUEST_SSH_USER}"',
    "Clean up real-libvirt guest ABI state",
    "bash scripts/real-libvirt-guest-abi-gate.sh cleanup",
):
    assert needle in text, needle

gate_name = "Run real-libvirt guest CPU and q35 ABI gate"
gate_step = text.split(f"      - name: {gate_name}\n", 1)[1].split("\n      - name:", 1)[0]
assert "id: libvirt_abi_guest" in gate_step
assert "if: steps.storage_guest_inputs.outcome == 'success'" in gate_step
assert "continue-on-error" not in gate_step
assert "sudo -n" in gate_step
assert "--preserve-env=PATH,CARGO_HOME,GITHUB_WORKSPACE,GITHUB_RUN_ID" in gate_step
assert "O3K_LIBVIRT_ABI_RUN_ID,O3K_LIBVIRT_ABI_IMAGE_KIND,O3K_LIBVIRT_ABI_STATE_BASE,O3K_LIBVIRT_ABI_ARTIFACT_DIR" in gate_step

cleanup_name = "Clean up real-libvirt guest ABI state"
cleanup_step = text.split(f"      - name: {cleanup_name}\n", 1)[1].split("\n      - name:", 1)[0]
assert "if: always() && steps.storage_guest_inputs.outcome == 'success'" in cleanup_step
assert "sudo -n" in cleanup_step
assert "bash scripts/real-libvirt-guest-abi-gate.sh cleanup" in cleanup_step

inputs_name = "Prepare P13.4 disposable guest inputs"
remove_name = "Remove P13.4 disposable guest inputs"
assert text.index(inputs_name) < text.index(gate_name) < text.index(remove_name)
assert text.index(inputs_name) < text.index(cleanup_name) < text.index(remove_name)
assert "O3K_LIBVIRT_ABI_IMAGE_PATH: ${{ vars." not in text
assert "O3K_LIBVIRT_ABI_SSH_PRIVATE_KEY: ${{ secrets." not in text
PY

for needle in \
    'IMAGE_KIND="${O3K_LIBVIRT_ABI_IMAGE_KIND:-cirros}"' \
    "cirros|ubuntu" \
    "require_tools" \
    'qemu:///system capabilities' \
    'domcapabilities --machine "${MACHINE_TYPE}"' \
    '--virttype kvm' \
    'pc-q35-' \
    '<cpu mode="host-model" />' \
    '<rng model="virtio"><backend model="random">/dev/urandom</backend></rng>' \
    'genisoimage -quiet -output "${SEED_ISO}" -volid cidata -joliet -rock' \
    'virsh -c qemu:///system dumpxml "${DOMAIN}"' \
    'domain_machine_type_mismatch' \
    'domain_cpu_mode_mismatch' \
    'domain_virtio_rng_missing' \
    'domain_config_drive_missing' \
    'domain_serial_console_missing' \
    'verify_guest_cpuinfo' \
    'guest cat /proc/cpuinfo' \
    'guest_cpu_host_model_features_missing' \
    'verify_config_drive' \
    'o3k-config-drive-marker' \
    'verify_serial_console' \
    'serial_console_marker_missing' \
    'guest_state_cleanup_failed' \
    'rmdir -- "${STATE_ROOT}"' \
    'if [[ "${1:-}" == "cleanup" ]]' \
    '"artifact_type": "libvirt-guest-abi"' \
    '"redacted": True' \
    'if [[ "${IMAGE_KIND}" == "cirros" ]]'; do
    grep -Fq -- "${needle}" "${SCRIPT}" || {
        echo "missing required real-libvirt ABI gate contract: ${needle}" >&2
        exit 1
    }
done
if grep -Fq -- 'rm -rf' "${SCRIPT}"; then
    echo "real-libvirt ABI gate must not use rm -rf for cleanup" >&2
    exit 1
fi
if grep -Fq -- 'continue-on-error' "${SCRIPT}"; then
    echo "real-libvirt ABI gate must not weaken failures" >&2
    exit 1
fi
if grep -Fq -- 'ssh_pwauth:' "${SCRIPT}"; then
    echo "CirrOS cloud-config YAML must not be used for userdata" >&2
    exit 1
fi

echo "real-libvirt guest ABI guard tests passed"

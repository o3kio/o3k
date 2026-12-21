#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKFLOW="${ROOT_DIR}/.github/workflows/real-host-validation.yml"
SCRIPT="${ROOT_DIR}/scripts/real-libvirt-guest-abi-gate.sh"
SELFTEST="${ROOT_DIR}/tests/real-libvirt-guest-abi-selftest.sh"
HELPER="${ROOT_DIR}/crates/o3k-libvirt/examples/guest-abi-domain.rs"

for path in "${WORKFLOW}" "${SCRIPT}" "${SELFTEST}" "${HELPER}"; do
    test -f "${path}"
done
bash -n "${SCRIPT}" "${SELFTEST}"

# The real-host gate must exercise the production domain builder rather than
# carrying a second hand-written XML template.
grep -Fq -- 'use o3k_libvirt::{' "${HELPER}"
for needle in \
    'ConfigDriveImage' \
    'DomainMetadata' \
    'DomainNetworkInterface' \
    'DomainSpec' \
    'GuestCpuMode' \
    'GuestHardware' \
    'build_domain_xml, console_log_path, is_versioned_q35_machine_type' \
    'stable_domain_name' \
    'let built = build_domain_xml(&spec)?;' \
    'let console_path = console_log_path(&spec.image_id, &built.name)?;' \
    'fs::write(&output, &built.xml)?;' \
    'println!("domain_name={}", built.name);' \
    'println!("console_path={console_path}");'; do
    grep -Fq -- "${needle}" "${HELPER}" || {
        echo "production domain XML helper missing contract: ${needle}" >&2
        exit 1
    }
done
if grep -Eq '<domain|<cpu|<rng|write_domain_xml|GUEST_PCI_CONTROLLERS' "${HELPER}"; then
    echo "production domain XML helper must not duplicate XML template constants" >&2
    exit 1
fi

python3 - "${WORKFLOW}" "${SCRIPT}" "${SELFTEST}" <<'PY'
import copy
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import yaml

workflow_path, script_path, selftest_path = sys.argv[1:]
text = pathlib.Path(workflow_path).read_text(encoding="utf-8")
script = pathlib.Path(script_path).read_text(encoding="utf-8")
selftest = pathlib.Path(selftest_path).read_text(encoding="utf-8")
workflow = yaml.safe_load(text)


def find_step(name):
    found = []
    for job in workflow.get("jobs", {}).values():
        if not isinstance(job, dict):
            continue
        for step in job.get("steps", []):
            if isinstance(step, dict) and step.get("name") == name:
                found.append(step)
    assert len(found) == 1, (name, len(found))
    return found[0]


def step_block(name):
    marker = f"      - name: {name}\n"
    assert marker in text, name
    return text.split(marker, 1)[1].split("\n      - name:", 1)[0]


for needle in (
    "workflow_dispatch:",
    "environment: o3k-real-host-validation",
    "runs-on: [self-hosted, linux, x64, kvm, libvirt, o3k-testlab]",
    "github.repository == 'o3kio/o3k'",
    "github.event_name == 'workflow_dispatch'",
    "actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02",
    "cargo build --locked -p o3k-libvirt --example guest-abi-domain",
    'test -x target/debug/examples/guest-abi-domain',
    '"$workspace/target/libvirt-abi-guest-artifacts"',
    "target/libvirt-abi-guest-artifacts/libvirt-abi-cirros-result.json",
    "target/libvirt-abi-guest-artifacts/libvirt-abi-ubuntu-result.json",
    "Run real-libvirt guest CPU and q35 ABI gate",
    "Run real-libvirt Ubuntu q35 guest ABI gate",
    "scripts/real-libvirt-guest-abi-gate.sh",
    "O3K_LIBVIRT_ABI_RUN_ID: ${{ github.run_id }}",
    "O3K_LIBVIRT_ABI_RUN_ATTEMPT: ${{ github.run_attempt }}",
    "O3K_LIBVIRT_ABI_SOURCE_SHA: ${{ inputs.target_sha || github.sha }}",
    "O3K_LIBVIRT_ABI_IMAGE_KIND: cirros",
    "O3K_LIBVIRT_ABI_IMAGE_KIND: ubuntu",
    "O3K_LIBVIRT_ABI_STATE_BASE: /var/lib/o3k-libvirt-abi-testlab",
    "O3K_LIBVIRT_ABI_ARTIFACT_DIR: target/libvirt-abi-guest-artifacts",
    'O3K_LIBVIRT_ABI_DOMAIN_HELPER="${GITHUB_WORKSPACE}/target/debug/examples/guest-abi-domain"',
    'O3K_LIBVIRT_ABI_IMAGE_PATH="${O3K_LVM_GUEST_IMAGE_PATH}"',
    'O3K_LIBVIRT_ABI_IMAGE_PATH="${O3K_LIBVIRT_ABI_UBUNTU_IMAGE_PATH}"',
    'O3K_LIBVIRT_ABI_SSH_PRIVATE_KEY="${O3K_LVM_GUEST_SSH_PRIVATE_KEY}"',
    'O3K_LIBVIRT_ABI_SSH_USER="${O3K_LVM_GUEST_SSH_USER}"',
    "O3K_LIBVIRT_ABI_SSH_USER=ubuntu",
    "Clean up real-libvirt guest ABI state",
    "Clean up real-libvirt Ubuntu guest ABI state",
    "bash scripts/real-libvirt-guest-abi-gate.sh cleanup",
    "Validate real-libvirt guest ABI evidence artifacts",
    "Upload real-libvirt guest ABI artifacts",
    "real_libvirt_guest_abi",
    "real_libvirt_ubuntu_guest_abi",
    "if-no-files-found: error",
):
    assert needle in text, needle

# Helper build is part of the protected P13.4 tool-preparation step.
build_step = step_block("Install pinned P13.4 provider tools and build runtime")
assert "cargo build --locked -p o3k-libvirt --example guest-abi-domain" in build_step
assert "test -x target/debug/examples/guest-abi-domain" in build_step

# Pinned Ubuntu 24.04 input, verification, export, gate and cleanup wiring.
inputs_step = step_block("Prepare P13.4 disposable guest inputs")
ubuntu_url = (
    "https://cloud-images.ubuntu.com/releases/releases/noble/"
    "release-20260911/ubuntu-24.04-server-cloudimg-amd64.img"
)
ubuntu_sha = "612b2c0cc1bc413a6cb8c38fd611794caf0f2b436c50013d8b3794db12ad7354"
for needle in (
    f"UBUNTU_IMAGE_URL: {ubuntu_url}",
    f"UBUNTU_IMAGE_SHA256: {ubuntu_sha}",
    'ubuntu_image="${RUNNER_TEMP}/o3k-p13-4-ubuntu-${slug}.img"',
    '"${UBUNTU_IMAGE_URL}"',
    '"${UBUNTU_IMAGE_SHA256}"',
    'printf \'O3K_LIBVIRT_ABI_UBUNTU_IMAGE_PATH=%s\\n\' "${ubuntu_image}"',
    "ssh-keygen -q -t ed25519",
):
    assert needle in inputs_step, needle
remove_inputs = step_block("Remove P13.4 disposable guest inputs")
assert '"${RUNNER_TEMP}/o3k-p13-4-ubuntu-${slug}.img"' in remove_inputs

for gate_name, step_id, kind in (
    ("Run real-libvirt guest CPU and q35 ABI gate", "libvirt_abi_guest", "cirros"),
    ("Run real-libvirt Ubuntu q35 guest ABI gate", "libvirt_abi_guest_ubuntu", "ubuntu"),
):
    gate = find_step(gate_name)
    gate_block = step_block(gate_name)
    assert gate["id"] == step_id
    assert gate["if"] == (
        "steps.storage_guest_inputs.outcome == 'success' && "
        "steps.storage_tools.outcome == 'success'"
    )
    assert "continue-on-error" not in gate_block
    assert "sudo -n" in gate_block
    assert "--preserve-env=" in gate_block
    assert "O3K_LIBVIRT_ABI_RUN_ATTEMPT" in gate_block
    assert "O3K_LIBVIRT_ABI_SOURCE_SHA" in gate_block
    assert "O3K_LIBVIRT_ABI_DOMAIN_HELPER" in gate_block
    assert f"O3K_LIBVIRT_ABI_IMAGE_KIND: {kind}" in gate_block
    assert "bash scripts/real-libvirt-guest-abi-gate.sh" in gate_block

for cleanup_name, kind in (
    ("Clean up real-libvirt guest ABI state", "cirros"),
    ("Clean up real-libvirt Ubuntu guest ABI state", "ubuntu"),
):
    cleanup = find_step(cleanup_name)
    cleanup_block = step_block(cleanup_name)
    assert cleanup["if"] == "always() && steps.storage_guest_inputs.outcome == 'success'"
    assert f"O3K_LIBVIRT_ABI_IMAGE_KIND: {kind}" in cleanup_block
    assert "O3K_LIBVIRT_ABI_RUN_ATTEMPT" in cleanup_block
    assert "O3K_LIBVIRT_ABI_SOURCE_SHA" in cleanup_block
    assert "O3K_LIBVIRT_ABI_DOMAIN_HELPER" in cleanup_block
    assert "bash scripts/real-libvirt-guest-abi-gate.sh cleanup" in cleanup_block

verify_step = step_block("Verify all P13.4 protected storage gates ran")
for needle in (
    "LIBVIRT_ABI_OUTCOME: ${{ steps.libvirt_abi_guest.outcome }}",
    "LIBVIRT_ABI_UBUNTU_OUTCOME: ${{ steps.libvirt_abi_guest_ubuntu.outcome }}",
    '"${LIBVIRT_ABI_OUTCOME}"',
    '"${LIBVIRT_ABI_UBUNTU_OUTCOME}"',
):
    assert needle in verify_step, needle

evidence_step = step_block("Write redacted P13.4 protected storage evidence")
for needle in (
    "LIBVIRT_ABI_OUTCOME: ${{ steps.libvirt_abi_guest.outcome || 'skipped' }}",
    "LIBVIRT_ABI_UBUNTU_OUTCOME: ${{ steps.libvirt_abi_guest_ubuntu.outcome || 'skipped' }}",
    '"real_libvirt_guest_abi": os.environ["LIBVIRT_ABI_OUTCOME"]',
    '"real_libvirt_ubuntu_guest_abi": os.environ["LIBVIRT_ABI_UBUNTU_OUTCOME"]',
):
    assert needle in evidence_step, needle

validator = find_step("Validate real-libvirt guest ABI evidence artifacts")
assert validator["if"] == (
    "always() && env.PP5_LANE != 'harness-microgate' && "
    "steps.storage_guest_inputs.outcome == 'success'"
)
validator_block = step_block("Validate real-libvirt guest ABI evidence artifacts")
for needle in (
    "EXPECTED_RUN_ID: ${{ github.run_id }}",
    "EXPECTED_RUN_ATTEMPT: ${{ github.run_attempt }}",
    "EXPECTED_SOURCE_SHA: ${{ inputs.target_sha || github.sha }}",
    'for kind in ("cirros", "ubuntu"):',
    "path.is_file() and not path.is_symlink()",
    "stat.S_ISREG(path.lstat().st_mode)",
    'assert value.get("status") == "passed"',
    'assert value.get("reason") == "passed"',
    'assert value.get("image_kind") == kind',
    'assert value.get("run_id") == expected_run_id',
    'assert value.get("run_attempt") == expected_run_attempt',
    'assert value.get("tested_source_sha") == expected_source_sha',
    'assert str(value.get("machine_type") or "").startswith("pc-q35-")',
    'assert value.get("cpu_mode") == "host-model"',
    'assert value["serial_console_bytes"] > 0',
    "assert set(required) <= set(observed)",
    'assert cleanup.get("status") == "passed"',
):
    assert needle in validator_block, needle

upload_block = step_block("Upload real-libvirt guest ABI artifacts")
assert (
    "if: steps.libvirt_abi_evidence.outcome == 'success'" in upload_block
)
assert "if-no-files-found: error" in upload_block
assert "target/libvirt-abi-guest-artifacts/libvirt-abi-cirros-result.json" in upload_block
assert "target/libvirt-abi-guest-artifacts/libvirt-abi-ubuntu-result.json" in upload_block
main_upload = step_block("Upload redacted real-host artifacts")
assert "if-no-files-found: error" in main_upload
assert (
    text.index("Clean up real-libvirt guest ABI state")
    < text.index("Validate real-libvirt guest ABI evidence artifacts")
    < text.index("Upload real-libvirt guest ABI artifacts")
)
assert "O3K_LIBVIRT_ABI_IMAGE_PATH: ${{ vars." not in text
assert "O3K_LIBVIRT_ABI_SSH_PRIVATE_KEY: ${{ secrets." not in text

# Exercises the embedded workflow validator against valid, missing, stale, and
# symlinked results without provisioning any host resources.
valid_artifact = {
    "artifact_type": "libvirt-guest-abi",
    "schema_version": 1,
    "redacted": True,
    "status": "passed",
    "reason": "passed",
    "image_kind": "",
    "run_id": "9001",
    "run_attempt": "2",
    "tested_source_sha": "a" * 40,
    "machine_type": "pc-q35-9.0",
    "cpu_mode": "host-model",
    "domain_xml_abi_verified": True,
    "virtio_rng_verified": True,
    "guest_booted": True,
    "guest_cpu_model": "Mock CPU",
    "host_model_features_required": ["sse"],
    "host_model_features_observed": ["sse"],
    "guest_cpuinfo_verified": True,
    "config_drive_verified": True,
    "serial_console_verified": True,
    "serial_console_bytes": 128,
    "cleanup": {"status": "passed"},
    "finished_at": 1,
}


def run_validator(root, artifacts):
    directory = pathlib.Path(root) / "target/libvirt-abi-guest-artifacts"
    directory.mkdir(parents=True, exist_ok=True)
    for kind, value in artifacts.items():
        target = directory / f"libvirt-abi-{kind}-result.json"
        if target.is_symlink() or target.exists():
            target.unlink()
        if value == "symlink":
            sentinel = pathlib.Path(root) / f"{kind}-sentinel.json"
            sentinel.write_text("{}\n", encoding="utf-8")
            target.symlink_to(sentinel)
        else:
            target.write_text(json.dumps(value), encoding="utf-8")
    env = os.environ.copy()
    env.update(
        EXPECTED_RUN_ID="9001",
        EXPECTED_RUN_ATTEMPT="2",
        EXPECTED_SOURCE_SHA="a" * 40,
    )
    return subprocess.run(
        ["bash", "-c", validator["run"]],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
    )


with tempfile.TemporaryDirectory(prefix="o3k-abi-validator-guard.") as root:
    good = {}
    for kind in ("cirros", "ubuntu"):
        value = copy.deepcopy(valid_artifact)
        value["image_kind"] = kind
        good[kind] = value
    result = run_validator(root, good)
    assert result.returncode == 0, (result.stdout, result.stderr)
    for mutation in ("stale", "failed", "attempt", "symlink"):
        changed = copy.deepcopy(good)
        if mutation == "stale":
            changed["ubuntu"]["tested_source_sha"] = "b" * 40
        elif mutation == "failed":
            changed["cirros"]["status"] = "failed"
        elif mutation == "attempt":
            changed["cirros"]["run_attempt"] = "1"
        else:
            changed["ubuntu"] = "symlink"
        result = run_validator(root, changed)
        assert result.returncode != 0, mutation

# Gate script production-helper, path/safety, identity, cleanup, and Ubuntu
# contracts.
for needle in (
    'IMAGE_KIND="${O3K_LIBVIRT_ABI_IMAGE_KIND:-cirros}"',
    "cirros|ubuntu",
    "DEFAULT_SSH_USER=ubuntu",
    'RUN_ATTEMPT="${O3K_LIBVIRT_ABI_RUN_ATTEMPT:-${GITHUB_RUN_ATTEMPT:-1}}"',
    'SOURCE_SHA="${O3K_LIBVIRT_ABI_SOURCE_SHA:-${GITHUB_SHA:-local-unversioned}}"',
    'CONFIG_DRIVE_ATTEMPTS="${O3K_LIBVIRT_ABI_CONFIG_DRIVE_ATTEMPTS:-60}"',
    'CONFIG_DRIVE_INTERVAL="${O3K_LIBVIRT_ABI_CONFIG_DRIVE_INTERVAL:-2}"',
    'QEMU_UID="$(id -u -- "${QEMU_USER}"',
    'QEMU_GID="$(id -g -- "${QEMU_USER}"',
    'QEMU_GROUP_IDS="$(id -G -- "${QEMU_USER}"',
    'id -gn -- "${QEMU_USER}"',
    'resolve_qemu_identity',
    'qemu_can_traverse',
    'validate_trusted_directory_if_exists',
    'validate_trusted_path_ancestors',
    'try_ensure_trusted_state_directory',
    'validate_state_root_for_cleanup',
    'console_directory_contains_only_expected_file',
    'console_directory_allows_file_cleanup',
    'acquire_cleanup_state_base_lock',
    'release_cleanup_state_base',
    'domain_cleanup_incomplete',
    'refusing cleanup while owned domain',
    '[[ "${QEMU_UID}" -ne 0 ]]',
    'unsafe_state_base_permissions',
    'unsafe_state_root_permissions',
    'state_base_busy',
    'flock -n "${STATE_LOCK_FD}"',
    'O_NOFOLLOW',
    'os.fchmod(fd, 0o700)',
    'os.fchmod(fd, 0o711)',
    'os.lstat',
    'libvirt_qemu_state_traversal_unavailable',
    'libvirt_qemu_console_access_unavailable',
    'chown --no-dereference -- "${QEMU_UID}:${QEMU_GID}" "${CONSOLE_DIR}"',
    'console_directory_unavailable',
    'rmdir -- "${CONSOLE_DIR}"',
    '--groups="${QEMU_GROUP_IDS// /,}"',
    'invalid_config_drive_attempts',
    'invalid_config_drive_interval',
    'for ((attempt = 1; attempt <= CONFIG_DRIVE_ATTEMPTS; attempt++)); do',
    'last_ssh_status="${ssh_status}"',
    'config-drive marker verification failed after %s attempts (last ssh status %s)',
    "printf '%s\\n' \"${last_ssh_output}\" | tail -c 512 >&2",
    'DOMAIN_HELPER="${O3K_LIBVIRT_ABI_DOMAIN_HELPER:-${ROOT_DIR}/target/debug/examples/guest-abi-domain}"',
    "validate_abs_path_syntax()",
    "validate_dir_path_components()",
    "validate_existing_file_path()",
    "validate_artifact_paths()",
    "validate_paths_and_identity()",
    '[[ -L "${current}" ]]',
    'canonical="$(cd -P -- "${current}" 2>/dev/null && pwd -P)"',
    '[[ "${canonical}" == "${current}" ]]',
    'EXPECTED_STATE_ROOT="${STATE_BASE}/${RUN_SLUG}/${IMAGE_KIND}"',
    '[[ "${STATE_ROOT}" == "${EXPECTED_STATE_ROOT}" ]]',
    'validate_artifact_paths || { validation_failure unsafe_artifact_path; return 1; }',
    'validate_artifact_paths || die unsafe_artifact_path',
    'rm -f -- "${ARTIFACT}" || die stale_artifact_removal_failed',
    'install -m 0755 -d "${ARTIFACT_DIR}"',
    'env O3K_LIBVIRT_ABI_DOMAIN_SERVER_ID="${SERVER_ID}" "${DOMAIN_HELPER}" name',
    '"${DOMAIN_HELPER}" xml "${DOMAIN_XML}"',
    'O3K_LIBVIRT_ABI_DOMAIN_CONFIG_DRIVE_SHA256="${seed_sha}"',
    '[[ "${console_path}" == "${CONSOLE_PATH}" ]]',
    "artifact_matches_current_run()",
    "set_existing_artifact_cleanup_status()",
    "reconcile_artifact_after_cleanup()",
    "invalidate_unverified_artifact_if_safe()",
    "domain_is_owned_xml()",
    "refusing cleanup of unowned domain",
    "refusing cleanup of unowned tap",
    "guest_cleanup_input_invalid",
    "stale_or_unverified_artifact",
    "guest_gate_interrupted",
    "guest_state_cleanup_failed",
    "#cloud-config",
    "yaml_key=",
    "o3k-config-drive-marker",
    "o3k-abi-config-",
    "require_tools",
    "require_cleanup_tools",
    'qemu:///system capabilities',
    'domcapabilities --machine "${MACHINE_TYPE}"',
    '--virttype kvm',
    'pc-q35-',
    'genisoimage -quiet -output "${SEED_ISO}" -volid cidata -joliet -rock',
    'virsh -c qemu:///system dumpxml --inactive "${DOMAIN}"',
    'virsh -c qemu:///system dumpxml "${DOMAIN}"',
    'safe_remove_file "${OVERLAY}" "${libvirt_file_uids[@]}"',
    'safe_remove_file "${BASE_IMAGE}" "${libvirt_file_uids[@]}"',
    'safe_remove_file "${SEED_ISO}" "${libvirt_file_uids[@]}"',
    'safe_remove_file "${CONSOLE_PATH}" "${EUID}" "${QEMU_UID}"',
    "domain_machine_type_mismatch",
    "domain_cpu_mode_mismatch",
    "domain_virtio_rng_missing",
    "domain_config_drive_missing",
    "domain_serial_console_missing",
    "guest_cpu_host_model_features_missing",
    'guest cat /proc/cpuinfo',
    "config_drive_marker_mismatch",
    "serial_console_marker_missing",
    'rmdir -- "${STATE_ROOT}"',
    'if [[ "${1:-}" == "cleanup" ]]',
    '"artifact_type": "libvirt-guest-abi"',
    '"run_id": run_id',
    '"run_attempt": run_attempt',
    '"tested_source_sha": source_sha',
    '"redacted": True',
    'if [[ "${IMAGE_KIND}" == "cirros" ]]',
):
    assert needle in script, needle

assert "validate_artifact_paths" in script
for function_name in ("prepare_artifact_directory", "write_result"):
    start = script.index(f"{function_name}() {{")
    end = script.index("\n}\n", start)
    block = script[start:end]
    validate_at = block.index("validate_artifact_paths")
    install_at = block.index('install -m 0755 -d "${ARTIFACT_DIR}"')
    assert validate_at < install_at, function_name
    if function_name == "prepare_artifact_directory":
        stale_at = block.index('rm -f -- "${ARTIFACT}"')
        assert validate_at < stale_at < install_at

for forbidden in (
    "<domain",
    "write_domain_xml",
    "GUEST_PCI_CONTROLLERS",
    "rm -rf",
    "chmod 2730",
    "chmod 0777",
    "chmod 777",
    "chown -R \"${",
    "chown --recursive",
    "chmod -R \"${",
    "chmod --recursive",
    "continue-on-error",
    "ssh_pwauth:",
):
    assert forbidden not in script, forbidden

# Self-test coverage for all required negative and cleanup cases.
for needle in (
    "no_versioned_q35_machine_type",
    "host_model_not_supported",
    "guest_cpu_host_model_features_missing",
    "config_drive_marker_mismatch",
    "config-drive-retry",
    "O3K_FAKE_CONFIG_MARKER_COUNTER",
    "O3K_FAKE_CONFIG_MARKER_AVAILABLE_ON",
    "fail-config-drive-ssh",
    "config-drive marker verification failed after 3 attempts (last ssh status 255)",
    "serial_console_marker_missing",
    "domain_define_failed",
    "domain_start_failed",
    "guest_image_unavailable",
    "unsafe_state_root",
    "stale_or_unverified_artifact",
    "guest_cleanup_input_invalid",
    "runincompletepass",
    "cleanup-relative-statebase",
    "cleanup-symlink-statebase",
    "cleanup-symlink-console-dir",
    "cleanup-symlink-artifact-file",
    "cleanup-unowned-domain",
    "cleanup-unowned-marker-",
    "cleanup-unowned-tap",
    "console-qemu-permissions",
    "O3K_FAKE_QEMU_UID",
    "O3K_FAKE_CHOWN_LOG",
    "O3K_FAKE_SETPRIV_LOG",
    "O3K_FAKE_QEMU_SUPPLEMENTARY_GIDS",
    "console permission model ok",
    "unsafe-state-base-mode",
    "unsafe-state-base-owner",
    "unsafe-state-parent-owner",
    "unsafe-state-parent-mode",
    "safe-state-parent",
    "sticky-state-parent-missing",
    "sticky-state-parent-symlink",
    "unsafe-run-state-mode",
    "state-base-lock",
    "state-base-lock-inode-recheck",
    "O3K_FAKE_FLOCK_REMOVE_PATH",
    "cleanup-state-base-lock-created",
    "cleanup-state-base-lock-existing",
    "qemu-state-traversal",
    "console-symlink",
    "console-nonempty",
    "console-foreign-owner",
    "cleanup-nonempty-console",
    "cleanup-foreign-console-current-log",
    "cleanup-unsafe-state-root",
    "cleanup-foreign-state-file",
    "cleanup-qemu-owned-user-data",
    "cleanup-unsafe-run-state-root",
    "cleanup-safe-state-root",
    "cleanup-owned-domain-failure",
    "dumpxml --inactive",
    "O3K_FAKE_VIRSH_UNDEFINE_FAIL",
    "fail-qemu-root",
    "o3k-missing-qemu-group",
    "console directory was not adopted",
    "O3K_FAKE_ID_UNKNOWN_USER",
    "O3K_FAKE_ID_NO_GROUP",
    "libvirt_qemu_account_unavailable",
    "libvirt_qemu_group_unavailable",
    "yaml.safe_load(text)",
    "assert value[\"ssh_authorized_keys\"] == [expected_key]",
):
    assert needle in selftest, needle
PY

echo "real-libvirt guest ABI guard tests passed"

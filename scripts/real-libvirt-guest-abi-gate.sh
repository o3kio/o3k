#!/usr/bin/env bash
set -Eeuo pipefail

# Protected real-libvirt guest CPU/machine ABI gate for issue #1358.
#
# This gate is intentionally strict: missing tools, missing libvirt
# capabilities, unsupported host-model CPU mode, boot failures, missing guest
# CPU features/config-drive/serial-console evidence, unsafe paths, stale
# artifacts, or cleanup failures are failures, never a skipped/passing result.
# It owns only the exact run-scoped domain, overlay, seed ISO, console log, and
# state root derived from RUN_ID and IMAGE_KIND. Domain XML comes exclusively
# from the production o3k_libvirt::build_domain_xml builder via the
# guest-abi-domain example binary.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUN_ID="${O3K_LIBVIRT_ABI_RUN_ID:-${GITHUB_RUN_ID:-}}"
RUN_SLUG="$(printf '%s' "${RUN_ID}" | tr -cd '[:alnum:]' | head -c 24)"
RUN_ATTEMPT="${O3K_LIBVIRT_ABI_RUN_ATTEMPT:-${GITHUB_RUN_ATTEMPT:-1}}"
SOURCE_SHA="${O3K_LIBVIRT_ABI_SOURCE_SHA:-${GITHUB_SHA:-local-unversioned}}"
IMAGE_KIND="${O3K_LIBVIRT_ABI_IMAGE_KIND:-cirros}"
case "${IMAGE_KIND}" in
    cirros|ubuntu) ;;
    *)
        echo "libvirt guest ABI gate: unsupported image kind" >&2
        exit 2
        ;;
esac
STATE_BASE="${O3K_LIBVIRT_ABI_STATE_BASE:-/var/lib/o3k-libvirt-abi-testlab}"
EXPECTED_STATE_ROOT="${STATE_BASE}/${RUN_SLUG}/${IMAGE_KIND}"
STATE_ROOT="${O3K_LIBVIRT_ABI_STATE_ROOT:-${EXPECTED_STATE_ROOT}}"
RAW_ARTIFACT_DIR="${O3K_LIBVIRT_ABI_ARTIFACT_DIR:-target/libvirt-abi-guest-artifacts}"
if [[ "${RAW_ARTIFACT_DIR}" == /* ]]; then
    ARTIFACT_DIR="${RAW_ARTIFACT_DIR}"
else
    ARTIFACT_DIR="${ROOT_DIR}/${RAW_ARTIFACT_DIR}"
fi
ARTIFACT="${ARTIFACT_DIR}/libvirt-abi-${IMAGE_KIND}-result.json"
RESULT_PATH_OVERRIDE="${O3K_LIBVIRT_ABI_RESULT_PATH:-}"
IMAGE_SOURCE="${O3K_LIBVIRT_ABI_IMAGE_PATH:-}"
KVM_PATH="${O3K_LIBVIRT_ABI_KVM_PATH:-/dev/kvm}"
NETWORK="${O3K_LIBVIRT_ABI_NETWORK:-default}"
QEMU_USER="${O3K_LIBVIRT_ABI_QEMU_USER:-libvirt-qemu}"
QEMU_GROUP="${O3K_LIBVIRT_ABI_QEMU_GROUP:-}"
if [[ -z "${QEMU_GROUP}" ]]; then
    QEMU_GROUP="$(id -gn "${QEMU_USER}" 2>/dev/null || true)"
fi
DOMAIN_HELPER="${O3K_LIBVIRT_ABI_DOMAIN_HELPER:-${ROOT_DIR}/target/debug/examples/guest-abi-domain}"
SERVER_ID="o3k-abi-server-${RUN_SLUG}-${IMAGE_KIND}"
PROJECT_ID="o3k-abi-project"
OPERATION_ID="o3k-abi-operation-${RUN_SLUG}-${IMAGE_KIND}"
GENERATION=1
MANAGED_BY="o3k-compute"
VCPUS=2
MEMORY_MIB=2048
BASE_IMAGE="${STATE_ROOT}/${IMAGE_KIND}-base.img"
OVERLAY="${STATE_ROOT}/overlay.qcow2"
SEED_ISO="${STATE_ROOT}/seed.iso"
USER_DATA="${STATE_ROOT}/user-data"
META_DATA="${STATE_ROOT}/meta-data"
DOMAIN_XML="${STATE_ROOT}/domain.xml"
DUMP_XML="${STATE_ROOT}/domain-dump.xml"
CAPS_XML="${STATE_ROOT}/capabilities.xml"
DOMAIN_CAPS_XML="${STATE_ROOT}/domain-capabilities.xml"
GUEST_CPUINFO="${STATE_ROOT}/guest-cpuinfo.txt"
KNOWN_HOSTS="${STATE_ROOT}/known_hosts"
CANDIDATE_KNOWN_HOSTS="${STATE_ROOT}/known_hosts.candidate"
CONSOLE_DIR="${STATE_BASE}/console"
SSH_KEY="${O3K_LIBVIRT_ABI_SSH_PRIVATE_KEY:-}"
case "${IMAGE_KIND}" in
    cirros) DEFAULT_SSH_USER=cirros ;;
    ubuntu) DEFAULT_SSH_USER=ubuntu ;;
esac
SSH_USER="${O3K_LIBVIRT_ABI_SSH_USER:-${DEFAULT_SSH_USER}}"
WAIT_ATTEMPTS="${O3K_LIBVIRT_ABI_WAIT_ATTEMPTS:-120}"
WAIT_INTERVAL="${O3K_LIBVIRT_ABI_WAIT_INTERVAL:-2}"
CONFIG_DRIVE_ATTEMPTS="${O3K_LIBVIRT_ABI_CONFIG_DRIVE_ATTEMPTS:-60}"
CONFIG_DRIVE_INTERVAL="${O3K_LIBVIRT_ABI_CONFIG_DRIVE_INTERVAL:-2}"
SERIAL_ATTEMPTS="${O3K_LIBVIRT_ABI_SERIAL_ATTEMPTS:-20}"
ACTIVE_SSH_HOST=""
RESULT_STATUS=failed
RESULT_REASON=not_completed
CLEANUP_STATUS=not_run
CLEANUP_FAILED=false
ARTIFACT_INTEGRITY_FAILED=false
PATHS_VALIDATED=false
CLEANUP_MODE=false
STATE_ROOT_OWNED=false
TAP_CREATED_IN_PROCESS=false
DOMAIN=""
CONSOLE_PATH=""
BRIDGE=""
TAP_HASH=""
TAP_NAME=""
MAC_ADDRESS=""
MACHINE_TYPE=""
GUEST_CPU_MODEL=""
HOST_REQUIRED_FEATURES=""
GUEST_OBSERVED_FEATURES=""
SERIAL_LOG_BYTES=0
DOMAIN_XML_VERIFIED=false
VIRTIO_RNG_VERIFIED=false
GUEST_BOOTED=false
GUEST_CPUINFO_VERIFIED=false
CONFIG_DRIVE_VERIFIED=false
SERIAL_CONSOLE_VERIFIED=false

die() {
    RESULT_REASON="$1"
    echo "libvirt guest ABI gate: ${RESULT_REASON}" >&2
    exit 1
}

die_validation() {
    echo "libvirt guest ABI gate: $1" >&2
    exit 1
}

validate_abs_path_syntax() {
    local value="$1"
    [[ -n "${value}" && "${value}" == /* ]] || return 1
    [[ "${value}" =~ ^/[A-Za-z0-9._/-]+$ ]] || return 1
    [[ "${value}" != *"//"* && "${value}" != *"/./"* && "${value}" != *"/../"* ]] \
        || return 1
    [[ "${value}" != *"/.." && "${value}" != *"/." && "${value}" != */ ]] \
        || return 1
    return 0
}

# Validates path syntax and rejects symlink or non-directory components on
# every existing prefix. Nonexistent suffix components are permitted because
# cleanup and first-run setup both operate on run-scoped paths before creation.
validate_dir_path_components() {
    local path="$1" current="" part canonical
    local -a parts=()
    if [[ "${path}" == "/" ]]; then
        return 0
    fi
    validate_abs_path_syntax "${path}" || return 1
    local IFS='/'
    read -r -a parts <<<"${path#/}"
    for part in "${parts[@]}"; do
        [[ -n "${part}" ]] || return 1
        current="${current}/${part}"
        # Reject any symlink component, including dangling links and links in
        # an ancestor prefix, without following it.
        if [[ -L "${current}" ]]; then
            return 1
        fi
        if [[ -e "${current}" ]]; then
            [[ -d "${current}" ]] || return 1
            # With no symlink components present, the physical canonical path
            # must still equal the lexical path. This closes relative/alias
            # discrepancies before any mutation.
            canonical="$(cd -P -- "${current}" 2>/dev/null && pwd -P)" || return 1
            [[ "${canonical}" == "${current}" ]] || return 1
        fi
    done
    return 0
}

validate_existing_file_path() {
    local value="$1" parent
    validate_abs_path_syntax "${value}" || return 1
    parent="${value%/*}"
    [[ -n "${parent}" ]] || parent="/"
    validate_dir_path_components "${parent}" || return 1
    [[ -f "${value}" && ! -L "${value}" ]] || return 1
}

domain_helper_name() {
    env O3K_LIBVIRT_ABI_DOMAIN_SERVER_ID="${SERVER_ID}" "${DOMAIN_HELPER}" name
}

derive_tap_identity() {
    TAP_HASH="$(printf '%s' "${RUN_SLUG}-${IMAGE_KIND}" | sha256sum | awk '{print $1}')"
    [[ "${TAP_HASH}" =~ ^[0-9a-f]{64}$ ]] || die_validation tap_identity_failed
    TAP_NAME="o3k-t-${TAP_HASH:0:8}"
    MAC_ADDRESS="52:54:00:${TAP_HASH:8:2}:${TAP_HASH:10:2}:${TAP_HASH:12:2}"
}

validation_failure() {
    VALIDATION_ERROR="$1"
    return 1
}

validate_artifact_paths() {
    [[ -n "${ARTIFACT_DIR}" && "${ARTIFACT_DIR}" != "/" \
        && "${ARTIFACT_DIR}" != "/tmp" ]] || return 1
    validate_dir_path_components "${ARTIFACT_DIR}" || return 1
    [[ "${ARTIFACT}" == "${ARTIFACT_DIR}/libvirt-abi-${IMAGE_KIND}-result.json" ]] \
        || return 1
    if [[ -n "${RESULT_PATH_OVERRIDE}" && "${RESULT_PATH_OVERRIDE}" != "${ARTIFACT}" ]]; then
        return 1
    fi
    if [[ -L "${ARTIFACT}" || ( -e "${ARTIFACT}" && ! -f "${ARTIFACT}" ) ]]; then
        return 1
    fi
    return 0
}

validate_paths_and_identity() {
    VALIDATION_ERROR=""
    [[ -n "${RUN_ID}" && ${#RUN_ID} -le 128 \
        && "${RUN_ID}" =~ ^[A-Za-z0-9._-]+$ ]] || { validation_failure missing_run_identity; return 1; }
    [[ -n "${RUN_SLUG}" && "${RUN_SLUG}" =~ ^[A-Za-z0-9]{1,24}$ ]] \
        || { validation_failure missing_run_identity; return 1; }
    [[ "${RUN_ATTEMPT}" =~ ^[1-9][0-9]*$ ]] || { validation_failure invalid_run_attempt; return 1; }
    [[ -n "${SOURCE_SHA}" && ${#SOURCE_SHA} -le 128 \
        && "${SOURCE_SHA}" =~ ^[A-Za-z0-9._-]+$ ]] || { validation_failure invalid_source_sha; return 1; }
    validate_artifact_paths || { validation_failure unsafe_artifact_path; return 1; }
    [[ -n "${STATE_BASE}" && "${STATE_BASE}" != "/" && "${STATE_BASE}" != "/tmp" ]] \
        || { validation_failure unsafe_state_base; return 1; }
    validate_dir_path_components "${STATE_BASE}" || { validation_failure unsafe_state_base; return 1; }
    [[ "${STATE_BASE}" != *"/" ]] || { validation_failure unsafe_state_base; return 1; }
    [[ "${STATE_ROOT}" == "${EXPECTED_STATE_ROOT}" ]] || { validation_failure unsafe_state_root; return 1; }
    validate_dir_path_components "${STATE_ROOT}" || { validation_failure unsafe_state_root; return 1; }
    validate_dir_path_components "${CONSOLE_DIR}" || { validation_failure unsafe_console_path; return 1; }
    validate_existing_file_path "${DOMAIN_HELPER}" || { validation_failure domain_helper_unavailable; return 1; }
    [[ -x "${DOMAIN_HELPER}" ]] || { validation_failure domain_helper_unavailable; return 1; }
    DOMAIN="$(domain_helper_name 2>/dev/null)" || { validation_failure domain_helper_failed; return 1; }
    [[ "${DOMAIN}" =~ ^o3k-[0-9a-f]{20}$ ]] || { validation_failure domain_helper_failed; return 1; }
    CONSOLE_PATH="${CONSOLE_DIR}/${DOMAIN}.log"
    validate_dir_path_components "${CONSOLE_DIR}" || { validation_failure unsafe_console_path; return 1; }
    if [[ -L "${CONSOLE_PATH}" || ( -e "${CONSOLE_PATH}" && ! -f "${CONSOLE_PATH}" ) ]]; then
        { validation_failure unsafe_console_path; return 1; }
    fi
    PATHS_VALIDATED=true
    return 0
}

require_tools() {
    local tool
    for tool in virsh qemu-img genisoimage ip ssh ssh-keyscan ssh-keygen \
        sha256sum python3 timeout; do
        command -v "${tool}" >/dev/null 2>&1 || die "missing_tool_${tool}"
    done
    [[ -e "${KVM_PATH}" && -r "${KVM_PATH}" ]] || die kvm_unavailable
}

require_cleanup_tools() {
    local tool
    for tool in virsh ip sha256sum python3; do
        command -v "${tool}" >/dev/null 2>&1 \
            || { validation_failure missing_tool_${tool}; return 1; }
    done
    return 0
}

require_inputs() {
    validate_existing_file_path "${IMAGE_SOURCE}" || die guest_image_unavailable
    validate_existing_file_path "${SSH_KEY}" || die guest_key_unavailable
    [[ "${SSH_USER}" =~ ^[a-z_][a-z0-9_-]*$ ]] || die invalid_guest_ssh_user
    [[ "${NETWORK}" =~ ^[A-Za-z0-9_.-]+$ ]] || die invalid_network_name
    [[ "${WAIT_ATTEMPTS}" =~ ^[1-9][0-9]*$ ]] || die invalid_wait_attempts
    [[ "${WAIT_INTERVAL}" =~ ^[0-9]+$ ]] || die invalid_wait_interval
    [[ "${CONFIG_DRIVE_ATTEMPTS}" =~ ^[1-9][0-9]*$ ]] || die invalid_config_drive_attempts
    [[ "${CONFIG_DRIVE_INTERVAL}" =~ ^[0-9]+$ ]] || die invalid_config_drive_interval
    [[ "${SERIAL_ATTEMPTS}" =~ ^[1-9][0-9]*$ ]] || die invalid_serial_attempts
    id "${QEMU_USER}" >/dev/null 2>&1 || die libvirt_qemu_account_unavailable
    [[ "${QEMU_GROUP}" =~ ^[A-Za-z_][A-Za-z0-9_.-]*$ ]] \
        || die libvirt_qemu_group_unavailable
    if [[ -e "${STATE_ROOT}" || -L "${STATE_ROOT}" ]]; then
        die state_root_already_exists
    fi
    local run_state_root="${STATE_ROOT%/*}"
    if [[ -e "${run_state_root}" && ! -d "${run_state_root}" ]]; then
        die unsafe_state_root
    fi
    install -m 0700 -d "${STATE_BASE}" || die state_base_unavailable
    # libvirt-qemu must traverse the disposable state path to open the
    # overlay and config-drive seed. Keep listing/read access denied.
    chmod 0711 "${STATE_BASE}" || die state_base_unavailable
    if [[ "${run_state_root}" != "${STATE_BASE}" && ! -d "${run_state_root}" ]]; then
        install -m 0700 -d "${run_state_root}" || die state_root_unavailable
    fi
    if [[ "${run_state_root}" != "${STATE_BASE}" ]]; then
        chmod 0711 "${run_state_root}" || die state_root_unavailable
    fi
    install -m 0700 -d "${STATE_ROOT}" || die state_root_unavailable
    STATE_ROOT_OWNED=true
    chmod 0711 "${STATE_ROOT}" || die state_root_unavailable
    if [[ ! -d "${CONSOLE_DIR}" ]]; then
        install -m 0700 -d "${CONSOLE_DIR}" || die console_directory_unavailable
    fi
    chmod 2730 "${CONSOLE_DIR}" || die console_directory_unavailable
    install -m 0644 "${IMAGE_SOURCE}" "${BASE_IMAGE}" || die guest_image_copy_failed
    chmod 0600 "${SSH_KEY}" || die guest_key_unavailable
    local public_key
    public_key="$(ssh-keygen -y -f "${SSH_KEY}")" || die guest_key_invalid
    [[ "${public_key}" == ssh-* && "${public_key}" != *$'\n'* ]] || die guest_key_invalid
    local config_marker="o3k-abi-config-${RUN_SLUG}-${IMAGE_KIND}"
    if [[ "${IMAGE_KIND}" == "cirros" ]]; then
        # CirrOS 0.6.3 executes only executable user-data scripts; cloud-config
        # YAML is not parsed by its NoCloud userdata handler.
        cat >"${USER_DATA}" <<EOF
#!/bin/sh
set -eu
umask 077
mkdir -p /home/cirros/.ssh
cat > /home/cirros/.ssh/authorized_keys <<'O3K_EPHEMERAL_KEY'
${public_key}
O3K_EPHEMERAL_KEY
chown -R cirros:cirros /home/cirros/.ssh
chmod 700 /home/cirros/.ssh
chmod 600 /home/cirros/.ssh/authorized_keys
printf '%s\n' '${config_marker}' > /tmp/o3k-config-drive-marker
EOF
    else
        local yaml_key="${public_key//\'/\'\'}"
        cat >"${USER_DATA}" <<EOF
#cloud-config
ssh_authorized_keys:
  - '${yaml_key}'
runcmd:
  - [ sh, -c, "printf '%s\\n' '${config_marker}' > /tmp/o3k-config-drive-marker" ]
EOF
    fi
    chmod 0600 "${USER_DATA}" || die user_data_write_failed
    cat >"${META_DATA}" <<EOF
{
  "instance-id": "o3k-abi-${RUN_SLUG}",
  "local-hostname": "${DOMAIN}"
}
EOF
    chmod 0600 "${META_DATA}" || die meta_data_write_failed
    genisoimage -quiet -output "${SEED_ISO}" -volid cidata -joliet -rock \
        "${USER_DATA}" "${META_DATA}" || die seed_iso_generation_failed
    [[ -f "${SEED_ISO}" && ! -L "${SEED_ISO}" ]] || die seed_iso_generation_failed
    chmod 0644 "${SEED_ISO}" || die seed_iso_generation_failed
    qemu-img create -f qcow2 -F qcow2 -b "${BASE_IMAGE}" "${OVERLAY}" >/dev/null \
        || die overlay_creation_failed
    [[ -f "${OVERLAY}" && ! -L "${OVERLAY}" ]] || die overlay_creation_failed
}

select_network_bridge() {
    local info
    info="$(virsh -c qemu:///system net-info "${NETWORK}" 2>/dev/null)" \
        || die network_unavailable
    printf '%s\n' "${info}" | grep -Eq '^Active:[[:space:]]+yes$' || die network_inactive
    BRIDGE="$(printf '%s\n' "${info}" \
        | awk -F: '$1 ~ /^Bridge$/ {gsub(/^[ \t]+|[ \t]+$/, "", $2); print $2; exit}')"
    [[ "${BRIDGE}" =~ ^[A-Za-z0-9_.:-]{1,15}$ ]] || die network_bridge_unavailable
    ip link show dev "${BRIDGE}" >/dev/null 2>&1 || die network_bridge_unavailable
}

ensure_tap() {
    if ip link show dev "${TAP_NAME}" >/dev/null 2>&1; then
        die tap_already_exists
    fi
    ip tuntap add dev "${TAP_NAME}" mode tap user "${QEMU_USER}" group "${QEMU_GROUP}" \
        || die tap_creation_failed
    TAP_CREATED_IN_PROCESS=true
    ip link set dev "${TAP_NAME}" address "${MAC_ADDRESS}" || die tap_setup_failed
    ip link set dev "${TAP_NAME}" master "${BRIDGE}" || die tap_setup_failed
    ip link set dev "${TAP_NAME}" up || die tap_setup_failed
}

select_machine_and_cpu() {
    local uri caps_selection domain_caps_selection
    uri="$(virsh -c qemu:///system uri 2>/dev/null || true)"
    [[ "${uri}" == "qemu:///system" ]] || die libvirt_system_uri_unavailable
    virsh -c qemu:///system capabilities >"${CAPS_XML}" 2>/dev/null \
        || die host_capabilities_unavailable
    caps_selection="$(python3 - "${CAPS_XML}" "${O3K_LIBVIRT_ABI_MACHINE_TYPE:-}" <<'PY'
import re
import sys
import xml.etree.ElementTree as ET

path, configured = sys.argv[1], (sys.argv[2] or "").strip()
try:
    root = ET.parse(path).getroot()
except Exception:
    print("error\thost_capabilities_malformed")
    raise SystemExit(0)
candidates = set()
for machine in root.iter("machine"):
    for attribute in ("canonical", "name"):
        value = machine.attrib.get(attribute)
        if value and value.strip():
            candidates.add(value.strip())
    if machine.text and machine.text.strip():
        candidates.add(machine.text.strip())
valid = sorted(
    (value for value in candidates if re.fullmatch(r"pc-q35-[0-9]+(?:\.[0-9]+)*", value)),
    key=lambda value: tuple(int(part) for part in value[len("pc-q35-"):].split(".")),
)
if not valid:
    print("error\tno_versioned_q35_machine_type")
elif configured:
    if configured not in valid:
        print("error\tconfigured_machine_type_unavailable")
    else:
        print("machine\t" + configured)
else:
    print("machine\t" + valid[-1])
PY
)"
    if [[ "${caps_selection}" == error$'\t'* ]]; then
        die "${caps_selection#error$'\t'}"
    fi
    [[ "${caps_selection}" == machine$'\t'* ]] || die machine_type_resolution_failed
    MACHINE_TYPE="${caps_selection#machine}"
    MACHINE_TYPE="${MACHINE_TYPE#$'\t'}"
    [[ "${MACHINE_TYPE}" =~ ^pc-q35-[0-9]+(\.[0-9]+)*$ ]] \
        || die machine_type_resolution_failed
    virsh -c qemu:///system domcapabilities --machine "${MACHINE_TYPE}" \
        --virttype kvm >"${DOMAIN_CAPS_XML}" 2>/dev/null \
        || die domain_capabilities_unavailable
    domain_caps_selection="$(python3 - "${DOMAIN_CAPS_XML}" <<'PY'
import sys
import xml.etree.ElementTree as ET

try:
    root = ET.parse(sys.argv[1]).getroot()
except Exception:
    print("error\tdomain_capabilities_malformed")
    raise SystemExit(0)
supported = any(
    mode.attrib.get("name") == "host-model"
    and mode.attrib.get("supported") == "yes"
    for mode in root.iter("mode")
)
print("supported" if supported else "error\thost_model_not_supported")
PY
)"
    if [[ "${domain_caps_selection}" == error$'\t'* ]]; then
        die "${domain_caps_selection#error$'\t'}"
    fi
    [[ "${domain_caps_selection}" == "supported" ]] || die host_model_not_supported
}

generate_domain_xml() {
    local seed_sha helper_output domain_name console_path
    seed_sha="$(sha256sum "${SEED_ISO}" | awk '{print $1}')"
    [[ "${seed_sha}" =~ ^[0-9a-f]{64}$ ]] || die seed_iso_checksum_failed
    helper_output="$(env \
        O3K_LIBVIRT_ABI_DOMAIN_SERVER_ID="${SERVER_ID}" \
        O3K_LIBVIRT_ABI_DOMAIN_PROJECT_ID="${PROJECT_ID}" \
        O3K_LIBVIRT_ABI_DOMAIN_OPERATION_ID="${OPERATION_ID}" \
        O3K_LIBVIRT_ABI_DOMAIN_GENERATION="${GENERATION}" \
        O3K_LIBVIRT_ABI_DOMAIN_MANAGED_BY="${MANAGED_BY}" \
        O3K_LIBVIRT_ABI_DOMAIN_VCPUS="${VCPUS}" \
        O3K_LIBVIRT_ABI_DOMAIN_MEMORY_MIB="${MEMORY_MIB}" \
        O3K_LIBVIRT_ABI_DOMAIN_IMAGE_PATH="${OVERLAY}" \
        O3K_LIBVIRT_ABI_DOMAIN_CONFIG_DRIVE_PATH="${SEED_ISO}" \
        O3K_LIBVIRT_ABI_DOMAIN_CONFIG_DRIVE_SHA256="${seed_sha}" \
        O3K_LIBVIRT_ABI_DOMAIN_TAP_NAME="${TAP_NAME}" \
        O3K_LIBVIRT_ABI_DOMAIN_MAC_ADDRESS="${MAC_ADDRESS}" \
        O3K_LIBVIRT_ABI_DOMAIN_MACHINE_TYPE="${MACHINE_TYPE}" \
        O3K_LIBVIRT_ABI_DOMAIN_CPU_MODE="host-model" \
        "${DOMAIN_HELPER}" xml "${DOMAIN_XML}")" || die domain_xml_generation_failed
    domain_name="$(printf '%s\n' "${helper_output}" | sed -n 's/^domain_name=//p' | head -n 1)"
    console_path="$(printf '%s\n' "${helper_output}" | sed -n 's/^console_path=//p' | head -n 1)"
    [[ "${domain_name}" == "${DOMAIN}" ]] || die domain_identity_mismatch
    [[ "${console_path}" == "${CONSOLE_PATH}" ]] || die domain_console_path_mismatch
    [[ -f "${DOMAIN_XML}" && ! -L "${DOMAIN_XML}" ]] || die domain_xml_generation_failed
    chmod 0600 "${DOMAIN_XML}" || die domain_xml_generation_failed
}

create_domain() {
    if virsh -c qemu:///system dominfo "${DOMAIN}" >/dev/null 2>&1; then
        die domain_already_exists
    fi
    generate_domain_xml
    select_network_bridge
    ensure_tap
    virsh -c qemu:///system define "${DOMAIN_XML}" >/dev/null || die domain_define_failed
    virsh -c qemu:///system start "${DOMAIN}" >/dev/null || die domain_start_failed
}

verify_domain_xml_abi() {
    virsh -c qemu:///system dumpxml "${DOMAIN}" >"${DUMP_XML}" 2>/dev/null \
        || die domain_dump_failed
    local xml_selection
    xml_selection="$(python3 - "${DUMP_XML}" "${DOMAIN}" "${MACHINE_TYPE}" \
        "${SERVER_ID}" "${PROJECT_ID}" "${OPERATION_ID}" "${GENERATION}" \
        "${MANAGED_BY}" "${SEED_ISO}" "${CONSOLE_PATH}" "${OVERLAY}" \
        "${TAP_NAME}" "${MAC_ADDRESS}" <<'PY'
import sys
import xml.etree.ElementTree as ET

(
    path,
    expected_name,
    expected_machine,
    expected_server_id,
    expected_project_id,
    expected_operation_id,
    expected_generation,
    expected_managed_by,
    expected_seed,
    expected_serial,
    expected_overlay,
    expected_tap,
    expected_mac,
) = sys.argv[1:]
try:
    root = ET.parse(path).getroot()
except Exception:
    print("error\tdomain_xml_malformed")
    raise SystemExit(0)

def fail(reason):
    print("error\t" + reason)
    raise SystemExit(0)

if root.attrib.get("type") != "kvm":
    fail("domain_type_mismatch")
if (root.findtext("name") or "").strip() != expected_name:
    fail("domain_name_mismatch")
metadata = root.find("metadata")
owned = None
if metadata is not None:
    owned = metadata.find("{urn:o3k:compute:domain}domain")
if owned is None:
    fail("domain_metadata_mismatch")
if owned.attrib.get("server_id") != expected_server_id \
        or owned.attrib.get("project_id") != expected_project_id \
        or owned.attrib.get("operation_id") != expected_operation_id \
        or owned.attrib.get("generation") != expected_generation \
        or owned.attrib.get("managed_by") != expected_managed_by:
    fail("domain_metadata_mismatch")
os_type = root.find("./os/type")
if os_type is None or (os_type.text or "").strip() != "hvm" \
        or os_type.attrib.get("machine") != expected_machine:
    fail("domain_machine_type_mismatch")
cpu = root.find("./cpu")
if cpu is None or cpu.attrib.get("mode") != "host-model":
    fail("domain_cpu_mode_mismatch")
rng = root.find("./devices/rng")
if rng is None or rng.attrib.get("model") != "virtio":
    fail("domain_virtio_rng_missing")
backend = rng.find("./backend")
if backend is None or backend.attrib.get("model") != "random" \
        or (backend.text or "").strip() != "/dev/urandom":
    fail("domain_virtio_rng_backend_mismatch")
expected_controllers = {
    "0": ("pcie-root", None),
    "1": ("pcie-root-port", ("0x0000", "0x00", "0x01", "0x0")),
    "2": ("pcie-to-pci-bridge", ("0x0000", "0x01", "0x00", "0x0")),
}
observed_controllers = {}
for controller in root.findall("./devices/controller"):
    if controller.attrib.get("type") != "pci":
        continue
    index = controller.attrib.get("index")
    address = controller.find("./address")
    observed_controllers[index] = (
        controller.attrib.get("model"),
        None if address is None else tuple(
            address.attrib.get(field)
            for field in ("domain", "bus", "slot", "function")
        ),
    )
for index, expected in expected_controllers.items():
    if observed_controllers.get(index) != expected:
        fail("domain_pcie_topology_mismatch")
root_disk_ok = False
cdrom_ok = False
for disk in root.findall("./devices/disk"):
    source = disk.find("./source")
    if source is None:
        continue
    if disk.attrib.get("device") == "disk" \
            and source.attrib.get("file") == expected_overlay:
        root_disk_ok = True
    if disk.attrib.get("device") == "cdrom" \
            and source.attrib.get("file") == expected_seed \
            and disk.find("./readonly") is not None:
        cdrom_ok = True
if not root_disk_ok:
    fail("domain_root_disk_mismatch")
if not cdrom_ok:
    fail("domain_config_drive_missing")
serial_ok = False
for serial in root.findall("./devices/serial"):
    source = serial.find("./source")
    if serial.attrib.get("type") == "file" and source is not None \
            and source.attrib.get("path") == expected_serial:
        serial_ok = True
        break
if not serial_ok:
    fail("domain_serial_console_missing")
console_ok = False
for console in root.findall("./devices/console"):
    source = console.find("./source")
    if console.attrib.get("type") == "file" and source is not None \
            and source.attrib.get("path") == expected_serial:
        console_ok = True
        break
if not console_ok:
    fail("domain_console_missing")
interface_ok = False
for interface in root.findall("./devices/interface"):
    mac = interface.find("./mac")
    target = interface.find("./target")
    if interface.attrib.get("type") == "ethernet" \
            and mac is not None and mac.attrib.get("address") == expected_mac \
            and target is not None and target.attrib.get("dev") == expected_tap \
            and target.attrib.get("managed") == "no":
        interface_ok = True
        break
if not interface_ok:
    fail("domain_network_interface_missing")
print("ok")
PY
)"
    if [[ "${xml_selection}" == error$'\t'* ]]; then
        die "${xml_selection#error$'\t'}"
    fi
    [[ "${xml_selection}" == "ok" ]] || die domain_xml_abi_mismatch
    DOMAIN_XML_VERIFIED=true
    VIRTIO_RNG_VERIFIED=true
}

domain_mac() {
    virsh -c qemu:///system domiflist "${DOMAIN}" 2>/dev/null \
        | awk '$5 ~ /^[[:xdigit:]][[:xdigit:]](:[[:xdigit:]][[:xdigit:]]){5}$/ {print tolower($5); exit}'
}

discover_domain_ip() {
    local source host mac
    for source in lease arp agent; do
        host="$(timeout --foreground 5s virsh -c qemu:///system domifaddr "${DOMAIN}" \
            --source "${source}" 2>/dev/null \
            | awk '/ipv4/ {sub(/\/.*/, "", $4); print $4; exit}' || true)"
        if [[ -n "${host}" ]]; then
            printf '%s\n' "${host}"
            return 0
        fi
    done
    mac="$(domain_mac || true)"
    [[ -n "${mac}" ]] || return 0
    virsh -c qemu:///system net-dhcp-leases "${NETWORK}" 2>/dev/null \
        | awk -v wanted_mac="${mac}" \
            'tolower($3) == tolower(wanted_mac) && $4 == "ipv4" {sub(/\/.*/, "", $5); print $5; exit}'
}

try_guest_ssh() {
    local candidate_host="$1"
    : >"${CANDIDATE_KNOWN_HOSTS}"
    timeout --foreground 10s ssh-keyscan -T 3 -H "${candidate_host}" \
        >"${CANDIDATE_KNOWN_HOSTS}" 2>/dev/null || return 1
    timeout --foreground 8s ssh -i "${SSH_KEY}" -o BatchMode=yes -o ConnectTimeout=3 \
        -o UserKnownHostsFile="${CANDIDATE_KNOWN_HOSTS}" -o StrictHostKeyChecking=yes \
        "${SSH_USER}@${candidate_host}" true >/dev/null 2>&1
}

dump_guest_diagnostics() {
    set +e
    printf 'guest readiness diagnostics: domain=%s kind=%s network=%s\n' \
        "${DOMAIN}" "${IMAGE_KIND}" "${NETWORK}"
    timeout --foreground 5s virsh -c qemu:///system domstate "${DOMAIN}" 2>&1 | sed -n '1,8p'
    timeout --foreground 5s virsh -c qemu:///system domifaddr "${DOMAIN}" --source lease 2>&1 \
        | sed -n '1,20p'
    if [[ -f "${CONSOLE_PATH}" ]]; then
        printf 'guest serial console (bounded):\n'
        tail -n 80 -- "${CONSOLE_PATH}" 2>&1 | sed -n '1,80p'
    fi
    set -e
}

wait_for_guest() {
    local attempt candidate_host
    for ((attempt = 1; attempt <= WAIT_ATTEMPTS; attempt++)); do
        candidate_host="$(discover_domain_ip || true)"
        if [[ -n "${candidate_host}" ]] && try_guest_ssh "${candidate_host}"; then
            ACTIVE_SSH_HOST="${candidate_host}"
            cat "${CANDIDATE_KNOWN_HOSTS}" >>"${KNOWN_HOSTS}"
            GUEST_BOOTED=true
            return 0
        fi
        if ((attempt % 15 == 0)); then
            printf 'guest readiness: domain=%s kind=%s attempt=%s candidate_ip=%s\n' \
                "${DOMAIN}" "${IMAGE_KIND}" "${attempt}" "${candidate_host:-none}"
        fi
        sleep "${WAIT_INTERVAL}"
    done
    dump_guest_diagnostics
    die guest_ssh_unavailable
}

guest() {
    [[ -n "${ACTIVE_SSH_HOST}" ]] || die guest_ssh_not_authenticated
    timeout --foreground 90s ssh -i "${SSH_KEY}" -o BatchMode=yes -o ConnectTimeout=5 \
        -o UserKnownHostsFile="${KNOWN_HOSTS}" -o StrictHostKeyChecking=yes \
        "${SSH_USER}@${ACTIVE_SSH_HOST}" -- "$@"
}

verify_guest_cpuinfo() {
    guest cat /proc/cpuinfo >"${GUEST_CPUINFO}" || die guest_cpuinfo_unavailable
    local cpu_selection
    cpu_selection="$(python3 - "${GUEST_CPUINFO}" /proc/cpuinfo <<'PY'
import sys

def parse_flags(path):
    model = ""
    flags = set()
    with open(path, encoding="utf-8", errors="replace") as stream:
        for line in stream:
            lowered = line.lower()
            if lowered.startswith("model name") and ":" in line and not model:
                model = line.split(":", 1)[1].strip()
            if (lowered.startswith("flags") or lowered.startswith("features")) and ":" in line:
                flags.update(line.split(":", 1)[1].split())
    return model, flags

guest_model, guest_flags = parse_flags(sys.argv[1])
_, host_flags = parse_flags(sys.argv[2])
host_model_candidates = [
    "aes", "avx", "avx2", "sse4_1", "sse4_2", "popcnt", "xsave", "smep", "smap", "pdpe1gb",
]
required = sorted(feature for feature in host_model_candidates if feature in host_flags)
if not required:
    print("error\thost_missing_host_model_features")
    raise SystemExit(0)
missing = [feature for feature in required if feature not in guest_flags]
if missing:
    print("error\tguest_cpu_host_model_features_missing")
    raise SystemExit(0)
if not guest_model:
    print("error\tguest_cpu_model_name_missing")
    raise SystemExit(0)
guest_model = " ".join(guest_model.split())[:160]
observed = sorted(feature for feature in host_model_candidates if feature in guest_flags)
print("ok\t{}\t{}\t{}".format(guest_model, ",".join(required), ",".join(observed)))
PY
)"
    if [[ "${cpu_selection}" == error$'\t'* ]]; then
        die "${cpu_selection#error$'\t'}"
    fi
    [[ "${cpu_selection}" == ok$'\t'* ]] || die guest_cpuinfo_verification_failed
    local cpu_fields
    cpu_fields="${cpu_selection#ok$'\t'}"
    IFS=$'\t' read -r GUEST_CPU_MODEL HOST_REQUIRED_FEATURES GUEST_OBSERVED_FEATURES \
        <<<"${cpu_fields}"
    GUEST_CPUINFO_VERIFIED=true
}

verify_config_drive() {
    local expected_marker="o3k-abi-config-${RUN_SLUG}-${IMAGE_KIND}"
    local attempt observed_marker ssh_output ssh_status=0
    local last_ssh_output="" last_ssh_status=""
    # SSH can become ready before cloud-init has finished writing the marker
    # (particularly on Ubuntu), and the guest may still return transient SSH or
    # file errors. Poll with a bounded budget and retain the final SSH output
    # for diagnostics; never treat an absent/unverified marker as success.
    for ((attempt = 1; attempt <= CONFIG_DRIVE_ATTEMPTS; attempt++)); do
        ssh_output=""
        ssh_status=0
        ssh_output="$(guest sudo -n cat /tmp/o3k-config-drive-marker 2>&1)" \
            || ssh_status=$?
        last_ssh_output="${ssh_output}"
        last_ssh_status="${ssh_status}"
        if ((ssh_status == 0)); then
            observed_marker="$(printf '%s' "${ssh_output}" | tr -d '\r\n')"
            if [[ "${observed_marker}" == "${expected_marker}" ]]; then
                CONFIG_DRIVE_VERIFIED=true
                return 0
            fi
        fi
        if ((attempt < CONFIG_DRIVE_ATTEMPTS)); then
            sleep "${CONFIG_DRIVE_INTERVAL}"
        fi
    done
    printf 'config-drive marker verification failed after %s attempts (last ssh status %s)\n' \
        "${CONFIG_DRIVE_ATTEMPTS}" "${last_ssh_status}" >&2
    printf '%s\n' "${last_ssh_output}" | tail -c 512 >&2
    printf '\n' >&2
    die config_drive_marker_mismatch
}

verify_serial_console() {
    local marker="o3k-abi-serial-${RUN_SLUG}-${IMAGE_KIND}"
    printf '%s\n' "${marker}" | guest sudo -n tee /dev/ttyS0 >/dev/null \
        || die serial_console_write_failed
    local attempt
    for ((attempt = 1; attempt <= SERIAL_ATTEMPTS; attempt++)); do
        if [[ -f "${CONSOLE_PATH}" ]] && grep -Fq -- "${marker}" "${CONSOLE_PATH}"; then
            SERIAL_LOG_BYTES="$(wc -c <"${CONSOLE_PATH}" | tr -d '[:space:]')"
            SERIAL_CONSOLE_VERIFIED=true
            return 0
        fi
        sleep 0.5
    done
    die serial_console_marker_missing
}

domain_is_owned_xml() {
    local xml="$1"
    python3 - "${SERVER_ID}" "${PROJECT_ID}" \
        "${OPERATION_ID}" "${GENERATION}" "${MANAGED_BY}" "${xml}" <<'PY'
import sys
import xml.etree.ElementTree as ET

(
    expected_server_id,
    expected_project_id,
    expected_operation_id,
    expected_generation,
    expected_managed_by,
    xml,
) = sys.argv[1:]
try:
    root = ET.fromstring(xml)
except Exception:
    raise SystemExit(1)
metadata = root.find("metadata")
owned = None
if metadata is not None:
    owned = metadata.find("{urn:o3k:compute:domain}domain")
if owned is None:
    raise SystemExit(1)
if owned.attrib.get("server_id") != expected_server_id \
        or owned.attrib.get("project_id") != expected_project_id \
        or owned.attrib.get("operation_id") != expected_operation_id \
        or owned.attrib.get("generation") != expected_generation \
        or owned.attrib.get("managed_by") != expected_managed_by:
    raise SystemExit(1)
PY
}

safe_remove_file() {
    local path="$1"
    if [[ -L "${path}" ]]; then
        echo "refusing cleanup of symlink path ${path}" >&2
        CLEANUP_FAILED=true
        return 0
    fi
    if [[ -e "${path}" && ! -f "${path}" ]]; then
        echo "refusing cleanup of non-regular path ${path}" >&2
        CLEANUP_FAILED=true
        return 0
    fi
    if [[ -e "${path}" ]]; then
        rm -f -- "${path}" || CLEANUP_FAILED=true
    fi
}

cleanup_tap() {
    local link_info
    if [[ -z "${TAP_NAME}" ]]; then
        return 0
    fi
    if ! ip link show dev "${TAP_NAME}" >/dev/null 2>&1; then
        return 0
    fi
    link_info="$(ip link show dev "${TAP_NAME}" 2>/dev/null || true)"
    if [[ "${TAP_CREATED_IN_PROCESS}" != true \
        && "${link_info}" != *"link/ether ${MAC_ADDRESS}"* ]]; then
        echo "refusing cleanup of unowned tap ${TAP_NAME}" >&2
        CLEANUP_FAILED=true
        return 0
    fi
    ip link del dev "${TAP_NAME}" >/dev/null 2>&1 || CLEANUP_FAILED=true
    if ip link show dev "${TAP_NAME}" >/dev/null 2>&1; then
        CLEANUP_FAILED=true
    fi
}

cleanup_resources() {
    set +e
    if [[ "${PATHS_VALIDATED}" != true ]]; then
        echo "refusing cleanup without validated paths" >&2
        CLEANUP_FAILED=true
        CLEANUP_STATUS=failed
        set -e
        return 0
    fi
    local ownership_refused=false
    if [[ -n "${DOMAIN}" ]] && virsh -c qemu:///system dominfo "${DOMAIN}" >/dev/null 2>&1; then
        local xml
        if xml="$(virsh -c qemu:///system dumpxml "${DOMAIN}" 2>/dev/null)"; then
            if domain_is_owned_xml "${xml}"; then
                virsh -c qemu:///system destroy "${DOMAIN}" >/dev/null 2>&1 || true
                if ! virsh -c qemu:///system undefine "${DOMAIN}" --nvram >/dev/null 2>&1; then
                    virsh -c qemu:///system undefine "${DOMAIN}" >/dev/null 2>&1 \
                        || CLEANUP_FAILED=true
                fi
                if virsh -c qemu:///system dominfo "${DOMAIN}" >/dev/null 2>&1; then
                    CLEANUP_FAILED=true
                fi
            else
                echo "refusing cleanup of unowned domain ${DOMAIN}" >&2
                CLEANUP_FAILED=true
                ownership_refused=true
            fi
        else
            CLEANUP_FAILED=true
            ownership_refused=true
        fi
    fi
    if [[ "${ownership_refused}" == true ]]; then
        CLEANUP_STATUS=failed
        set -e
        return 0
    fi
    cleanup_tap
    if [[ "${CLEANUP_MODE}" == true || "${STATE_ROOT_OWNED}" == true ]]; then
        safe_remove_file "${OVERLAY}"
        safe_remove_file "${BASE_IMAGE}"
        safe_remove_file "${SEED_ISO}"
        safe_remove_file "${USER_DATA}"
        safe_remove_file "${META_DATA}"
        safe_remove_file "${DOMAIN_XML}"
        safe_remove_file "${DUMP_XML}"
        safe_remove_file "${CAPS_XML}"
        safe_remove_file "${DOMAIN_CAPS_XML}"
        safe_remove_file "${GUEST_CPUINFO}"
        safe_remove_file "${KNOWN_HOSTS}"
        safe_remove_file "${CANDIDATE_KNOWN_HOSTS}"
        safe_remove_file "${CONSOLE_PATH}"
        if [[ -d "${STATE_ROOT}" ]] && ! rmdir -- "${STATE_ROOT}"; then
            CLEANUP_FAILED=true
        fi
        local run_state_root="${STATE_ROOT%/*}"
        if [[ -d "${run_state_root}" && "${run_state_root}" == "${STATE_BASE}/"* ]]; then
            rmdir -- "${run_state_root}" 2>/dev/null || true
        fi
        if [[ -d "${CONSOLE_DIR}" ]]; then
            rmdir -- "${CONSOLE_DIR}" 2>/dev/null || true
        fi
    fi
    if [[ "${CLEANUP_FAILED}" == true ]]; then
        CLEANUP_STATUS=failed
    else
        CLEANUP_STATUS=passed
    fi
    set -e
}

write_result() {
    validate_artifact_paths || return 1
    install -m 0755 -d "${ARTIFACT_DIR}" >/dev/null 2>&1 || return 1
    python3 - "${ARTIFACT}" "${RESULT_STATUS}" "${RESULT_REASON}" "${IMAGE_KIND}" \
        "${RUN_ID}" "${RUN_SLUG}" "${RUN_ATTEMPT}" "${SOURCE_SHA}" \
        "${MACHINE_TYPE}" "${DOMAIN_XML_VERIFIED}" \
        "${VIRTIO_RNG_VERIFIED}" "${GUEST_BOOTED}" "${GUEST_CPUINFO_VERIFIED}" \
        "${CONFIG_DRIVE_VERIFIED}" "${SERIAL_CONSOLE_VERIFIED}" \
        "${GUEST_CPU_MODEL}" "${HOST_REQUIRED_FEATURES}" \
        "${GUEST_OBSERVED_FEATURES}" "${SERIAL_LOG_BYTES}" "${CLEANUP_STATUS}" <<'PY'
import json
import os
import sys
import tempfile
import time

(
    path,
    status,
    reason,
    image_kind,
    run_id,
    run_slug,
    run_attempt,
    source_sha,
    machine_type,
    domain_xml_verified,
    virtio_rng_verified,
    guest_booted,
    guest_cpuinfo_verified,
    config_drive_verified,
    serial_console_verified,
    guest_cpu_model,
    host_required_features,
    guest_observed_features,
    serial_log_bytes,
    cleanup_status,
) = sys.argv[1:]

def boolean(value):
    return value == "true"

value = {
    "artifact_type": "libvirt-guest-abi",
    "schema_version": 1,
    "status": status,
    "reason": reason,
    "redacted": True,
    "image_kind": image_kind,
    "run_id": run_id,
    "run_slug": run_slug,
    "run_attempt": run_attempt,
    "tested_source_sha": source_sha,
    "machine_type": machine_type or None,
    "cpu_mode": "host-model",
    "domain_xml_abi_verified": boolean(domain_xml_verified),
    "virtio_rng_verified": boolean(virtio_rng_verified),
    "guest_booted": boolean(guest_booted),
    "guest_cpu_model": guest_cpu_model or None,
    "host_model_features_required": [item for item in host_required_features.split(",") if item],
    "host_model_features_observed": [item for item in guest_observed_features.split(",") if item],
    "guest_cpuinfo_verified": boolean(guest_cpuinfo_verified),
    "config_drive_verified": boolean(config_drive_verified),
    "serial_console_verified": boolean(serial_console_verified),
    "serial_console_bytes": int(serial_log_bytes or 0),
    "cleanup": {"status": cleanup_status},
    "finished_at": int(time.time()),
}
directory = os.path.dirname(path)
descriptor, temporary = tempfile.mkstemp(prefix=".libvirt-abi-", dir=directory)
try:
    with os.fdopen(descriptor, "w", encoding="utf-8") as output:
        json.dump(value, output, indent=2, sort_keys=True)
        output.write("\n")
    os.chmod(temporary, 0o644)
    os.replace(temporary, path)
except Exception:
    try:
        os.unlink(temporary)
    except OSError:
        pass
    raise
PY
}

artifact_matches_current_run() {
    python3 - "${ARTIFACT}" "${RUN_ID}" "${RUN_ATTEMPT}" "${SOURCE_SHA}" "${IMAGE_KIND}" <<'PY'
import json
import os
import stat
import sys

path, run_id, run_attempt, source_sha, image_kind = sys.argv[1:]
try:
    info = os.lstat(path)
    if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
        raise ValueError("artifact is not a regular file")
    value = json.load(open(path, encoding="utf-8"))
    assert value.get("artifact_type") == "libvirt-guest-abi"
    assert value.get("schema_version") == 1
    assert value.get("redacted") is True
    assert value.get("run_id") == run_id
    assert value.get("run_attempt") == run_attempt
    assert value.get("tested_source_sha") == source_sha
    assert value.get("image_kind") == image_kind
    assert value.get("cpu_mode") == "host-model"
    assert isinstance(value.get("reason"), str) and value["reason"]
    cleanup = value.get("cleanup")
    assert isinstance(cleanup, dict)
    status = value.get("status")
    assert status in ("passed", "failed")
    assert cleanup.get("status") in ("passed", "failed")
    if status == "passed":
        assert value.get("reason") == "passed"
        assert cleanup.get("status") == "passed"
        assert str(value.get("machine_type") or "").startswith("pc-q35-")
        for field in (
            "domain_xml_abi_verified",
            "virtio_rng_verified",
            "guest_booted",
            "guest_cpuinfo_verified",
            "config_drive_verified",
            "serial_console_verified",
        ):
            assert value.get(field) is True, field
        assert isinstance(value.get("serial_console_bytes"), int)
        assert value["serial_console_bytes"] > 0
        required = value.get("host_model_features_required")
        observed = value.get("host_model_features_observed")
        assert isinstance(required, list) and required
        assert isinstance(observed, list)
        assert set(required) <= set(observed)
    raise SystemExit(0)
except Exception:
    raise SystemExit(1)
PY
}

set_existing_artifact_cleanup_status() {
    python3 - "${ARTIFACT}" "${CLEANUP_STATUS}" "${CLEANUP_FAILED}" <<'PY'
import json
import os
import sys
import tempfile

path, cleanup_status, cleanup_failed = sys.argv[1:]
value = json.load(open(path, encoding="utf-8"))
value["cleanup"]["status"] = cleanup_status
if cleanup_failed == "true" and value.get("status") == "passed":
    value["status"] = "failed"
    value["reason"] = "guest_state_cleanup_failed"
directory = os.path.dirname(path)
descriptor, temporary = tempfile.mkstemp(prefix=".libvirt-abi-", dir=directory)
try:
    with os.fdopen(descriptor, "w", encoding="utf-8") as output:
        json.dump(value, output, indent=2, sort_keys=True)
        output.write("\n")
    os.chmod(temporary, 0o644)
    os.replace(temporary, path)
except Exception:
    try:
        os.unlink(temporary)
    except OSError:
        pass
    raise
PY
}

reconcile_artifact_after_cleanup() {
    local existed=false
    if [[ -e "${ARTIFACT}" || -L "${ARTIFACT}" ]]; then
        existed=true
    fi
    if [[ "${existed}" == true ]] && artifact_matches_current_run; then
        set_existing_artifact_cleanup_status || CLEANUP_FAILED=true
        return 0
    fi
    if [[ "${existed}" == true ]]; then
        ARTIFACT_INTEGRITY_FAILED=true
        RESULT_REASON=stale_or_unverified_artifact
    elif [[ "${CLEANUP_FAILED}" == true ]]; then
        RESULT_REASON=guest_state_cleanup_failed
    else
        RESULT_REASON=guest_gate_interrupted
    fi
    RESULT_STATUS=failed
    write_result || die_validation artifact_write_failed
}

invalidate_unverified_artifact_if_safe() {
    local reason="$1"
    validate_artifact_paths || return 1
    if [[ ! -e "${ARTIFACT}" ]]; then
        return 0
    fi
    RESULT_STATUS=failed
    RESULT_REASON="${reason}"
    CLEANUP_STATUS=failed
    CLEANUP_FAILED=true
    write_result
}

prepare_artifact_directory() {
    validate_artifact_paths || die unsafe_artifact_path
    if [[ -e "${ARTIFACT}" || -L "${ARTIFACT}" ]]; then
        [[ -f "${ARTIFACT}" && ! -L "${ARTIFACT}" ]] || die unsafe_artifact_path
        rm -f -- "${ARTIFACT}" || die stale_artifact_removal_failed
    fi
    install -m 0755 -d "${ARTIFACT_DIR}" || die artifact_directory_unavailable
}

on_exit() {
    local status="$?"
    cleanup_resources
    if [[ "${CLEANUP_FAILED}" == true ]]; then
        status=1
        if [[ "${RESULT_REASON}" == "passed" || "${RESULT_REASON}" == "not_completed" ]]; then
            RESULT_REASON=guest_state_cleanup_failed
        fi
    fi
    if [[ "${status}" -eq 0 && "${RESULT_REASON}" == "passed" ]]; then
        RESULT_STATUS=passed
    else
        RESULT_STATUS=failed
    fi
    if ! write_result; then
        echo "libvirt guest ABI gate: artifact_write_failed" >&2
        status=1
    fi
    exit "${status}"
}

if [[ "${1:-}" == "cleanup" ]]; then
    CLEANUP_MODE=true
    if ! validate_paths_and_identity || ! require_cleanup_tools; then
        invalidate_unverified_artifact_if_safe guest_cleanup_input_invalid || true
        echo "libvirt guest ABI gate cleanup: ${VALIDATION_ERROR:-invalid cleanup input}" >&2
        exit 1
    fi
    derive_tap_identity
    cleanup_resources
    reconcile_artifact_after_cleanup
    [[ "${CLEANUP_FAILED}" == false && "${ARTIFACT_INTEGRITY_FAILED}" == false ]]
    exit
fi

if ! validate_paths_and_identity; then
    invalidate_unverified_artifact_if_safe "${VALIDATION_ERROR:-invalid_gate_input}" || true
    die_validation "${VALIDATION_ERROR:-invalid_gate_input}"
fi
trap on_exit EXIT
prepare_artifact_directory
require_tools
derive_tap_identity
require_inputs
select_machine_and_cpu
create_domain
verify_domain_xml_abi
wait_for_guest
verify_guest_cpuinfo
verify_config_drive
verify_serial_console
[[ "${DOMAIN_XML_VERIFIED}" == true && "${VIRTIO_RNG_VERIFIED}" == true \
    && "${GUEST_BOOTED}" == true && "${GUEST_CPUINFO_VERIFIED}" == true \
    && "${CONFIG_DRIVE_VERIFIED}" == true && "${SERIAL_CONSOLE_VERIFIED}" == true ]] \
    || die incomplete_guest_abi_evidence
RESULT_REASON=passed

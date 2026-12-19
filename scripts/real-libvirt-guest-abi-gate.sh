#!/usr/bin/env bash
set -Eeuo pipefail

# Protected real-libvirt guest CPU/machine ABI gate for issue #1358.
#
# This gate is intentionally strict: missing tools, missing libvirt
# capabilities, unsupported host-model CPU mode, boot failures, missing guest
# CPU features/config-drive/serial-console evidence, or cleanup failures are
# failures, never a skipped/passing result. It owns only the exact run-scoped
# domain, overlay, seed ISO, and state root derived from RUN_ID and IMAGE_KIND.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUN_ID="${O3K_LIBVIRT_ABI_RUN_ID:-${GITHUB_RUN_ID:-}}"
RUN_SLUG="$(printf '%s' "${RUN_ID}" | tr -cd '[:alnum:]' | head -c 24)"
IMAGE_KIND="${O3K_LIBVIRT_ABI_IMAGE_KIND:-cirros}"
case "${IMAGE_KIND}" in
    cirros|ubuntu) ;;
    *)
        echo "libvirt guest ABI gate: unsupported image kind" >&2
        exit 2
        ;;
esac
STATE_BASE="${O3K_LIBVIRT_ABI_STATE_BASE:-/var/lib/o3k-libvirt-abi-testlab}"
STATE_ROOT="${O3K_LIBVIRT_ABI_STATE_ROOT:-${STATE_BASE}/${RUN_SLUG}/${IMAGE_KIND}}"
ARTIFACT_DIR="${O3K_LIBVIRT_ABI_ARTIFACT_DIR:-${ROOT_DIR}/target/libvirt-abi-guest-artifacts}"
ARTIFACT="${O3K_LIBVIRT_ABI_RESULT_PATH:-${ARTIFACT_DIR}/libvirt-abi-${IMAGE_KIND}-result.json}"
IMAGE_SOURCE="${O3K_LIBVIRT_ABI_IMAGE_PATH:-}"
KVM_PATH="${O3K_LIBVIRT_ABI_KVM_PATH:-/dev/kvm}"
NETWORK="${O3K_LIBVIRT_ABI_NETWORK:-default}"
DOMAIN="o3k-abi-${IMAGE_KIND}-${RUN_SLUG}"
DOMAIN_MARKER="o3k-libvirt-abi-gate:${RUN_SLUG}:${IMAGE_KIND}"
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
SERIAL_LOG="${STATE_ROOT}/${DOMAIN}.serial.log"
SSH_KEY="${O3K_LIBVIRT_ABI_SSH_PRIVATE_KEY:-}"
case "${IMAGE_KIND}" in
    cirros) DEFAULT_SSH_USER=cirros ;;
    ubuntu) DEFAULT_SSH_USER=ubuntu ;;
esac
SSH_USER="${O3K_LIBVIRT_ABI_SSH_USER:-${DEFAULT_SSH_USER}}"
WAIT_ATTEMPTS="${O3K_LIBVIRT_ABI_WAIT_ATTEMPTS:-120}"
WAIT_INTERVAL="${O3K_LIBVIRT_ABI_WAIT_INTERVAL:-2}"
ACTIVE_SSH_HOST=""
RESULT_STATUS=failed
RESULT_REASON=not_completed
CLEANUP_STATUS=not_run
CLEANUP_FAILED=false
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

validate_file_path() {
    local value="$1"
    [[ "${value}" == /* && "${value}" != *"/../"* && "${value}" != */.. ]] || return 1
    [[ -f "${value}" && ! -L "${value}" ]] || return 1
}

require_tools() {
    local tool
    for tool in virsh qemu-img genisoimage ssh ssh-keyscan ssh-keygen python3 timeout; do
        command -v "${tool}" >/dev/null 2>&1 || die "missing_tool_${tool}"
    done
    [[ -e "${KVM_PATH}" && -r "${KVM_PATH}" ]] || die kvm_unavailable
}

require_inputs() {
    [[ -n "${RUN_ID}" && -n "${RUN_SLUG}" ]] || die missing_run_identity
    validate_file_path "${IMAGE_SOURCE}" || die guest_image_unavailable
    validate_file_path "${SSH_KEY}" || die guest_key_unavailable
    [[ "${SSH_USER}" =~ ^[a-z_][a-z0-9_-]*$ ]] || die invalid_guest_ssh_user
    [[ "${NETWORK}" =~ ^[A-Za-z0-9_.-]+$ ]] || die invalid_network_name
    [[ "${WAIT_ATTEMPTS}" =~ ^[1-9][0-9]*$ ]] || die invalid_wait_attempts
    [[ "${WAIT_INTERVAL}" =~ ^[0-9]+$ ]] || die invalid_wait_interval
    [[ "${STATE_BASE}" == /* && "${STATE_BASE}" != "/" && "${STATE_BASE}" != "/tmp" ]] \
        || die unsafe_state_base
    [[ "${STATE_BASE}" != *"/../"* && "${STATE_BASE}" != */.. ]] || die unsafe_state_base
    [[ "${STATE_ROOT}" == "${STATE_BASE}/"* && "${STATE_ROOT##*/}" == "${IMAGE_KIND}" ]] \
        || die unsafe_state_root
    [[ "${STATE_ROOT}" != *"/../"* && "${STATE_ROOT}" != */.. ]] || die unsafe_state_root
    [[ ! -e "${STATE_ROOT}" && ! -L "${STATE_ROOT}" ]] || die state_root_already_exists
    install -m 0700 -d "${STATE_BASE}"
    [[ ! -L "${STATE_BASE}" ]] || die unsafe_state_base
    # libvirt-qemu must traverse the disposable state path to open the
    # overlay and config-drive seed. Keep listing/read access denied.
    chmod 0711 "${STATE_BASE}"
    install -m 0700 -d "${STATE_ROOT}"
    local run_state_root="${STATE_ROOT%/*}"
    if [[ "${run_state_root}" != "${STATE_BASE}" ]]; then
        chmod 0711 "${run_state_root}"
    fi
    chmod 0711 "${STATE_ROOT}"
    install -m 0644 "${IMAGE_SOURCE}" "${BASE_IMAGE}"
    chmod 0600 "${SSH_KEY}"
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
        cat >"${USER_DATA}" <<EOF
#cloud-config
ssh_authorized_keys:
  - ${public_key}
runcmd:
  - [ sh, -c, "printf '%s\\n' '${config_marker}' > /tmp/o3k-config-drive-marker" ]
EOF
    fi
    chmod 0600 "${USER_DATA}"
    cat >"${META_DATA}" <<EOF
{
  "instance-id": "o3k-abi-${RUN_SLUG}",
  "local-hostname": "${DOMAIN}"
}
EOF
    chmod 0600 "${META_DATA}"
    genisoimage -quiet -output "${SEED_ISO}" -volid cidata -joliet -rock \
        "${USER_DATA}" "${META_DATA}"
    [[ -f "${SEED_ISO}" ]] || die seed_iso_generation_failed
    chmod 0644 "${SEED_ISO}"
    qemu-img create -f qcow2 -F qcow2 -b "${BASE_IMAGE}" "${OVERLAY}" >/dev/null
    [[ -f "${OVERLAY}" ]] || die overlay_creation_failed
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

write_domain_xml() {
    python3 - "${DOMAIN_XML}" "${DOMAIN}" "${MACHINE_TYPE}" "${DOMAIN_MARKER}" \
        "${OVERLAY}" "${SEED_ISO}" "${SERIAL_LOG}" "${NETWORK}" <<'PY'
import sys

path, domain, machine, marker, overlay, seed, serial, network = sys.argv[1:]

def esc(value):
    return (
        value.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&apos;")
    )

xml = (
    '<domain type="kvm">'
    f"<name>{esc(domain)}</name>"
    f"<description>{esc(marker)}</description>"
    '<memory unit="MiB">2048</memory>'
    '<currentMemory unit="MiB">2048</currentMemory>'
    "<vcpu>2</vcpu>"
    f'<os><type machine="{esc(machine)}">hvm</type><boot dev="hd" /></os>'
    '<cpu mode="host-model" />'
    "<devices>"
    '<controller type="scsi" index="0" model="virtio-scsi" />'
    '<controller type="pci" index="0" model="pcie-root" />'
    '<controller type="pci" index="1" model="pcie-root-port">'
    '<address type="pci" domain="0x0000" bus="0x00" slot="0x01" function="0x0" />'
    "</controller>"
    '<controller type="pci" index="2" model="pcie-to-pci-bridge">'
    '<address type="pci" domain="0x0000" bus="0x01" slot="0x00" function="0x0" />'
    "</controller>"
    '<serial type="file">'
    f'<source path="{esc(serial)}" append="on" />'
    '<target type="isa-serial" port="0" />'
    "</serial>"
    '<console type="file">'
    f'<source path="{esc(serial)}" append="on" />'
    '<target type="serial" port="0" />'
    "</console>"
    '<disk type="file" device="disk">'
    '<driver name="qemu" type="qcow2" />'
    f'<source file="{esc(overlay)}" />'
    '<target dev="vda" bus="virtio" />'
    "</disk>"
    '<disk type="file" device="cdrom">'
    '<driver name="qemu" type="raw" />'
    f'<source file="{esc(seed)}" />'
    '<target dev="sda" bus="sata" />'
    "<readonly />"
    "</disk>"
    '<interface type="network">'
    f'<source network="{esc(network)}" />'
    '<model type="virtio" />'
    "</interface>"
    '<rng model="virtio"><backend model="random">/dev/urandom</backend></rng>'
    "</devices></domain>"
)
with open(path, "w", encoding="utf-8") as output:
    output.write(xml)
PY
}

create_domain() {
    write_domain_xml
    if virsh -c qemu:///system dominfo "${DOMAIN}" >/dev/null 2>&1; then
        die domain_already_exists
    fi
    virsh -c qemu:///system define "${DOMAIN_XML}" >/dev/null || die domain_define_failed
    DOMAIN_CREATED=true
    virsh -c qemu:///system start "${DOMAIN}" >/dev/null || die domain_start_failed
}

verify_domain_xml_abi() {
    virsh -c qemu:///system dumpxml "${DOMAIN}" >"${DUMP_XML}" 2>/dev/null \
        || die domain_dump_failed
    local xml_selection
    xml_selection="$(python3 - "${DUMP_XML}" "${MACHINE_TYPE}" "${DOMAIN_MARKER}" \
        "${SEED_ISO}" "${SERIAL_LOG}" <<'PY'
import sys
import xml.etree.ElementTree as ET

path, expected_machine, expected_marker, expected_seed, expected_serial = sys.argv[1:]
try:
    root = ET.parse(path).getroot()
except Exception:
    print("error\tdomain_xml_malformed")
    raise SystemExit(0)

def fail(reason):
    print("error\t" + reason)
    raise SystemExit(0)

if (root.findtext("description") or "").strip() != expected_marker:
    fail("domain_description_marker_mismatch")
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
cdrom_ok = False
for disk in root.findall("./devices/disk"):
    if disk.attrib.get("device") != "cdrom":
        continue
    source = disk.find("./source")
    if source is not None and source.attrib.get("file") == expected_seed \
            and disk.find("./readonly") is not None:
        cdrom_ok = True
        break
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
            return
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
    if [[ -f "${SERIAL_LOG}" ]]; then
        printf 'guest serial console (bounded):\n'
        tail -n 80 -- "${SERIAL_LOG}" 2>&1 | sed -n '1,80p'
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
    local observed_marker
    observed_marker="$(guest sudo -n cat /tmp/o3k-config-drive-marker 2>/dev/null || true)"
    observed_marker="$(printf '%s' "${observed_marker}" | tr -d '\r\n')"
    [[ "${observed_marker}" == "${expected_marker}" ]] || die config_drive_marker_mismatch
    CONFIG_DRIVE_VERIFIED=true
}

verify_serial_console() {
    local marker="o3k-abi-serial-${RUN_SLUG}-${IMAGE_KIND}"
    guest sudo -n sh -c "printf '%s\\n' '${marker}' > /dev/ttyS0" \
        || die serial_console_write_failed
    local attempt
    for ((attempt = 1; attempt <= 20; attempt++)); do
        if [[ -f "${SERIAL_LOG}" ]] && grep -Fq -- "${marker}" "${SERIAL_LOG}"; then
            SERIAL_LOG_BYTES="$(wc -c <"${SERIAL_LOG}" | tr -d '[:space:]')"
            SERIAL_CONSOLE_VERIFIED=true
            return 0
        fi
        sleep 0.5
    done
    die serial_console_marker_missing
}

cleanup_resources() {
    set +e
    if [[ -n "${DOMAIN}" ]] && virsh -c qemu:///system dominfo "${DOMAIN}" >/dev/null 2>&1; then
        local xml
        if xml="$(virsh -c qemu:///system dumpxml "${DOMAIN}" 2>/dev/null)"; then
            if [[ "${xml}" == *"<description>${DOMAIN_MARKER}</description>"* ]]; then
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
            fi
        else
            CLEANUP_FAILED=true
        fi
    fi
    rm -f -- "${OVERLAY}" "${BASE_IMAGE}" "${SEED_ISO}" "${USER_DATA}" "${META_DATA}" \
        "${DOMAIN_XML}" "${DUMP_XML}" "${CAPS_XML}" "${DOMAIN_CAPS_XML}" \
        "${GUEST_CPUINFO}" "${KNOWN_HOSTS}" "${CANDIDATE_KNOWN_HOSTS}" "${SERIAL_LOG}"
    if [[ -d "${STATE_ROOT}" ]] && ! rmdir -- "${STATE_ROOT}"; then
        CLEANUP_FAILED=true
    fi
    local run_state_root="${STATE_ROOT%/*}"
    if [[ -d "${run_state_root}" && "${run_state_root}" == "${STATE_BASE}/"* ]]; then
        rmdir -- "${run_state_root}" 2>/dev/null || true
    fi
    if [[ "${CLEANUP_FAILED}" == true ]]; then
        CLEANUP_STATUS=failed
    else
        CLEANUP_STATUS=passed
    fi
    set -e
}

write_result() {
    python3 - "${ARTIFACT}" "${RESULT_STATUS}" "${RESULT_REASON}" "${IMAGE_KIND}" \
        "${RUN_SLUG}" "${MACHINE_TYPE}" "${DOMAIN_XML_VERIFIED}" \
        "${VIRTIO_RNG_VERIFIED}" "${GUEST_BOOTED}" "${GUEST_CPUINFO_VERIFIED}" \
        "${CONFIG_DRIVE_VERIFIED}" "${SERIAL_CONSOLE_VERIFIED}" \
        "${GUEST_CPU_MODEL}" "${HOST_REQUIRED_FEATURES}" \
        "${GUEST_OBSERVED_FEATURES}" "${SERIAL_LOG_BYTES}" "${CLEANUP_STATUS}" <<'PY'
import json
import os
import sys
import time

(
    path,
    status,
    reason,
    image_kind,
    run_slug,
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
    "run_slug": run_slug,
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
with open(path, "w", encoding="utf-8") as output:
    json.dump(value, output, indent=2, sort_keys=True)
    output.write("\n")
os.chmod(path, 0o644)
PY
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
    write_result
    exit "${status}"
}

install -m 0755 -d "${ARTIFACT_DIR}"

if [[ "${1:-}" == "cleanup" ]]; then
    [[ -n "${RUN_ID}" && -n "${RUN_SLUG}" ]] || {
        echo "libvirt guest ABI gate cleanup: missing run identity" >&2
        exit 2
    }
    cleanup_resources
    if [[ ! -f "${ARTIFACT}" ]]; then
        RESULT_STATUS=failed
        RESULT_REASON=guest_gate_interrupted
        write_result
    fi
    [[ "${CLEANUP_FAILED}" == false ]]
    exit
fi

trap on_exit EXIT
require_tools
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

#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT="${ROOT_DIR}/scripts/real-libvirt-guest-abi-gate.sh"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/o3k-libvirt-abi-selftest.XXXXXX")"
MOCK_BIN="${WORK_DIR}/bin"
mkdir -p "${MOCK_BIN}"
trap 'rm -rf -- "${WORK_DIR}"' EXIT

test -f "${SCRIPT}"
bash -n "${SCRIPT}"

cat >"${MOCK_BIN}/virsh" <<'SH'
#!/usr/bin/env bash
set -Eeuo pipefail
state="${O3K_FAKE_VIRSH_STATE:?}"
case "$*" in
  "-c qemu:///system uri")
    echo "qemu:///system"
    ;;
  *" capabilities")
    cat "${state}/capabilities.xml"
    ;;
  *" domcapabilities "*)
    cat "${state}/domcapabilities.xml"
    ;;
  *" dominfo "*)
    if [[ -f "${state}/domain.xml" ]]; then
      echo "Name: ${!#}"
    else
      exit 1
    fi
    ;;
  *" define "*)
    cp -- "${!#}" "${state}/domain.xml"
    ;;
  *" start "*)
    [[ -f "${state}/domain.xml" ]] || exit 1
    : >"${state}/started"
    if [[ -n "${O3K_FAKE_SERIAL_LOG:-}" ]]; then
      printf 'Linux version 6.8.0-mock o3k-abi-selftest\n' >"${O3K_FAKE_SERIAL_LOG}"
    fi
    ;;
  *" dumpxml "*)
    [[ -f "${state}/domain.xml" ]] || exit 1
    cat "${state}/domain.xml"
    ;;
  *" domifaddr "*)
    [[ -f "${state}/started" ]] || exit 1
    printf ' vnet0  52:54:00:00:00:01  ipv4  192.0.2.10/24\n'
    ;;
  *" domiflist "*)
    [[ -f "${state}/started" ]] || exit 1
    printf ' Interface   Type      Source    Model    MAC\n'
    printf ' vnet0       network   default   virtio   52:54:00:00:00:01\n'
    ;;
  *" net-dhcp-leases "*)
    printf ' Expiry Time   MAC address         Protocol   IP address         Hostname\n'
    ;;
  *" destroy "*)
    ;;
  *" undefine "*)
    rm -f -- "${state}/domain.xml" "${state}/started"
    ;;
  *" domstate "*)
    if [[ -f "${state}/started" ]]; then
      echo "running"
    else
      echo "shut off"
    fi
    ;;
  *)
    echo "unexpected mock virsh command: $*" >&2
    exit 1
    ;;
esac
SH
cat >"${MOCK_BIN}/qemu-img" <<'SH'
#!/usr/bin/env bash
set -Eeuo pipefail
if [[ "${1:-}" == "create" ]]; then
  : >"${!#}"
fi
SH
cat >"${MOCK_BIN}/genisoimage" <<'SH'
#!/usr/bin/env bash
set -Eeuo pipefail
output=""
while [[ "$#" -gt 0 ]]; do
  if [[ "$1" == "-output" ]]; then
    output="$2"
    shift 2
    continue
  fi
  shift
done
[[ -n "${output}" ]]
: >"${output}"
SH
cat >"${MOCK_BIN}/ssh-keygen" <<'SH'
#!/usr/bin/env bash
set -Eeuo pipefail
if [[ "${1:-}" == "-y" ]]; then
  echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMock o3k@selftest"
fi
SH
cat >"${MOCK_BIN}/ssh-keyscan" <<'SH'
#!/usr/bin/env bash
echo "[192.0.2.10]:22 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMock"
SH
cat >"${MOCK_BIN}/ssh" <<'SH'
#!/usr/bin/env bash
set -Eeuo pipefail
args="$*"
if [[ "${args}" == *"/proc/cpuinfo"* ]]; then
  cat "${O3K_FAKE_GUEST_CPUINFO:?}"
elif [[ "${args}" == *"o3k-config-drive-marker"* ]]; then
  cat "${O3K_FAKE_GUEST_CONFIG_MARKER_FILE:?}"
elif [[ "${args}" == *"o3k-abi-serial-"* ]]; then
  marker="$(grep -oE 'o3k-abi-serial-[A-Za-z0-9_-]+' <<<"${args}" | head -n 1)"
  printf '%s\n' "${marker}" >>"${O3K_FAKE_SERIAL_LOG:?}"
fi
SH
chmod +x "${MOCK_BIN}"/*

HOST_FLAGS="$(awk -F: '/^flags[[:space:]]*:/ {print $2; exit}' /proc/cpuinfo)"
test -n "${HOST_FLAGS}"

write_guest_cpuinfo() {
    local path="$1" flags="$2"
    cat >"${path}" <<EOF
processor	: 0
vendor_id	: GenuineMock
model name	: Mock Host Model
flags		: ${flags}
EOF
}

prepare_case() {
    local root="$1"
    mkdir -p "${root}/fake" "${root}/artifacts"
    printf 'mock-image\n' >"${root}/image.img"
    printf 'mock-key\n' >"${root}/id.key"
    chmod 0600 "${root}/id.key"
    : >"${root}/kvm"
    cat >"${root}/fake/capabilities.xml" <<'XML'
<capabilities><guest><arch name='x86_64'>
  <machine canonical='pc-q35-9.0'>q35</machine>
  <machine name='pc-q35-8.2'/>
  <machine>pc-i440fx-9.0</machine>
  <machine>pc</machine>
</arch></guest></capabilities>
XML
    cat >"${root}/fake/domcapabilities.xml" <<'XML'
<domainCapabilities><cpu>
  <mode name='host-model' supported='yes'/>
  <mode name='host-passthrough' supported='yes'/>
  <mode name='custom' supported='yes'/>
</cpu></domainCapabilities>
XML
    write_guest_cpuinfo "${root}/guest-cpuinfo.txt" "${HOST_FLAGS}"
}

run_gate() {
    local root="$1" run_id="$2" kind="$3" user="$4"
    shift 4
    local slug serial
    slug="$(printf '%s' "${run_id}" | tr -cd '[:alnum:]' | head -c 24)"
    serial="${root}/statebase/${slug}/${kind}/o3k-abi-${kind}-${slug}.serial.log"
    env PATH="${MOCK_BIN}:${PATH}" \
        O3K_LIBVIRT_ABI_RUN_ID="${run_id}" \
        O3K_LIBVIRT_ABI_IMAGE_KIND="${kind}" \
        O3K_LIBVIRT_ABI_IMAGE_PATH="${root}/image.img" \
        O3K_LIBVIRT_ABI_SSH_PRIVATE_KEY="${root}/id.key" \
        O3K_LIBVIRT_ABI_SSH_USER="${user}" \
        O3K_LIBVIRT_ABI_STATE_BASE="${root}/statebase" \
        O3K_LIBVIRT_ABI_ARTIFACT_DIR="${root}/artifacts" \
        O3K_LIBVIRT_ABI_KVM_PATH="${root}/kvm" \
        O3K_LIBVIRT_ABI_WAIT_ATTEMPTS=2 \
        O3K_LIBVIRT_ABI_WAIT_INTERVAL=0 \
        O3K_FAKE_VIRSH_STATE="${root}/fake" \
        O3K_FAKE_GUEST_CPUINFO="${root}/guest-cpuinfo.txt" \
        O3K_FAKE_GUEST_CONFIG_MARKER_FILE="${root}/config-marker.txt" \
        O3K_FAKE_SERIAL_LOG="${serial}" \
        "$@" \
        bash "${SCRIPT}"
}

run_cleanup() {
    local root="$1" run_id="$2" kind="$3"
    env PATH="${MOCK_BIN}:${PATH}" \
        O3K_LIBVIRT_ABI_RUN_ID="${run_id}" \
        O3K_LIBVIRT_ABI_IMAGE_KIND="${kind}" \
        O3K_LIBVIRT_ABI_STATE_BASE="${root}/statebase" \
        O3K_LIBVIRT_ABI_ARTIFACT_DIR="${root}/artifacts" \
        O3K_FAKE_VIRSH_STATE="${root}/fake" \
        bash "${SCRIPT}" cleanup
}

prepare_happy_case() {
    local root="$1" run_id="$2" kind="$3"
    prepare_case "${root}"
    printf '%s\n' "o3k-abi-config-${run_id}-${kind}" >"${root}/config-marker.txt"
}

assert_result() {
    local artifact="$1" status="$2" reason="$3" kind="$4"
    python3 - "${artifact}" "${status}" "${reason}" "${kind}" <<'PY'
import json, sys
path, expected_status, expected_reason, expected_kind = sys.argv[1:]
value = json.load(open(path, encoding="utf-8"))
assert value["artifact_type"] == "libvirt-guest-abi", value
assert value["schema_version"] == 1, value
assert value["redacted"] is True, value
assert value["status"] == expected_status, value
assert value["reason"] == expected_reason, value
assert value["image_kind"] == expected_kind, value
assert value["cleanup"]["status"] == "passed", value
if expected_status == "passed":
    assert value["machine_type"] == "pc-q35-9.0", value
    assert value["cpu_mode"] == "host-model", value
    assert value["domain_xml_abi_verified"] is True, value
    assert value["virtio_rng_verified"] is True, value
    assert value["guest_booted"] is True, value
    assert value["guest_cpuinfo_verified"] is True, value
    assert value["config_drive_verified"] is True, value
    assert value["serial_console_verified"] is True, value
    assert value["serial_console_bytes"] > 0, value
    assert value["guest_cpu_model"] == "Mock Host Model", value
    assert value["host_model_features_required"], value
    assert set(value["host_model_features_required"]) <= set(value["host_model_features_observed"]), value
PY
}

# Happy path: CirrOS and Ubuntu config-drive branches both pass with mock
# libvirt, guest SSH, and serial console output.
for kind in cirros ubuntu; do
    root="${WORK_DIR}/happy-${kind}"
    run_id="runhappy${kind}"
    user="${kind}"
    prepare_happy_case "${root}" "${run_id}" "${kind}"
    run_gate "${root}" "${run_id}" "${kind}" "${user}"
    artifact="${root}/artifacts/libvirt-abi-${kind}-result.json"
    assert_result "${artifact}" passed passed "${kind}"
    state_root="${root}/statebase/${run_id}/${kind}"
    test ! -e "${state_root}"
    test ! -e "${root}/fake/domain.xml"
    # Cleanup is idempotent and must preserve the completed pass artifact.
    run_cleanup "${root}" "${run_id}" "${kind}"
    assert_result "${artifact}" passed passed "${kind}"
done

# Fail closed when host capabilities report no versioned q35 machine type.
root="${WORK_DIR}/fail-machine"
prepare_case "${root}"
cat >"${root}/fake/capabilities.xml" <<'XML'
<capabilities><guest><arch name='x86_64'><machine>pc</machine><machine>q35</machine></arch></guest></capabilities>
XML
printf 'o3k-abi-config-runmachine-cirros\n' >"${root}/config-marker.txt"
if run_gate "${root}" runmachine cirros cirros; then
    echo "gate accepted host without versioned q35 machine type" >&2
    exit 1
fi
assert_result "${root}/artifacts/libvirt-abi-cirros-result.json" failed \
    no_versioned_q35_machine_type cirros

# Fail closed when host-model CPU mode is not explicitly supported.
root="${WORK_DIR}/fail-host-model"
prepare_case "${root}"
cat >"${root}/fake/domcapabilities.xml" <<'XML'
<domainCapabilities><cpu><mode name='host-model' supported='no'/><mode name='host-passthrough' supported='yes'/></cpu></domainCapabilities>
XML
printf 'o3k-abi-config-runhostmodel-cirros\n' >"${root}/config-marker.txt"
if run_gate "${root}" runhostmodel cirros cirros; then
    echo "gate accepted unsupported host-model CPU mode" >&2
    exit 1
fi
assert_result "${root}/artifacts/libvirt-abi-cirros-result.json" failed \
    host_model_not_supported cirros

# Fail closed when the guest /proc/cpuinfo lacks host-model features.
root="${WORK_DIR}/fail-guest-cpu"
prepare_case "${root}"
write_guest_cpuinfo "${root}/guest-cpuinfo.txt" "sse sse2"
printf 'o3k-abi-config-runcpu-cirros\n' >"${root}/config-marker.txt"
if run_gate "${root}" runcpu cirros cirros; then
    echo "gate accepted guest without host-model CPU features" >&2
    exit 1
fi
assert_result "${root}/artifacts/libvirt-abi-cirros-result.json" failed \
    guest_cpu_host_model_features_missing cirros
test ! -e "${root}/statebase/runcpu/cirros"
test ! -e "${root}/fake/domain.xml"

# Fail closed when config-drive user-data did not reach the guest.
root="${WORK_DIR}/fail-config-drive"
prepare_case "${root}"
printf 'wrong-marker\n' >"${root}/config-marker.txt"
if run_gate "${root}" runconfig cirros cirros; then
    echo "gate accepted missing config-drive marker" >&2
    exit 1
fi
assert_result "${root}/artifacts/libvirt-abi-cirros-result.json" failed \
    config_drive_marker_mismatch cirros
test ! -e "${root}/fake/domain.xml"

# Fail closed on missing input before creating state.
root="${WORK_DIR}/fail-input"
prepare_case "${root}"
rm -f -- "${root}/image.img"
if run_gate "${root}" runinput cirros cirros; then
    echo "gate accepted missing guest image" >&2
    exit 1
fi
assert_result "${root}/artifacts/libvirt-abi-cirros-result.json" failed \
    guest_image_unavailable cirros

echo "real-libvirt guest ABI harness self-test passed"

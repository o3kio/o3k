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

TARGET_DIR="${CARGO_TARGET_DIR:-${ROOT_DIR}/target}"
HELPER="${O3K_LIBVIRT_ABI_DOMAIN_HELPER:-${TARGET_DIR}/debug/examples/guest-abi-domain}"
if [[ ! -x "${HELPER}" ]]; then
    cargo build --locked --manifest-path "${ROOT_DIR}/Cargo.toml" \
        -p o3k-libvirt --example guest-abi-domain >/dev/null
fi
test -x "${HELPER}"

DEFAULT_RUN_ATTEMPT=1
DEFAULT_SOURCE_SHA="selftest-source-sha"
SELFTEST_QEMU_USER="$(id -un)"
SELFTEST_QEMU_GROUP="$(id -gn)"

cat >"${MOCK_BIN}/virsh" <<'SH'
#!/usr/bin/env bash
set -Eeuo pipefail
state="${O3K_FAKE_VIRSH_STATE:?}"
if [[ -n "${O3K_FAKE_VIRSH_LOG:-}" ]]; then
  printf '%s\n' "$*" >>"${O3K_FAKE_VIRSH_LOG}"
fi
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
  *" net-info "*)
    printf 'Name:           default\n'
    printf 'Active:         yes\n'
    printf 'Bridge:         virbr0\n'
    ;;
  *" dominfo "*)
    if [[ -f "${state}/domain.xml" ]]; then
      echo "Name: ${!#}"
    else
      exit 1
    fi
    ;;
  *" define "*)
    if [[ "${O3K_FAKE_VIRSH_DEFINE_FAIL:-false}" == true ]]; then
      exit 1
    fi
    cp -- "${!#}" "${state}/domain.xml"
    ;;
  *" start "*)
    if [[ "${O3K_FAKE_VIRSH_START_FAIL:-false}" == true ]]; then
      exit 1
    fi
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
cat >"${MOCK_BIN}/ip" <<'SH'
#!/usr/bin/env bash
set -Eeuo pipefail
state="${O3K_FAKE_IP_STATE:?}"
mkdir -p -- "${state}"
if [[ -n "${O3K_FAKE_IP_LOG:-}" ]]; then
  printf '%s\n' "$*" >>"${O3K_FAKE_IP_LOG}"
fi
action="${1:?}"
shift
case "${action}" in
  link)
    operation="${1:?}"
    shift
    case "${operation}" in
      show)
        if [[ "${1:-}" == "dev" ]]; then
          dev="${2:?}"
        else
          dev="${1:?}"
        fi
        if [[ "${dev}" == "virbr0" ]]; then
          echo "2: virbr0: <BROADCAST,MULTICAST,UP> mtu 1500 state UP"
          exit 0
        fi
        if [[ -f "${state}/${dev}" ]]; then
          echo "9: ${dev}: <BROADCAST,MULTICAST,UP> mtu 1500 state UP"
          echo "    link/ether $(<"${state}/${dev}") brd ff:ff:ff:ff:ff:ff"
          exit 0
        fi
        if [[ -n "${O3K_FAKE_IP_FOREIGN_TAP:-}" && "${dev}" == "${O3K_FAKE_IP_FOREIGN_TAP}" ]]; then
          echo "9: ${dev}: <BROADCAST,MULTICAST,UP> mtu 1500 state UP"
          echo "    link/ether 52:54:00:00:00:99 brd ff:ff:ff:ff:ff:ff"
          exit 0
        fi
        exit 1
        ;;
      set)
        [[ "${1:-}" == "dev" ]] || exit 1
        dev="${2:?}"
        shift 2
        field="${1:?}"
        case "${field}" in
          address)
            printf '%s\n' "${2:?}" >"${state}/${dev}"
            ;;
          master|up)
            ;;
          *)
            exit 1
            ;;
        esac
        ;;
      del)
        [[ "${1:-}" == "dev" ]] || exit 1
        rm -f -- "${state}/${2:?}"
        ;;
      *)
        exit 1
        ;;
    esac
    ;;
  tuntap)
    [[ "${1:-}" == "add" ]] || exit 1
    shift
    dev=""
    while (($#)); do
      case "${1}" in
        dev)
          dev="${2:?}"
          shift 2
          ;;
        mode|user|group)
          shift 2
          ;;
        *)
          shift
          ;;
      esac
    done
    [[ -n "${dev}" ]] || exit 1
    printf '00:00:00:00:00:00\n' >"${state}/${dev}"
    ;;
  *)
    echo "unexpected mock ip command: ${action} $*" >&2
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
args=("$@")
while [[ "$#" -gt 0 ]]; do
  if [[ "$1" == "-output" ]]; then
    output="$2"
    shift 2
    continue
  fi
  shift
done
[[ -n "${output}" ]]
for argument in "${args[@]}"; do
  case "${argument}" in
    */user-data)
      if [[ -n "${O3K_FAKE_USER_DATA_COPY:-}" ]]; then
        cp -- "${argument}" "${O3K_FAKE_USER_DATA_COPY}"
      fi
      ;;
    */meta-data)
      if [[ -n "${O3K_FAKE_META_DATA_COPY:-}" ]]; then
        cp -- "${argument}" "${O3K_FAKE_META_DATA_COPY}"
      fi
      ;;
  esac
done
: >"${output}"
SH
cat >"${MOCK_BIN}/ssh-keygen" <<'SH'
#!/usr/bin/env bash
set -Eeuo pipefail
if [[ "${1:-}" == "-y" ]]; then
  if [[ -n "${O3K_FAKE_PUBLIC_KEY:-}" ]]; then
    printf '%s\n' "${O3K_FAKE_PUBLIC_KEY}"
  else
    echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMock o3k@selftest"
  fi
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
  if [[ -n "${O3K_FAKE_CONFIG_MARKER_COUNTER:-}" ]]; then
    count=0
    if [[ -f "${O3K_FAKE_CONFIG_MARKER_COUNTER}" ]]; then
      count="$(cat "${O3K_FAKE_CONFIG_MARKER_COUNTER}")"
    fi
    count=$((count + 1))
    printf '%s\n' "${count}" >"${O3K_FAKE_CONFIG_MARKER_COUNTER}"
    if [[ -n "${O3K_FAKE_CONFIG_MARKER_AVAILABLE_ON:-}" ]] \
        && (( count < O3K_FAKE_CONFIG_MARKER_AVAILABLE_ON )); then
      if (( count % 2 == 1 )); then
        echo "ssh: connect to host 192.0.2.10 port 22: Connection refused" >&2
        exit 255
      fi
      echo "cat: /tmp/o3k-config-drive-marker: No such file or directory" >&2
      exit 1
    fi
  fi
  cat "${O3K_FAKE_GUEST_CONFIG_MARKER_FILE:?}"
elif [[ "${args}" == *"/dev/ttyS0"* ]]; then
  if [[ "${O3K_FAKE_SSH_SKIP_SERIAL:-false}" == true ]]; then
    cat >/dev/null
  else
    cat >>"${O3K_FAKE_SERIAL_LOG:?}"
  fi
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
    mkdir -p "${root}/fake/ip" "${root}/artifacts"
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

domain_for() {
    local run_id="$1" kind="$2" slug
    slug="$(printf '%s' "${run_id}" | tr -cd '[:alnum:]' | head -c 24)"
    env O3K_LIBVIRT_ABI_DOMAIN_SERVER_ID="o3k-abi-server-${slug}-${kind}" \
        "${HELPER}" name
}

run_gate() {
    local root="$1" run_id="$2" kind="$3" user="$4"
    shift 4
    local slug domain serial
    slug="$(printf '%s' "${run_id}" | tr -cd '[:alnum:]' | head -c 24)"
    domain="$(domain_for "${run_id}" "${kind}")"
    serial="${root}/statebase/console/${domain}.log"
    env PATH="${MOCK_BIN}:${PATH}" \
        O3K_LIBVIRT_ABI_RUN_ID="${run_id}" \
        O3K_LIBVIRT_ABI_RUN_ATTEMPT="${DEFAULT_RUN_ATTEMPT}" \
        O3K_LIBVIRT_ABI_SOURCE_SHA="${DEFAULT_SOURCE_SHA}" \
        O3K_LIBVIRT_ABI_IMAGE_KIND="${kind}" \
        O3K_LIBVIRT_ABI_IMAGE_PATH="${root}/image.img" \
        O3K_LIBVIRT_ABI_SSH_PRIVATE_KEY="${root}/id.key" \
        O3K_LIBVIRT_ABI_SSH_USER="${user}" \
        O3K_LIBVIRT_ABI_STATE_BASE="${root}/statebase" \
        O3K_LIBVIRT_ABI_ARTIFACT_DIR="${root}/artifacts" \
        O3K_LIBVIRT_ABI_KVM_PATH="${root}/kvm" \
        O3K_LIBVIRT_ABI_DOMAIN_HELPER="${HELPER}" \
        O3K_LIBVIRT_ABI_QEMU_USER="${SELFTEST_QEMU_USER}" \
        O3K_LIBVIRT_ABI_QEMU_GROUP="${SELFTEST_QEMU_GROUP}" \
        O3K_LIBVIRT_ABI_WAIT_ATTEMPTS=2 \
        O3K_LIBVIRT_ABI_WAIT_INTERVAL=0 \
        O3K_LIBVIRT_ABI_CONFIG_DRIVE_ATTEMPTS=2 \
        O3K_LIBVIRT_ABI_CONFIG_DRIVE_INTERVAL=0 \
        O3K_FAKE_VIRSH_STATE="${root}/fake" \
        O3K_FAKE_VIRSH_LOG="${root}/fake/virsh.log" \
        O3K_FAKE_IP_STATE="${root}/fake/ip" \
        O3K_FAKE_IP_LOG="${root}/fake/ip.log" \
        O3K_FAKE_GUEST_CPUINFO="${root}/guest-cpuinfo.txt" \
        O3K_FAKE_GUEST_CONFIG_MARKER_FILE="${root}/config-marker.txt" \
        O3K_FAKE_SERIAL_LOG="${serial}" \
        O3K_FAKE_USER_DATA_COPY="${root}/observed-user-data" \
        O3K_FAKE_META_DATA_COPY="${root}/observed-meta-data" \
        "$@" \
        bash "${SCRIPT}"
}

run_cleanup() {
    local root="$1" run_id="$2" kind="$3"
    shift 3
    env PATH="${MOCK_BIN}:${PATH}" \
        O3K_LIBVIRT_ABI_RUN_ID="${run_id}" \
        O3K_LIBVIRT_ABI_RUN_ATTEMPT="${DEFAULT_RUN_ATTEMPT}" \
        O3K_LIBVIRT_ABI_SOURCE_SHA="${DEFAULT_SOURCE_SHA}" \
        O3K_LIBVIRT_ABI_IMAGE_KIND="${kind}" \
        O3K_LIBVIRT_ABI_STATE_BASE="${root}/statebase" \
        O3K_LIBVIRT_ABI_ARTIFACT_DIR="${root}/artifacts" \
        O3K_LIBVIRT_ABI_DOMAIN_HELPER="${HELPER}" \
        O3K_FAKE_VIRSH_STATE="${root}/fake" \
        O3K_FAKE_VIRSH_LOG="${root}/fake/virsh.log" \
        O3K_FAKE_IP_STATE="${root}/fake/ip" \
        O3K_FAKE_IP_LOG="${root}/fake/ip.log" \
        "$@" \
        bash "${SCRIPT}" cleanup
}

prepare_happy_case() {
    local root="$1" run_id="$2" kind="$3"
    prepare_case "${root}"
    printf '%s\n' "o3k-abi-config-${run_id}-${kind}" >"${root}/config-marker.txt"
}

tap_name_for() {
    local run_id="$1" kind="$2" slug hash
    slug="$(printf '%s' "${run_id}" | tr -cd '[:alnum:]' | head -c 24)"
    hash="$(printf '%s' "${slug}-${kind}" | sha256sum | awk '{print $1}')"
    printf 'o3k-t-%s\n' "${hash:0:8}"
}

assert_result() {
    local artifact="$1" status="$2" reason="$3" kind="$4"
    local run_id="$5" attempt="$6" source_sha="$7" cleanup_status="${8:-passed}"
    python3 - "${artifact}" "${status}" "${reason}" "${kind}" \
        "${run_id}" "${attempt}" "${source_sha}" "${cleanup_status}" <<'PY'
import json, sys
(
    path,
    expected_status,
    expected_reason,
    expected_kind,
    expected_run_id,
    expected_attempt,
    expected_source_sha,
    expected_cleanup_status,
) = sys.argv[1:]
value = json.load(open(path, encoding="utf-8"))
assert value["artifact_type"] == "libvirt-guest-abi", value
assert value["schema_version"] == 1, value
assert value["redacted"] is True, value
assert value["status"] == expected_status, value
assert value["reason"] == expected_reason, value
assert value["image_kind"] == expected_kind, value
assert value["run_id"] == expected_run_id, value
assert value["run_attempt"] == expected_attempt, value
assert value["tested_source_sha"] == expected_source_sha, value
assert value["cleanup"]["status"] == expected_cleanup_status, value
if expected_status == "passed":
    assert value["reason"] == "passed", value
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

write_stale_artifact() {
    local artifact="$1" kind="$2"
    mkdir -p "$(dirname "${artifact}")"
    python3 - "${artifact}" "${kind}" <<'PY'
import json, sys
path, kind = sys.argv[1:]
value = {
    "artifact_type": "libvirt-guest-abi",
    "schema_version": 1,
    "status": "passed",
    "reason": "passed",
    "redacted": True,
    "image_kind": kind,
    "run_id": "stale-other-run",
    "run_slug": "staleotherrun",
    "run_attempt": "1",
    "tested_source_sha": "stale-source-sha",
    "machine_type": "pc-q35-9.0",
    "cpu_mode": "host-model",
    "domain_xml_abi_verified": True,
    "virtio_rng_verified": True,
    "guest_booted": True,
    "guest_cpu_model": "Stale Model",
    "host_model_features_required": ["sse"],
    "host_model_features_observed": ["sse"],
    "guest_cpuinfo_verified": True,
    "config_drive_verified": True,
    "serial_console_verified": True,
    "serial_console_bytes": 1,
    "cleanup": {"status": "passed"},
    "finished_at": 1,
}
json.dump(value, open(path, "w", encoding="utf-8"), indent=2, sort_keys=True)
PY
}

# Happy path: CirrOS and Ubuntu config-drive branches both pass with mock
# libvirt, guest SSH, and serial console output. Ubuntu user-data carries a
# representative public-key comment containing a single quote to exercise
# cloud-config YAML quoting.
for kind in cirros ubuntu; do
    root="${WORK_DIR}/happy-${kind}"
    run_id="runhappy${kind}"
    user="${kind}"
    attempt=7
    source_sha="happy-${kind}-sha"
    public_key="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMock o3k's@selftest"
    prepare_happy_case "${root}" "${run_id}" "${kind}"
    run_gate "${root}" "${run_id}" "${kind}" "${user}" \
        O3K_LIBVIRT_ABI_RUN_ATTEMPT="${attempt}" \
        O3K_LIBVIRT_ABI_SOURCE_SHA="${source_sha}" \
        O3K_FAKE_PUBLIC_KEY="${public_key}"
    artifact="${root}/artifacts/libvirt-abi-${kind}-result.json"
    assert_result "${artifact}" passed passed "${kind}" "${run_id}" "${attempt}" "${source_sha}"
    state_root="${root}/statebase/${run_id}/${kind}"
    domain="$(domain_for "${run_id}" "${kind}")"
    test ! -e "${state_root}"
    test ! -e "${root}/fake/domain.xml"
    test ! -e "${root}/fake/ip/$(tap_name_for "${run_id}" "${kind}")"
    test ! -e "${root}/statebase/console/${domain}.log"
    test -f "${root}/observed-user-data"
    if [[ "${kind}" == "cirros" ]]; then
        grep -Fq '#!/bin/sh' "${root}/observed-user-data"
        grep -Fq 'o3k-config-drive-marker' "${root}/observed-user-data"
        if grep -Fq '#cloud-config' "${root}/observed-user-data"; then
            echo "CirrOS user-data unexpectedly used cloud-config" >&2
            exit 1
        fi
    else
        grep -Eq '^#cloud-config$' "${root}/observed-user-data"
        grep -Fq 'ssh_authorized_keys:' "${root}/observed-user-data"
        grep -Fq "o3k''s@selftest" "${root}/observed-user-data"
        grep -Fq 'o3k-config-drive-marker' "${root}/observed-user-data"
        python3 - "${root}/observed-user-data" "${public_key}" "${run_id}" "${kind}" <<'YAML_CHECK'
import sys
import yaml

path, expected_key, run_id, kind = sys.argv[1:]
text = open(path, encoding="utf-8").read()
assert text.startswith("#cloud-config\n"), text
value = yaml.safe_load(text)
assert value["ssh_authorized_keys"] == [expected_key], value
marker = f"o3k-abi-config-{run_id}-{kind}"
assert marker in value["runcmd"][0][2], value
YAML_CHECK
    fi
    grep -Fq "o3k-abi-${run_id}" "${root}/observed-meta-data"
    # Cleanup is idempotent and must preserve the completed pass artifact.
    run_cleanup "${root}" "${run_id}" "${kind}" \
        O3K_LIBVIRT_ABI_RUN_ATTEMPT="${attempt}" \
        O3K_LIBVIRT_ABI_SOURCE_SHA="${source_sha}"
    assert_result "${artifact}" passed passed "${kind}" "${run_id}" "${attempt}" "${source_sha}"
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
    no_versioned_q35_machine_type cirros runmachine "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}"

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
    host_model_not_supported cirros runhostmodel "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}"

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
    guest_cpu_host_model_features_missing cirros runcpu "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}"
test ! -e "${root}/statebase/runcpu/cirros"
test ! -e "${root}/fake/domain.xml"

# The config-drive marker may appear only after bounded retries (Ubuntu SSH can
# become ready before cloud-init runcmd finishes, with transient SSH/read
# errors). The first two attempts fail, then the exact marker is observed.
root="${WORK_DIR}/config-drive-retry"
run_id="runconfigretry"
prepare_happy_case "${root}" "${run_id}" ubuntu
marker_counter="${root}/config-marker-count"
if ! run_gate "${root}" "${run_id}" ubuntu ubuntu \
    O3K_LIBVIRT_ABI_CONFIG_DRIVE_ATTEMPTS=4 \
    O3K_FAKE_CONFIG_MARKER_COUNTER="${marker_counter}" \
    O3K_FAKE_CONFIG_MARKER_AVAILABLE_ON=3; then
    echo "gate failed when config-drive marker appeared after retry" >&2
    exit 1
fi
test "$(cat "${marker_counter}")" = "3"
assert_result "${root}/artifacts/libvirt-abi-ubuntu-result.json" passed passed \
    ubuntu "${run_id}" "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}"

# Fail closed when config-drive user-data did not reach the guest, and retain
# the last SSH output in the diagnostic after exhausting the bounded retries.
root="${WORK_DIR}/fail-config-drive"
prepare_case "${root}"
printf 'wrong-marker\n' >"${root}/config-marker.txt"
marker_counter="${root}/config-marker-count"
if run_gate "${root}" runconfig cirros cirros \
    O3K_FAKE_CONFIG_MARKER_COUNTER="${marker_counter}" \
    >"${root}/gate.log" 2>&1; then
    echo "gate accepted missing config-drive marker" >&2
    exit 1
fi
test "$(cat "${marker_counter}")" = "2"
assert_result "${root}/artifacts/libvirt-abi-cirros-result.json" failed \
    config_drive_marker_mismatch cirros runconfig "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}"
grep -Fq 'config-drive marker verification failed after 2 attempts' "${root}/gate.log"
grep -Fq 'wrong-marker' "${root}/gate.log"
test ! -e "${root}/fake/domain.xml"

# Persistent transient SSH failures must also fail after the bound even when
# the marker file itself is correct, preserving the last SSH error.
root="${WORK_DIR}/fail-config-drive-ssh"
run_id="runconfigssh"
prepare_happy_case "${root}" "${run_id}" cirros
marker_counter="${root}/config-marker-count"
if run_gate "${root}" "${run_id}" cirros cirros \
    O3K_LIBVIRT_ABI_CONFIG_DRIVE_ATTEMPTS=3 \
    O3K_FAKE_CONFIG_MARKER_COUNTER="${marker_counter}" \
    O3K_FAKE_CONFIG_MARKER_AVAILABLE_ON=999 \
    >"${root}/gate.log" 2>&1; then
    echo "gate accepted persistent config-drive SSH failures" >&2
    exit 1
fi
test "$(cat "${marker_counter}")" = "3"
assert_result "${root}/artifacts/libvirt-abi-cirros-result.json" failed \
    config_drive_marker_mismatch cirros "${run_id}" "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}"
grep -Fq 'config-drive marker verification failed after 3 attempts (last ssh status 255)' "${root}/gate.log"
grep -Fq 'Connection refused' "${root}/gate.log"
test ! -e "${root}/fake/domain.xml"

# Fail closed when the serial marker never reaches the host console log.
root="${WORK_DIR}/fail-serial"
prepare_happy_case "${root}" runserial cirros
if run_gate "${root}" runserial cirros cirros O3K_FAKE_SSH_SKIP_SERIAL=true; then
    echo "gate accepted missing serial console marker" >&2
    exit 1
fi
assert_result "${root}/artifacts/libvirt-abi-cirros-result.json" failed \
    serial_console_marker_missing cirros runserial "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}"
test ! -e "${root}/statebase/runserial/cirros"
test ! -e "${root}/fake/domain.xml"

# Fail closed on domain define/start failures and clean any owned state.
for failure in define start; do
    root="${WORK_DIR}/fail-domain-${failure}"
    run_id="rundomain${failure}"
    prepare_happy_case "${root}" "${run_id}" cirros
    if [[ "${failure}" == "define" ]]; then
        env_flag="O3K_FAKE_VIRSH_DEFINE_FAIL=true"
        expected_reason="domain_define_failed"
    else
        env_flag="O3K_FAKE_VIRSH_START_FAIL=true"
        expected_reason="domain_start_failed"
    fi
    if run_gate "${root}" "${run_id}" cirros cirros "${env_flag}"; then
        echo "gate accepted domain ${failure} failure" >&2
        exit 1
    fi
    assert_result "${root}/artifacts/libvirt-abi-cirros-result.json" failed \
        "${expected_reason}" cirros "${run_id}" "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}"
    test ! -e "${root}/statebase/${run_id}/cirros"
    test ! -e "${root}/fake/domain.xml"
    test ! -e "${root}/fake/ip/$(tap_name_for "${run_id}" cirros)"
done

# Fail closed on missing input before creating state, and remove a stale pass
# artifact from a previous run instead of preserving it.
root="${WORK_DIR}/fail-input"
prepare_case "${root}"
write_stale_artifact "${root}/artifacts/libvirt-abi-cirros-result.json" cirros
rm -f -- "${root}/image.img"
if run_gate "${root}" runinput cirros cirros; then
    echo "gate accepted missing guest image" >&2
    exit 1
fi
assert_result "${root}/artifacts/libvirt-abi-cirros-result.json" failed \
    guest_image_unavailable cirros runinput "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}"
test ! -e "${root}/statebase/runinput/cirros"

# A run that fails path/identity validation must still invalidate a stale pass
# artifact with the current run identity instead of preserving it.
root="${WORK_DIR}/fail-validation-stale"
run_id="runvalidate"
prepare_case "${root}"
artifact="${root}/artifacts/libvirt-abi-cirros-result.json"
write_stale_artifact "${artifact}" cirros
if run_gate "${root}" "${run_id}" cirros cirros \
    O3K_LIBVIRT_ABI_STATE_ROOT="${root}/statebase/not-derived/cirros"; then
    echo "gate accepted non-derived STATE_ROOT" >&2
    exit 1
fi
assert_result "${artifact}" failed unsafe_state_root cirros "${run_id}" \
    "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}" failed
test ! -e "${root}/statebase/${run_id}/cirros"

# Cleanup must invalidate a stale/unverified pass artifact rather than
# preserving it, including when only source SHA or run attempt differs.
root="${WORK_DIR}/cleanup-stale-artifact"
prepare_case "${root}"
artifact="${root}/artifacts/libvirt-abi-cirros-result.json"
write_stale_artifact "${artifact}" cirros
if run_cleanup "${root}" runcleanup cirros; then
    echo "cleanup accepted stale pass artifact" >&2
    exit 1
fi
assert_result "${artifact}" failed stale_or_unverified_artifact cirros \
    runcleanup "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}"
python3 - "${artifact}" <<'PY'
import json, sys
value = json.load(open(sys.argv[1], encoding="utf-8"))
assert value["run_id"] == "runcleanup", value
assert value["status"] == "failed", value
PY

for mismatch in attempt source; do
    root="${WORK_DIR}/cleanup-stale-${mismatch}"
    run_id="runstale${mismatch}"
    prepare_case "${root}"
    artifact="${root}/artifacts/libvirt-abi-cirros-result.json"
    write_stale_artifact "${artifact}" cirros
    if [[ "${mismatch}" == "attempt" ]]; then
        file_attempt=1
        file_source="${DEFAULT_SOURCE_SHA}"
        run_attempt=2
        run_source="${DEFAULT_SOURCE_SHA}"
    else
        file_attempt="${DEFAULT_RUN_ATTEMPT}"
        file_source="stale-source-sha"
        run_attempt="${DEFAULT_RUN_ATTEMPT}"
        run_source="${DEFAULT_SOURCE_SHA}"
    fi
    python3 - "${artifact}" "${run_id}" "${file_attempt}" "${file_source}" <<'PATCH_STALE'
import json, sys
path, run_id, attempt, source_sha = sys.argv[1:]
value = json.load(open(path, encoding="utf-8"))
value["run_id"] = run_id
value["run_slug"] = run_id
value["run_attempt"] = attempt
value["tested_source_sha"] = source_sha
json.dump(value, open(path, "w", encoding="utf-8"), indent=2, sort_keys=True)
PATCH_STALE
    if run_cleanup "${root}" "${run_id}" cirros \
        O3K_LIBVIRT_ABI_RUN_ATTEMPT="${run_attempt}" \
        O3K_LIBVIRT_ABI_SOURCE_SHA="${run_source}"; then
        echo "cleanup accepted stale artifact with mismatched ${mismatch}" >&2
        exit 1
    fi
    assert_result "${artifact}" failed stale_or_unverified_artifact cirros \
        "${run_id}" "${run_attempt}" "${run_source}"
done

# A pass artifact claiming the current run identity but missing required guest
# evidence is still unverified and must be overwritten with a failed result.
root="${WORK_DIR}/cleanup-incomplete-pass"
run_id="runincompletepass"
prepare_case "${root}"
artifact="${root}/artifacts/libvirt-abi-cirros-result.json"
write_stale_artifact "${artifact}" cirros
python3 - "${artifact}" "${run_id}" "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}" <<'PATCH_INCOMPLETE'
import json, sys
path, run_id, attempt, source_sha = sys.argv[1:]
value = json.load(open(path, encoding="utf-8"))
value["run_id"] = run_id
value["run_slug"] = run_id
value["run_attempt"] = attempt
value["tested_source_sha"] = source_sha
value["serial_console_bytes"] = 0
json.dump(value, open(path, "w", encoding="utf-8"), indent=2, sort_keys=True)
PATCH_INCOMPLETE
if run_cleanup "${root}" "${run_id}" cirros; then
    echo "cleanup preserved incomplete pass artifact" >&2
    exit 1
fi
assert_result "${artifact}" failed stale_or_unverified_artifact cirros \
    "${run_id}" "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}"

# Cleanup input validation covers malformed derived state roots and malformed
# or symlinked cleanup paths before any mutation, while invalidating stale
# artifacts when the artifact path itself is safe.
root="${WORK_DIR}/cleanup-invalid-state-root"
prepare_case "${root}"
artifact="${root}/artifacts/libvirt-abi-cirros-result.json"
write_stale_artifact "${artifact}" cirros
if run_cleanup "${root}" runcleanuproot cirros \
    O3K_LIBVIRT_ABI_STATE_ROOT="${root}/statebase/not-the-derived-root" \
    O3K_LIBVIRT_ABI_STATE_BASE="${root}/statebase"; then
    echo "cleanup accepted non-derived STATE_ROOT" >&2
    exit 1
fi
assert_result "${artifact}" failed guest_cleanup_input_invalid cirros \
    runcleanuproot "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}" failed

root="${WORK_DIR}/cleanup-symlink-statebase"
prepare_case "${root}"
artifact="${root}/artifacts/libvirt-abi-cirros-result.json"
write_stale_artifact "${artifact}" cirros
mkdir -p "${root}/real-statebase"
printf 'sentinel\n' >"${root}/real-statebase/sentinel"
ln -s "${root}/real-statebase" "${root}/symlink-statebase"
if run_cleanup "${root}" runcleanuplink cirros \
    O3K_LIBVIRT_ABI_STATE_BASE="${root}/symlink-statebase"; then
    echo "cleanup accepted symlinked STATE_BASE" >&2
    exit 1
fi
assert_result "${artifact}" failed guest_cleanup_input_invalid cirros \
    runcleanuplink "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}" failed
test -f "${root}/real-statebase/sentinel"

root="${WORK_DIR}/cleanup-symlink-artifact-dir"
prepare_case "${root}"
mkdir -p "${root}/real-artifacts"
ln -s "${root}/real-artifacts" "${root}/artifact-link"
if run_cleanup "${root}" runcleanupart cirros \
    O3K_LIBVIRT_ABI_ARTIFACT_DIR="${root}/artifact-link"; then
    echo "cleanup accepted symlinked ARTIFACT_DIR" >&2
    exit 1
fi
test ! -e "${root}/real-artifacts/libvirt-abi-cirros-result.json"

root="${WORK_DIR}/cleanup-relative-statebase"
prepare_case "${root}"
artifact="${root}/artifacts/libvirt-abi-cirros-result.json"
write_stale_artifact "${artifact}" cirros
printf 'sentinel\n' >"${root}/sentinel"
if run_cleanup "${root}" runrelbase cirros \
    O3K_LIBVIRT_ABI_STATE_BASE="relative/statebase"; then
    echo "cleanup accepted relative STATE_BASE" >&2
    exit 1
fi
assert_result "${artifact}" failed guest_cleanup_input_invalid cirros \
    runrelbase "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}" failed
test -f "${root}/sentinel"

root="${WORK_DIR}/cleanup-symlink-console-dir"
prepare_case "${root}"
artifact="${root}/artifacts/libvirt-abi-cirros-result.json"
write_stale_artifact "${artifact}" cirros
mkdir -p "${root}/statebase" "${root}/real-console"
printf 'sentinel\n' >"${root}/real-console/sentinel"
ln -s "${root}/real-console" "${root}/statebase/console"
if run_cleanup "${root}" runlinkconsole cirros; then
    echo "cleanup accepted symlinked CONSOLE_DIR" >&2
    exit 1
fi
assert_result "${artifact}" failed guest_cleanup_input_invalid cirros \
    runlinkconsole "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}" failed
test -f "${root}/real-console/sentinel"

root="${WORK_DIR}/cleanup-symlink-artifact-file"
prepare_case "${root}"
mkdir -p "${root}/artifacts"
printf 'sentinel\n' >"${root}/sentinel-artifact"
ln -s "${root}/sentinel-artifact" "${root}/artifacts/libvirt-abi-cirros-result.json"
if run_cleanup "${root}" runlinkartifact cirros; then
    echo "cleanup accepted symlinked ARTIFACT" >&2
    exit 1
fi
test -L "${root}/artifacts/libvirt-abi-cirros-result.json"
grep -Fqx 'sentinel' "${root}/sentinel-artifact"

# Cleanup must refuse unowned domains, preserving foreign state and failing.
root="${WORK_DIR}/cleanup-unowned-domain"
run_id="rununowneddom"
prepare_case "${root}"
cat >"${root}/fake/domain.xml" <<'XML'
<domain type='kvm'><name>foreign-domain</name><metadata><o3k:domain xmlns:o3k='urn:o3k:compute:domain' server_id='someone-else' project_id='foreign' generation='1' operation_id='foreign' managed_by='o3k-compute' /></metadata></domain>
XML
if run_cleanup "${root}" "${run_id}" cirros; then
    echo "cleanup accepted unowned domain" >&2
    exit 1
fi
assert_result "${root}/artifacts/libvirt-abi-cirros-result.json" failed \
    guest_state_cleanup_failed cirros "${run_id}" "${DEFAULT_RUN_ATTEMPT}" \
    "${DEFAULT_SOURCE_SHA}" failed
test -f "${root}/fake/domain.xml"
if grep -Eq 'destroy|undefine' "${root}/fake/virsh.log"; then
    echo "cleanup attempted to destroy/undefine unowned domain" >&2
    exit 1
fi

# Cleanup must also refuse domains whose ownership marker is missing or
# malformed, leaving the foreign domain defined.
for marker_case in missing malformed; do
    root="${WORK_DIR}/cleanup-unowned-marker-${marker_case}"
    run_id="rununownedmarker${marker_case}"
    prepare_case "${root}"
    if [[ "${marker_case}" == "missing" ]]; then
        cat >"${root}/fake/domain.xml" <<'XML'
<domain type='kvm'><name>foreign-domain-without-marker</name></domain>
XML
    else
        cat >"${root}/fake/domain.xml" <<'XML'
<domain type='kvm'><name>foreign-domain-malformed-marker</name><metadata><o3k:domain
XML
    fi
    if run_cleanup "${root}" "${run_id}" cirros; then
        echo "cleanup accepted domain with ${marker_case} ownership marker" >&2
        exit 1
    fi
    assert_result "${root}/artifacts/libvirt-abi-cirros-result.json" failed \
        guest_state_cleanup_failed cirros "${run_id}" "${DEFAULT_RUN_ATTEMPT}" \
        "${DEFAULT_SOURCE_SHA}" failed
    test -f "${root}/fake/domain.xml"
    if grep -Eq 'destroy|undefine' "${root}/fake/virsh.log"; then
        echo "cleanup attempted to modify domain with ${marker_case} marker" >&2
        exit 1
    fi
done

# Cleanup must refuse unowned TAPs (MAC mismatch).
root="${WORK_DIR}/cleanup-unowned-tap"
run_id="rununownedtap"
prepare_case "${root}"
tap_name="$(tap_name_for "${run_id}" cirros)"
if run_cleanup "${root}" "${run_id}" cirros \
    O3K_FAKE_IP_FOREIGN_TAP="${tap_name}"; then
    echo "cleanup accepted unowned TAP" >&2
    exit 1
fi
assert_result "${root}/artifacts/libvirt-abi-cirros-result.json" failed \
    guest_state_cleanup_failed cirros "${run_id}" "${DEFAULT_RUN_ATTEMPT}" \
    "${DEFAULT_SOURCE_SHA}" failed
if grep -Fq "link del dev ${tap_name}" "${root}/fake/ip.log"; then
    echo "cleanup attempted to delete unowned TAP" >&2
    exit 1
fi

echo "real-libvirt guest ABI harness self-test passed"

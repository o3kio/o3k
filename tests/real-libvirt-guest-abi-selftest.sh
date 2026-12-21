#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT="${ROOT_DIR}/scripts/real-libvirt-guest-abi-gate.sh"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/o3k-libvirt-abi-selftest.XXXXXX")"
MOCK_BIN="${WORK_DIR}/bin"
mkdir -p "${MOCK_BIN}"
# Model a host state-base parent that the unprivileged QEMU identity can
# traverse (the production state base lives below /var/lib).
chmod 0711 "${WORK_DIR}"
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
# Model the unprivileged libvirt QEMU account explicitly instead of assuming
# the gate user is QEMU. A root self-test uses a synthetic identity distinct
# from root so permission checks cannot pass through owner/root privileges. An
# unprivileged self-test is already a non-root identity, so it uses its own
# UID/GID; that lets the real (non-mocked) lstat/chown path verify ownership
# without requiring CAP_CHOWN in CI.
SELFTEST_QEMU_USER="o3k-qemu-selftest"
SELFTEST_QEMU_GROUP="o3k-qemu-selftest"
if [[ "${EUID}" -eq 0 ]]; then
    SELFTEST_QEMU_UID=64055
    SELFTEST_QEMU_GID=993
else
    SELFTEST_QEMU_UID="${EUID}"
    SELFTEST_QEMU_GID="$(id -g)"
fi
# A second, deliberately foreign identity is used for negative traversal and
# ownership cases in both privileged and unprivileged self-test runs.
TRAVERSAL_QEMU_UID=64055
TRAVERSAL_QEMU_GID=993
if [[ "${TRAVERSAL_QEMU_UID}" -eq "${EUID}" \
    || "${TRAVERSAL_QEMU_UID}" -eq "${SELFTEST_QEMU_UID}" ]]; then
    TRAVERSAL_QEMU_UID=64056
fi
if [[ "${TRAVERSAL_QEMU_GID}" -eq "$(id -g)" \
    || "${TRAVERSAL_QEMU_GID}" -eq "${SELFTEST_QEMU_GID}" ]]; then
    TRAVERSAL_QEMU_GID=994
fi

cat >"${MOCK_BIN}/id" <<'SH'
#!/usr/bin/env bash
set -Eeuo pipefail
original=("$@")
name="${!#}"
if [[ "${name}" == "${O3K_FAKE_QEMU_USER:?}" ]]; then
  if [[ "${O3K_FAKE_ID_UNKNOWN_USER:-false}" == true ]]; then
    exit 1
  fi
  case " ${original[*]} " in
    *" -u "*)
      printf '%s\n' "${O3K_FAKE_QEMU_UID:?}"
      ;;
    *" -g "*)
      if [[ "${O3K_FAKE_ID_NO_GROUP:-false}" == true ]]; then
        exit 1
      fi
      printf '%s\n' "${O3K_FAKE_QEMU_GID:?}"
      ;;
    *" -G "*)
      if [[ "${O3K_FAKE_ID_NO_GROUP:-false}" == true ]]; then
        exit 1
      fi
      printf '%s\n' "${O3K_FAKE_QEMU_SUPPLEMENTARY_GIDS:-${O3K_FAKE_QEMU_GID:?}}"
      ;;
    *" -gn "*)
      if [[ "${O3K_FAKE_ID_NO_GROUP:-false}" == true ]]; then
        exit 1
      fi
      printf '%s\n' "${O3K_FAKE_QEMU_GROUP:?}"
      ;;
    *" -un "*)
      printf '%s\n' "${O3K_FAKE_QEMU_USER:?}"
      ;;
    *)
      if [[ "${O3K_FAKE_ID_NO_GROUP:-false}" == true ]]; then
        printf 'uid=%s(%s)\n' "${O3K_FAKE_QEMU_UID}" "${O3K_FAKE_QEMU_USER}"
      else
        printf 'uid=%s(%s) gid=%s(%s) groups=%s(%s)\n' \
          "${O3K_FAKE_QEMU_UID}" "${O3K_FAKE_QEMU_USER}" \
          "${O3K_FAKE_QEMU_GID}" "${O3K_FAKE_QEMU_GROUP}" \
          "${O3K_FAKE_QEMU_GID}" "${O3K_FAKE_QEMU_GROUP}"
      fi
      ;;
  esac
  exit 0
fi
exec /usr/bin/id "${original[@]}"
SH
cat >"${MOCK_BIN}/chown" <<'SH'
#!/usr/bin/env bash
set -Eeuo pipefail
printf '%s\n' "$*" >>"${O3K_FAKE_CHOWN_LOG:?}"
for argument in "$@"; do
  case "${argument}" in
    -R|-r|--recursive)
      echo "recursive chown is forbidden in the guest ABI gate" >&2
      exit 1
      ;;
  esac
done
# Accept only the explicit no-dereference form used for the exact console
# directory. Reject any other option rather than silently following a symlink.
while [[ "$#" -gt 0 ]]; do
  case "$1" in
    --no-dereference|-h)
      shift
      ;;
    --)
      shift
      break
      ;;
    -*)
      echo "unexpected chown option: $1" >&2
      exit 1
      ;;
    *)
      break
      ;;
  esac
done
[[ "$#" -eq 2 ]] || {
  echo "unexpected chown argument count: $#" >&2
  exit 1
}
[[ "$1" == "${O3K_FAKE_QEMU_UID:?}:${O3K_FAKE_QEMU_GID:?}" ]] || {
  echo "unexpected chown owner request: $*" >&2
  exit 1
}
[[ "$2" == "${O3K_FAKE_CONSOLE_DIR:?}" ]] || {
  echo "unexpected chown target: $*" >&2
  exit 1
}
if [[ "${EUID}" -eq 0 ]]; then
  exec /usr/bin/chown --no-dereference -- "$1" "$2"
fi
# Unprivileged CI cannot chown to a different account. The non-root self-test
# uses its own UID/GID as the QEMU identity, so the real ownership already
# matches; this branch only verifies the exact requested transition.
exit 0
SH
cat >"${MOCK_BIN}/setpriv" <<'SH'
#!/usr/bin/env bash
set -Eeuo pipefail
if [[ -n "${O3K_FAKE_SETPRIV_LOG:-}" ]]; then
  printf '%s\n' "$*" >>"${O3K_FAKE_SETPRIV_LOG}"
fi
if [[ "${O3K_FAKE_SETPRIV_FAIL:-false}" == true ]]; then
  exit 1
fi
exec /usr/bin/setpriv "$@"
SH
cat >"${MOCK_BIN}/flock" <<'SH'
#!/usr/bin/env bash
set -Eeuo pipefail
if [[ -n "${O3K_FAKE_FLOCK_LOG:-}" ]]; then
  printf '%s\n' "$*" >>"${O3K_FAKE_FLOCK_LOG}"
fi
if [[ "${O3K_FAKE_FLOCK_FAIL:-false}" == true ]]; then
  exit 1
fi
if [[ -n "${O3K_FAKE_FLOCK_REMOVE_PATH:-}" ]]; then
  rmdir -- "${O3K_FAKE_FLOCK_REMOVE_PATH}"
fi
exec /usr/bin/flock "$@"
SH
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
    if [[ "${EUID}" -eq 0 ]]; then
      # Real libvirt changes ownership of the disk backing chain and config
      # drive to the QEMU account before starting the guest.
      /usr/bin/chown "${O3K_FAKE_QEMU_UID:?}:${O3K_FAKE_QEMU_GID:?}" \
        "${O3K_FAKE_STATE_ROOT:?}/${O3K_LIBVIRT_ABI_IMAGE_KIND:?}-base.img" \
        "${O3K_FAKE_STATE_ROOT:?}/overlay.qcow2" \
        "${O3K_FAKE_STATE_ROOT:?}/seed.iso"
    fi
    if [[ -n "${O3K_FAKE_CONSOLE_STAT:-}" ]]; then
      stat -c '%a %u %g' "${O3K_FAKE_CONSOLE_DIR:?}" >"${O3K_FAKE_CONSOLE_STAT}"
    fi
    if [[ -n "${O3K_FAKE_STATE_STAT:-}" ]]; then
      stat -c '%n %a %u %g' \
        "${O3K_FAKE_STATE_BASE:?}" \
        "${O3K_FAKE_RUN_STATE_ROOT:?}" \
        "${O3K_FAKE_STATE_ROOT:?}" >"${O3K_FAKE_STATE_STAT}"
    fi
    if [[ -n "${O3K_FAKE_SERIAL_LOG:-}" ]]; then
      # libvirt creates the serial log as the gate EUID, not as QEMU. Real
      # libvirt uses mode 0600 for this file.
      printf 'Linux version 6.8.0-mock o3k-abi-selftest\n' >"${O3K_FAKE_SERIAL_LOG}"
      chmod 0600 "${O3K_FAKE_SERIAL_LOG}"
    fi
    if [[ -n "${O3K_FAKE_START_FILE_STAT:-}" ]]; then
      stat -c '%n %u %g %a' \
        "${O3K_FAKE_STATE_ROOT:?}/${O3K_LIBVIRT_ABI_IMAGE_KIND:?}-base.img" \
        "${O3K_FAKE_STATE_ROOT:?}/overlay.qcow2" \
        "${O3K_FAKE_STATE_ROOT:?}/seed.iso" \
        "${O3K_FAKE_SERIAL_LOG:?}" >"${O3K_FAKE_START_FILE_STAT}"
    fi
    ;;
  *" dumpxml --inactive "*)
    # Persistent XML retains the O3K-defined host-model CPU.
    [[ -f "${state}/domain.xml" ]] || exit 1
    cat "${state}/domain.xml"
    ;;
  *" dumpxml "*)
    # Live libvirt expands host-model into a concrete custom CPU. Keep the
    # rest of the defined XML intact for ownership/cleanup checks.
    [[ -f "${state}/domain.xml" ]] || exit 1
    python3 - "${state}/domain.xml" <<'PY'
import sys

text = open(sys.argv[1], encoding="utf-8").read()
live_cpu = (
    '<cpu mode="custom" match="exact">'
    '<model fallback="forbid">Mock Host Model</model>'
    '</cpu>'
)
text = text.replace('<cpu mode="host-model" />', live_cpu)
sys.stdout.write(text)
PY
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
    if [[ "${O3K_FAKE_VIRSH_DESTROY_FAIL:-false}" == true ]]; then
      exit 1
    fi
    ;;
  *" undefine "*)
    if [[ "${O3K_FAKE_VIRSH_UNDEFINE_FAIL:-false}" == true ]]; then
      exit 1
    fi
    if [[ "${EUID}" -eq 0 && -n "${O3K_FAKE_STATE_ROOT:-}" ]]; then
      # Real libvirt restores the overlay to the gate account on undefine,
      # while leaving the backing image and seed owned by QEMU.
      overlay="${O3K_FAKE_STATE_ROOT}/overlay.qcow2"
      if [[ -f "${overlay}" ]]; then
        /usr/bin/chown "${EUID}:$(/usr/bin/id -g)" "${overlay}"
      fi
    fi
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
    local slug domain serial state_base argument
    slug="$(printf '%s' "${run_id}" | tr -cd '[:alnum:]' | head -c 24)"
    domain="$(domain_for "${run_id}" "${kind}")"
    state_base=""
    for argument in "$@"; do
        case "${argument}" in
            O3K_SELFTEST_STATE_BASE=*)
                state_base="${argument#*=}"
                ;;
        esac
    done
    state_base="${state_base:-${root}/statebase}"
    serial="${state_base}/console/${domain}.log"
    env PATH="${MOCK_BIN}:${PATH}" \
        O3K_LIBVIRT_ABI_RUN_ID="${run_id}" \
        O3K_LIBVIRT_ABI_RUN_ATTEMPT="${DEFAULT_RUN_ATTEMPT}" \
        O3K_LIBVIRT_ABI_SOURCE_SHA="${DEFAULT_SOURCE_SHA}" \
        O3K_LIBVIRT_ABI_IMAGE_KIND="${kind}" \
        O3K_LIBVIRT_ABI_IMAGE_PATH="${root}/image.img" \
        O3K_LIBVIRT_ABI_SSH_PRIVATE_KEY="${root}/id.key" \
        O3K_LIBVIRT_ABI_SSH_USER="${user}" \
        O3K_LIBVIRT_ABI_STATE_BASE="${state_base}" \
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
        O3K_FAKE_QEMU_USER="${SELFTEST_QEMU_USER}" \
        O3K_FAKE_QEMU_GROUP="${SELFTEST_QEMU_GROUP}" \
        O3K_FAKE_QEMU_UID="${SELFTEST_QEMU_UID}" \
        O3K_FAKE_QEMU_GID="${SELFTEST_QEMU_GID}" \
        O3K_FAKE_CHOWN_LOG="${root}/fake/chown.log" \
        O3K_FAKE_SETPRIV_LOG="${root}/fake/setpriv.log" \
        O3K_FAKE_CONSOLE_DIR="${state_base}/console" \
        O3K_FAKE_CONSOLE_STAT="${root}/fake/console.stat" \
        O3K_FAKE_STATE_BASE="${state_base}" \
        O3K_FAKE_RUN_STATE_ROOT="${state_base}/${slug}" \
        O3K_FAKE_STATE_ROOT="${state_base}/${slug}/${kind}" \
        O3K_FAKE_STATE_STAT="${root}/fake/state.stat" \
        O3K_FAKE_START_FILE_STAT="${root}/fake/start-files.stat" \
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
        O3K_LIBVIRT_ABI_QEMU_USER="${SELFTEST_QEMU_USER}" \
        O3K_LIBVIRT_ABI_QEMU_GROUP="${SELFTEST_QEMU_GROUP}" \
        O3K_FAKE_VIRSH_STATE="${root}/fake" \
        O3K_FAKE_VIRSH_LOG="${root}/fake/virsh.log" \
        O3K_FAKE_IP_STATE="${root}/fake/ip" \
        O3K_FAKE_IP_LOG="${root}/fake/ip.log" \
        O3K_FAKE_QEMU_USER="${SELFTEST_QEMU_USER}" \
        O3K_FAKE_QEMU_GROUP="${SELFTEST_QEMU_GROUP}" \
        O3K_FAKE_QEMU_UID="${SELFTEST_QEMU_UID}" \
        O3K_FAKE_QEMU_GID="${SELFTEST_QEMU_GID}" \
        O3K_FAKE_CHOWN_LOG="${root}/fake/chown.log" \
        O3K_FAKE_SETPRIV_LOG="${root}/fake/setpriv.log" \
        O3K_FAKE_CONSOLE_DIR="${root}/statebase/console" \
        O3K_FAKE_STATE_ROOT="${root}/statebase/${run_id}/${kind}" \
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
    # ABI verification must inspect the persistent (--inactive) XML, while
    # ownership/cleanup checks use live dumpxml. Real libvirt expands the
    # latter's host-model CPU to a concrete custom CPU.
    grep -Fq -- "dumpxml --inactive ${domain}" "${root}/fake/virsh.log"
    grep -Fq -- "dumpxml ${domain}" "${root}/fake/virsh.log"
    # Real libvirt leaves base/seed QEMU-owned and the serial log EUID-owned
    # (root:root 0600 for a root gate). The happy path must clean both.
    python3 - "${root}/fake/start-files.stat" \
        "${state_root}/${kind}-base.img" \
        "${SELFTEST_QEMU_UID}:${SELFTEST_QEMU_GID}" \
        "${state_root}/overlay.qcow2" \
        "${SELFTEST_QEMU_UID}:${SELFTEST_QEMU_GID}" \
        "${state_root}/seed.iso" \
        "${SELFTEST_QEMU_UID}:${SELFTEST_QEMU_GID}" \
        "${root}/statebase/console/${domain}.log" \
        "${EUID}:$(id -g)" <<'PY'
import os
import sys

stat_path, *arguments = sys.argv[1:]
assert len(arguments) % 2 == 0, arguments
expected = dict(zip(arguments[::2], arguments[1::2]))
observed = {}
with open(stat_path, encoding="utf-8") as source:
    for line in source:
        path, uid, gid, mode = line.rstrip("\n").rsplit(" ", 3)
        observed[path] = (uid, gid, mode)
assert set(observed) == set(expected), (observed, expected)
for path, owner in expected.items():
    uid, gid, mode = observed[path]
    assert f"{uid}:{gid}" == owner, (path, observed[path], owner)
serial_path = arguments[-2]
assert observed[serial_path][2] == "600", observed[serial_path]
if os.geteuid() == 0:
    assert int(expected[arguments[0]].split(":")[0]) != 0
    assert observed[serial_path][0] == "0"
PY
    test ! -e "${state_root}"
    test ! -e "${root}/fake/domain.xml"
    test ! -e "${root}/fake/ip/$(tap_name_for "${run_id}" "${kind}")"
    test ! -e "${root}/statebase/console/${domain}.log"
    test ! -e "${root}/statebase/console"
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

# The console directory must be owned by the resolved unprivileged QEMU
# identity and grant that identity access without world permissions. Parent
# state directories must remain traversable. The fake virsh records the mode
# at domain start; the chown log records the ownership transition (simulated
# only when this self-test itself runs unprivileged).
root="${WORK_DIR}/console-qemu-permissions"
run_id="runconsoleperm"
prepare_happy_case "${root}" "${run_id}" cirros
run_gate "${root}" "${run_id}" cirros cirros \
    O3K_FAKE_QEMU_SUPPLEMENTARY_GIDS="${SELFTEST_QEMU_GID} 44 55"
python3 - "${root}/fake/console.stat" "${root}/fake/chown.log" \
    "${root}/fake/state.stat" "${root}/statebase/console" \
    "${SELFTEST_QEMU_UID}" "${SELFTEST_QEMU_GID}" \
    "${root}/statebase" "${root}/statebase/${run_id}" \
    "${root}/statebase/${run_id}/cirros" <<'PY'
import os
import pathlib
import sys

(
    stat_path,
    chown_log,
    state_stat_path,
    console_dir,
    qemu_uid,
    qemu_gid,
    *parent_paths,
) = sys.argv[1:]
recorded_state = {}
for line in pathlib.Path(state_stat_path).read_text(encoding="utf-8").splitlines():
    path, mode_text, owner_text, group_text = line.split()
    recorded_state[path] = (int(mode_text, 8), int(owner_text), int(group_text))
qemu_uid = int(qemu_uid)
qemu_gid = int(qemu_gid)
mode_text, owner_text, group_text = pathlib.Path(stat_path).read_text(
    encoding="utf-8"
).split()
mode = int(mode_text, 8)
owner = int(owner_text)
group = int(group_text)
requested = None
safe_no_dereference = False
log_path = pathlib.Path(chown_log)
if log_path.exists():
    for line in log_path.read_text(encoding="utf-8").splitlines():
        fields = line.split()
        if len(fields) >= 2 and fields[-1] == console_dir:
            requested = fields[-2]
            safe_no_dereference = "--no-dereference" in fields or "-h" in fields
assert requested == f"{qemu_uid}:{qemu_gid}", (
    "console directory ownership was not set to the resolved QEMU identity",
    requested,
    qemu_uid,
    qemu_gid,
)
assert safe_no_dereference, "console chown did not use no-dereference semantics"
assert (owner, group) == (qemu_uid, qemu_gid), (
    "console directory ownership was not applied",
    owner,
    group,
    qemu_uid,
    qemu_gid,
)
assert mode == 0o700, f"console directory mode is not exactly 0700: {mode:o}"


def grants(mode_value, owner_uid, owner_gid, uid, gid, mask):
    if uid == owner_uid:
        bits = (mode_value >> 6) & 0o7
    elif gid == owner_gid:
        bits = (mode_value >> 3) & 0o7
    else:
        bits = mode_value & 0o7
    return bits & mask == mask


# The legacy root:root 2730 directory denied the unprivileged QEMU identity;
# keep this negative model check so the regression test has teeth.
assert not grants(0o2730, 0, 0, qemu_uid, qemu_gid, 0o7), (
    "permission model does not reject the legacy root-owned console directory"
)
assert grants(mode, qemu_uid, qemu_gid, qemu_uid, qemu_gid, 0o7), (
    "QEMU cannot traverse/write the console directory",
    oct(mode),
)
for path in parent_paths:
    current = "/"
    for component in pathlib.PurePosixPath(path).parts[1:]:
        current = os.path.join(current, component)
        if current in recorded_state:
            parent_mode, parent_uid, parent_gid = recorded_state[current]
        else:
            info = os.stat(current)
            parent_mode, parent_uid, parent_gid = (
                info.st_mode,
                info.st_uid,
                info.st_gid,
            )
        assert grants(
            parent_mode, parent_uid, parent_gid, qemu_uid, qemu_gid, 0o1
        ), f"QEMU cannot traverse parent directory {current}"
print("console permission model ok")
PY
if [[ "${EUID}" -eq 0 ]]; then
    # Root exercises the real setpriv DAC path. Supplementary groups must be
    # forwarded, not just the primary GID.
    grep -F -- "--groups=${SELFTEST_QEMU_GID},44,55" \
        "${root}/fake/setpriv.log" >/dev/null
fi

# Existing state-base and run-state directories are trust boundaries. They
# must be owned by the gate EUID and must not be group/other writable; the gate
# must fail before chmod/chown rather than silently adopting an unsafe path.
root="${WORK_DIR}/unsafe-state-base-mode"
run_id="runstatebasemode"
prepare_case "${root}"
mkdir -p "${root}/statebase"
chmod 0777 "${root}/statebase"
write_stale_artifact "${root}/artifacts/libvirt-abi-cirros-result.json" cirros
if run_gate "${root}" "${run_id}" cirros cirros; then
    echo "gate accepted a group/other-writable STATE_BASE" >&2
    exit 1
fi
assert_result "${root}/artifacts/libvirt-abi-cirros-result.json" failed \
    unsafe_state_base_permissions cirros "${run_id}" \
    "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}" failed
[[ "$(stat -c '%a' "${root}/statebase")" == "777" ]]
test ! -e "${root}/statebase/${run_id}"

if [[ "${EUID}" -eq 0 ]]; then
    root="${WORK_DIR}/unsafe-state-base-owner"
    run_id="runstatebaseowner"
    prepare_case "${root}"
    mkdir -p "${root}/statebase"
    chown "${TRAVERSAL_QEMU_UID}:${TRAVERSAL_QEMU_GID}" "${root}/statebase"
    chmod 0711 "${root}/statebase"
    write_stale_artifact "${root}/artifacts/libvirt-abi-cirros-result.json" cirros
    if run_gate "${root}" "${run_id}" cirros cirros; then
        echo "gate accepted a foreign-owned STATE_BASE" >&2
        exit 1
    fi
    assert_result "${root}/artifacts/libvirt-abi-cirros-result.json" failed \
        unsafe_state_base_permissions cirros "${run_id}" \
        "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}" failed
    [[ "$(stat -c '%u' "${root}/statebase")" == "${TRAVERSAL_QEMU_UID}" ]]
fi

# A root-run gate must not trust a state base whose parent is controlled by an
# unprivileged account: that account could rename/replace the state base after
# validation. This case needs root to create the foreign parent ownership.
if [[ "${EUID}" -eq 0 ]]; then
    root="${WORK_DIR}/unsafe-state-parent-owner"
    run_id="runstateparentowner"
    prepare_happy_case "${root}" "${run_id}" cirros
    mkdir -p "${root}/user-parent"
    chown "${TRAVERSAL_QEMU_UID}:${TRAVERSAL_QEMU_GID}" \
        "${root}/user-parent"
    chmod 0755 "${root}/user-parent"
    write_stale_artifact "${root}/artifacts/libvirt-abi-cirros-result.json" cirros
    if run_gate "${root}" "${run_id}" cirros cirros \
        O3K_SELFTEST_STATE_BASE="${root}/user-parent/state"; then
        echo "gate accepted a user-controlled STATE_BASE parent" >&2
        exit 1
    fi
    assert_result "${root}/artifacts/libvirt-abi-cirros-result.json" failed \
        unsafe_state_base_permissions cirros "${run_id}" \
        "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}" failed
    [[ "$(stat -c '%u' "${root}/user-parent")" \
        == "${TRAVERSAL_QEMU_UID}" ]]
    test ! -e "${root}/user-parent/state"
fi

# Group/other-writable ancestors are unsafe even when the leaf itself does not
# exist yet. The gate must reject before creating STATE_BASE below the parent.
root="${WORK_DIR}/unsafe-state-parent-mode"
run_id="runstateparentmode"
prepare_happy_case "${root}" "${run_id}" cirros
mkdir -p "${root}/unsafe-parent"
chmod 0777 "${root}/unsafe-parent"
write_stale_artifact "${root}/artifacts/libvirt-abi-cirros-result.json" cirros
if run_gate "${root}" "${run_id}" cirros cirros \
    O3K_SELFTEST_STATE_BASE="${root}/unsafe-parent/state"; then
    echo "gate accepted a group/other-writable STATE_BASE parent" >&2
    exit 1
fi
assert_result "${root}/artifacts/libvirt-abi-cirros-result.json" failed \
    unsafe_state_base_permissions cirros "${run_id}" \
    "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}" failed
[[ "$(stat -c '%a' "${root}/unsafe-parent")" == "777" ]]
test ! -e "${root}/unsafe-parent/state"

# Positive coverage for the selftest's safe layout: /tmp is a sticky
# world-writable ancestor, but the next component and every deeper directory
# are owned by the gate EUID and not writable by group/other.
root="${WORK_DIR}/safe-state-parent"
run_id="runsafestateparent"
prepare_happy_case "${root}" "${run_id}" cirros
mkdir -p "${root}/safe-parent"
chmod 0711 "${root}/safe-parent"
run_gate "${root}" "${run_id}" cirros cirros \
    O3K_SELFTEST_STATE_BASE="${root}/safe-parent/state"
assert_result "${root}/artifacts/libvirt-abi-cirros-result.json" passed passed \
    cirros "${run_id}" "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}"
test ! -e "${root}/safe-parent/state/console"

# A missing child directly below a sticky world-writable ancestor is not a
# safe place to create STATE_BASE: a local account could win the creation race
# and turn the gate's subsequent ownership/mode changes into a symlink attack.
root="${WORK_DIR}/sticky-state-parent-missing"
run_id="runstickymissing"
prepare_case "${root}"
mkdir -p "${root}/sticky-parent"
chmod 1777 "${root}/sticky-parent"
write_stale_artifact "${root}/artifacts/libvirt-abi-cirros-result.json" cirros
if run_gate "${root}" "${run_id}" cirros cirros \
    O3K_SELFTEST_STATE_BASE="${root}/sticky-parent/state"; then
    echo "gate created STATE_BASE below a sticky world-writable missing child" >&2
    exit 1
fi
assert_result "${root}/artifacts/libvirt-abi-cirros-result.json" failed \
    unsafe_state_base_permissions cirros "${run_id}" \
    "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}" failed
test ! -e "${root}/sticky-parent/state"
[[ "$(stat -c '%a' "${root}/sticky-parent")" == "1777" ]]

# A symlink planted at the would-be STATE_BASE path must be rejected without
# following it or changing the target's mode.
root="${WORK_DIR}/sticky-state-parent-symlink"
run_id="runstickysymlink"
prepare_case "${root}"
mkdir -p "${root}/sticky-parent" "${root}/victim"
chmod 1777 "${root}/sticky-parent"
chmod 0755 "${root}/victim"
ln -s "${root}/victim" "${root}/sticky-parent/state"
write_stale_artifact "${root}/artifacts/libvirt-abi-cirros-result.json" cirros
if run_gate "${root}" "${run_id}" cirros cirros \
    O3K_SELFTEST_STATE_BASE="${root}/sticky-parent/state"; then
    echo "gate accepted a symlinked STATE_BASE below sticky parent" >&2
    exit 1
fi
assert_result "${root}/artifacts/libvirt-abi-cirros-result.json" failed \
    unsafe_state_base cirros "${run_id}" \
    "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}" failed
test -L "${root}/sticky-parent/state"
[[ "$(stat -c '%a' "${root}/victim")" == "755" ]]

root="${WORK_DIR}/unsafe-run-state-mode"
run_id="runrunstatemode"
slug="${run_id}"
prepare_case "${root}"
mkdir -p "${root}/statebase/${slug}"
chmod 0711 "${root}/statebase"
chmod 0777 "${root}/statebase/${slug}"
write_stale_artifact "${root}/artifacts/libvirt-abi-cirros-result.json" cirros
if run_gate "${root}" "${run_id}" cirros cirros; then
    echo "gate accepted a group/other-writable run-state root" >&2
    exit 1
fi
assert_result "${root}/artifacts/libvirt-abi-cirros-result.json" failed \
    unsafe_state_root_permissions cirros "${run_id}" \
    "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}" failed
[[ "$(stat -c '%a' "${root}/statebase/${slug}")" == "777" ]]

# A second gate must not adopt the same state base while another gate holds
# the per-state-base lock.
root="${WORK_DIR}/state-base-lock"
run_id="runstatebaselock"
prepare_case "${root}"
mkdir -p "${root}/statebase"
chmod 0711 "${root}/statebase"
exec {state_lock_fd}<"${root}/statebase"
flock -n "${state_lock_fd}"
if run_gate "${root}" "${run_id}" cirros cirros; then
    echo "gate ignored the per-state-base lock" >&2
    flock -u "${state_lock_fd}"
    exec {state_lock_fd}<&-
    exit 1
fi
flock -u "${state_lock_fd}"
exec {state_lock_fd}<&-
assert_result "${root}/artifacts/libvirt-abi-cirros-result.json" failed \
    state_base_busy cirros "${run_id}" \
    "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}"
test ! -e "${root}/statebase/${run_id}"

# The lock must still name the state-base path after flock returns. If a
# concurrent cleanup removes the directory between open and flock, a lock on
# the now-unlinked inode is not a valid state-base lock.
root="${WORK_DIR}/state-base-lock-inode-recheck"
run_id="runstatelockinode"
prepare_case "${root}"
write_stale_artifact "${root}/artifacts/libvirt-abi-cirros-result.json" cirros
if run_gate "${root}" "${run_id}" cirros cirros \
    O3K_FAKE_FLOCK_REMOVE_PATH="${root}/statebase"; then
    echo "gate accepted a lock on an unlinked state-base inode" >&2
    exit 1
fi
assert_result "${root}/artifacts/libvirt-abi-cirros-result.json" failed \
    state_base_busy cirros "${run_id}" \
    "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}"
test ! -e "${root}/statebase"

# Standalone cleanup must synchronize with a concurrent gate even when the
# state base does not exist at the initial check. It creates and locks the
# base, and removes the base again when it created it and cleanup is done.
# If locking fails, the base must be left in place: another process may have
# won the lock and be using that inode.
root="${WORK_DIR}/cleanup-state-base-lock-created"
run_id="runcleanupbaselock"
prepare_case "${root}"
write_stale_artifact "${root}/artifacts/libvirt-abi-cirros-result.json" cirros
if run_cleanup "${root}" "${run_id}" cirros \
    O3K_FAKE_FLOCK_FAIL=true \
    O3K_FAKE_FLOCK_LOG="${root}/fake/flock.log"; then
    echo "cleanup did not lock a state base it created" >&2
    exit 1
fi
assert_result "${root}/artifacts/libvirt-abi-cirros-result.json" failed \
    state_base_busy cirros "${run_id}" \
    "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}" failed
test -s "${root}/fake/flock.log"
test -d "${root}/statebase"

# A cleanup that did not create the state base must never remove it, even when
# it cannot acquire the lock because a concurrent gate/cleanup owns it.
root="${WORK_DIR}/cleanup-state-base-lock-existing"
run_id="runcleanupbaseexisting"
prepare_case "${root}"
mkdir -p "${root}/statebase"
chmod 0711 "${root}/statebase"
write_stale_artifact "${root}/artifacts/libvirt-abi-cirros-result.json" cirros
exec {state_lock_fd}<"${root}/statebase"
flock -n "${state_lock_fd}"
if run_cleanup "${root}" "${run_id}" cirros; then
    echo "cleanup acquired a state base locked by another process" >&2
    flock -u "${state_lock_fd}"
    exec {state_lock_fd}<&-
    exit 1
fi
flock -u "${state_lock_fd}"
exec {state_lock_fd}<&-
assert_result "${root}/artifacts/libvirt-abi-cirros-result.json" failed \
    state_base_busy cirros "${run_id}" \
    "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}" failed
test -d "${root}/statebase"

root="${WORK_DIR}/cleanup-state-base-lock-absent"
run_id="runcleanupbaseabsent"
prepare_case "${root}"
run_cleanup "${root}" "${run_id}" cirros \
    O3K_FAKE_FLOCK_LOG="${root}/fake/flock.log"
test -s "${root}/fake/flock.log"
test ! -e "${root}/statebase"

# Ancestors of the state base are not required to be non-writable (the
# self-test itself lives under /tmp), but QEMU must still be able to traverse
# them. Use a non-traversable case parent and a foreign QEMU identity.
root="${WORK_DIR}/qemu-state-traversal"
run_id="runqemutraverse"
prepare_case "${root}"
chmod 0700 "${root}"
if run_gate "${root}" "${run_id}" cirros cirros \
    O3K_FAKE_QEMU_UID="${TRAVERSAL_QEMU_UID}" \
    O3K_FAKE_QEMU_GID="${TRAVERSAL_QEMU_GID}" \
    O3K_FAKE_QEMU_SUPPLEMENTARY_GIDS="${TRAVERSAL_QEMU_GID}"; then
    echo "gate accepted a state path QEMU cannot traverse" >&2
    exit 1
fi
assert_result "${root}/artifacts/libvirt-abi-cirros-result.json" failed \
    libvirt_qemu_state_traversal_unavailable cirros "${run_id}" \
    "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}"
test ! -e "${root}/statebase/${run_id}/cirros"
test ! -e "${root}/statebase/console"

# A symlinked console directory must be rejected without touching its target.
root="${WORK_DIR}/console-symlink"
run_id="runconsolesymlink"
prepare_case "${root}"
mkdir -p "${root}/statebase" "${root}/real-console"
printf 'sentinel\n' >"${root}/real-console/sentinel"
ln -s "${root}/real-console" "${root}/statebase/console"
write_stale_artifact "${root}/artifacts/libvirt-abi-cirros-result.json" cirros
if run_gate "${root}" "${run_id}" cirros cirros; then
    echo "gate accepted a symlinked console directory" >&2
    exit 1
fi
assert_result "${root}/artifacts/libvirt-abi-cirros-result.json" failed \
    unsafe_console_path cirros "${run_id}" \
    "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}" failed
test -L "${root}/statebase/console"
grep -Fqx 'sentinel' "${root}/real-console/sentinel"

# A non-empty console directory may contain another run's log. Refuse adoption
# before chown and make the failed cleanup visible instead of silently leaving
# a QEMU-owned directory behind.
root="${WORK_DIR}/console-nonempty"
run_id="runconsolenonempty"
prepare_case "${root}"
mkdir -p "${root}/statebase/console"
printf 'foreign log\n' >"${root}/statebase/console/foreign.log"
chmod 0700 "${root}/statebase/console"
if [[ "${EUID}" -eq 0 ]]; then
    chown "${SELFTEST_QEMU_UID}:${SELFTEST_QEMU_GID}" \
        "${root}/statebase/console"
fi
if run_gate "${root}" "${run_id}" cirros cirros \
    >"${root}/gate.log" 2>&1; then
    echo "gate adopted a non-empty console directory" >&2
    exit 1
fi
grep -Fq 'console directory was not adopted' "${root}/gate.log"
assert_result "${root}/artifacts/libvirt-abi-cirros-result.json" failed \
    console_directory_unavailable cirros "${run_id}" \
    "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}" failed
test -f "${root}/statebase/console/foreign.log"
[[ "$(stat -c '%u:%g:%a' "${root}/statebase/console")" \
    == "${SELFTEST_QEMU_UID}:${SELFTEST_QEMU_GID}:700" ]]
if [[ -f "${root}/fake/chown.log" ]] \
    && grep -Fq "${root}/statebase/console" "${root}/fake/chown.log"; then
    echo "gate chowned a non-empty console directory before rejecting it" >&2
    exit 1
fi

# An empty console directory owned by an unrelated account is also foreign and
# must not be adopted. This case needs root to create the foreign ownership.
if [[ "${EUID}" -eq 0 ]]; then
    root="${WORK_DIR}/console-foreign-owner"
    run_id="runconsoleforeign"
    prepare_case "${root}"
    mkdir -p "${root}/statebase/console"
    chown "${TRAVERSAL_QEMU_UID}:${TRAVERSAL_QEMU_GID}" \
        "${root}/statebase/console"
    chmod 0700 "${root}/statebase/console"
    if run_gate "${root}" "${run_id}" cirros cirros; then
        echo "gate adopted a foreign-owned console directory" >&2
        exit 1
    fi
    assert_result "${root}/artifacts/libvirt-abi-cirros-result.json" failed \
        console_directory_unavailable cirros "${run_id}" \
        "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}" failed
    [[ "$(stat -c '%u:%g:%a' "${root}/statebase/console")" \
        == "${TRAVERSAL_QEMU_UID}:${TRAVERSAL_QEMU_GID}:700" ]]
    if [[ -f "${root}/fake/chown.log" ]] \
        && grep -Fq "${root}/statebase/console" "${root}/fake/chown.log"; then
        echo "gate chowned a foreign console directory before rejecting it" >&2
        exit 1
    fi
fi

# Standalone cleanup must report a non-empty QEMU-owned console directory
# rather than ignoring the rmdir failure. Even the current run's deterministic
# log must be preserved when another entry makes the directory non-empty.
root="${WORK_DIR}/cleanup-nonempty-console"
run_id="runcleanupconsole"
prepare_case "${root}"
domain="$(domain_for "${run_id}" cirros)"
mkdir -p "${root}/statebase/console"
printf 'foreign log\n' >"${root}/statebase/console/foreign.log"
printf 'current log\n' >"${root}/statebase/console/${domain}.log"
chmod 0700 "${root}/statebase/console"
if [[ "${EUID}" -eq 0 ]]; then
    chown "${SELFTEST_QEMU_UID}:${SELFTEST_QEMU_GID}" \
        "${root}/statebase/console"
    chown "${SELFTEST_QEMU_UID}:${SELFTEST_QEMU_GID}" \
        "${root}/statebase/console/foreign.log" \
        "${root}/statebase/console/${domain}.log"
fi
if run_cleanup "${root}" "${run_id}" cirros; then
    echo "cleanup accepted a non-empty console directory" >&2
    exit 1
fi
assert_result "${root}/artifacts/libvirt-abi-cirros-result.json" failed \
    guest_state_cleanup_failed cirros "${run_id}" \
    "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}" failed
test -f "${root}/statebase/console/foreign.log"
grep -Fqx 'current log' "${root}/statebase/console/${domain}.log"

# A console directory that is foreign to the expected QEMU identity must not
# have even the current run's deterministic log name unlinked. The directory
# and its contents must survive cleanup for inspection.
root="${WORK_DIR}/cleanup-foreign-console-current-log"
run_id="runcleanupconsolelog"
prepare_case "${root}"
domain="$(domain_for "${run_id}" cirros)"
mkdir -p "${root}/statebase/console"
printf 'foreign current log\n' >"${root}/statebase/console/${domain}.log"
chmod 0700 "${root}/statebase/console"
cleanup_identity_overrides=()
if [[ "${EUID}" -eq 0 ]]; then
    chown "${TRAVERSAL_QEMU_UID}:${TRAVERSAL_QEMU_GID}" \
        "${root}/statebase/console"
else
    # Unprivileged CI cannot chown to a foreign account. Make the expected
    # QEMU identity foreign relative to the EUID-owned console directory.
    cleanup_identity_overrides=(
        O3K_FAKE_QEMU_UID="${TRAVERSAL_QEMU_UID}"
        O3K_FAKE_QEMU_GID="${TRAVERSAL_QEMU_GID}"
        O3K_FAKE_QEMU_SUPPLEMENTARY_GIDS="${TRAVERSAL_QEMU_GID}"
    )
fi
if run_cleanup "${root}" "${run_id}" cirros \
    "${cleanup_identity_overrides[@]}"; then
    echo "cleanup accepted a foreign console directory" >&2
    exit 1
fi
assert_result "${root}/artifacts/libvirt-abi-cirros-result.json" failed \
    guest_state_cleanup_failed cirros "${run_id}" \
    "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}" failed
test -f "${root}/statebase/console/${domain}.log"
grep -Fqx 'foreign current log' \
    "${root}/statebase/console/${domain}.log"
test -d "${root}/statebase/console"

# STATE_ROOT is a deletion boundary too. Unsafe ownership/mode must preserve
# matching-named state files and prevent rmdir of the state directory.
root="${WORK_DIR}/cleanup-unsafe-state-root"
run_id="runcleanupstateroot"
prepare_case "${root}"
state_root="${root}/statebase/${run_id}/cirros"
mkdir -p "${state_root}"
printf 'foreign overlay\n' >"${state_root}/overlay.qcow2"
printf 'foreign user-data\n' >"${state_root}/user-data"
if [[ "${EUID}" -eq 0 ]]; then
    chown "${TRAVERSAL_QEMU_UID}:${TRAVERSAL_QEMU_GID}" "${state_root}"
    chmod 0700 "${state_root}"
else
    chmod 0777 "${state_root}"
fi
if run_cleanup "${root}" "${run_id}" cirros; then
    echo "cleanup accepted an unsafe STATE_ROOT" >&2
    exit 1
fi
assert_result "${root}/artifacts/libvirt-abi-cirros-result.json" failed \
    guest_state_cleanup_failed cirros "${run_id}" \
    "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}" failed
grep -Fqx 'foreign overlay' "${state_root}/overlay.qcow2"
grep -Fqx 'foreign user-data' "${state_root}/user-data"
test -d "${state_root}"

# A safe STATE_ROOT does not make a foreign-owned matching-named file safe to
# unlink. This case needs root to create the foreign file ownership.
if [[ "${EUID}" -eq 0 ]]; then
    root="${WORK_DIR}/cleanup-foreign-state-file"
    run_id="runcleanupstatefile"
    prepare_case "${root}"
    state_root="${root}/statebase/${run_id}/cirros"
    mkdir -p "${state_root}"
    printf 'foreign overlay\n' >"${state_root}/overlay.qcow2"
    chown "${TRAVERSAL_QEMU_UID}:${TRAVERSAL_QEMU_GID}" \
        "${state_root}/overlay.qcow2"
    chmod 0711 "${state_root}"
    if run_cleanup "${root}" "${run_id}" cirros; then
        echo "cleanup unlinked a foreign-owned state file" >&2
        exit 1
    fi
    assert_result "${root}/artifacts/libvirt-abi-cirros-result.json" failed \
        guest_state_cleanup_failed cirros "${run_id}" \
        "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}" failed
    grep -Fqx 'foreign overlay' "${state_root}/overlay.qcow2"
    test -d "${state_root}"

    # QEMU ownership is allowed only for files libvirt itself manages. A
    # QEMU-owned gate-authored user-data file must remain EUID-only even when
    # the QEMU identity is otherwise valid and trusted.
    root="${WORK_DIR}/cleanup-qemu-owned-user-data"
    run_id="runcleanupqemuuserdata"
    prepare_case "${root}"
    state_root="${root}/statebase/${run_id}/cirros"
    mkdir -p "${state_root}" "${root}/statebase/console"
    printf 'qemu-owned user-data\n' >"${state_root}/user-data"
    chmod 0711 "${state_root}"
    chmod 0700 "${root}/statebase/console"
    chown "${SELFTEST_QEMU_UID}:${SELFTEST_QEMU_GID}" \
        "${state_root}/user-data" "${root}/statebase/console"
    if run_cleanup "${root}" "${run_id}" cirros; then
        echo "cleanup unlinked QEMU-owned gate-authored user-data" >&2
        exit 1
    fi
    assert_result "${root}/artifacts/libvirt-abi-cirros-result.json" failed \
        guest_state_cleanup_failed cirros "${run_id}" \
        "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}" failed
    grep -Fqx 'qemu-owned user-data' "${state_root}/user-data"
    test -d "${state_root}"
fi

# A run-state root is a deletion boundary too. Unsafe ownership/mode must
# prevent both the state root and its matching files from being touched.
root="${WORK_DIR}/cleanup-unsafe-run-state-root"
run_id="runcleanuprunstateroot"
prepare_case "${root}"
run_state_root="${root}/statebase/${run_id}"
state_root="${run_state_root}/cirros"
mkdir -p "${state_root}"
printf 'foreign overlay\n' >"${state_root}/overlay.qcow2"
if [[ "${EUID}" -eq 0 ]]; then
    chown "${TRAVERSAL_QEMU_UID}:${TRAVERSAL_QEMU_GID}" "${run_state_root}"
    chmod 0700 "${run_state_root}"
else
    chmod 0777 "${run_state_root}"
fi
write_stale_artifact "${root}/artifacts/libvirt-abi-cirros-result.json" cirros
if run_cleanup "${root}" "${run_id}" cirros; then
    echo "cleanup accepted an unsafe run-state root" >&2
    exit 1
fi
assert_result "${root}/artifacts/libvirt-abi-cirros-result.json" failed \
    guest_cleanup_input_invalid cirros "${run_id}" \
    "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}" failed
grep -Fqx 'foreign overlay' "${state_root}/overlay.qcow2"
test -d "${state_root}"

# Legitimate standalone cleanup must still remove gate-owned state files and
# files libvirt leaves QEMU-owned (the backing chain, seed, and in this case
# the serial log) only after all containing directories pass their checks.
root="${WORK_DIR}/cleanup-safe-state-root"
run_id="runcleanupsafe"
prepare_case "${root}"
domain="$(domain_for "${run_id}" cirros)"
run_state_root="${root}/statebase/${run_id}"
state_root="${run_state_root}/cirros"
mkdir -p "${state_root}" "${root}/statebase/console"
printf 'owned overlay\n' >"${state_root}/overlay.qcow2"
printf 'owned base\n' >"${state_root}/cirros-base.img"
printf 'owned seed\n' >"${state_root}/seed.iso"
printf 'owned user-data\n' >"${state_root}/user-data"
printf 'owned console\n' >"${root}/statebase/console/${domain}.log"
chmod 0711 "${root}/statebase" "${run_state_root}" "${state_root}"
chmod 0700 "${root}/statebase/console"
if [[ "${EUID}" -eq 0 ]]; then
    chown "${SELFTEST_QEMU_UID}:${SELFTEST_QEMU_GID}" \
        "${state_root}/overlay.qcow2" \
        "${state_root}/cirros-base.img" \
        "${state_root}/seed.iso" \
        "${root}/statebase/console" \
        "${root}/statebase/console/${domain}.log"
fi
if ! run_cleanup "${root}" "${run_id}" cirros; then
    echo "cleanup rejected a safe state/console layout" >&2
    exit 1
fi
test ! -e "${state_root}"
test ! -e "${run_state_root}"
test ! -e "${root}/statebase/console/${domain}.log"
test ! -e "${root}/statebase/console"
# The state base existed before this cleanup, so it is not ours to remove.
test -d "${root}/statebase"

# A configured TAP group override must resolve even though it is independent
# of the QEMU process primary group.
root="${WORK_DIR}/fail-qemu-group-override"
prepare_case "${root}"
if run_gate "${root}" runquegroupoverride cirros cirros \
    O3K_LIBVIRT_ABI_QEMU_GROUP=o3k-missing-qemu-group; then
    echo "gate accepted an unavailable QEMU_GROUP override" >&2
    exit 1
fi
assert_result "${root}/artifacts/libvirt-abi-cirros-result.json" failed \
    libvirt_qemu_group_unavailable cirros runquegroupoverride \
    "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}"

# Fail closed with a clear reason when the QEMU account or its primary group
# cannot be resolved; never fall back to assuming root is QEMU.
root="${WORK_DIR}/fail-qemu-account"
prepare_case "${root}"
if run_gate "${root}" runqemuaccount cirros cirros \
    O3K_FAKE_ID_UNKNOWN_USER=true; then
    echo "gate accepted an unavailable QEMU account" >&2
    exit 1
fi
assert_result "${root}/artifacts/libvirt-abi-cirros-result.json" failed \
    libvirt_qemu_account_unavailable cirros runqemuaccount \
    "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}"
test ! -e "${root}/statebase/runqemuaccount/cirros"

# A resolved QEMU identity of root is not supported: it would collapse the
# unprivileged permission model and must fail closed.
root="${WORK_DIR}/fail-qemu-root"
prepare_case "${root}"
if run_gate "${root}" runqemuRoot cirros cirros \
    O3K_FAKE_QEMU_UID=0; then
    echo "gate accepted root as the QEMU identity" >&2
    exit 1
fi
assert_result "${root}/artifacts/libvirt-abi-cirros-result.json" failed \
    libvirt_qemu_account_unavailable cirros runqemuRoot \
    "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}"
test ! -e "${root}/statebase/runqemuRoot/cirros"

root="${WORK_DIR}/fail-qemu-group"
prepare_case "${root}"
if run_gate "${root}" runquegroup cirros cirros \
    O3K_FAKE_ID_NO_GROUP=true; then
    echo "gate accepted an unavailable QEMU primary group" >&2
    exit 1
fi
assert_result "${root}/artifacts/libvirt-abi-cirros-result.json" failed \
    libvirt_qemu_group_unavailable cirros runquegroup \
    "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}"
test ! -e "${root}/statebase/runquegroup/cirros"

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

# If an owned domain cannot be stopped/undefined, its backing files, console
# log, and TAP may still be in use and must be preserved as evidence.
root="${WORK_DIR}/cleanup-owned-domain-failure"
run_id="runowneddomainfail"
prepare_case "${root}"
slug="$(printf '%s' "${run_id}" | tr -cd '[:alnum:]' | head -c 24)"
domain="$(domain_for "${run_id}" cirros)"
state_root="${root}/statebase/${slug}/cirros"
mkdir -p "${state_root}" "${root}/statebase/console"
cat >"${root}/fake/domain.xml" <<XML
<domain type='kvm'><name>${domain}</name><metadata><o3k:domain xmlns:o3k='urn:o3k:compute:domain' server_id='o3k-abi-server-${slug}-cirros' project_id='o3k-abi-project' generation='1' operation_id='o3k-abi-operation-${slug}-cirros' managed_by='o3k-compute' /></metadata></domain>
XML
printf 'overlay\n' >"${state_root}/overlay.qcow2"
printf 'base\n' >"${state_root}/cirros-base.img"
printf 'seed\n' >"${state_root}/seed.iso"
printf 'user-data\n' >"${state_root}/user-data"
printf 'console\n' >"${root}/statebase/console/${domain}.log"
chmod 0700 "${root}/statebase/console"
if [[ "${EUID}" -eq 0 ]]; then
    chown "${SELFTEST_QEMU_UID}:${SELFTEST_QEMU_GID}" \
        "${root}/statebase/console" \
        "${root}/statebase/console/${domain}.log"
fi
tap_name="$(tap_name_for "${run_id}" cirros)"
printf '52:54:00:00:00:01\n' >"${root}/fake/ip/${tap_name}"
if run_cleanup "${root}" "${run_id}" cirros \
    O3K_FAKE_VIRSH_UNDEFINE_FAIL=true; then
    echo "cleanup accepted an owned domain that could not be undefined" >&2
    exit 1
fi
assert_result "${root}/artifacts/libvirt-abi-cirros-result.json" failed \
    guest_state_cleanup_failed cirros "${run_id}" \
    "${DEFAULT_RUN_ATTEMPT}" "${DEFAULT_SOURCE_SHA}" failed
test -f "${root}/fake/domain.xml"
test -f "${state_root}/overlay.qcow2"
test -f "${state_root}/cirros-base.img"
test -f "${state_root}/seed.iso"
test -f "${state_root}/user-data"
test -f "${root}/statebase/console/${domain}.log"
test -f "${root}/fake/ip/${tap_name}"
if [[ -f "${root}/fake/ip.log" ]] \
    && grep -Fq "link del dev ${tap_name}" "${root}/fake/ip.log"; then
    echo "cleanup deleted the TAP while the owned domain remained" >&2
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

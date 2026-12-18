#!/usr/bin/env bash
set -Eeuo pipefail

# Provision or tear down only an exact, disposable loop-backed LVM profile.
# This helper never searches for an arbitrary VG to reuse. It publishes a
# signed disposable installation identity, raw installation trust anchor,
# ownership key, durable transaction/intent/record chain, and
# `o3k-storage-scope-v1` projection matching the live loop device and LVM
# objects so real-LVM provider gates exercise the same authority contract as
# the installed storage executor. It does not make an EA installation claim.

usage() {
    echo "usage: $0 provision|verify|env|cleanup" >&2
    exit 2
}

ACTION="${1:-}"
case "${ACTION}" in
    provision|cleanup|verify|env) ;;
    *) usage ;;
esac

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# Reuse the installer's strict identity, LVM report, device, tag, transaction,
# and scope-projection helpers rather than maintaining a second contract.
# shellcheck source=../packaging/ea-storage-admission.sh
source "${ROOT_DIR}/packaging/ea-storage-admission.sh"

STATE_BASE="${O3K_LVM_STATE_BASE:-/var/lib/o3k-lvm-testlab}"
RUN_ID="${O3K_LVM_RUN_ID:-${GITHUB_RUN_ID:-local-$(date +%s)}}"
RUN_SLUG="$(printf '%s' "${RUN_ID}" | tr -cd '[:alnum:]' | head -c 16)"
[[ -n "${RUN_SLUG}" ]] || RUN_SLUG=local
STATE_ROOT="${O3K_LVM_STATE_ROOT:-${STATE_BASE}/${RUN_SLUG}}"
NAMESPACE="${O3K_LVM_PROVIDER_NAMESPACE:-testlab-${RUN_SLUG}}"
IMAGE_BYTES="${O3K_LVM_IMAGE_BYTES:-2147483648}"
THIN_POOL_BYTES="${O3K_LVM_THIN_POOL_BYTES:-1610612736}"
VG_NAME="${O3K_LVM_VG_NAME:-o3k-lvm-${RUN_SLUG}}"
THIN_POOL="${O3K_LVM_THIN_POOL:-o3k-thin-${RUN_SLUG}}"
STATE_FILE="${STATE_ROOT}/profile.json"
CONFIG_DIR="${STATE_ROOT}/config"
DATA_DIR="${STATE_ROOT}/data"
IDENTITY_FILE="${CONFIG_DIR}/installation-identity.json"
ANCHOR_FILE="${CONFIG_DIR}/installation-local.key"
STORAGE_DIR="${CONFIG_DIR}/storage"
OWNERSHIP_KEY="${STORAGE_DIR}/ownership.key"
SCOPE_FILE="${STORAGE_DIR}/o3k-storage-scope-v1.json"
TX_DIR="${STORAGE_DIR}/.transaction"
TX_FILE="${TX_DIR}/o3k-storage-transaction"
LOCK_FILE="${TX_DIR}/o3k-storage-transaction.lock"
UDEV_RULE="/run/udev/rules.d/99-o3k-lvm-${RUN_SLUG}.rules"

default_uuid() {
    python3 -c 'import sys, uuid; print(uuid.uuid5(uuid.NAMESPACE_URL, sys.argv[1]))' "$1"
}

INSTALLATION_ID="${O3K_LVM_INSTALLATION_ID:-$(default_uuid "urn:o3k:lvm-testlab:installation:${RUN_SLUG}")}"
SITE_ID="${O3K_LVM_SITE_ID:-$(default_uuid "urn:o3k:lvm-testlab:site:${RUN_SLUG}")}"
RELEASE_VERSION="${O3K_LVM_RELEASE_VERSION:-testlab-disposable}"
RELEASE_ARTIFACT_SHA256="${O3K_LVM_RELEASE_ARTIFACT_SHA256:-}"
export O3K_STORAGE_NAMESPACE="${NAMESPACE}"

cleanup_lock() {
    o3k_storage_transaction_release >/dev/null 2>&1 || true
}

die() {
    echo "lvm-testlab-profile: $*" >&2
    exit 1
}

valid_name() {
    [[ "$1" =~ ^[A-Za-z0-9_.-]{1,128}$ ]]
}

valid_canonical_uuid() {
    [[ "$1" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]]
}

cleanup_provision_lvm() {
    local loop="${PROVISION_LOOP_DEVICE:-}"
    [[ -n "${loop}" && "${loop}" =~ ^/dev/loop[0-9]+$ ]] || return 1
    if [[ ! -e "${TX_FILE}" && ! -L "${TX_FILE}" ]]; then
        return 0
    fi
    [[ -f "${TX_FILE}" && ! -L "${TX_FILE}" ]] || return 1
    o3k_storage_transaction_teardown_partial "${CONFIG_DIR}" "${loop}" \
        "${VG_NAME}" "${THIN_POOL}" "${NAMESPACE}"
}

require_tools() {
    local tool
    for tool in sha256sum truncate losetup pvcreate pvremove vgcreate vgremove \
        vgchange lvchange lvcreate pvs vgs lvs python3 openssl udevadm getent; do
        command -v "${tool}" >/dev/null 2>&1 || die "required tool is unavailable: ${tool}"
    done
}

validate_inputs() {
    valid_name "${RUN_SLUG}" || die "invalid run slug"
    valid_name "${NAMESPACE}" || die "invalid provider namespace"
    valid_name "${VG_NAME}" || die "invalid volume-group name"
    valid_name "${THIN_POOL}" || die "invalid thin-pool name"
    valid_canonical_uuid "${INSTALLATION_ID}" || die "invalid installation identity"
    valid_canonical_uuid "${SITE_ID}" || die "invalid site identity"
    [[ "${RELEASE_VERSION}" =~ ^[A-Za-z0-9._+-]{1,128}$ ]] || die "invalid release version"
    [[ "${VG_NAME}" != "${THIN_POOL}" ]] || die "VG and thin-pool names must differ"
    [[ "${IMAGE_BYTES}" =~ ^[1-9][0-9]*$ ]] || die "invalid image size"
    [[ "${THIN_POOL_BYTES}" =~ ^[1-9][0-9]*$ ]] || die "invalid thin-pool size"
    (( THIN_POOL_BYTES < IMAGE_BYTES )) || die "thin pool must fit inside the disposable image"
    [[ "${STATE_ROOT}" = /* && "${STATE_ROOT}" != "/" && "${STATE_ROOT}" != "/tmp" && "${STATE_ROOT}" != "/var" && "${STATE_ROOT}" != "/var/lib" ]] \
        || die "unsafe state root"
    [[ "${STATE_ROOT}" != *"/../"* && "${STATE_ROOT}" != */.. ]] || die "unsafe state root"
    [[ "${STATE_ROOT##*/}" == "${RUN_SLUG}" ]] || die "state root must end in the exact run slug"
    [[ -d /run/udev/rules.d && ! -L /run/udev/rules.d ]] || die "udev rules directory is unavailable"
}

scope_hash() {
    printf '%s' "${NAMESPACE}" | sha256sum | awk '{print $1}'
}

artifact_digest() {
    if [[ -n "${RELEASE_ARTIFACT_SHA256}" ]]; then
        [[ "${RELEASE_ARTIFACT_SHA256}" =~ ^[0-9a-f]{64}$ ]] || die "invalid release artifact digest"
        printf '%s' "${RELEASE_ARTIFACT_SHA256}"
    else
        sha256sum "$0" | awk '{print $1}'
    fi
}

write_identity() {
    local artifact="$1"
    [[ -d "${CONFIG_DIR}" && ! -L "${CONFIG_DIR}" ]] || die "unsafe storage config directory"
    [[ -d "${DATA_DIR}" && ! -L "${DATA_DIR}" ]] || die "unsafe storage data directory"
    local material anchor_hex identity_json
    material="$(python3 - "${INSTALLATION_ID}" "${SITE_ID}" "${artifact}" \
        "${RELEASE_VERSION}" "${DATA_DIR}" "${CONFIG_DIR}" <<'PY'
import json, os, stat, subprocess, sys

installation_id, site_id, artifact, release_version, data_root, config_root = sys.argv[1:7]
testing = os.environ.get("O3K_TRANSACTION_TESTING", "0") == "1"
euid = os.geteuid()
data_stat = os.stat(data_root, follow_symlinks=False)
config_stat = os.stat(config_root, follow_symlinks=False)
for value, path in ((data_stat, data_root), (config_stat, config_root)):
    if not stat.S_ISDIR(value.st_mode):
        raise SystemExit(f"unsafe installation root: {path}")
    if not (value.st_uid == 0 or (testing and value.st_uid == euid)):
        raise SystemExit(f"unsafe installation root: {path}")
    if value.st_mode & 0o022:
        raise SystemExit(f"unsafe installation root: {path}")
payload = {
    "format": "o3k-installation-identity-v1",
    "profile": "early-access-v1",
    "authority": "installation-local",
    "backend": "postgresql",
    "installation_id": installation_id,
    "site_id": site_id,
    "release_version": release_version,
    "release_artifact_sha256": artifact,
    "data_root": data_root,
    "config_root": config_root,
    "data_root_device": data_stat.st_dev,
    "data_root_inode": data_stat.st_ino,
    "config_root_device": config_stat.st_dev,
    "config_root_inode": config_stat.st_ino,
}
payload_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
private_pem = subprocess.run(
    ["openssl", "genpkey", "-algorithm", "ED25519"],
    check=True,
    stdout=subprocess.PIPE,
    stderr=subprocess.DEVNULL,
).stdout
public_der = subprocess.run(
    ["openssl", "pkey", "-pubout", "-outform", "DER"],
    input=private_pem,
    check=True,
    stdout=subprocess.PIPE,
    stderr=subprocess.DEVNULL,
).stdout
if len(public_der) != 44 or public_der[:12] != bytes.fromhex("302a300506032b6570032100"):
    raise SystemExit("unexpected Ed25519 public key encoding")
public_raw = public_der[-32:]
key_fd = os.memfd_create("o3k-lvm-identity-key")
payload_fd = os.memfd_create("o3k-lvm-identity-payload")
try:
    os.write(key_fd, private_pem)
    os.lseek(key_fd, 0, os.SEEK_SET)
    os.write(payload_fd, payload_bytes)
    os.lseek(payload_fd, 0, os.SEEK_SET)
    signature = subprocess.run(
        [
            "openssl", "pkeyutl", "-sign",
            "-inkey", f"/proc/self/fd/{key_fd}", "-keyform", "PEM",
            "-rawin", "-in", f"/proc/self/fd/{payload_fd}",
        ],
        pass_fds=(key_fd, payload_fd),
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    ).stdout
finally:
    os.close(key_fd)
    os.close(payload_fd)
    del private_pem
if len(signature) != 64:
    raise SystemExit("unexpected Ed25519 signature length")
envelope = {
    "payload": payload,
    "signature": signature.hex(),
    "verification_key": public_raw.hex(),
}
print(public_raw.hex())
print(json.dumps(envelope, sort_keys=True, separators=(",", ":")))
PY
)" || die "unable to create signed disposable installation identity"
    local identity_lines=()
    mapfile -t identity_lines <<<"${material}"
    ((${#identity_lines[@]} == 2)) || die "malformed disposable installation identity material"
    anchor_hex="${identity_lines[0]}"
    identity_json="${identity_lines[1]}"
    [[ "${anchor_hex}" =~ ^[0-9a-f]{64}$ ]] || die "invalid disposable trust anchor"
    printf '%s' "${anchor_hex}" \
        | python3 -c 'import binascii, sys; sys.stdout.buffer.write(binascii.unhexlify(sys.stdin.read().strip()))' \
        | o3k_storage_py trust-anchor-publish "${ANCHOR_FILE}" 0644 \
        || die "unable to publish disposable trust anchor"
    printf '%s' "${identity_json}" \
        | o3k_storage_py file-publish "${IDENTITY_FILE}" 0644 \
        || die "unable to publish disposable installation identity"
    o3k_storage_identity_values "${IDENTITY_FILE}" >/dev/null \
        || die "disposable installation identity failed verification"
}

write_ownership_key() {
    o3k_storage_py ownership-key-ensure "${OWNERSHIP_KEY}" \
        || die "unable to create or validate ownership key"
}

write_state() {
    local loop_device="$1" hash="$2" udev_rule="$3" dev_t="$4"
    local sysfs_path="$5" device_identity="$6" transaction_id="$7"
    local installation_tag="$8" transaction_tag="$9" storage_marker="${10}"
    local pool_marker="${11}" pv_uuid="${12}" vg_uuid="${13}" pool_uuid="${14}"
    python3 - "${STATE_FILE}" "${RUN_ID}" "${VG_NAME}" "${THIN_POOL}" \
        "${NAMESPACE}" "${loop_device}" "${hash}" "${udev_rule}" "${dev_t}" \
        "${sysfs_path}" "${device_identity}" "${transaction_id}" \
        "${INSTALLATION_ID}" "${SITE_ID}" "${RELEASE_ARTIFACT_SHA256}" \
        "${IDENTITY_FILE}" "${OWNERSHIP_KEY}" "${SCOPE_FILE}" "${TX_FILE}" \
        "${LOCK_FILE}" "${installation_tag}" "${transaction_tag}" \
        "${storage_marker}" "${pool_marker}" "${pv_uuid}" "${vg_uuid}" \
        "${pool_uuid}" <<'PY'
import json, os, sys

(path, run_id, vg, pool, namespace, loop_device, scope_hash, udev_rule,
 dev_t, sysfs_path, device_identity, transaction_id, installation_id,
 site_id, release_artifact_sha256, identity_file, ownership_key_file,
 scope_file, transaction_file, lock_file, installation_tag, transaction_tag,
 storage_scope_marker, pool_scope_marker, pv_uuid, vg_uuid, pool_uuid) = sys.argv[1:28]
identity_kind, identity_value = device_identity.split("=", 1)
value = {
    "artifact_type": "disposable-lvm-profile",
    "schema_version": 2,
    "status": "provisioned",
    "redacted": True,
    "run_id": run_id,
    "volume_group": vg,
    "thin_pool": pool,
    "provider_namespace": namespace,
    "loop_device": loop_device,
    "scope_hash": scope_hash,
    "udev_rule": udev_rule,
    "device_dev_t": dev_t,
    "device_sysfs_path": sysfs_path,
    "device_identity_kind": identity_kind,
    "device_identity_value": identity_value,
    "transaction_id": transaction_id,
    "installation_id": installation_id,
    "site_id": site_id,
    "release_artifact_sha256": release_artifact_sha256,
    "installation_identity_file": identity_file,
    "ownership_key_file": ownership_key_file,
    "scope_file": scope_file,
    "transaction_file": transaction_file,
    "lock_file": lock_file,
    "markers": {
        "storage_scope": storage_scope_marker,
        "pool_scope": pool_scope_marker,
        "transaction_tag": transaction_tag,
        "installation_tag": installation_tag,
    },
    "pv_uuid": pv_uuid,
    "vg_uuid": vg_uuid,
    "pool_uuid": pool_uuid,
}
encoded = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")
sys.stdout.buffer.write(encoded)
PY
}

publish_state() {
    local loop_device="$1" hash="$2" udev_rule="$3" dev_t="$4"
    local sysfs_path="$5" device_identity="$6" transaction_id="$7"
    local installation_tag="$8" transaction_tag="$9" storage_marker="${10}"
    local pool_marker="${11}" pv_uuid="${12}" vg_uuid="${13}" pool_uuid="${14}"
    write_state "${loop_device}" "${hash}" "${udev_rule}" "${dev_t}" \
        "${sysfs_path}" "${device_identity}" "${transaction_id}" \
        "${installation_tag}" "${transaction_tag}" "${storage_marker}" \
        "${pool_marker}" "${pv_uuid}" "${vg_uuid}" "${pool_uuid}" \
        | o3k_storage_py file-publish "${STATE_FILE}" 0644 \
        || die "unable to publish disposable profile state"
}

read_state() {
    [[ -f "${STATE_FILE}" && ! -L "${STATE_FILE}" ]] || die "profile state is unavailable"
    python3 - "${STATE_FILE}" <<'PY'
import json, os, re, stat, sys

path = sys.argv[1]
fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
try:
    before = os.fstat(fd)
    if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
            or before.st_uid not in (0, os.geteuid())
            or stat.S_IMODE(before.st_mode) != 0o644
            or before.st_size > 16384):
        raise SystemExit("unsafe profile state posture")
    raw = os.read(fd, 16385)
    after = os.fstat(fd)
finally:
    os.close(fd)
if len(raw) != before.st_size or len(raw) > 16384 or (
    before.st_dev, before.st_ino, before.st_mtime_ns, before.st_ctime_ns
) != (after.st_dev, after.st_ino, after.st_mtime_ns, after.st_ctime_ns):
    raise SystemExit("profile state changed during read")


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate profile state key")
        result[key] = value
    return result


try:
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
except (ValueError, UnicodeError) as error:
    raise SystemExit(f"malformed profile state: {error}")
if value.get("artifact_type") != "disposable-lvm-profile" or value.get("status") != "provisioned":
    raise SystemExit("invalid profile state")
required = (
    "run_id", "volume_group", "thin_pool", "provider_namespace", "loop_device",
    "scope_hash", "udev_rule", "device_dev_t", "device_sysfs_path",
    "device_identity_kind", "device_identity_value", "transaction_id",
    "installation_id", "site_id", "release_artifact_sha256",
    "installation_identity_file", "ownership_key_file", "scope_file",
    "transaction_file", "lock_file", "pv_uuid", "vg_uuid", "pool_uuid",
)
for key in required:
    if not isinstance(value.get(key), str) or not value[key]:
        raise SystemExit("invalid profile state field")
for key in ("volume_group", "thin_pool", "provider_namespace"):
    if re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", value[key]) is None:
        raise SystemExit(f"unsafe {key} in profile state")
for key in ("installation_id", "site_id"):
    if re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", value[key]) is None:
        raise SystemExit(f"unsafe {key} in profile state")
if re.fullmatch(r"/dev/loop[0-9]+", value["loop_device"]) is None:
    raise SystemExit("unsafe loop device in profile state")
if re.fullmatch(r"[0-9a-f]{64}", value["release_artifact_sha256"]) is None:
    raise SystemExit("invalid release artifact digest in profile state")
if re.fullmatch(r"[0-9a-f]{64}", value["transaction_id"]) is None:
    raise SystemExit("invalid transaction id in profile state")
if re.fullmatch(r"[0-9]+:[0-9]+", value["device_dev_t"]) is None:
    raise SystemExit("invalid device dev_t in profile state")
if value["device_identity_kind"] not in ("ID_SERIAL", "ID_WWN"):
    raise SystemExit("invalid device identity kind in profile state")
if re.fullmatch(r"[\x21-\x7e]{1,256}", value["device_identity_value"]) is None:
    raise SystemExit("invalid device identity value in profile state")
markers = value.get("markers")
if not isinstance(markers, dict):
    raise SystemExit("profile state lacks markers")
for key, prefix in (("storage_scope", "o3k_storage_"), ("pool_scope", "o3k_pool_"),
                    ("transaction_tag", "o3k_tx_"), ("installation_tag", "o3k_inst_")):
    marker = markers.get(key)
    if not isinstance(marker, str) or re.fullmatch(re.escape(prefix) + r"[0-9a-f]{64}", marker) is None:
        raise SystemExit("invalid profile marker")
for key in ("pv_uuid", "vg_uuid", "pool_uuid"):
    if re.fullmatch(r"[A-Za-z0-9!#]{6}(?:-[A-Za-z0-9!#]{4}){5}-[A-Za-z0-9!#]{6}", value[key]) is None:
        raise SystemExit(f"invalid {key} in profile state")
for line in (
    value["run_id"], value["volume_group"], value["thin_pool"],
    value["provider_namespace"], value["loop_device"], value["scope_hash"],
    value["udev_rule"], value["device_dev_t"], value["device_sysfs_path"],
    value["device_identity_kind"], value["device_identity_value"],
    value["transaction_id"], value["installation_id"], value["site_id"],
    value["release_artifact_sha256"], value["installation_identity_file"],
    value["ownership_key_file"], value["scope_file"], value["transaction_file"],
    value["lock_file"], markers["storage_scope"], markers["pool_scope"],
    markers["transaction_tag"], markers["installation_tag"],
    value["pv_uuid"], value["vg_uuid"], value["pool_uuid"],
):
    if any(char in line for char in "\n\r\0"):
        raise SystemExit("control character in profile state")
    print(line)
PY
}

validate_state_bindings() {
    local state_lines=("$@") namespace="${state_lines[3]}"
    [[ -f "${ANCHOR_FILE}" && ! -L "${ANCHOR_FILE}" ]] || return 1
    local identity_values=()
    mapfile -t identity_values < <(o3k_storage_identity_values "${state_lines[15]}") || return 1
    ((${#identity_values[@]} == 3)) || return 1
    [[ "${identity_values[0]}" == "${state_lines[12]}" \
        && "${identity_values[1]}" == "${state_lines[13]}" \
        && "${identity_values[2]}" == "${state_lines[14]}" ]] || return 1
    o3k_storage_py ownership-key-validate "${state_lines[16]}" || return 1
    local markers=()
    mapfile -t markers < <(o3k_storage_scope_markers "${CONFIG_DIR}" "${namespace}") || return 1
    ((${#markers[@]} == 2)) || return 1
    [[ "${markers[0]}" == "${state_lines[20]}" && "${markers[1]}" == "${state_lines[21]}" ]] || return 1
    local tags=()
    mapfile -t tags < <(o3k_storage_transaction_tags "${state_lines[11]}" "${state_lines[12]}") || return 1
    ((${#tags[@]} == 2)) || return 1
    [[ "${tags[0]}" == "${state_lines[22]}" && "${tags[1]}" == "${state_lines[23]}" ]] || return 1
}

emit_env() {
    local state_lines=()
    mapfile -t state_lines < <(read_state)
    ((${#state_lines[@]} == 27)) || die "invalid profile state"
    [[ "${state_lines[0]}" == "${RUN_ID}" ]] || die "profile run identity mismatch"
    local namespace="${state_lines[3]}" vg="${state_lines[1]}" pool="${state_lines[2]}"
    local loop_device="${state_lines[4]}" scope_hash="${state_lines[5]}"
    local identity_file="${state_lines[15]}" ownership_key_file="${state_lines[16]}"
    local scope_file="${state_lines[17]}" transaction_file="${state_lines[18]}"
    local installation_id="${state_lines[12]}" site_id="${state_lines[13]}"
    local artifact="${state_lines[14]}"
    local expected_hash
    expected_hash="$(printf '%s' "${namespace}" | sha256sum | awk '{print $1}')" \
        || die "unable to fingerprint profile namespace"
    [[ "${scope_hash}" == "${expected_hash}" ]] || die "profile namespace fingerprint mismatch"
    [[ "${identity_file}" == "${IDENTITY_FILE}" && "${ownership_key_file}" == "${OWNERSHIP_KEY}" \
        && "${scope_file}" == "${SCOPE_FILE}" && "${transaction_file}" == "${TX_FILE}" ]] \
        || die "profile config path mismatch"
    validate_state_bindings "${state_lines[@]}" || die "profile storage authority bindings are invalid"
    o3k_storage_scope_projection_validate "${scope_file}" "${identity_file}" \
        "${ownership_key_file}" "${namespace}" "${vg}" "${pool}" "${transaction_file}" \
        || die "configured storage scope projection is invalid"
    local ownership_secret
    ownership_secret="$(o3k_storage_py ownership-key-value "${ownership_key_file}")" \
        || die "unable to read ownership key"
    [[ "${ownership_secret}" =~ ^[0-9a-f]{64}$ ]] || die "ownership key is malformed"
    local name value
    for name in O3K_LVM_VOLUME_GROUP O3K_LVM_THIN_POOL O3K_LVM_PROVIDER_NAMESPACE \
        O3K_LVM_INSTALLATION_ID O3K_LVM_SITE_ID O3K_LVM_RELEASE_ARTIFACT_SHA256 \
        O3K_LVM_SCOPE_FILE O3K_LVM_OWNERSHIP_SECRET O3K_LVM_INSTALLATION_IDENTITY_FILE \
        O3K_LVM_TRANSACTION_FILE O3K_LVM_DEVICE; do
        case "${name}" in
            O3K_LVM_VOLUME_GROUP) value="${vg}" ;;
            O3K_LVM_THIN_POOL) value="${pool}" ;;
            O3K_LVM_PROVIDER_NAMESPACE) value="${namespace}" ;;
            O3K_LVM_INSTALLATION_ID) value="${installation_id}" ;;
            O3K_LVM_SITE_ID) value="${site_id}" ;;
            O3K_LVM_RELEASE_ARTIFACT_SHA256) value="${artifact}" ;;
            O3K_LVM_SCOPE_FILE) value="${scope_file}" ;;
            O3K_LVM_OWNERSHIP_SECRET) value="${ownership_secret}" ;;
            O3K_LVM_INSTALLATION_IDENTITY_FILE) value="${identity_file}" ;;
            O3K_LVM_TRANSACTION_FILE) value="${transaction_file}" ;;
            O3K_LVM_DEVICE) value="${loop_device}" ;;
        esac
        printf 'export %s=%q\n' "${name}" "${value}"
    done
}

provision() {
    require_tools
    validate_inputs
    [[ ! -e "${STATE_ROOT}" && ! -L "${STATE_ROOT}" ]] || die "run-owned state already exists: ${STATE_ROOT}"
    local artifact transaction_id hash
    artifact="$(artifact_digest)"
    RELEASE_ARTIFACT_SHA256="${artifact}"
    hash="$(scope_hash)"
    local image_file="${STATE_ROOT}/${VG_NAME}.img"
    local loop_device=""
    local loop_name=""
    local udev_rule="${UDEV_RULE}"
    cleanup_provision() {
        local status=$?
        local lvm_cleaned=1
        trap - EXIT ERR INT TERM HUP
        if [[ -e "${TX_FILE}" || -L "${TX_FILE}" ]]; then
            cleanup_provision_lvm || lvm_cleaned=0
        fi
        if (( lvm_cleaned )); then
            if [[ -n "${PROVISION_UDEV_RULE:-}" && -f "${PROVISION_UDEV_RULE}" && ! -L "${PROVISION_UDEV_RULE}" ]]; then
                rm -f -- "${PROVISION_UDEV_RULE}" 2>/dev/null || true
                udevadm control --reload-rules >/dev/null 2>&1 || true
            fi
            if [[ -n "${PROVISION_LOOP_DEVICE:-}" ]]; then
                losetup -d "${PROVISION_LOOP_DEVICE}" 2>/dev/null || true
            fi
            rm -rf -- "${STATE_ROOT}" 2>/dev/null || true
        else
            echo "lvm-testlab-profile: preserved partial run-owned LVM state for inspection" >&2
        fi
        o3k_storage_transaction_release >/dev/null 2>&1 || true
        return "${status}"
    }
    PROVISION_LOOP_DEVICE=""
    PROVISION_UDEV_RULE="${UDEV_RULE}"
    trap cleanup_provision EXIT
    umask 022
    mkdir -p -- "${DATA_DIR}" "${STORAGE_DIR}"
    chmod 0755 "${STATE_ROOT}" "${CONFIG_DIR}" "${DATA_DIR}"
    chmod 0750 "${STORAGE_DIR}"
    if [[ "${EUID}" == 0 ]]; then
        chown root:root "${STATE_ROOT}" "${CONFIG_DIR}" "${DATA_DIR}" "${STORAGE_DIR}"
        if getent group o3k >/dev/null 2>&1; then
            chgrp o3k "${STORAGE_DIR}"
        fi
    fi
    write_identity "${artifact}"
    write_ownership_key
    transaction_id="$(openssl rand -hex 32)" || die "unable to generate transaction id"
    [[ "${transaction_id}" =~ ^[0-9a-f]{64}$ ]] || die "invalid transaction id"
    truncate -s "${IMAGE_BYTES}" "${image_file}"
    loop_device="$(losetup --find --show "${image_file}")"
    [[ "${loop_device}" =~ ^/dev/loop[0-9]+$ ]] || die "losetup returned an unexpected device"
    PROVISION_LOOP_DEVICE="${loop_device}"
    loop_name="${loop_device#/dev/}"
    # Loop devices carry no stable udev serial/WWN by default. Provision an
    # exact run-scoped rule for only this loop device, reload/trigger udev, and
    # require the live ID_SERIAL to appear before any LVM mutation.
    umask 022
    printf 'SUBSYSTEM=="block", KERNEL=="%s", ENV{ID_SERIAL}="o3k-lvm-%s"\n' \
        "${loop_name}" "${RUN_SLUG}" >"${udev_rule}"
    chmod 0644 "${udev_rule}"
    if [[ "${EUID}" == 0 ]]; then chown root:root "${udev_rule}"; fi
    udevadm control --reload-rules
    udevadm trigger --action=change --sysname-match="${loop_name}"
    udevadm settle --timeout=15
    if vgs "${VG_NAME}" >/dev/null 2>&1; then
        die "refusing to adopt pre-existing VG ${VG_NAME}"
    fi
    local existing_pv_rows
    existing_pv_rows="$(o3k_lvm_json_rows pv pv_name --devices "${loop_device}")" \
        || die "unable to inspect disposable loop device before pvcreate"
    [[ -z "${existing_pv_rows}" ]] || die "refusing to overwrite an existing PV on ${loop_device}"
    local device_dev_t device_sysfs_path device_identity
    device_dev_t="$(o3k_storage_device_dev_t "${loop_device}")" || die "unable to read disposable device dev_t"
    device_sysfs_path="$(o3k_storage_device_sysfs_path "${device_dev_t}")" || die "unable to resolve disposable device sysfs path"
    device_identity="$(o3k_storage_device_identity_value "${loop_device}")" || die "disposable loop device lacks stable ID_SERIAL/ID_WWN"
    [[ "${device_identity}" == "ID_SERIAL=o3k-lvm-${RUN_SLUG}" ]] || die "unexpected disposable device identity"
    local tx_tags transaction_tag installation_tag markers storage_scope_marker pool_scope_marker
    tx_tags="$(o3k_storage_transaction_tags "${transaction_id}" "${INSTALLATION_ID}")" || die "unable to derive transaction tags"
    transaction_tag="${tx_tags%%$'\n'*}"
    installation_tag="${tx_tags##*$'\n'}"
    markers="$(o3k_storage_scope_markers "${CONFIG_DIR}" "${NAMESPACE}")" || die "unable to derive scope markers"
    storage_scope_marker="${markers%%$'\n'*}"
    pool_scope_marker="${markers##*$'\n'}"
    o3k_storage_transaction_dir_prepare "${STORAGE_DIR}" 1 \
        || die "unable to prepare disposable storage transaction directory"
    o3k_storage_transaction_lock_acquire "${LOCK_FILE}" fresh \
        || die "unable to acquire disposable storage transaction lock"
    o3k_write_storage_transaction "${TX_FILE}" "${artifact}" "${INSTALLATION_ID}" \
        "${transaction_id}" "${loop_device}" "${device_identity}" "${VG_NAME}" \
        "${THIN_POOL}" "${SITE_ID}" "${device_dev_t}" "${device_sysfs_path}" \
        || die "unable to publish disposable storage transaction"
    o3k_verify_storage_device_binding "${loop_device}" "${device_dev_t}" \
        "${device_sysfs_path}" "${device_identity}" \
        || die "disposable device binding proof failed before mutation"
    local attempt_id
    attempt_id="$(o3k_storage_attempt_begin "${TX_DIR}" "${transaction_id}" \
        pvcreate "${loop_device}" pv-created)" \
        || die "unable to record disposable PV create intent"
    pvcreate --yes "${loop_device}" >/dev/null \
        || die "pvcreate failed for disposable loop device"
    local pv_row pv_name pv_vg pv_uuid
    pv_row="$(o3k_lvm_json_single_row pv pv_name,vg_name,pv_uuid --devices "${loop_device}")" \
        || die "unable to observe disposable PV"
    IFS=$'\x1f' read -r pv_name pv_vg pv_uuid <<<"${pv_row}"
    [[ "${pv_name}" == "${loop_device}" && -z "${pv_vg}" ]] \
        || die "disposable PV binding mismatch"
    o3k_valid_lvm_uuid "${pv_uuid}" || die "disposable PV UUID is invalid"
    o3k_storage_attempt_record "${TX_DIR}" "${attempt_id}" "${transaction_id}" \
        pv-created pv_uuid "${pv_uuid}" \
        || die "unable to record disposable PV observation"
    o3k_update_storage_transaction "${TX_FILE}" pv-created "${attempt_id}" \
        pv_uuid "${pv_uuid}" || die "unable to advance disposable PV transaction"
    attempt_id="$(o3k_storage_attempt_begin "${TX_DIR}" "${transaction_id}" \
        vgcreate "${VG_NAME}" vg-created)" \
        || die "unable to record disposable VG create intent"
    vgcreate --yes --addtag "${transaction_tag}" --addtag "${installation_tag}" \
        "${VG_NAME}" "${loop_device}" >/dev/null \
        || die "vgcreate failed for disposable loop device"
    local vg_row vg_uuid vg_pv_count
    vg_row="$(o3k_lvm_json_single_row vg vg_uuid,pv_count --select "vg_name=${VG_NAME}")" \
        || die "unable to observe disposable VG"
    IFS=$'\x1f' read -r vg_uuid vg_pv_count <<<"${vg_row}"
    [[ "${vg_pv_count}" == 1 ]] || die "disposable VG must have exactly one PV"
    o3k_valid_lvm_uuid "${vg_uuid}" || die "disposable VG UUID is invalid"
    local vg_member
    vg_member="$(o3k_lvm_json_single_row pv pv_name --select "vg_name=${VG_NAME}")" \
        || die "unable to observe disposable VG membership"
    [[ "${vg_member}" == "${loop_device}" ]] || die "disposable VG membership mismatch"
    o3k_storage_attempt_record "${TX_DIR}" "${attempt_id}" "${transaction_id}" \
        vg-created vg_uuid "${vg_uuid}" \
        || die "unable to record disposable VG observation"
    o3k_update_storage_transaction "${TX_FILE}" vg-created "${attempt_id}" \
        vg_uuid "${vg_uuid}" || die "unable to advance disposable VG transaction"
    attempt_id="$(o3k_storage_attempt_begin "${TX_DIR}" "${transaction_id}" \
        lvcreate "${VG_NAME}/${THIN_POOL}" pool-created)" \
        || die "unable to record disposable thin-pool create intent"
    lvcreate --type thin-pool --yes --name "${THIN_POOL}" --size "${THIN_POOL_BYTES}B" \
        --addtag "${transaction_tag}" --addtag "${installation_tag}" \
        "${VG_NAME}" >/dev/null \
        || die "lvcreate failed for disposable thin pool"
    local lv_row lv_name lv_vg lv_uuid lv_attr
    lv_row="$(o3k_lvm_json_single_row lv lv_name,vg_name,lv_uuid,lv_attr --select "vg_name=${VG_NAME}")" \
        || die "unable to observe disposable thin pool"
    IFS=$'\x1f' read -r lv_name lv_vg lv_uuid lv_attr <<<"${lv_row}"
    [[ "${lv_name}" == "${THIN_POOL}" && "${lv_vg}" == "${VG_NAME}" && "${lv_attr:0:1}" == t ]] \
        || die "disposable thin-pool observation mismatch"
    o3k_valid_lvm_uuid "${lv_uuid}" || die "disposable thin-pool UUID is invalid"
    o3k_storage_attempt_record "${TX_DIR}" "${attempt_id}" "${transaction_id}" \
        pool-created pool_uuid "${lv_uuid}" \
        || die "unable to record disposable thin-pool observation"
    o3k_update_storage_transaction "${TX_FILE}" pool-created "${attempt_id}" \
        pool_uuid "${lv_uuid}" \
        || die "unable to advance disposable thin-pool transaction"
    o3k_storage_transaction_apply_scope_tags "${CONFIG_DIR}" "${NAMESPACE}" \
        || die "unable to apply disposable storage scope tags"
    o3k_storage_transaction_own "${TX_DIR}" "${loop_device}" "${VG_NAME}" \
        "${THIN_POOL}" || die "disposable profile failed ownership proof"
    o3k_storage_scope_projection_publish "${CONFIG_DIR}" "${TX_FILE}" "${NAMESPACE}" \
        || die "unable to publish disposable storage scope projection"
    o3k_storage_transaction_verify "${TX_DIR}" "${loop_device}" "${VG_NAME}" \
        "${THIN_POOL}" 1 || die "disposable profile failed exact ownership proof"
    publish_state "${loop_device}" "${hash}" "${udev_rule}" "${device_dev_t}" \
        "${device_sysfs_path}" "${device_identity}" "${transaction_id}" \
        "${installation_tag}" "${transaction_tag}" "${storage_scope_marker}" \
        "${pool_scope_marker}" "${pv_uuid}" "${vg_uuid}" "${lv_uuid}"
    # Publish while the transaction lock is held; replace the provisioning EXIT
    # trap only after state publication so the lock is released exactly once at
    # normal process exit.
    trap cleanup_lock EXIT
    echo "provisioned disposable LVM profile: ${STATE_FILE}"
}

verify() {
    require_tools
    validate_inputs
    local state_lines=()
    mapfile -t state_lines < <(read_state)
    ((${#state_lines[@]} == 27)) || die "invalid profile state"
    local vg="${state_lines[1]}" pool="${state_lines[2]}" namespace="${state_lines[3]}"
    local loop_device="${state_lines[4]}" udev_rule="${state_lines[6]}"
    local tx_file="${state_lines[18]}" identity_file="${state_lines[15]}"
    local ownership_key_file="${state_lines[16]}" scope_file="${state_lines[17]}"
    [[ "${udev_rule}" == "${UDEV_RULE}" ]] || die "profile udev rule path mismatch"
    [[ "${tx_file}" == "${TX_FILE}" ]] || die "profile transaction path mismatch"
    [[ "${identity_file}" == "${IDENTITY_FILE}" && "${ownership_key_file}" == "${OWNERSHIP_KEY}" \
        && "${scope_file}" == "${SCOPE_FILE}" ]] || die "profile config path mismatch"
    validate_state_bindings "${state_lines[@]}" || die "profile storage authority bindings are invalid"
    o3k_storage_scope_projection_validate "${scope_file}" "${identity_file}" \
        "${ownership_key_file}" "${namespace}" "${vg}" "${pool}" "${tx_file}" \
        || die "configured storage scope projection is invalid"
    o3k_storage_transaction_verify "${TX_DIR}" "${loop_device}" "${vg}" \
        "${pool}" 1 || die "configured VG is not marked as this O3K profile"
    echo "verified disposable LVM profile: ${STATE_FILE}"
}

cleanup_transaction_entries() {
    local tx_dir="$1"
    local transaction_file transaction_base
    shopt -s nullglob
    for transaction_file in "${tx_dir}"/attempt-*.intent \
        "${tx_dir}"/attempt-*.record "${tx_dir}"/rebuild-audit-*.json \
        "${tx_dir}"/.o3k-rebuild-audit-tmp-*; do
        [[ -f "${transaction_file}" && ! -L "${transaction_file}" ]] \
            || die "unexpected transaction directory entry"
        transaction_base="${transaction_file##*/}"
        if [[ "${transaction_base}" =~ ^attempt-[0-9a-f]{16}\.(intent|record)$ \
            || "${transaction_base}" =~ ^rebuild-audit-[0-9a-f]{64}-[0-9]+-[0-9]+-[0-9]+\.json$ \
            || "${transaction_base}" =~ ^\.o3k-rebuild-audit-tmp-[0-9a-f]{24}$ ]]; then
            rm -f -- "${transaction_file}"
        else
            die "unexpected transaction directory entry"
        fi
    done
    shopt -u nullglob
}

cleanup() {
    require_tools
    local state_lines=()
    mapfile -t state_lines < <(read_state)
    ((${#state_lines[@]} == 27)) || die "invalid profile state"
    local run_id="${state_lines[0]}" vg="${state_lines[1]}" pool="${state_lines[2]}"
    local namespace="${state_lines[3]}" loop_device="${state_lines[4]}"
    local stored_hash="${state_lines[5]}" udev_rule="${state_lines[6]}"
    local dev_t="${state_lines[7]}" sysfs_path="${state_lines[8]}"
    local identity_kind="${state_lines[9]}" identity_value="${state_lines[10]}"
    local tx_file="${state_lines[18]}" identity_file="${state_lines[15]}"
    local ownership_key_file="${state_lines[16]}" scope_file="${state_lines[17]}"
    local expected_hash
    expected_hash="$(printf '%s' "${namespace}" | sha256sum | awk '{print $1}')"
    [[ "${stored_hash}" == "${expected_hash}" ]] || die "profile namespace fingerprint mismatch"
    [[ "${run_id}" == "${RUN_ID}" ]] || die "profile run identity mismatch"
    [[ "${loop_device}" =~ ^/dev/loop[0-9]+$ ]] || die "unsafe loop device in profile state"
    [[ "${udev_rule}" == "${UDEV_RULE}" ]] || die "profile udev rule path mismatch"
    [[ "${tx_file}" == "${TX_FILE}" && "${identity_file}" == "${IDENTITY_FILE}" \
        && "${ownership_key_file}" == "${OWNERSHIP_KEY}" && "${scope_file}" == "${SCOPE_FILE}" ]] \
        || die "profile config path mismatch"
    validate_state_bindings "${state_lines[@]}" || die "refusing to remove an unmarked or foreign VG"
    o3k_storage_transaction_dir_prepare "${STORAGE_DIR}" 0 \
        || die "transaction directory posture invalid"
    o3k_storage_transaction_lock_acquire "${LOCK_FILE}" existing \
        || die "transaction lock unavailable or busy"
    o3k_storage_scope_projection_validate "${scope_file}" "${identity_file}" \
        "${ownership_key_file}" "${namespace}" "${vg}" "${pool}" "${tx_file}" \
        || die "refusing to remove an unmarked or foreign VG"
    local device_identity="${identity_kind}=${identity_value}"
    if [[ -e "${loop_device}" || -L "${loop_device}" ]]; then
        o3k_verify_storage_device_binding "${loop_device}" "${dev_t}" "${sysfs_path}" \
            "${device_identity}" || die "refusing to remove an unmarked or foreign VG"
    fi
    o3k_storage_transaction_teardown_owned "${CONFIG_DIR}" "${loop_device}" \
        "${vg}" "${pool}" || die "refusing to remove an unmarked or foreign VG"
    local loop_name="${loop_device#/dev/}"
    if [[ -f "${udev_rule}" && ! -L "${udev_rule}" ]]; then
        rm -f -- "${udev_rule}"
    fi
    udevadm control --reload-rules
    udevadm trigger --action=change --sysname-match="${loop_name}"
    udevadm settle --timeout=15
    if [[ -e "${loop_device}" || -L "${loop_device}" ]]; then
        losetup -d "${loop_device}"
    fi
    cleanup_transaction_entries "${TX_DIR}"
    rm -f -- "${STATE_FILE}" "${STATE_ROOT}/${vg}.img"
    rm -f -- "${IDENTITY_FILE}" "${ANCHOR_FILE}" "${OWNERSHIP_KEY}" "${SCOPE_FILE}" \
        "${TX_FILE}"
    # Keep the exclusive transaction lock held while removing the lock-bearing
    # transaction directory. Unlinking the lock path in place would allow a
    # concurrent provisioner to create and lock a replacement inode in the same
    # directory. Atomically detaching the directory while the lock is still held
    # closes that lock-replacement window; the original lock inode remains held
    # until cleanup is complete.
    local removed_tx_dir="${STORAGE_DIR}/.transaction-removed-${RUN_SLUG}"
    [[ ! -e "${removed_tx_dir}" && ! -L "${removed_tx_dir}" ]] \
        || die "unexpected stale transaction removal path"
    mv -- "${TX_DIR}" "${removed_tx_dir}"
    rm -f -- "${removed_tx_dir}/o3k-storage-transaction.lock"
    rmdir -- "${removed_tx_dir}" "${STORAGE_DIR}" "${DATA_DIR}" "${CONFIG_DIR}"
    rmdir -- "${STATE_ROOT}"
    o3k_storage_transaction_release
    echo "cleaned disposable LVM profile for ${run_id}"
}

trap cleanup_lock EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

case "${ACTION}" in
    provision) provision ;;
    verify) verify ;;
    env) emit_env ;;
    cleanup) cleanup ;;
esac

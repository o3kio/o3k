#!/usr/bin/env bash
# Separate root-only disposable rebuild action (ADR-0193 §3/§3.2,
# SPEC-0052). This destructive operator action is never invoked by the
# installer or retry path. It refuses unless every transaction-owned LVM
# object is proven from the durable root-owned transaction and published scope
# projection, the live device and LVM state match read-only, the operator
# supplies the exact typed payload twice, and the payload is unexpired.
#
# The command set targets only the exact proven objects; it never accepts a
# force flag, wildcard, name-only selection, or whole-disk wipe.
set -Eeuo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=ea-storage-admission.sh
if ! declare -F o3k_storage_transaction_verify >/dev/null 2>&1; then
  source "$ROOT_DIR/ea-storage-admission.sh"
fi

audit_dir=""
transaction_id=""
audit_state() {
  o3k_storage_py rebuild-audit-state "$audit_dir" "$transaction_id"
}

cleanup_rebuild() {
  local status=$? final_rc=0 state
  trap - EXIT
  trap '' INT TERM HUP
  if [[ -n "${audit_dir:-}" && -n "${transaction_id:-}" ]]; then
    if ! state="$(audit_state)"; then
      echo "o3k-storage-disposable-rebuild: fatal audit state failure during cleanup" >&2
      final_rc=2
    else
      case "$state" in
        started)
          if ! audit_write failed "interrupted"; then
            echo "o3k-storage-disposable-rebuild: fatal audit record failure during failure cleanup" >&2
            final_rc=2
          fi
          ;;
        completed|failed|interrupted|none)
          ;;
        *)
          echo "o3k-storage-disposable-rebuild: fatal audit state failure during cleanup" >&2
          final_rc=2
          ;;
      esac
    fi
  fi
  o3k_storage_transaction_release >/dev/null 2>&1 || true
  if [[ "$final_rc" != 0 ]]; then
    exit "$final_rc"
  fi
  exit "$status"
}
trap cleanup_rebuild EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

fail() {
  echo "o3k-storage-disposable-rebuild: $*" >&2
  exit 2
}

o3k_rebuild_now() {
  local value
  if o3k_storage_testing_mode && [[ -n "${O3K_REBUILD_TEST_CLOCK_FILE:-}" ]]; then
    [[ -f "${O3K_REBUILD_TEST_CLOCK_FILE}" && ! -L "${O3K_REBUILD_TEST_CLOCK_FILE}" ]] || return 2
    IFS= read -r value <"${O3K_REBUILD_TEST_CLOCK_FILE}" || return 2
    [[ "$value" =~ ^[0-9]+$ ]] || return 2
    printf '%s' "$value"
    return 0
  fi
  date +%s
}

o3k_rebuild_test_hook() {
  local point="$1"
  if o3k_storage_testing_mode && declare -F o3k_rebuild_test_support >/dev/null 2>&1; then
    o3k_rebuild_test_support "$point"
  fi
}

payload_file=""
while (($#)); do
  case "$1" in
    --payload)
      [[ -z "$payload_file" && $# -ge 2 ]] || fail 'usage: --payload FILE'
      payload_file="$2"
      shift 2
      ;;
    --force|--yes|-f)
      fail 'force flags are not accepted by o3k-disposable-rebuild-v1'
      ;;
    *)
      fail 'usage: --payload FILE (force options are invalid)'
      ;;
  esac
done
[[ -n "$payload_file" ]] || fail 'typed root-only payload is required'
if o3k_storage_testing_mode; then
  :
else
  [[ "$EUID" == 0 ]] || fail 'root-only operator action'
fi
[[ -f "$payload_file" && ! -L "$payload_file" ]] || fail 'payload must be a regular non-symlink file'
posture="$(o3k_storage_path_stat "$payload_file")" || fail 'payload posture unavailable'
uid="${posture%%:*}"; rest="${posture#*:}"
gid="${rest%%:*}"; mode="${rest##*:}"
if o3k_storage_testing_mode; then
  [[ "$mode" == 600 && ( "$uid" == 0 || "$uid" == "$EUID" ) ]] || fail 'payload must be root-only mode 0600'
else
  [[ "$uid" == 0 && "$gid" == 0 && "$mode" == 600 ]] || fail 'payload must be root-owned mode 0600'
fi

mapfile -t payload_lines < <(python3 - "$payload_file" <<'PY'
import hashlib, json, os, re, stat, sys

def fail(message):
    raise SystemExit(message)

def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result

path = sys.argv[1]
try:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
except OSError:
    fail("payload cannot be opened without following symlinks")
try:
    before = os.fstat(fd)
    if not stat.S_ISREG(before.st_mode) or before.st_size <= 0 or before.st_size > 16384:
        fail("payload size or type invalid")
    raw = os.read(fd, 16385)
    after = os.fstat(fd)
finally:
    os.close(fd)
if len(raw) > 16384 or (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
    fail("payload changed during read")
try:
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
except (ValueError, UnicodeError) as error:
    fail(f"payload is malformed: {error}")
if not isinstance(value, dict):
    fail("payload is not an object")
keys = {"operation", "config_root", "device", "transaction_id",
        "pv_uuid", "vg_uuid", "pool_uuid", "reason", "expiry_unix"}
if set(value) != keys:
    fail("payload has missing or unexpected fields")
if value["operation"] != "o3k-disposable-rebuild-v1":
    fail("payload operation mismatch")
config_root = value["config_root"]
if not isinstance(config_root, str) or not re.fullmatch(r"/[A-Za-z0-9._+/-]+", config_root):
    fail("invalid config_root")
if any(part in ("", ".", "..") for part in config_root.lstrip("/").split("/")):
    fail("invalid config_root components")
device = value["device"]
if not isinstance(device, dict) or set(device) != {"path", "dev_t", "sysfs_path", "identity_kind", "identity_value"}:
    fail("invalid payload device")
if not isinstance(device["path"], str) or not re.fullmatch(r"/dev/[A-Za-z0-9._+:-]+", device["path"]) or ".." in device["path"]:
    fail("invalid canonical device path")
if not isinstance(device["dev_t"], str) or not re.fullmatch(r"[0-9]+:[0-9]+", device["dev_t"]):
    fail("invalid device dev_t")
if not isinstance(device["sysfs_path"], str) or not re.fullmatch(r"/sys/[^\x00-\x20\x7f]+", device["sysfs_path"]):
    fail("invalid device sysfs identity")
if any(part in ("", ".", "..") for part in device["sysfs_path"].split("/")[2:]):
    fail("invalid device sysfs identity")
if device["identity_kind"] not in ("ID_SERIAL", "ID_WWN"):
    fail("invalid device identity kind")
if not isinstance(device["identity_value"], str) or not re.fullmatch(r"[\x21-\x7e]{1,256}", device["identity_value"]):
    fail("invalid device identity value")
if not isinstance(value["transaction_id"], str) or not re.fullmatch(r"[0-9a-f]{64}", value["transaction_id"]):
    fail("invalid transaction_id")
for field in ("pv_uuid", "vg_uuid", "pool_uuid"):
    if not isinstance(value[field], str) or not re.fullmatch(r"[A-Za-z0-9!#]{6}(?:-[A-Za-z0-9!#]{4}){5}-[A-Za-z0-9!#]{6}", value[field]):
        fail(f"invalid {field}")
reason = value["reason"]
if not isinstance(reason, str) or not re.fullmatch(r"[A-Za-z0-9 .,:;()/_+-]{1,512}", reason):
    fail("invalid rebuild reason")
expiry = value["expiry_unix"]
if isinstance(expiry, bool) or not isinstance(expiry, int) or expiry <= 0 or expiry > 999999999999:
    fail("invalid expiry")
canonical = json.dumps(value, sort_keys=True, separators=(",", ":"))
digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
for line in (config_root, device["path"], device["dev_t"], device["sysfs_path"],
             device["identity_kind"], device["identity_value"], value["transaction_id"],
             value["pv_uuid"], value["vg_uuid"], value["pool_uuid"], reason,
             str(expiry), canonical, digest):
    print(line)
PY
) || fail 'typed payload rejected'
[[ "${#payload_lines[@]}" -ge 14 ]] || fail 'typed payload rejected'
config_root="${payload_lines[0]}"
device_path="${payload_lines[1]}"
device_dev_t="${payload_lines[2]}"
device_sysfs_path="${payload_lines[3]}"
identity_kind="${payload_lines[4]}"
identity_value="${payload_lines[5]}"
transaction_id="${payload_lines[6]}"
payload_pv_uuid="${payload_lines[7]}"
payload_vg_uuid="${payload_lines[8]}"
payload_pool_uuid="${payload_lines[9]}"
reason="${payload_lines[10]}"
expiry_unix="${payload_lines[11]}"
canonical_payload="${payload_lines[12]}"
payload_digest="${payload_lines[13]}"
device_identity="${identity_kind}=${identity_value}"
[[ "$device_path" == "$(readlink -f -- "$device_path" 2>/dev/null)" ]] || fail 'device path is not canonical'
[[ "$config_root" == "$(readlink -f -- "$config_root" 2>/dev/null)" && -d "$config_root" && ! -L "$config_root" ]] || fail 'config_root is not canonical'
[[ "$expiry_unix" =~ ^[0-9]+$ ]] || fail 'rebuild payload expiry invalid'
now="$(o3k_rebuild_now)" || fail 'rebuild clock unavailable'
[[ "$expiry_unix" -gt "$now" ]] || fail 'rebuild payload expired'

storage_dir="$config_root/storage"
tx_dir="$storage_dir/.transaction"
storage_transaction="$tx_dir/o3k-storage-transaction"
lock="$tx_dir/o3k-storage-transaction.lock"
identity="$config_root/installation-identity.json"
ownership_key="$storage_dir/ownership.key"
scope_path="$storage_dir/o3k-storage-scope-v1.json"
for path in "$identity" "$ownership_key" "$scope_path" "$storage_transaction"; do
  [[ -f "$path" && ! -L "$path" ]] || fail "required ownership record is missing or unsafe: $path"
done
[[ -d "$tx_dir" && ! -L "$tx_dir" ]] || fail 'transaction directory is missing or unsafe'

o3k_storage_transaction_dir_prepare "$storage_dir" 0 || fail 'transaction directory posture invalid'
o3k_storage_transaction_lock_acquire "$lock" existing || fail 'transaction lock unavailable or busy'

identity_output="$(o3k_storage_identity_values "$identity")" || fail 'installation identity invalid'
mapfile -t identity_values <<<"$identity_output"
[[ "${#identity_values[@]}" == 3 ]] || fail 'installation identity invalid'
installation_id="${identity_values[0]}"
site_id="${identity_values[1]}"
artifact="${identity_values[2]}"
o3k_storage_py ownership-key-validate "$ownership_key" || fail 'ownership key is malformed or has unsafe posture'
vg="$(o3k_storage_transaction_field "$storage_transaction" vg)" || fail 'transaction VG name invalid'
pool="$(o3k_storage_transaction_field "$storage_transaction" pool)" || fail 'transaction thin-pool name invalid'
tx_transaction_id="$(o3k_storage_transaction_field "$storage_transaction" transaction_id)" || fail 'transaction ID invalid'
tx_installation_id="$(o3k_storage_transaction_field "$storage_transaction" installation_id)" || fail 'transaction installation identity invalid'
tx_site_id="$(o3k_storage_transaction_field "$storage_transaction" site_id)" || fail 'transaction site identity invalid'
tx_artifact="$(o3k_storage_transaction_field "$storage_transaction" artifact_sha256)" || fail 'transaction artifact invalid'
tx_device="$(o3k_storage_transaction_field "$storage_transaction" device)" || fail 'transaction device invalid'
tx_dev_t="$(o3k_storage_transaction_field "$storage_transaction" device_dev_t)" || fail 'transaction dev_t invalid'
tx_sysfs="$(o3k_storage_transaction_field "$storage_transaction" device_sysfs_path)" || fail 'transaction sysfs path invalid'
tx_identity="$(o3k_storage_transaction_field "$storage_transaction" device_identity)" || fail 'transaction device identity invalid'
tx_pv_uuid="$(o3k_storage_transaction_field "$storage_transaction" pv_uuid)" || fail 'transaction PV UUID invalid'
tx_vg_uuid="$(o3k_storage_transaction_field "$storage_transaction" vg_uuid)" || fail 'transaction VG UUID invalid'
tx_pool_uuid="$(o3k_storage_transaction_field "$storage_transaction" pool_uuid)" || fail 'transaction thin-pool UUID invalid'
[[ "$vg" =~ ^[A-Za-z0-9_.-]{1,128}$ && "$pool" =~ ^[A-Za-z0-9_.-]{1,128}$ && "$vg" != "$pool" ]] || fail 'transaction names invalid'
[[ "$transaction_id" == "$tx_transaction_id" && "$tx_installation_id" == "$installation_id" \
  && "$tx_site_id" == "$site_id" && "$tx_artifact" == "$artifact" ]] || fail 'payload transaction binding mismatch'
[[ "$device_path" == "$tx_device" && "$device_dev_t" == "$tx_dev_t" && "$device_sysfs_path" == "$tx_sysfs" \
  && "$device_identity" == "$tx_identity" ]] || fail 'payload device binding mismatch'
[[ "$payload_pv_uuid" == "$tx_pv_uuid" && "$payload_vg_uuid" == "$tx_vg_uuid" \
  && "$payload_pool_uuid" == "$tx_pool_uuid" ]] || fail 'payload object UUID binding mismatch'

audit_dir="$tx_dir"
audit_seq=0
last_audit_name=""
actor="$(id -un 2>/dev/null || printf '%s' "$EUID")"
audit_write() {
  local result="$1" phase="$2" record_json audit_name audit_epoch timestamp
  audit_seq=$((audit_seq + 1))
  audit_epoch="$(date +%s)" || return 2
  timestamp="$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)" || return 2
  audit_name="rebuild-audit-${transaction_id}-${audit_epoch}-$$-${audit_seq}.json"
  record_json="$(python3 - "$result" "$phase" "$payload_digest" "$actor" "$timestamp" \
    "$transaction_id" "$device_path" "$device_dev_t" "$device_sysfs_path" \
    "$identity_kind" "$identity_value" "$payload_pv_uuid" "$payload_vg_uuid" \
    "$payload_pool_uuid" "$reason" "$expiry_unix" "$vg" "$pool" <<'AUDIT_PY'
import json, sys
(result, phase, digest, actor, timestamp, transaction_id, device_path,
 dev_t, sysfs_path, identity_kind, identity_value, pv_uuid, vg_uuid,
 pool_uuid, reason, expiry, vg, pool) = sys.argv[1:19]
record = {
    "schema": "o3k-disposable-rebuild-audit-v1",
    "payload_digest": digest,
    "actor": actor,
    "timestamp": timestamp,
    "result": result,
    "phase": phase,
    "operation": "o3k-disposable-rebuild-v1",
    "transaction_id": transaction_id,
    "device": {
        "path": device_path,
        "dev_t": dev_t,
        "sysfs_path": sysfs_path,
        "identity_kind": identity_kind,
        "identity_value": identity_value,
    },
    "pv_uuid": pv_uuid,
    "vg_uuid": vg_uuid,
    "pool_uuid": pool_uuid,
    "volume_group": vg,
    "thin_pool": pool,
    "reason": reason,
    "expiry_unix": int(expiry),
}
print(json.dumps(record, sort_keys=True, separators=(",", ":")))
AUDIT_PY
)" || return 2
  [[ -n "$record_json" ]] || return 2
  o3k_storage_py rebuild-audit "$audit_dir" "$audit_name" "$record_json" || return 2
  last_audit_name="$audit_name"
  o3k_rebuild_test_hook "after-audit-${result}"
}
mark_failed() {
  local phase="$1" state
  if ! state="$(audit_state)"; then
    echo "o3k-storage-disposable-rebuild: fatal audit state failure during cleanup" >&2
    exit 2
  fi
  case "$state" in
    started)
      audit_write failed "$phase" || {
        echo "o3k-storage-disposable-rebuild: fatal audit record failure during cleanup" >&2
        exit 2
      }
      ;;
    completed|failed|interrupted)
      ;;
    *)
      echo "o3k-storage-disposable-rebuild: fatal audit state failure during cleanup" >&2
      exit 2
      ;;
  esac
}

prove_ownership() {
  o3k_storage_scope_projection_validate "$scope_path" "$identity" "$ownership_key" \
    o3k "$vg" "$pool" "$storage_transaction" || {
      echo "o3k-storage-disposable-rebuild: scope projection proof failed" >&2
      return 2
    }
  o3k_storage_transaction_verify "$tx_dir" "$device_path" "$vg" "$pool" 1 || {
      echo "o3k-storage-disposable-rebuild: live transaction ownership proof failed" >&2
      return 2
    }
  local phase
  phase="$(o3k_storage_transaction_field "$storage_transaction" phase)" || return 2
  [[ "$phase" == owned ]] || return 2
}
prove_ownership || fail 'complete transaction ownership proof failed'

printf 'Payload digest: %s\n' "$payload_digest" >&2
printf 'Retype the exact canonical payload to confirm disposable rebuild: ' >&2
o3k_rebuild_test_hook awaiting-confirmation
confirmation=""
IFS= read -r confirmation || fail 'second confirmation missing'
[[ "$confirmation" == "$canonical_payload" ]] || fail 'second confirmation does not match the exact typed payload'

# Re-prove immediately after confirmation while the exclusive transaction lock
# is still held, then durably record intent before any destructive command.
prove_ownership || fail 'ownership proof changed before rebuild'
audit_write started "proof-verified" || fail 'audit record could not be written'
o3k_rebuild_test_hook after-started
# Fresh ownership proof and expiry revalidation immediately before the first
# destructive command: a confirmation wait must not extend either the live
# ownership proof or the operator's typed authorization window. The expiry
# check is last so no slow proof step can straddle the deadline.
prove_ownership || { mark_failed ownership-recheck; fail 'ownership proof changed before rebuild'; }
if ! now="$(o3k_rebuild_now)"; then
  mark_failed expiry-recheck
  fail 'rebuild clock unavailable'
fi
[[ "$expiry_unix" -gt "$now" ]] || { mark_failed expiry-recheck; fail 'rebuild payload expired after confirmation'; }

if ! lvremove --yes "$vg/$pool" >/dev/null; then
  mark_failed lvremove
  fail 'lvremove failed'
fi
remaining_lvs="$(o3k_lvm_json_rows lv lv_name --select "vg_name=$vg")" || { mark_failed lvremove-observe; fail 'post-lvremove observation failed'; }
if [[ -n "$remaining_lvs" ]]; then
  mark_failed lvremove-observe
  fail 'unexpected logical volumes remain after lvremove'
fi
vg_after_lv="$(o3k_lvm_json_single_row vg vg_uuid,pv_count --select "vg_name=$vg")" || { mark_failed lvremove-observe; fail 'post-lvremove VG observation failed'; }
IFS=$'\x1f' read -r observed_vg_uuid observed_pv_count <<<"$vg_after_lv"
if [[ "$observed_vg_uuid" != "$tx_vg_uuid" || "$observed_pv_count" != 1 ]]; then
  mark_failed lvremove-observe
  fail 'VG identity changed after lvremove'
fi
pv_before_vg="$(o3k_lvm_json_single_row pv pv_name,pv_uuid --devices "$device_path")" || { mark_failed vgremove-observe; fail 'PV observation before vgremove failed'; }
IFS=$'\x1f' read -r observed_pv_name observed_pv_uuid <<<"$pv_before_vg"
if [[ "$observed_pv_name" != "$device_path" || "$observed_pv_uuid" != "$tx_pv_uuid" ]]; then
  mark_failed vgremove-observe
  fail 'PV identity changed before vgremove'
fi
if ! vgremove --yes "$vg" >/dev/null; then
  mark_failed vgremove
  fail 'vgremove failed'
fi
remaining_vgs="$(o3k_lvm_json_rows vg vg_name --select "vg_name=$vg")" || { mark_failed vgremove-observe; fail 'post-vgremove observation failed'; }
if [[ -n "$remaining_vgs" ]]; then
  mark_failed vgremove-observe
  fail 'volume group remains after vgremove'
fi
pv_before_remove="$(o3k_lvm_json_single_row pv pv_name,vg_name,pv_uuid --devices "$device_path")" || { mark_failed pvremove-observe; fail 'PV observation before pvremove failed'; }
IFS=$'\x1f' read -r observed_pv_name observed_pv_vg observed_pv_uuid <<<"$pv_before_remove"
if [[ "$observed_pv_name" != "$device_path" || -n "$observed_pv_vg" || "$observed_pv_uuid" != "$tx_pv_uuid" ]]; then
  mark_failed pvremove-observe
  fail 'PV identity changed before pvremove'
fi
if ! pvremove --yes "$device_path" >/dev/null; then
  mark_failed pvremove
  fail 'pvremove failed'
fi
if ! remaining_pvs="$(o3k_lvm_json_rows pv pv_name --devices "$device_path")"; then
  mark_failed pvremove-observe
  fail 'post-pvremove observation failed'
fi
if [[ -n "$remaining_pvs" ]]; then
  mark_failed pvremove-observe
  fail 'PV remains after pvremove'
fi
audit_write completed "objects-removed" || fail 'completed audit record could not be written'
printf 'o3k-disposable-rebuild-v1 completed for transaction %s (audit %s)\n' "$transaction_id" "$last_audit_name"

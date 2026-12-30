#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT/packaging/ea-storage-admission.sh"
export O3K_TRANSACTION_TESTING=1
grep -Fq 'o3k_check_raw_storage_device()' "$ROOT/packaging/ea-storage-admission.sh"
grep -Fq 'lsblk -nrpo TYPE' "$ROOT/packaging/ea-storage-admission.sh"
grep -Fq 'wipefs --no-act --noheadings --output TYPE' "$ROOT/packaging/ea-storage-admission.sh"
grep -Fq 'readlink -f' "$ROOT/packaging/ea-storage-admission.sh"
grep -Fq 'ID_SERIAL|ID_WWN' "$ROOT/packaging/ea-storage-admission.sh"
temporary="$(mktemp -d)"
trap 'rm -rf -- "$temporary"' EXIT
mkdir -p "$temporary/empty-holders"
: >"$temporary/swaps"
o3k_storage_swap_path() { printf '%s' "$temporary/swaps"; }
o3k_storage_device_holders_path() { printf '%s' "$temporary/empty-holders"; }

empty_probe() { return 0; }
signature_probe() { printf 'LVM2_member\n'; return 0; }
failed_probe() { return 7; }
o3k_storage_command_empty empty_probe
if o3k_storage_command_empty signature_probe; then
  echo 'signature-bearing disk inspection was accepted as empty' >&2
  exit 1
fi
if o3k_storage_command_empty failed_probe; then
  echo 'failed disk inspection was accepted as empty' >&2
  exit 1
fi
findmnt() { return 1; }
o3k_storage_findmnt_empty /dev/vdb
findmnt() { printf '/\n'; return 0; }
if o3k_storage_findmnt_empty /dev/vdb; then
  echo 'mounted disk inspection was accepted as empty' >&2
  exit 1
fi
findmnt() { return 7; }
if o3k_storage_findmnt_empty /dev/vdb; then
  echo 'failed mount inspection was accepted as empty' >&2
  exit 1
fi
blkid() { return 2; }
o3k_storage_blkid_empty /dev/vdb
blkid() { printf 'TYPE=ext4\n'; return 0; }
if o3k_storage_blkid_empty /dev/vdb; then
  echo 'signature-bearing blkid probe was accepted as empty' >&2
  exit 1
fi
blkid() { return 4; }
if o3k_storage_blkid_empty /dev/vdb; then
  echo 'failed blkid probe was accepted as empty' >&2
  exit 1
fi
unset -f findmnt blkid empty_probe signature_probe failed_probe

ARTIFACT="$(printf '%064d' 1)"
FOREIGN_ARTIFACT="$(printf '%064d' 3)"
TXID="$(printf '%064d' 2)"
INSTALL_ID=11111111-1111-4111-8111-111111111111
FOREIGN_INSTALL_ID=22222222-2222-4222-8222-222222222222
SITE_ID=33333333-3333-4333-8333-333333333333
FOREIGN_SITE_ID=44444444-4444-4444-8444-444444444444
DEVICE=/dev/vdb
DEV_T=8:16
SYSFS=/sys/devices/pci0000:00/block/vdb
DEVICE_IDENTITY='ID_SERIAL=test-disk'
PV_UUID='pv0001-aaaa-bbbb-cccc-dddd-eeee-ff0001'
VG_UUID='vg0001-aaaa-bbbb-cccc-dddd-eeee-ff0002'
POOL_UUID='lp0001-aaaa-bbbb-cccc-dddd-eeee-ff0003'

config="$temporary/config"
identity="$config/installation-identity.json"
key="$config/storage/ownership.key"
txdir="$config/storage/.transaction"
projection="$config/storage/o3k-storage-scope-v1.json"

write_identity() { # installation_id [site_id] [artifact]
  python3 "$ROOT/tests/ea_fixture.py" write-identity "$config" "$1" "${2:-$SITE_ID}" "${3:-$ARTIFACT}"
}

write_key() { # hex char
  printf '%064d' 0 | tr '0' "$1" >"$key"
  chmod 0600 "$key"
}

setup_config() {
  rm -rf "$config"
  mkdir -p "$txdir"
  chmod 0755 "$config" "$config/storage"
  chmod 0700 "$txdir"
  write_identity "${1:-$INSTALL_ID}"
  write_key "${2:-a}"
}

setup_config "$INSTALL_ID" a
# The trust anchor is raw binary Ed25519 public key material and must publish
# byte-for-byte even when it contains NUL bytes.
binary_anchor="$temporary/binary-anchor"
python3 -c 'import sys; sys.stdout.buffer.write(bytes(range(32)))' \
  | o3k_storage_py trust-anchor-publish "$binary_anchor" 0644
python3 - "$binary_anchor" <<'PY'
import pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_bytes()
if raw != bytes(range(32)):
    raise SystemExit("binary trust anchor changed during publication")
PY
if printf 'short' | o3k_storage_py trust-anchor-publish "$temporary/short-anchor" 0644 2>/dev/null; then
  echo 'short binary trust anchor payload was accepted' >&2
  exit 1
fi
transaction="$txdir/o3k-storage-transaction"
o3k_write_storage_transaction "$transaction" "$ARTIFACT" "$INSTALL_ID" "$TXID" "$DEVICE" "$DEVICE_IDENTITY" vg-test pool "$SITE_ID" "$DEV_T" "$SYSFS"
grep -Fqx 'o3k-storage-transaction-v2' "$transaction"
grep -Fqx 'phase=disk-selected' "$transaction"
grep -Fqx "transaction_id=$TXID" "$transaction"
grep -Fqx "site_id=$SITE_ID" "$transaction"
grep -Fqx "device_dev_t=$DEV_T" "$transaction"
grep -Fqx "device_sysfs_path=$SYSFS" "$transaction"
native_lvm_uuid='onFF2w-1fLC-ughJ-D9eB-M7iv-6XqA-dqGeXY'
[[ "$native_lvm_uuid" =~ ^[A-Za-z0-9!#]{6}(-[A-Za-z0-9!#]{4}){5}-[A-Za-z0-9!#]{6}$ ]]
o3k_valid_lvm_uuid "$native_lvm_uuid"
o3k_valid_lvm_uuid 'ABCDEF-1234-abcd-!#89-ZZzz-0a1B-XY#123' || {
  echo 'native LVM base-62 punctuation was rejected' >&2; exit 1;
}
for invalid_lvm_uuid in \
  11111111-1111-4111-8111-111111111111 \
  onFF2w-1fLC-ughJ-D9eB-M7iv-6XqA-dqGeXY-extra \
  onFF2w-1fLC-ughJ-D9eB-M7iv-6XqA-dqGe@Y \
  onFF2w1fLCughJD9eBM7iv6XqAdqGeXY \
  ''; do
  if o3k_valid_lvm_uuid "$invalid_lvm_uuid"; then
    echo "invalid native LVM UUID accepted: $invalid_lvm_uuid" >&2
    exit 1
  fi
done

# Native LVM reports may be empty only when a successful query proves the
# object is absent. Failed and multi-value reports remain unknown.
[[ "$(o3k_lvm_optional_value '')" == '' ]]
[[ "$(o3k_lvm_optional_value ' onFF2w-1fLC-ughJ-D9eB-M7iv-6XqA-dqGeXY ')" == "$native_lvm_uuid" ]]
if o3k_lvm_optional_value $'id-one\nid-two' >/dev/null 2>&1 \
  || o3k_lvm_optional_value 'two ids' >/dev/null 2>&1; then
  echo 'ambiguous LVM inspection output was accepted' >&2
  exit 1
fi
[[ "$(o3k_lvm_single_device_path '  /dev/vdb  ')" == /dev/vdb ]]
if o3k_lvm_single_device_path $'  /dev/vdb\n  /dev/vdc' >/dev/null 2>&1 \
  || o3k_lvm_single_device_path '  /dev/vdb extra' >/dev/null 2>&1; then
  echo 'ambiguous LVM PV membership output was accepted' >&2
  exit 1
fi
failing_lvm_report() { return 7; }
if lvm_output="$(o3k_lvm_report failing_lvm_report)"; then
  echo 'failed LVM inspection was treated as successful' >&2
  exit 1
fi

# --- strict transaction/attempt grammar ------------------------------------
bad_dir="$temporary/bad-config/storage/.transaction"
mkdir -p "$bad_dir"
chmod 0700 "$bad_dir"
bad_tx="$bad_dir/o3k-storage-transaction"
reset_bad_tx() {
  rm -f "$bad_dir"/attempt-* "$bad_tx"
  o3k_write_storage_transaction "$bad_tx" "$ARTIFACT" "$INSTALL_ID" "$TXID" \
    "$DEVICE" "$DEVICE_IDENTITY" vg-test pool "$SITE_ID" "$DEV_T" "$SYSFS"
}
validate_bad_tx() {
  o3k_validate_storage_transaction "$bad_tx" "$ARTIFACT" "$INSTALL_ID" "$SITE_ID" \
    "$DEVICE" "$DEV_T" "$SYSFS" "$DEVICE_IDENTITY" vg-test pool
}
reset_bad_tx
validate_bad_tx
sed -i '/^device_identity=/d' "$bad_tx"
if validate_bad_tx; then
  echo 'transaction without stable device identity was accepted' >&2
  exit 1
fi
# Reordered fields are not canonical.
reset_bad_tx
python3 - "$bad_tx" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
lines = p.read_text().splitlines()
lines.remove("phase=disk-selected")
lines.insert(1, "phase=disk-selected")
p.write_text("\n".join(lines) + "\n")
PY
if validate_bad_tx; then
  echo 'transaction with non-canonical field order was accepted' >&2
  exit 1
fi
# Attempt begin requires an intent and transition only through matching
# observation records.
reset_bad_tx
attempt_id="$(o3k_storage_attempt_begin "$bad_dir" "$TXID" pvcreate "$DEVICE" pv-created)"
[[ "$attempt_id" =~ ^[0-9a-f]{16}$ ]]
[[ -f "$bad_dir/attempt-$attempt_id.intent" ]]
if o3k_update_storage_transaction "$bad_tx" pv-created "$attempt_id" pv_uuid "$native_lvm_uuid"; then
  echo 'transaction advanced without a matching observation record' >&2
  exit 1
fi
if o3k_storage_attempt_record "$bad_dir" "$attempt_id" "$TXID" pv-created vg_uuid "$VG_UUID"; then
  echo 'attempt record kind did not match the phase' >&2
  exit 1
fi
o3k_storage_attempt_record "$bad_dir" "$attempt_id" "$TXID" pv-created pv_uuid "$native_lvm_uuid"
o3k_update_storage_transaction "$bad_tx" pv-created "$attempt_id" pv_uuid "$native_lvm_uuid"
grep -Fqx 'phase=pv-created' "$bad_tx"
grep -Fqx "pv_uuid=$native_lvm_uuid" "$bad_tx"
[[ "$(grep -c '^phase=' "$bad_tx")" == 1 ]]
validate_bad_tx
sed -i 's/^pv_uuid=.*/pv_uuid=11111111-1111-4111-8111-111111111111/' "$bad_tx"
if validate_bad_tx; then
  echo 'RFC-4122 UUID accepted as an LVM identifier' >&2
  exit 1
fi
reset_bad_tx
printf 'pool_uuid=%s\n' "$native_lvm_uuid" >>"$bad_tx"
if validate_bad_tx; then exit 1; fi
if o3k_validate_storage_transaction "$bad_tx" "$FOREIGN_ARTIFACT" "$INSTALL_ID" "$SITE_ID" \
  "$DEVICE" "$DEV_T" "$SYSFS" "$DEVICE_IDENTITY" vg-test pool; then
  echo 'transaction with a mismatched artifact digest was accepted' >&2
  exit 1
fi
reset_bad_tx
sed -i 's/^phase=disk-selected$/phase=bogus/' "$bad_tx"
if validate_bad_tx; then exit 1; fi
reset_bad_tx
sed -i 's/^phase=disk-selected$/phase=disk-selected\nphase=disk-selected/' "$bad_tx"
if validate_bad_tx; then exit 1; fi
reset_bad_tx
sed -i '/^phase=disk-selected$/d' "$bad_tx"
printf 'unknown=value\n' >>"$bad_tx"
if validate_bad_tx; then exit 1; fi
# Atomic-publication helper temporaries left inside the transaction directory
# remain fail-closed for readers: only exact final records are listed.
for leftover_temp in \
  o3k-storage-transaction.tmp-0123456789abcdef01234567 \
  attempt-0123456789abcdef.intent.tmp-0123456789abcdef01234567 \
  attempt-0123456789abcdef.record.tmp-0123456789abcdef01234567 \
  .o3k-tmp-0123456789abcdef01234567 \
  .o3k-replace-0123456789abcdef01234567 \
  .o3k-scope-tmp-0123456789abcdef01234567 \
  .o3k-tmp-nothex; do
  reset_bad_tx
  printf 'partial-publication\n' >"$bad_dir/$leftover_temp"
  if validate_bad_tx 2>/dev/null; then
    echo "transaction reader accepted leftover helper temp: $leftover_temp" >&2
    exit 1
  fi
  [[ -f "$bad_dir/$leftover_temp" ]]
  rm -- "$bad_dir/$leftover_temp"
done
# The intentionally ignored rebuild-audit temporary remains readable so purge
# and interrupted rebuild recovery can classify it without adopting it.
reset_bad_tx
printf '{"result":"started"}\n' >"$bad_dir/.o3k-rebuild-audit-tmp-0123456789abcdef01234567"
validate_bad_tx
rm -- "$bad_dir/.o3k-rebuild-audit-tmp-0123456789abcdef01234567"
rm -rf "$temporary/bad-config"
grep -Fqx "artifact_sha256=$ARTIFACT" "$transaction"

# --- strict JSON report grammar and pre-admission live proofs ----------------
emit_json_report() { # kind fields row1 [row2...]
  python3 - "$@" <<'PY'
import json, sys
kind = sys.argv[1]
fields = sys.argv[2].split(',')
rows = []
for raw in sys.argv[3:]:
    values = raw.split('\x1f')
    if len(values) != len(fields):
        raise SystemExit('bad fixture row')
    rows.append(dict(zip(fields, values)))
print(json.dumps({"report": [{kind: rows}]}, separators=(',', ':')))
PY
}

US=$'\x1f'
FAKE_PVS_RC=0 FAKE_VGS_RC=0 FAKE_LVS_RC=0
PV_PRESENT=1 VG_PRESENT=1 POOL_PRESENT=1
PV_VG=vg-test VG_PV_COUNT=1 PV_MEMBERS=1
VG_TAGS='' POOL_TAGS=''
LV_NAME=pool LV_ATTR='twi-a-tz--'
LVS_INVENTORY_EXTRA=''
LVS_POOL_EXTRA=''

pvs() {
  local opts="" sel="" dev=""
  while (($#)); do
    case "$1" in
      --options) opts=$2; shift 2;;
      --select) sel=$2; shift 2;;
      --devices) dev=$2; shift 2;;
      *) shift;;
    esac
  done
  [[ "$FAKE_PVS_RC" == 0 ]] || return "$FAKE_PVS_RC"
  [[ "$PV_PRESENT" == 1 ]] || { emit_json_report pv "$opts"; return 0; }
  if [[ -n "$dev" && "$dev" != "$DEVICE" ]]; then emit_json_report pv "$opts"; return 0; fi
  case "$opts" in
    pv_uuid) emit_json_report pv "$opts" "$PV_UUID";;
    pv_name)
      if [[ "$PV_MEMBERS" == 2 ]]; then
        emit_json_report pv "$opts" "$DEVICE" /dev/vdc
      else
        emit_json_report pv "$opts" "$DEVICE"
      fi;;
    pv_name,vg_name,pv_uuid) emit_json_report pv "$opts" "${DEVICE}${US}${PV_VG}${US}${PV_UUID}";;
    *) return 2;;
  esac
}

vgs() {
  local opts="" sel=""
  while (($#)); do
    case "$1" in
      --options) opts=$2; shift 2;;
      --select) sel=$2; shift 2;;
      *) shift;;
    esac
  done
  [[ "$FAKE_VGS_RC" == 0 ]] || return "$FAKE_VGS_RC"
  [[ "$VG_PRESENT" == 1 ]] || { emit_json_report vg "$opts"; return 0; }
  case "$opts" in
    vg_uuid) emit_json_report vg "$opts" "$VG_UUID";;
    vg_uuid,pv_count) emit_json_report vg "$opts" "${VG_UUID}${US}${VG_PV_COUNT}";;
    vg_tags) emit_json_report vg "$opts" "$VG_TAGS";;
    *) return 2;;
  esac
}

lvs() {
  local opts="" sel=""
  while (($#)); do
    case "$1" in
      --options) opts=$2; shift 2;;
      --select) sel=$2; shift 2;;
      *) shift;;
    esac
  done
  [[ "$FAKE_LVS_RC" == 0 ]] || return "$FAKE_LVS_RC"
  if [[ -n "$FAKE_LVS_RAW" ]]; then printf '%s' "$FAKE_LVS_RAW"; return 0; fi
  [[ "$POOL_PRESENT" == 1 ]] || { emit_json_report lv "$opts"; return 0; }
  case "$opts" in
    lv_uuid) emit_json_report lv "$opts" "$POOL_UUID";;
    lv_name) emit_json_report lv "$opts" "$LV_NAME";;
    lv_name,lv_attr)
      if [[ -n "$LVS_INVENTORY_EXTRA" ]]; then
        emit_json_report lv "$opts" "${LV_NAME}${US}${LV_ATTR}" "$LVS_INVENTORY_EXTRA"
      else
        emit_json_report lv "$opts" "${LV_NAME}${US}${LV_ATTR}"
      fi;;
    lv_name,vg_name,lv_uuid,lv_attr)
      if [[ -n "$LVS_POOL_EXTRA" ]]; then
        emit_json_report lv "$opts" "${LV_NAME}${US}vg-test${US}${POOL_UUID}${US}${LV_ATTR}" \
          "${LVS_POOL_EXTRA}${US}vg-test${US}other-uuid${US}twi-a-tz--"
      else
        emit_json_report lv "$opts" "${LV_NAME}${US}vg-test${US}${POOL_UUID}${US}${LV_ATTR}"
      fi;;
    lv_tags) emit_json_report lv "$opts" "$POOL_TAGS";;
    *) return 2;;
  esac
}

# Reject malformed/duplicate JSON report keys and failed commands.
FAKE_LVS_RAW='{"report":[{"lv":[{"lv_name":"pool","lv_name":"other"}]}]}'
if o3k_lvm_json_rows lv lv_name --select 'vg_name=vg-test' >/dev/null 2>&1; then
  echo 'duplicate JSON report keys were accepted' >&2
  exit 1
fi
FAKE_LVS_RAW='{"report":[{"lv":[{"lv_name":"pool"}]}],"extra":1}'
if o3k_lvm_json_rows lv lv_name --select 'vg_name=vg-test' >/dev/null 2>&1; then
  echo 'unknown LVM JSON report envelope field was accepted' >&2
  exit 1
fi
FAKE_LVS_RAW=''
FAKE_LVS_RC=7
if o3k_lvm_json_rows lv lv_name --select 'vg_name=vg-test' >/dev/null 2>&1; then
  echo 'failed LVM JSON report command was accepted' >&2
  exit 1
fi
FAKE_LVS_RC=0

# Real LVM JSON reports use column-named keys (`vg_tags`, `lv_tags`), not an
# abstract `tags` field; an abstract key must not satisfy the strict parser.
(
  vgs() { printf '{"report":[{"vg":[{"tags":"o3k_storage_forged"}]}]}'; }
  if o3k_lvm_json_rows vg vg_tags --select 'vg_name=vg-test' >/dev/null 2>&1; then
    echo 'abstract LVM tags JSON key was accepted' >&2
    exit 1
  fi
  lvs() { printf '{"report":[{"lv":[{"tags":"o3k_pool_forged"}]}]}'; }
  if o3k_lvm_json_rows lv lv_tags --select 'vg_name=vg-test' >/dev/null 2>&1; then
    echo 'abstract LVM LV tags JSON key was accepted' >&2
    exit 1
  fi
)

# Device binding helpers for the portable test disk.
o3k_storage_is_block_device() { [[ "$1" == "$DEVICE" ]]; }
readlink() {
  if [[ "${1:-}" == -f || "${1:-}" == -e || "${1:-}" == -m ]]; then
    printf '%s\n' "${FAKEREADLINK:-${!#}}"
  else
    command readlink "$@"
  fi
}
o3k_storage_device_dev_t() { printf '%s' "$DEV_T"; }
o3k_storage_device_sysfs_path() { printf '%s' "$SYSFS"; }
o3k_storage_device_identity_value() { printf '%s' "$DEVICE_IDENTITY"; }

# Explicit swap and raw-disk holder rejection before any LVM mutation.
: >"$temporary/swaps"
rm -f -- "$temporary/empty-holders"/*
o3k_check_device_unclaimed "$DEVICE"
printf 'Filename\tType\tSize\tUsed\tPriority\n/dev/vdb\tpartition\t1024\t0\t-2\n' \
  >"$temporary/swaps"
if o3k_check_device_unclaimed "$DEVICE" 2>/dev/null; then
  echo 'device used by swap was admitted as unclaimed' >&2
  exit 1
fi
: >"$temporary/swaps"
: >"$temporary/empty-holders/dm-0"
if o3k_check_device_unclaimed "$DEVICE" 2>/dev/null; then
  echo 'device with a sysfs holder was admitted as unclaimed' >&2
  exit 1
fi
rm -f -- "$temporary/empty-holders/dm-0"
: >"$temporary/swaps"
o3k_check_device_unclaimed "$DEVICE"

# Udev database records may contain spaces in non-identity E-record values.
udev_identity="$(printf 'S:disk/by-id/test\nE:ID_SERIAL=TESTDISK0001\nE:ID_FS_VERSION=LVM2 001\n' | o3k_storage_py udev-select)"
[[ "$udev_identity" == 'ID_SERIAL=TESTDISK0001' ]] || {
  echo "udev record with spaced metadata was rejected: $udev_identity" >&2
  exit 1
}

reset_storage_fixture() {
  setup_config "$INSTALL_ID" a
  local tx="$txdir/o3k-storage-transaction" a
  o3k_write_storage_transaction "$tx" "$ARTIFACT" "$INSTALL_ID" "$TXID" \
    "$DEVICE" "$DEVICE_IDENTITY" vg-test pool "$SITE_ID" "$DEV_T" "$SYSFS"
  a="$(o3k_storage_attempt_begin "$txdir" "$TXID" pvcreate "$DEVICE" pv-created)"
  o3k_storage_attempt_record "$txdir" "$a" "$TXID" pv-created pv_uuid "$PV_UUID"
  o3k_update_storage_transaction "$tx" pv-created "$a" pv_uuid "$PV_UUID"
  a="$(o3k_storage_attempt_begin "$txdir" "$TXID" vgcreate vg-test vg-created)"
  o3k_storage_attempt_record "$txdir" "$a" "$TXID" vg-created vg_uuid "$VG_UUID"
  o3k_update_storage_transaction "$tx" vg-created "$a" vg_uuid "$VG_UUID"
  a="$(o3k_storage_attempt_begin "$txdir" "$TXID" lvcreate vg-test/pool pool-created)"
  o3k_storage_attempt_record "$txdir" "$a" "$TXID" pool-created pool_uuid "$POOL_UUID"
  o3k_update_storage_transaction "$tx" pool-created "$a" pool_uuid "$POOL_UUID"
  a="$(o3k_storage_attempt_begin "$txdir" "$TXID" scope-handoff vg-test/pool owned)"
  o3k_storage_attempt_record "$txdir" "$a" "$TXID" owned observed "sole-pv=$DEVICE sole-thin-pool=vg-test/pool"
  o3k_update_storage_transaction "$tx" owned "$a"
  local storage_scope pool_scope inst_tag tx_tag
  storage_scope="o3k_storage_$(o3k_storage_scope_digest "$identity" "$key" o3k storage)"
  pool_scope="o3k_pool_$(o3k_storage_scope_digest "$identity" "$key" o3k pool)"
  tx_tag="o3k_tx_$TXID"
  inst_tag="o3k_inst_$(printf '%s' "$INSTALL_ID" | sha256sum | awk '{print $1}')"
  VG_TAGS="$tx_tag,$inst_tag,$storage_scope"
  POOL_TAGS="$tx_tag,$inst_tag,$pool_scope"
  o3k_storage_scope_projection_publish "$config" "$tx" o3k >/dev/null
}

reset_state() {
  PV_PRESENT=1 VG_PRESENT=1 POOL_PRESENT=1 PV_VG=vg-test VG_PV_COUNT=1 PV_MEMBERS=1
  LV_NAME=pool LV_ATTR='twi-a-tz--' LVS_INVENTORY_EXTRA='' LVS_POOL_EXTRA=''
  US=$'\x1f'
  FAKE_PVS_RC=0 FAKE_VGS_RC=0 FAKE_LVS_RC=0
  unset FAKEREADLINK || true
  o3k_storage_device_dev_t() { printf '%s' "$DEV_T"; }
  o3k_storage_device_sysfs_path() { printf '%s' "$SYSFS"; }
  o3k_storage_device_identity_value() { printf '%s' "$DEVICE_IDENTITY"; }
}

# Fresh admission never adopts a pre-created untagged thin pool.
reset_storage_fixture
reset_state
VG_TAGS=''
POOL_TAGS=''
if o3k_check_lvm_pre_admission fresh "$config" vg-test pool o3k 2>/dev/null; then
  echo 'fresh admission adopted a pre-created untagged thin pool' >&2
  exit 1
fi
reset_storage_fixture; reset_state

# Interrupted/existing admission require identity, key, projection, transaction,
# live native UUIDs, sole membership, device binding, and exact markers.
o3k_check_lvm_pre_admission interrupted "$config" vg-test pool o3k
o3k_check_lvm_pre_admission existing "$config" vg-test pool o3k

rm -f "$identity" "$key"
if o3k_check_lvm_pre_admission interrupted "$config" vg-test pool o3k 2>/dev/null; then
  echo 'interrupted admission accepted without identity and ownership key' >&2
  exit 1
fi
reset_storage_fixture; reset_state
rm -f "$projection"
if o3k_check_lvm_pre_admission existing "$config" vg-test pool o3k 2>/dev/null; then
  echo 'existing admission accepted without a published scope projection' >&2
  exit 1
fi
reset_storage_fixture; reset_state

LVS_INVENTORY_EXTRA=$'other\x1fwi-a-----'
if o3k_check_lvm_pre_admission interrupted "$config" vg-test pool o3k 2>/dev/null; then
  echo 'foreign logical volume was admitted' >&2
  exit 1
fi
LVS_INVENTORY_EXTRA=''

VG_TAGS='o3k_storage_forged'
if o3k_check_lvm_pre_admission interrupted "$config" vg-test pool o3k 2>/dev/null; then
  echo 'forged deterministic ownership tag was admitted' >&2
  exit 1
fi
if o3k_check_lvm_pre_admission existing "$config" vg-test pool o3k 2>/dev/null; then
  echo 'completed admission repaired a forged ownership scope' >&2
  exit 1
fi
reset_storage_fixture; reset_state

if o3k_check_lvm_pre_admission interrupted "$config" vg-test pool other-project 2>/dev/null; then
  echo 'continuation admitted with a mismatched project/resource namespace' >&2
  exit 1
fi

write_identity "$FOREIGN_INSTALL_ID"
if o3k_check_lvm_pre_admission interrupted "$config" vg-test pool o3k 2>/dev/null; then
  echo 'continuation adopted ownership tags under a different installation identity' >&2
  exit 1
fi
reset_storage_fixture; reset_state

write_key b
if o3k_check_lvm_pre_admission interrupted "$config" vg-test pool o3k 2>/dev/null; then
  echo 'continuation adopted ownership tags under a different installation authority' >&2
  exit 1
fi
reset_storage_fixture; reset_state

POOL_TAGS='o3k_pool_wrong'
if o3k_check_lvm_pre_admission interrupted "$config" vg-test pool o3k 2>/dev/null; then
  echo 'conflicting ownership marker was admitted' >&2
  exit 1
fi
reset_storage_fixture; reset_state

PV_MEMBERS=2
if o3k_check_lvm_pre_admission existing "$config" vg-test pool o3k 2>/dev/null; then
  echo 'ambiguous PV membership was admitted' >&2
  exit 1
fi
reset_storage_fixture; reset_state

VG_PV_COUNT=2
if o3k_check_lvm_pre_admission existing "$config" vg-test pool o3k 2>/dev/null; then
  echo 'VG with multiple PVs was admitted' >&2
  exit 1
fi
reset_storage_fixture; reset_state

LVS_POOL_EXTRA=extra-pool
if o3k_check_lvm_pre_admission existing "$config" vg-test pool o3k 2>/dev/null; then
  echo 'VG with multiple thin pools was admitted' >&2
  exit 1
fi
reset_storage_fixture; reset_state

LV_ATTR='wi-a-----'
if o3k_check_lvm_pre_admission existing "$config" vg-test pool o3k 2>/dev/null; then
  echo 'non-thin-pool LV type was admitted' >&2
  exit 1
fi
reset_storage_fixture; reset_state

# Live UUID mismatch against the durable transaction.
saved_pv_uuid="$PV_UUID"
PV_UUID='pv9999-aaaa-bbbb-cccc-dddd-eeee-ff0009'
if o3k_check_lvm_pre_admission existing "$config" vg-test pool o3k 2>/dev/null; then
  echo 'continuation accepted a live PV UUID differing from the transaction' >&2
  exit 1
fi
PV_UUID="$saved_pv_uuid"
reset_storage_fixture; reset_state

# Device path/dev_t/sysfs/identity changes on continuation fail closed.
FAKEREADLINK=/dev/vdc
if o3k_check_lvm_pre_admission existing "$config" vg-test pool o3k 2>/dev/null; then
  echo 'continuation accepted a replaced device path' >&2
  exit 1
fi
reset_storage_fixture; reset_state
o3k_storage_device_dev_t() { printf '8:32'; }
if o3k_check_lvm_pre_admission existing "$config" vg-test pool o3k 2>/dev/null; then
  echo 'continuation accepted a changed dev_t' >&2
  exit 1
fi
reset_storage_fixture; reset_state
o3k_storage_device_sysfs_path() { printf '/sys/devices/pci0000:00/block/vdc'; }
if o3k_check_lvm_pre_admission existing "$config" vg-test pool o3k 2>/dev/null; then
  echo 'continuation accepted a changed sysfs path' >&2
  exit 1
fi
reset_storage_fixture; reset_state
o3k_storage_device_identity_value() { printf 'ID_SERIAL=other-disk'; }
if o3k_check_lvm_pre_admission existing "$config" vg-test pool o3k 2>/dev/null; then
  echo 'continuation accepted a changed stable device identity' >&2
  exit 1
fi
reset_storage_fixture; reset_state

# Projection content is strict: malformed JSON, duplicate keys, wrong sites,
# wrong markers, symlink replacement, and writable parent fail closed.
python3 - "$projection" "$FOREIGN_SITE_ID" <<'PY'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
v = json.loads(p.read_text())
v['site_id'] = sys.argv[2]
p.write_text(json.dumps(v, sort_keys=True, separators=(',', ':')))
PY
if o3k_check_lvm_pre_admission existing "$config" vg-test pool o3k 2>/dev/null; then
  echo 'projection with a mismatched site identity was admitted' >&2
  exit 1
fi
reset_storage_fixture; reset_state
python3 - "$projection" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
p.write_text(p.read_text().replace('"sole_pv":true', '"sole_pv":true,"sole_pv":true', 1))
PY
if o3k_check_lvm_pre_admission existing "$config" vg-test pool o3k 2>/dev/null; then
  echo 'projection with duplicate JSON keys was admitted' >&2
  exit 1
fi
reset_storage_fixture; reset_state
cp "$projection" "$temporary/projection.saved"
rm -f "$projection"
ln -s "$temporary/projection.saved" "$projection"
if o3k_check_lvm_pre_admission existing "$config" vg-test pool o3k 2>/dev/null; then
  echo 'symlinked scope projection was admitted' >&2
  exit 1
fi
reset_storage_fixture; reset_state
chmod 0660 "$projection"
if o3k_check_lvm_pre_admission existing "$config" vg-test pool o3k 2>/dev/null; then
  echo 'group-writable scope projection was admitted' >&2
  exit 1
fi
chmod 0640 "$projection"

# Independent transaction fields cannot be projected without matching authority.
sed -i "s/^site_id=.*/site_id=$FOREIGN_SITE_ID/" "$txdir/o3k-storage-transaction"
if o3k_check_lvm_pre_admission existing "$config" vg-test pool o3k 2>/dev/null; then
  echo 'transaction with a mismatched site identity was admitted' >&2
  exit 1
fi
# Atomic storage publication helpers reject symlinked or group-/world-writable
# parents and foreign or writable targets without replacing state or leaving a
# staged temporary behind.
publication_root="$temporary/publication-safety"
mkdir -p "$publication_root/real" "$publication_root/writable"
ln -s "$publication_root/real" "$publication_root/linked"
anchor_payload="$(printf '%032d' 0)"
if printf '%s' "$anchor_payload" | \
  o3k_storage_py trust-anchor-publish "$publication_root/linked/anchor" 0644 2>/dev/null; then
  echo 'trust anchor publication accepted a symlinked parent' >&2
  exit 1
fi
[[ ! -e "$publication_root/real/anchor" ]]
chmod 0777 "$publication_root/writable"
if printf '%s' "$anchor_payload" | \
  o3k_storage_py trust-anchor-publish "$publication_root/writable/anchor" 0644 2>/dev/null; then
  echo 'trust anchor publication accepted a world-writable parent' >&2
  exit 1
fi
[[ ! -e "$publication_root/writable/anchor" ]]
chmod 0755 "$publication_root/writable"

printf 'old-anchor' >"$publication_root/existing-anchor"
chmod 0666 "$publication_root/existing-anchor"
old_inode="$(stat -c '%i:%a' "$publication_root/existing-anchor")"
if printf '%s' "$anchor_payload" | \
  o3k_storage_py trust-anchor-publish "$publication_root/existing-anchor" 0644 2>/dev/null; then
  echo 'trust anchor publication accepted an existing writable target' >&2
  exit 1
fi
[[ "$(stat -c '%i:%a' "$publication_root/existing-anchor")" == "$old_inode" ]]
[[ "$(cat "$publication_root/existing-anchor")" == 'old-anchor' ]]

printf 'old-env\n' >"$publication_root/env"
chmod 0666 "$publication_root/env"
env_inode="$(stat -c '%i:%a' "$publication_root/env")"
if printf 'new-env\n' | \
  o3k_storage_py file-publish "$publication_root/env" 0600 replace 2>/dev/null; then
  echo 'storage file publication accepted a world-writable replacement target' >&2
  exit 1
fi
[[ "$(stat -c '%i:%a' "$publication_root/env")" == "$env_inode" ]]
[[ "$(cat "$publication_root/env")" == 'old-env' ]]

printf 'old-env\n' >"$publication_root/hardlink-env"
ln "$publication_root/hardlink-env" "$publication_root/hardlink-env-alias"
if printf 'new-env\n' | \
  o3k_storage_py file-publish "$publication_root/hardlink-env" 0600 replace 2>/dev/null; then
  echo 'storage file publication accepted a multiply-linked replacement target' >&2
  exit 1
fi
[[ "$(cat "$publication_root/hardlink-env")" == 'old-env' ]]
[[ "$(cat "$publication_root/hardlink-env-alias")" == 'old-env' ]]
[[ "$(stat -c '%h' "$publication_root/hardlink-env")" == 2 ]]

if printf 'new-env\n' | \
  o3k_storage_py file-publish "$publication_root/linked/env" 0600 replace 2>/dev/null; then
  echo 'storage file publication accepted a symlinked parent' >&2
  exit 1
fi
[[ ! -e "$publication_root/real/env" ]]

if [[ $EUID -eq 0 ]]; then
  mkdir "$publication_root/foreign-parent"
  chown 65534:65534 "$publication_root/foreign-parent"
  if printf '%s' "$anchor_payload" | \
    o3k_storage_py trust-anchor-publish "$publication_root/foreign-parent/anchor" 0644 2>/dev/null; then
    echo 'trust anchor publication accepted a foreign-owned parent' >&2
    exit 1
  fi
  [[ ! -e "$publication_root/foreign-parent/anchor" ]]
  printf 'foreign-env\n' >"$publication_root/foreign-env"
  chmod 0600 "$publication_root/foreign-env"
  chown 65534:65534 "$publication_root/foreign-env"
  if printf 'new-env\n' | \
    o3k_storage_py file-publish "$publication_root/foreign-env" 0600 replace 2>/dev/null; then
    echo 'storage file publication accepted a foreign-owned replacement target' >&2
    exit 1
  fi
  [[ "$(cat "$publication_root/foreign-env")" == 'foreign-env' ]]
fi
[[ -z "$(find "$publication_root" -name '*.tmp-*' -print -quit)" ]]

# Exercise the embedded publication functions directly to prove staged
# temporary posture, target change, and parent change fail closed before
# rename.
python3 - "$ROOT/packaging/ea-storage-admission.sh" "$publication_root" <<'PY'
from pathlib import Path
import json
import os
import sys

source = Path(sys.argv[1]).read_text()
start_marker = "O3K_STORAGE_PY_MODULE=\"$(cat <<'PY'\n"
start = source.index(start_marker) + len(start_marker)
end = source.index("\nPY\n", start)
module_text = source[start:end].rsplit("COMMANDS = {", 1)[0]
namespace = {"__name__": "o3k_storage_admission_test"}
exec(compile(module_text, "o3k-storage-admission", "exec"), namespace)
root = Path(sys.argv[2]) / "staged-race"
root.mkdir(mode=0o755)
orig_write_temp = namespace["_write_temp"]


def expect_failure(action, label):
    try:
        action()
    except SystemExit as error:
        if error.code != 2:
            raise SystemExit(f"{label}: unexpected exit {error.code}")
    else:
        raise SystemExit(f"{label}: unsafe publication was accepted")


def no_temps(directory):
    leftovers = list(directory.glob("*.tmp-*"))
    if leftovers:
        raise SystemExit(f"staged temporary left behind: {leftovers}")


# A staged temporary that changes posture after write is rejected.
bad_temp = root / "bad-temp"
def chmod_temp(dir_fd, temporary, data, mode):
    orig_write_temp(dir_fd, temporary, data, mode)
    os.chmod(root / temporary, 0o666)
namespace["_write_temp"] = chmod_temp
expect_failure(
    lambda: namespace["write_exclusive_atomic"](str(bad_temp), b"new\n", 0o600),
    "staged temporary posture",
)
if bad_temp.exists():
    raise SystemExit("staged temporary posture failure published target")
no_temps(root)
namespace["_write_temp"] = orig_write_temp

# A target appearing after staging is rejected for exclusive publication.
exclusive_target = root / "exclusive"
def create_target_after_stage(dir_fd, temporary, data, mode):
    orig_write_temp(dir_fd, temporary, data, mode)
    exclusive_target.write_text("intruder\n", encoding="utf-8")
namespace["_write_temp"] = create_target_after_stage
expect_failure(
    lambda: namespace["write_exclusive_atomic"](str(exclusive_target), b"new\n", 0o600),
    "exclusive target appeared during staging",
)
if exclusive_target.read_text(encoding="utf-8") != "intruder\n":
    raise SystemExit("exclusive publication replaced a target that appeared")
no_temps(root)
namespace["_write_temp"] = orig_write_temp

# A replacement target changed after staging is rejected and preserved.
replace_target = root / "replace"
replace_target.write_text("old\n", encoding="utf-8")
replace_target.chmod(0o600)
def change_target_after_stage(dir_fd, temporary, data, mode):
    orig_write_temp(dir_fd, temporary, data, mode)
    replace_target.write_text("intruder\n", encoding="utf-8")
namespace["_write_temp"] = change_target_after_stage
expect_failure(
    lambda: namespace["replace_atomic"](str(replace_target), b"new\n", 0o600),
    "replacement target changed during staging",
)
if replace_target.read_text(encoding="utf-8") != "intruder\n":
    raise SystemExit("replacement publication overwrote a changed target")
no_temps(root)
namespace["_write_temp"] = orig_write_temp

# Replacing the parent with a symlink after staging is rejected.
parent = root / "parent"
parent.mkdir(mode=0o755)
parent_moved = root / "parent-moved"
parent_target = parent / "file"
def swap_parent_after_stage(dir_fd, temporary, data, mode):
    orig_write_temp(dir_fd, temporary, data, mode)
    parent.rename(parent_moved)
    parent.symlink_to(parent_moved, target_is_directory=True)
namespace["_write_temp"] = swap_parent_after_stage
expect_failure(
    lambda: namespace["write_exclusive_atomic"](str(parent_target), b"new\n", 0o600),
    "parent changed to symlink during staging",
)
if not parent.is_symlink() or (parent_moved / "file").exists():
    raise SystemExit("publication followed a parent changed during staging")
no_temps(parent_moved)
namespace["_write_temp"] = orig_write_temp

# Rebuild-audit publication rejects a staged temporary whose posture changes
# after write, before any audit hook or no-replace rename, and leaves no state.
audit_tx = root / "audit-tx"
audit_tx.mkdir(mode=0o700)
transaction_id = "a" * 64
audit_name = f"rebuild-audit-{transaction_id}-1-1-1.json"
audit_record = {
    "schema": "o3k-disposable-rebuild-audit-v1",
    "payload_digest": "b" * 64,
    "actor": "root",
    "timestamp": "2026-01-01T00:00:00Z",
    "result": "started",
    "phase": "proof-verified",
    "operation": "o3k-disposable-rebuild-v1",
    "transaction_id": transaction_id,
    "device": {
        "path": "/dev/vdb",
        "dev_t": "8:16",
        "sysfs_path": "/sys/devices/pci0000:00/block/vdb",
        "identity_kind": "ID_SERIAL",
        "identity_value": "test-disk",
    },
    "pv_uuid": "pv0001-aaaa-bbbb-cccc-dddd-eeee-ff0001",
    "vg_uuid": "vg0001-aaaa-bbbb-cccc-dddd-eeee-ff0002",
    "pool_uuid": "lp0001-aaaa-bbbb-cccc-dddd-eeee-ff0003",
    "volume_group": "vg-test",
    "thin_pool": "pool",
    "reason": "staged temporary posture test",
    "expiry_unix": 4102444800,
}
def chmod_audit_temp(dir_fd, temporary, data, mode):
    orig_write_temp(dir_fd, temporary, data, mode)
    os.chmod(audit_tx / temporary, 0o666)
namespace["_write_temp"] = chmod_audit_temp
expect_failure(
    lambda: namespace["cmd_rebuild_audit"](
        [str(audit_tx), audit_name, json.dumps(audit_record)]
    ),
    "staged rebuild audit temporary posture",
)
if (audit_tx / audit_name).exists():
    raise SystemExit("unsafe rebuild audit temporary was published")
leftovers = list(audit_tx.iterdir())
if leftovers:
    raise SystemExit(f"rebuild audit staged temporary left behind: {leftovers}")
namespace["_write_temp"] = orig_write_temp

# Directory and link substitutions of the staged audit temporary fail closed.
# Empty replacement directories are removed via dir_fd rmdir, non-empty
# attacker content is never recursively deleted, and symlink/hardlink cleanup
# removes only the staged name without touching the victim.
def run_audit_with_temp_tamper(tamper, label):
    def tampered_write(dir_fd, temporary, data, mode):
        orig_write_temp(dir_fd, temporary, data, mode)
        os.unlink(audit_tx / temporary)
        tamper(audit_tx / temporary)
    namespace["_write_temp"] = tampered_write
    try:
        expect_failure(
            lambda: namespace["cmd_rebuild_audit"](
                [str(audit_tx), audit_name, json.dumps(audit_record)]
            ),
            label,
        )
    finally:
        namespace["_write_temp"] = orig_write_temp
    if (audit_tx / audit_name).exists():
        raise SystemExit(f"{label}: unsafe audit temporary was published")

run_audit_with_temp_tamper(
    lambda temporary: temporary.mkdir(mode=0o700),
    "empty directory audit temporary",
)
if list(audit_tx.iterdir()):
    raise SystemExit("empty directory audit temporary left an orphan")

audit_symlink_victim = root / "audit-symlink-victim"
audit_symlink_victim.write_text("victim\n", encoding="utf-8")
run_audit_with_temp_tamper(
    lambda temporary: os.symlink(audit_symlink_victim, temporary),
    "symlink audit temporary",
)
if audit_symlink_victim.read_text(encoding="utf-8") != "victim\n":
    raise SystemExit("symlink audit temporary cleanup modified its victim")
if list(audit_tx.iterdir()):
    raise SystemExit("symlink audit temporary left an orphan")

audit_hardlink_victim = root / "audit-hardlink-victim"
audit_hardlink_victim.write_text("victim\n", encoding="utf-8")
run_audit_with_temp_tamper(
    lambda temporary: os.link(audit_hardlink_victim, temporary),
    "hardlink audit temporary",
)
if audit_hardlink_victim.read_text(encoding="utf-8") != "victim\n":
    raise SystemExit("hardlink audit temporary cleanup modified its victim")
if audit_hardlink_victim.stat().st_nlink != 1:
    raise SystemExit("hardlink audit temporary cleanup left the victim linked")
if list(audit_tx.iterdir()):
    raise SystemExit("hardlink audit temporary left an orphan")

def make_nonempty_audit_temp(temporary):
    temporary.mkdir(mode=0o700)
    (temporary / "victim").write_text("attacker\n", encoding="utf-8")

run_audit_with_temp_tamper(
    make_nonempty_audit_temp,
    "non-empty directory audit temporary",
)
audit_entries = list(audit_tx.iterdir())
if len(audit_entries) != 1 or not audit_entries[0].is_dir():
    raise SystemExit(
        f"non-empty audit temporary was not preserved safely: {audit_entries}"
    )
attacker_dir = audit_entries[0]
if not attacker_dir.name.startswith(".o3k-rebuild-audit-tmp-"):
    raise SystemExit(f"unexpected non-empty audit temporary: {attacker_dir.name}")
if (attacker_dir / "victim").read_text(encoding="utf-8") != "attacker\n":
    raise SystemExit("non-empty audit temporary cleanup modified attacker content")
(attacker_dir / "victim").unlink()
attacker_dir.rmdir()
if list(audit_tx.iterdir()):
    raise SystemExit("non-empty audit temporary test cleanup failed")
print("storage publication staging races: PASS")
PY

echo 'Read-only LVM pre-admission fixtures: PASS'

(
  # Regression for #1436 review: pre-storage installation identity plus a
  # durable interrupted storage transaction, with storage/ownership.key not yet
  # published, must admit interrupted resume read-only and fail closed on
  # genuinely partial or foreign storage ownership state. No LVM is invoked.
  sia_root="$temporary/storage-interrupted-admission"
  sia_attempt_for() {
    local txfile="$1" txd="$2" tid="$3" op="$4" target="$5" next="$6" rk="$7" rv="$8" aid
    aid="$(o3k_storage_attempt_begin "$txd" "$tid" "$op" "$target" "$next")"
    o3k_storage_attempt_record "$txd" "$aid" "$tid" "$next" "$rk" "$rv"
    o3k_update_storage_transaction "$txfile" "$next" "$aid" "$rk" "$rv"
  }
  sia_setup() { # dir phase
    local d="$1" phase="$2"
    local tdir="$d/storage/.transaction" txfile="$d/storage/.transaction/o3k-storage-transaction" aid
    rm -rf -- "$d"
    mkdir -p "$tdir"
    chmod 0755 "$d" "$d/storage"
    chmod 0700 "$tdir"
    python3 "$ROOT/tests/ea_fixture.py" write-identity "$d" "$INSTALL_ID" "$SITE_ID" "$ARTIFACT"
    txfile="$d/storage/.transaction/o3k-storage-transaction"
    o3k_write_storage_transaction "$txfile" "$ARTIFACT" "$INSTALL_ID" "$TXID" \
      "$DEVICE" "$DEVICE_IDENTITY" vg-test pool "$SITE_ID" "$DEV_T" "$SYSFS"
    local phases=(pv-created vg-created pool-created owned)
    for p in "${phases[@]}"; do
      [[ "$phase" == "disk-selected" ]] && break
      case "$p" in
        pv-created) sia_attempt_for "$txfile" "$tdir" "$TXID" pvcreate "$DEVICE" pv-created pv_uuid "$PV_UUID" ;;
        vg-created) sia_attempt_for "$txfile" "$tdir" "$TXID" vgcreate vg-test vg-created vg_uuid "$VG_UUID" ;;
        pool-created) sia_attempt_for "$txfile" "$tdir" "$TXID" lvcreate vg-test/pool pool-created pool_uuid "$POOL_UUID" ;;
        owned)
          aid="$(o3k_storage_attempt_begin "$tdir" "$TXID" scope-handoff vg-test/pool owned)"
          o3k_storage_attempt_record "$tdir" "$aid" "$TXID" owned observed "sole-pv=$DEVICE sole-thin-pool=vg-test/pool"
          o3k_update_storage_transaction "$txfile" owned "$aid"
          ;;
      esac
      [[ "$phase" == "$p" ]] && break
    done
  }
  sia_env_file() {
    local d="$1"
    mkdir -p "$d/storage"
    cat >"$d/storage/o3k-storage.env" <<EOFENV
O3K_STORAGE_VOLUME_GROUP=vg-test
O3K_STORAGE_THIN_POOL=pool
O3K_STORAGE_NAMESPACE=o3k
O3K_STORAGE_OWNERSHIP_KEY_FILE=$d/storage/ownership.key
O3K_STORAGE_INSTALLATION_ID_FILE=$d/installation-identity.json
EOFENV
  }
  for sia_phase in disk-selected pv-created vg-created pool-created owned; do
    sia_case="$sia_root/$sia_phase"
    sia_setup "$sia_case" "$sia_phase"
    [[ ! -e "$sia_case/storage/ownership.key" ]] || { echo "unexpected ownership key in fixture" >&2; exit 1; }
    o3k_check_storage_admission interrupted "$sia_case" vg-test pool o3k || {
      echo "interrupted storage admission rejected valid post-fault state at phase=$sia_phase" >&2
      exit 1
    }
  done

  # ownership.key without installation identity -> partial and refused.
  sia_case="$sia_root/neg-key-without-identity"
  sia_setup "$sia_case" pool-created
  printf '%064d' 0 | tr '0' a >"$sia_case/storage/ownership.key"
  chmod 0600 "$sia_case/storage/ownership.key"
  rm -f "$sia_case/installation-identity.json" "$sia_case/installation-local.key"
  if o3k_check_storage_admission interrupted "$sia_case" vg-test pool o3k 2>/dev/null; then
    echo 'ownership key without installation identity was admitted' >&2; exit 1
  fi

  # Valid ownership.key paired with installation identity but WITHOUT env or
  # projection is a legitimate post-ownership-key interruption and must admit.
  sia_case="$sia_root/pos-key-with-identity-no-env"
  sia_setup "$sia_case" pool-created
  printf '%064d' 0 | tr '0' b >"$sia_case/storage/ownership.key"
  chmod 0600 "$sia_case/storage/ownership.key"
  o3k_check_storage_admission interrupted "$sia_case" vg-test pool o3k

  # env without ownership.key -> partial storage env state refused.
  sia_case="$sia_root/neg-env-without-key"
  sia_setup "$sia_case" pool-created
  sia_env_file "$sia_case"
  if o3k_check_storage_admission interrupted "$sia_case" vg-test pool o3k 2>/dev/null; then
    echo 'storage env without ownership.key was admitted' >&2; exit 1
  fi

  # Symlinked ownership.key -> refused even when symlink target is valid.
  sia_case="$sia_root/neg-symlink-key"
  sia_setup "$sia_case" pool-created
  target_key="$sia_root/real-key-target"
  printf '%064d' 0 | tr '0' c >"$target_key"
  chmod 0600 "$target_key"
  ln -s "$target_key" "$sia_case/storage/ownership.key"
  if o3k_check_storage_admission interrupted "$sia_case" vg-test pool o3k 2>/dev/null; then
    echo 'symlinked ownership.key was admitted' >&2; exit 1
  fi

  # Partial installation identity pair (identity without local trust key).
  sia_case="$sia_root/neg-identity-without-local-key"
  sia_setup "$sia_case" pool-created
  rm -f "$sia_case/installation-local.key"
  if o3k_check_storage_admission interrupted "$sia_case" vg-test pool o3k 2>/dev/null; then
    echo 'identity without installation-local.key was admitted' >&2; exit 1
  fi

  # ownership.key with unsafe mode (0644) fails key posture inside scope-digest.
  sia_case="$sia_root/neg-key-wrong-mode"
  sia_setup "$sia_case" pool-created
  printf '%064d' 0 | tr '0' d >"$sia_case/storage/ownership.key"
  chmod 0644 "$sia_case/storage/ownership.key"
  if o3k_check_storage_admission interrupted "$sia_case" vg-test pool o3k 2>/dev/null; then
    echo 'group/world-readable ownership.key was admitted' >&2; exit 1
  fi

  # Forged projection without ownership.key refuses via projection validation.
  sia_case="$sia_root/neg-projection-without-key"
  sia_setup "$sia_case" owned
  printf '{"forged":true}\n' >"$sia_case/storage/o3k-storage-scope-v1.json"
  if o3k_check_storage_admission interrupted "$sia_case" vg-test pool o3k 2>/dev/null; then
    echo 'unbacked scope projection was admitted' >&2; exit 1
  fi

  # Tampered installation identity signature refuses even without ownership.key.
  sia_case="$sia_root/neg-tampered-identity"
  sia_setup "$sia_case" pool-created
  python3 - "$sia_case/installation-identity.json" <<'PY'
import json, sys
p = sys.argv[1]
d = json.load(open(p))
d["payload"]["installation_id"] = "22222222-2222-4222-8222-222222222222"
open(p, "w").write(json.dumps(d))
PY
  if o3k_check_storage_admission interrupted "$sia_case" vg-test pool o3k 2>/dev/null; then
    echo 'tampered installation identity was admitted' >&2; exit 1
  fi
  echo "interrupted storage pre-key admission regression: PASS"
)

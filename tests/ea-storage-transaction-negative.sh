#!/usr/bin/env bash
# EA storage transaction negative matrix (ADR-0193 §4), portable, no root/LVM.
#
# The suite runs the installer's real transaction helper
# (packaging/ea-storage-admission.sh) against a STATEFUL FAKE at the command
# boundary: the fake models one disposable whole disk and its LVM objects in a
# state directory and answers lsblk/findmnt/blkid/wipefs/pvs/vgs/lvs
# plus pvcreate/vgcreate/lvcreate from that state. It can model partial side
# effects (a mutation that wrote state but reported failure = unknown outcome),
# process termination at every durable boundary, foreign state, and malformed
# or duplicated inspection output. The fake models the disk/LVM world only; it
# does not encode the installer's decisions, so these tests cannot pass by
# repeating implementation expectations.
#
# Coverage map (ADR-0193 §4):
#   1. missing/empty/duplicate/changed stable identity; replaced path; renamed
#      disk all fail before mutation;
#   2. concurrent installers serialize (busy, no inspection/mutation); an
#      external writer between preflight and mutation is detected;
#   3. partition/signature/mount/swap/PV/foreign-VG/duplicated/malformed state
#      is preserved byte-for-byte and rejected;
#   4. termination and unknown outcomes at every mutation and phase boundary:
#      recovery continues only from an exact observed state, never reissues a
#      possibly completed mutation, and never cleans up;
#   5. wrong/missing transaction tags, wrong UUID/name/type, extra membership,
#      changed artifact/identity, and stale phase fail closed;
#   6. no destructive capability exists in any install/retry path: no force
#      option, no pvremove/vgremove/lvremove/wipefs mutation, and no typed
#      rebuild action is reachable from the installer.
set -Eeuo pipefail
umask 077
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT/packaging/ea-storage-admission.sh"
export O3K_TRANSACTION_TESTING=1

WORK="$(mktemp -d)"
trap 'rm -rf -- "$WORK"' EXIT
FAKE_STATE="$WORK/fake-state"
FAKE_LOG="$WORK/fake-mutations.log"
FAKE_GATE="$WORK/fake-gate.fifo"
CONFIG_DIR="$WORK/etc/o3k"
DEVICE=/dev/vdb
VG=ea-vg
POOL=ea-pool
ARTIFACT="$(printf '%064d' 1)"
FOREIGN_ARTIFACT="$(printf '%064d' 2)"
INSTALL_ID=11111111-1111-4111-8111-111111111111
FOREIGN_INSTALL_ID=22222222-2222-4222-8222-222222222222
SITE_ID=33333333-3333-4333-8333-333333333333
FOREIGN_SITE_ID=44444444-4444-4444-8444-444444444444
DEV_T=8:16
SYSFS=/sys/devices/pci0000:00/block/vdb
US=$'\x1f'
export WORK
: >"$WORK/swaps"
mkdir -p "$WORK/holders"
o3k_storage_swap_path() { printf '%s/swaps' "$WORK"; }
o3k_storage_device_holders_path() { printf '%s/holders' "$WORK"; }

fail_case() { echo "FAIL: $1" >&2; exit 1; }
assert_rc() { [[ "$2" == "$3" ]] || fail_case "$1: rc=$2, want $3"; }
assert_grep_count() { # name file pattern count
  local got
  got="$(grep -Fc "$3" "$2" 2>/dev/null || true)"
  [[ "$got" == "$4" ]] || fail_case "$1: '$3' count=$got, want $4 (log: $(cat "$2" 2>/dev/null))"
}
snapshot_state() { (cd "$FAKE_STATE" && find . -type f | sort | xargs sha256sum) >"$1"; }
assert_state_preserved() { # name snap
  local now="$WORK/.snap-now"
  snapshot_state "$now"
  cmp -s "$2" "$now" || fail_case "$1: foreign state changed"
}
snapshot_config_state() {
  (cd "$CONFIG_DIR" && { find . -type f -print0 | sort -z | xargs -0 -r sha256sum; find . -type l -printf '%p -> %l\n' | sort; }) >"$1"
}
assert_config_state_preserved() { # name snap
  local now="$WORK/.snap-config-now"
  snapshot_config_state "$now"
  cmp -s "$2" "$now" || fail_case "$1: on-disk config/transaction state changed"
}
assert_no_mutations() { [[ ! -s "$FAKE_LOG" ]] || fail_case "$1: unexpected mutations: $(tr '\n' ' ' <"$FAKE_LOG")"; }

# --- stateful command-boundary fake -----------------------------------------

fake_next_uuid() {
  local c=1
  [[ -f "$FAKE_STATE/counter" ]] && c=$(( $(cat "$FAKE_STATE/counter") + 1 ))
  printf '%s' "$c" >"$FAKE_STATE/counter"
  printf 'i%05d-%04d-%04d-%04d-%04d-%04d-%06d' "$c" "$c" "$c" "$c" "$c" "$c" "$c"
}

o3k_storage_is_block_device() { [[ "$1" == "$DEVICE" ]]; }
o3k_storage_device_dev_t() {
  [[ "$1" == "$DEVICE" ]] || return 2
  cat "$FAKE_STATE/dev-t"
}
o3k_storage_device_sysfs_path() {
  [[ "$1" == "$DEV_T" ]] || return 2
  cat "$FAKE_STATE/sysfs"
}

fake_json_rows() { # kind fields [rows...]
  python3 - "$@" <<'PY'
import json, sys
kind = sys.argv[1]
fields = sys.argv[2].split(',')
rows = []
for raw in sys.argv[3:]:
    values = raw.split('\x1f')
    if len(values) != len(fields):
        raise SystemExit('bad fake report row')
    rows.append(dict(zip(fields, values)))
print(json.dumps({"report": [{kind: rows}]}, separators=(',', ':')))
PY
}

readlink() {
  if [[ "${1:-}" == "-f" || "${1:-}" == "-e" || "${1:-}" == "-m" ]]; then
    printf '%s\n' "${FAKE_READLINK_TARGET:-${!#}}"
    return 0
  fi
  command readlink "$@"
}

lsblk() {
  local field="" dev="" arg
  local -a args=("$@")
  local i
  for ((i = 0; i < ${#args[@]}; i++)); do
    arg="${args[$i]}"
    # Handle both `-o FIELD` and combined short flags ending in o (`-nrpo`).
    if [[ "$arg" == "-o" || ( "$arg" == -* && "$arg" != --* && "${arg: -1}" == "o" ) ]]; then
      field="${args[$((i + 1))]}"
    elif [[ "$arg" == "--" ]]; then
      dev="${args[$((i + 1))]}"
    fi
  done
  [[ -n "$dev" ]] || dev="${args[$(( ${#args[@]} - 1 ))]}"
  [[ "$dev" == "$DEVICE" ]] || return 1
  case "$field" in
    TYPE) cat "$FAKE_STATE/disk-type" ;;
    NAME) cat "$FAKE_STATE/disk-name" ;;
    *) echo "unexpected lsblk field: $field" >&2; return 99 ;;
  esac
}

o3k_storage_udev_data_path() {
  [[ "$1" == "$DEV_T" ]] || return 2
  printf '%s' "$FAKE_STATE/udev-data"
}

write_udev_data() {
  local serial wwn
  serial="$(cat "$FAKE_STATE/serial" 2>/dev/null || true)"
  wwn="$(cat "$FAKE_STATE/wwn" 2>/dev/null || true)"
  {
    printf 'S:disk/by-id/test\n'
    [[ -n "$serial" ]] && printf 'E:ID_SERIAL=%s\n' "$serial"
    [[ -n "$serial" && "${FAKE_DUP_SERIAL:-0}" == 1 ]] && printf 'E:ID_SERIAL=%s\n' "$serial"
    [[ -n "$wwn" ]] && printf 'E:ID_WWN=%s\n' "$wwn"
    printf 'E:ID_FS_VERSION=LVM2 001\n'
  } >"$FAKE_STATE/udev-data"
  return 0
}

findmnt() {
  local dev=""
  local -a args=("$@")
  local i
  for ((i = 0; i < ${#args[@]}; i++)); do
    [[ "${args[$i]}" == "-S" ]] && dev="${args[$((i + 1))]}"
  done
  [[ "$dev" == "$DEVICE" ]] || return 1
  local m
  m="$(cat "$FAKE_STATE/mount")"
  [[ -n "$m" ]] && printf '%s\n' "$m"
  [[ -n "$m" ]]
}

blkid() {
  local dev="${!#}"
  [[ "$dev" == "$DEVICE" ]] || return 2
  grep -q . "$FAKE_STATE/signatures" || return 2
  head -n 1 "$FAKE_STATE/signatures" | sed 's/^/TYPE=/'
  return 0
}

wipefs() {
  local dev="${!#}"
  [[ "$dev" == "$DEVICE" ]] || return 0
  cat "$FAKE_STATE/signatures"
  return 0
}

fake_select_vg=""
fake_select_lv=""
fake_parse_select() {
  fake_select_vg=""
  fake_select_lv=""
  local sel="$1"
  sel="${sel//\'/}"
  sel="${sel//\"/}"
  [[ "$sel" =~ vg_name=([^[:space:]\&]+) ]] && fake_select_vg="${BASH_REMATCH[1]}"
  [[ "$sel" =~ lv_name=([^[:space:]\&]+) ]] && fake_select_lv="${BASH_REMATCH[1]}"
  return 0
}

pvs() {
  local dev="" sel="" opts=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --devices) dev="$2"; shift 2 ;;
      --select) sel="$2"; shift 2 ;;
      --options) opts="$2"; shift 2 ;;
      *) shift ;;
    esac
  done
  [[ -z "${FAKE_PVS_RC:-}" ]] || return "$FAKE_PVS_RC"
  [[ -z "${FAKE_PVS_MALFORMED:-}" ]] || { printf 'garbage-not-a-report\n;;;\n'; return 0; }
  local pv_uuid pv_vg
  pv_uuid="$(cat "$FAKE_STATE/pv-uuid")"
  pv_vg="$(cat "$FAKE_STATE/pv-vg")"
  [[ -n "$pv_uuid" ]] || { fake_json_rows pv "$opts"; return 0; }
  [[ -z "$dev" || "$dev" == "$DEVICE" ]] || { fake_json_rows pv "$opts"; return 0; }
  if [[ -n "$sel" ]]; then
    fake_parse_select "$sel"
    [[ "$pv_vg" == "$fake_select_vg" ]] || { fake_json_rows pv "$opts"; return 0; }
  fi
  case "$opts" in
    pv_uuid)
      if [[ "${FAKE_PVS_DUP:-0}" == 1 ]]; then
        fake_json_rows pv "$opts" "$pv_uuid" "$pv_uuid"
      else
        fake_json_rows pv "$opts" "$pv_uuid"
      fi ;;
    pv_name)
      if [[ "${FAKE_PVS_DUP:-0}" == 1 ]]; then
        fake_json_rows pv "$opts" "$DEVICE" "$DEVICE"
      else
        fake_json_rows pv "$opts" "$DEVICE"
      fi ;;
    pv_name,vg_name,pv_uuid)
      if [[ "${FAKE_PVS_DUP:-0}" == 1 ]]; then
        fake_json_rows pv "$opts" "${DEVICE}${US}${pv_vg}${US}${pv_uuid}" "${DEVICE}${US}${pv_vg}${US}${pv_uuid}"
      else
        fake_json_rows pv "$opts" "${DEVICE}${US}${pv_vg}${US}${pv_uuid}"
      fi ;;
    pv_name,pv_uuid) fake_json_rows pv "$opts" "${DEVICE}${US}${pv_uuid}" ;;
    *) echo "unexpected pvs options: $opts" >&2; return 99 ;;
  esac
}

vgs() {
  local sel="" opts=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --select) sel="$2"; shift 2 ;;
      --options) opts="$2"; shift 2 ;;
      *) shift ;;
    esac
  done
  [[ -z "${FAKE_VGS_RC:-}" ]] || return "$FAKE_VGS_RC"
  [[ -z "${FAKE_VGS_MALFORMED:-}" ]] || { printf 'garbage-not-a-report\n;;;\n'; return 0; }
  local vg_uuid
  vg_uuid="$(cat "$FAKE_STATE/vg-uuid")"
  [[ -n "$vg_uuid" ]] || { fake_json_rows vg "$opts"; return 0; }
  if [[ -n "$sel" ]]; then
    fake_parse_select "$sel"
    [[ "$VG" == "$fake_select_vg" ]] || { fake_json_rows vg "$opts"; return 0; }
  fi
  local pv_count
  pv_count="$(wc -w <"$FAKE_STATE/vg-pvs" | tr -d ' ')"
  case "$opts" in
    vg_uuid) fake_json_rows vg "$opts" "$vg_uuid" ;;
    vg_name) fake_json_rows vg "$opts" "$VG" ;;
    vg_uuid,pv_count) fake_json_rows vg "$opts" "${vg_uuid}${US}${pv_count}" ;;
    vg_tags) fake_json_rows vg "$opts" "$(cat "$FAKE_STATE/vg-tags")" ;;
    *) echo "unexpected vgs options: $opts" >&2; return 99 ;;
  esac
}

lvs() {
  local sel="" opts=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --select) sel="$2"; shift 2 ;;
      --options) opts="$2"; shift 2 ;;
      *) shift ;;
    esac
  done
  [[ -z "${FAKE_LVS_RC:-}" ]] || return "$FAKE_LVS_RC"
  [[ -z "${FAKE_LVS_MALFORMED:-}" ]] || { printf 'garbage-not-a-report\n;;;\n'; return 0; }
  if [[ "$opts" == "lv_name,lv_active" ]]; then
    [[ -z "${FAKE_LVS_ACTIVE_RC:-}" ]] || return "$FAKE_LVS_ACTIVE_RC"
    [[ -z "${FAKE_LVS_ACTIVE_MALFORMED:-}" ]] || { printf 'garbage-not-a-report\n;;;\n'; return 0; }
  fi
  local lv_name lv_uuid lv_attr lv_active_state lv_active=""
  lv_name="$(cat "$FAKE_STATE/lv-name")"
  lv_uuid="$(cat "$FAKE_STATE/lv-uuid")"
  lv_attr="$(cat "$FAKE_STATE/lv-attr")"
  lv_active_state="$(cat "$FAKE_STATE/lv-active")"
  case "$lv_active_state" in
    "") lv_active="" ;;
    active) lv_active="active" ;;
    inactive) lv_active="" ;;
    *) echo "unexpected fake lv activation state: $lv_active_state" >&2; return 99 ;;
  esac
  [[ -n "$lv_name" ]] || { fake_json_rows lv "$opts"; return 0; }
  if [[ -n "$sel" ]]; then
    fake_parse_select "$sel"
    [[ "$VG" == "$fake_select_vg" ]] || { fake_json_rows lv "$opts"; return 0; }
    [[ -z "$fake_select_lv" || "$lv_name" == "$fake_select_lv" ]] || { fake_json_rows lv "$opts"; return 0; }
  fi
  case "$opts" in
    lv_uuid) fake_json_rows lv "$opts" "$lv_uuid" ;;
    lv_name) fake_json_rows lv "$opts" "$lv_name" ;;
    lv_name,lv_attr) fake_json_rows lv "$opts" "${lv_name}${US}${lv_attr}" ;;
    lv_name,vg_name,lv_uuid,lv_attr) fake_json_rows lv "$opts" "${lv_name}${US}${VG}${US}${lv_uuid}${US}${lv_attr}" ;;
    lv_name,lv_active)
      if [[ -n "${FAKE_LVS_ACTIVE_OVERRIDE+x}" ]]; then
        lv_active="$FAKE_LVS_ACTIVE_OVERRIDE"
      fi
      if [[ "${FAKE_LVS_ACTIVE_DUP:-0}" == 1 ]]; then
        fake_json_rows lv "$opts" "${lv_name}${US}${lv_active}" "${lv_name}${US}${lv_active}"
      elif [[ "${FAKE_LVS_ACTIVE_EXTRA:-0}" == 1 ]]; then
        fake_json_rows lv "$opts" "${lv_name}${US}${lv_active}" "foreign-lv${US}${lv_active}"
      else
        fake_json_rows lv "$opts" "${lv_name}${US}${lv_active}"
      fi ;;
    lv_tags) fake_json_rows lv "$opts" "$(cat "$FAKE_STATE/lv-tags")" ;;
    *) echo "unexpected lvs options: $opts" >&2; return 99 ;;
  esac
}

pvcreate() {
  printf 'pvcreate %s\n' "$*" >>"$FAKE_LOG"
  case "${FAKE_PVCREATE:-}" in
    fail) return 1 ;;
    slow) [[ -p "$FAKE_GATE" ]] && read -r _ <"$FAKE_GATE" ;;
  esac
  if grep -q . "$FAKE_STATE/signatures" || [[ -n "$(cat "$FAKE_STATE/pv-uuid")" ]]; then
    echo 'pvcreate: refusing existing signature or PV' >&2
    return 5
  fi
  printf '%s' "$(fake_next_uuid)" >"$FAKE_STATE/pv-uuid"
  : >"$FAKE_STATE/pv-vg"
  printf 'LVM2_member\n' >>"$FAKE_STATE/signatures"
  [[ "${FAKE_PVCREATE:-}" == partial ]] && return 1
  return 0
}

vgcreate_default() {
  printf 'vgcreate %s\n' "$*" >>"$FAKE_LOG"
  [[ "${FAKE_VGCREATE:-}" != fail ]] || return 1
  local -a tags=() args=()
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --addtag) tags+=("$2"); shift 2 ;;
      -*) shift ;;
      *) args+=("$1"); shift ;;
    esac
  done
  local vg_name="${args[0]}" dev="${args[1]}"
  [[ -n "$(cat "$FAKE_STATE/pv-uuid")" && -z "$(cat "$FAKE_STATE/pv-vg")" && "$dev" == "$DEVICE" ]] || {
    echo 'vgcreate: PV missing or already owned' >&2; return 5;
  }
  printf '%s' "$(fake_next_uuid)" >"$FAKE_STATE/vg-uuid"
  printf '%s' "$dev" >"$FAKE_STATE/vg-pvs"
  printf '%s' "$vg_name" >"$FAKE_STATE/pv-vg"
  local joined="" t
  for t in "${tags[@]}"; do joined="${joined:+${joined},}${t}"; done
  printf '%s' "$joined" >"$FAKE_STATE/vg-tags"
  [[ "${FAKE_VGCREATE:-}" == partial ]] && return 1
  return 0
}
vgcreate() { vgcreate_default "$@"; }

lvcreate() {
  printf 'lvcreate %s\n' "$*" >>"$FAKE_LOG"
  [[ "${FAKE_LVCREATE:-}" != fail ]] || return 1
  local -a tags=() args=()
  local name=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --addtag) tags+=("$2"); shift 2 ;;
      -n) name="$2"; shift 2 ;;
      -l) shift 2 ;;
      -*) shift ;;
      *) args+=("$1"); shift ;;
    esac
  done
  local vg_name="${args[$(( ${#args[@]} - 1 ))]}"
  [[ -n "$(cat "$FAKE_STATE/vg-uuid")" && -z "$(cat "$FAKE_STATE/lv-name")" \
    && "$(cat "$FAKE_STATE/pv-vg")" == "$vg_name" ]] || {
    echo 'lvcreate: VG missing or pool already exists' >&2; return 5;
  }
  printf '%s' "$name" >"$FAKE_STATE/lv-name"
  printf '%s' "$(fake_next_uuid)" >"$FAKE_STATE/lv-uuid"
  printf 'twi-a-tz--' >"$FAKE_STATE/lv-attr"
  printf 'active' >"$FAKE_STATE/lv-active"
  local joined="" t
  for t in "${tags[@]}"; do joined="${joined:+${joined},}${t}"; done
  printf '%s' "$joined" >"$FAKE_STATE/lv-tags"
  [[ "${FAKE_LVCREATE:-}" == partial ]] && return 1
  return 0
}

fake_add_tag() { # state-file tag
  local file="$1" tag="$2" current
  current="$(cat "$FAKE_STATE/$file")"
  [[ ",${current}," == *",${tag},"* ]] && return 0
  printf '%s' "${current:+${current},}${tag}" >"$FAKE_STATE/$file"
}

vgchange() {
  printf 'vgchange %s\n' "$*" >>"$FAKE_LOG"
  local tag="" vg_name="" deactivate=0 activate=0
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --addtag) tag="$2"; shift 2 ;;
      -an|--activate=n|--deactivate) deactivate=1; shift ;;
      -ay|--activate=y) activate=1; shift ;;
      --yes) shift ;;
      -*) shift ;;
      *) vg_name="$1"; shift ;;
    esac
  done
  [[ "$vg_name" == "$VG" && -n "$(cat "$FAKE_STATE/vg-uuid")" ]] || return 5
  if (( deactivate )); then
    [[ "${FAKE_VGCHANGE_DEACTIVATE_NOOP:-0}" != 1 ]] || return 0
    printf 'inactive' >"$FAKE_STATE/lv-active"
    return 0
  fi
  if (( activate )); then
    [[ -n "$(cat "$FAKE_STATE/lv-name")" ]] || return 5
    printf 'active' >"$FAKE_STATE/lv-active"
    return 0
  fi
  [[ -n "$tag" ]] || return 5
  fake_add_tag vg-tags "$tag"
}

lvchange() {
  printf 'lvchange %s\n' "$*" >>"$FAKE_LOG"
  local tag="" target=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --addtag) tag="$2"; shift 2 ;;
      -*) shift ;;
      *) target="$1"; shift ;;
    esac
  done
  [[ -n "$tag" && "$target" == "$VG/$POOL" && -n "$(cat "$FAKE_STATE/lv-uuid")" ]] || return 5
  fake_add_tag lv-tags "$tag"
}

lvremove() {
  printf 'lvremove %s\n' "$*" >>"$FAKE_LOG"
  local target=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --force|-f) return 95 ;;
      --yes) shift ;;
      --select) shift 2 ;;
      -*) shift ;;
      *) target="$1"; shift ;;
    esac
  done
  [[ "$target" == "$VG/$POOL" && "$(cat "$FAKE_STATE/lv-name")" == "$POOL" \
    && -n "$(cat "$FAKE_STATE/lv-uuid")" ]] || return 5
  : >"$FAKE_STATE/lv-name"; : >"$FAKE_STATE/lv-uuid"
  : >"$FAKE_STATE/lv-attr"; : >"$FAKE_STATE/lv-tags"; : >"$FAKE_STATE/lv-active"
}

vgremove() {
  printf 'vgremove %s\n' "$*" >>"$FAKE_LOG"
  local target=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --force|-f) return 95 ;;
      --yes) shift ;;
      --select) shift 2 ;;
      -*) shift ;;
      *) target="$1"; shift ;;
    esac
  done
  [[ "$target" == "$VG" && -n "$(cat "$FAKE_STATE/vg-uuid")" ]] || return 5
  # Real vgremove removes every LV contained in the volume group.
  : >"$FAKE_STATE/lv-name"; : >"$FAKE_STATE/lv-uuid"
  : >"$FAKE_STATE/lv-attr"; : >"$FAKE_STATE/lv-tags"; : >"$FAKE_STATE/lv-active"
  : >"$FAKE_STATE/vg-uuid"; : >"$FAKE_STATE/vg-pvs"
  : >"$FAKE_STATE/vg-tags"; : >"$FAKE_STATE/pv-vg"
}

pvremove() {
  printf 'pvremove %s\n' "$*" >>"$FAKE_LOG"
  local target=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --force|-f) return 95 ;;
      --yes) shift ;;
      --select) shift 2 ;;
      -*) shift ;;
      *) target="$1"; shift ;;
    esac
  done
  [[ "$target" == "$DEVICE" && -n "$(cat "$FAKE_STATE/pv-uuid")" \
    && -z "$(cat "$FAKE_STATE/vg-uuid")" ]] || return 5
  : >"$FAKE_STATE/pv-uuid"
  grep -Fxv LVM2_member "$FAKE_STATE/signatures" >"$FAKE_STATE/signatures.new" || true
  mv -f "$FAKE_STATE/signatures.new" "$FAKE_STATE/signatures"
}

# --- fixtures ----------------------------------------------------------------

reset_fake() {
  rm -rf "$FAKE_STATE"
  mkdir -p "$FAKE_STATE"
  printf 'disk' >"$FAKE_STATE/disk-type"
  printf '%s' "$DEVICE" >"$FAKE_STATE/disk-name"
  : >"$FAKE_STATE/mount"
  : >"$FAKE_STATE/signatures"
  printf 'TESTDISK0001' >"$FAKE_STATE/serial"
  : >"$FAKE_STATE/wwn"
  printf '%s' "$DEV_T" >"$FAKE_STATE/dev-t"
  printf '%s' "$SYSFS" >"$FAKE_STATE/sysfs"
  : >"$FAKE_STATE/pv-uuid" : >"$FAKE_STATE/pv-vg"
  : >"$FAKE_STATE/vg-uuid" : >"$FAKE_STATE/vg-pvs"
  : >"$FAKE_STATE/lv-name" : >"$FAKE_STATE/lv-uuid" : >"$FAKE_STATE/lv-attr"
  : >"$FAKE_STATE/lv-active"
  : >"$FAKE_STATE/vg-tags" : >"$FAKE_STATE/lv-tags"
  : >"$FAKE_STATE/counter"
  : >"$FAKE_LOG"
  unset FAKE_PVCREATE FAKE_VGCREATE FAKE_LVCREATE FAKE_PVS_RC FAKE_VGS_RC FAKE_LVS_RC \
    FAKE_PVS_MALFORMED FAKE_PVS_DUP FAKE_DUP_SERIAL FAKE_READLINK_TARGET FAKE_FAULT_AT \
    FAKE_VGS_MALFORMED FAKE_LVS_MALFORMED \
    FAKE_VGCHANGE_DEACTIVATE_NOOP FAKE_LVS_ACTIVE_RC FAKE_LVS_ACTIVE_MALFORMED \
    FAKE_LVS_ACTIVE_OVERRIDE FAKE_LVS_ACTIVE_DUP FAKE_LVS_ACTIVE_EXTRA || true
  write_udev_data
}

write_identity() { # installation_id [site_id] [artifact]
  local installation_id="$1" site_id="${2:-$SITE_ID}" artifact="${3:-$ARTIFACT}"
  python3 "$ROOT/tests/ea_fixture.py" write-identity \
    "$CONFIG_DIR" "$installation_id" "$site_id" "$artifact"
}

fresh_config() {
  rm -rf "$CONFIG_DIR"
  mkdir -p "$CONFIG_DIR/storage"
  write_identity "$INSTALL_ID"
  printf '%064d' 0 | tr '0' 'a' >"$CONFIG_DIR/storage/ownership.key"
  chmod 0600 "$CONFIG_DIR/storage/ownership.key"
}

storage_fault_phase() {
  [[ -z "${FAKE_FAULT_AT:-}" || "${FAKE_FAULT_AT:-}" != "$1" ]] && return 0
  exit 97
}

run_execute() { # mode -> rc on stdout
  local rc=0
  ( o3k_storage_transaction_execute "$CONFIG_DIR" "$DEVICE" "$VG" "$POOL" "$ARTIFACT" "$1" ) || rc=$?
  printf '%s' "$rc"
}

run_own() {
  local rc=0
  ( o3k_storage_transaction_own "$CONFIG_DIR/storage/.transaction" "$DEVICE" "$VG" "$POOL" ) || rc=$?
  printf '%s' "$rc"
}

run_apply_scope_tags() {
  local rc=0
  ( o3k_storage_transaction_apply_scope_tags "$CONFIG_DIR" o3k ) || rc=$?
  printf '%s' "$rc"
}

run_teardown_owned() {
  local rc=0
  ( o3k_storage_transaction_teardown_owned "$CONFIG_DIR" "$DEVICE" "$VG" "$POOL" ) || rc=$?
  printf '%s' "$rc"
}

run_teardown_partial() {
  local rc=0
  ( o3k_storage_transaction_teardown_partial "$CONFIG_DIR" "$DEVICE" "$VG" "$POOL" o3k ) || rc=$?
  printf '%s' "$rc"
}

owned_setup() {
  reset_fake
  fresh_config
  assert_rc "owned setup execute" "$(run_execute fresh)" 0
  apply_scope_tags
  assert_rc "owned setup own" "$(run_own)" 0
  o3k_storage_scope_projection_publish "$CONFIG_DIR" "$(tx_file)" o3k \
    || fail_case "owned setup projection"
}

tx_attempt_file_count() {
  find "$CONFIG_DIR/storage/.transaction" -maxdepth 1 -type f \
    \( -name 'attempt-*.intent' -o -name 'attempt-*.record' \) | wc -l | tr -d ' '
}

assert_no_force_in_log() {
  if grep -Eq -- '(^| )(-f|--force)( |$)' "$FAKE_LOG"; then
    fail_case "$1: unexpected force option: $(cat "$FAKE_LOG")"
  fi
}

apply_scope_tags() {
  local rc=0
  o3k_storage_transaction_apply_scope_tags "$CONFIG_DIR" o3k || rc=$?
  [[ "$rc" == 0 ]] || fail_case "scope tags: helper rc=$rc"
}

tx_file() { printf '%s' "$CONFIG_DIR/storage/.transaction/o3k-storage-transaction"; }
tx_phase() { sed -n 's/^phase=//p' "$(tx_file)"; }
tx_id() { sed -n 's/^transaction_id=//p' "$(tx_file)"; }
attempt_files() { find "$CONFIG_DIR/storage/.transaction" -name "attempt-*.${1:?}" | wc -l; }

# --- §4 control: a full fresh transaction reaches owned exactly -------------

reset_fake
fresh_config
assert_rc "control execute" "$(run_execute fresh)" 0
apply_scope_tags
assert_rc "control own" "$(run_own)" 0
[[ "$(tx_phase)" == owned ]] || fail_case "control: phase=$(tx_phase)"
assert_grep_count "control" "$FAKE_LOG" "pvcreate " 1
assert_grep_count "control" "$FAKE_LOG" "vgcreate " 1
assert_grep_count "control" "$FAKE_LOG" "lvcreate " 1
grep -Fq -- "--addtag o3k_tx_$(tx_id)" "$FAKE_LOG" || fail_case "control: vgcreate lacks transaction tag"
[[ "$(attempt_files intent)" == 5 ]] || fail_case "control: intent count=$(attempt_files intent)"
[[ "$(attempt_files record)" == 5 ]] || fail_case "control: record count=$(attempt_files record)"
grep -Fqx "attempt_seq=5" "$(tx_file)" || fail_case "control: attempt_seq missing"
[[ "$(stat -c '%a' "$CONFIG_DIR/storage/.transaction")" == 700 ]] || fail_case "control: .transaction mode"
[[ -f "$CONFIG_DIR/storage/.transaction/o3k-storage-transaction.lock" ]] || fail_case "control: lock missing"
# Re-running a completed transaction must converge without re-mutation or a
# new attempt/record. Ownership retry is idempotent once phase=owned.
: >"$FAKE_LOG"
assert_rc "control rerun execute" "$(run_execute existing)" 0
files_before_rerun="$(find "$CONFIG_DIR/storage/.transaction" -maxdepth 1 -type f -printf '%f\n' | sort)"
assert_rc "control rerun own" "$(run_own)" 0
files_after_rerun="$(find "$CONFIG_DIR/storage/.transaction" -maxdepth 1 -type f -printf '%f\n' | sort)"
[[ "$files_before_rerun" == "$files_after_rerun" ]] || fail_case "control rerun own created files"
assert_no_mutations "control rerun"
[[ "$(attempt_files record)" == 5 ]] || fail_case "control rerun: unexpected owned attempt"
[[ "$(attempt_files intent)" == 5 ]] || fail_case "control rerun: unexpected owned intent"

# --- §4.1 stable identity and path negatives ---------------------------------

reset_fake; fresh_config
: >"$FAKE_STATE/serial"
write_udev_data
assert_rc "missing serial" "$(run_execute fresh)" 2
assert_no_mutations "missing serial"

reset_fake; fresh_config
# Empty identity value in the exact udev database record format.
printf 'E:ID_SERIAL=\n' >"$FAKE_STATE/udev-data"
assert_rc "empty serial" "$(run_execute fresh)" 2
assert_no_mutations "empty serial"

reset_fake; fresh_config
FAKE_DUP_SERIAL=1
write_udev_data
assert_rc "duplicate serial" "$(run_execute fresh)" 2
assert_no_mutations "duplicate serial"

reset_fake; fresh_config
printf 'X:malformed\nE:ID_SERIAL=TESTDISK0001\n' >"$FAKE_STATE/udev-data"
assert_rc "malformed udev record" "$(run_execute fresh)" 2
assert_no_mutations "malformed udev record"

reset_fake; fresh_config
FAKE_READLINK_TARGET=/dev/vdc
assert_rc "replaced path target" "$(run_execute fresh)" 2
assert_no_mutations "replaced path target"

reset_fake; fresh_config
printf '/dev/vdc' >"$FAKE_STATE/disk-name"
assert_rc "renamed disk" "$(run_execute fresh)" 2
assert_no_mutations "renamed disk"

# Changed identity on continuation: the exact transaction-bound identity must
# match the live device before any further mutation.
reset_fake; fresh_config
assert_rc "identity setup" "$(run_execute fresh)" 0
: >"$FAKE_LOG"
printf 'TESTDISK0002' >"$FAKE_STATE/serial"
write_udev_data
snapshot_state "$WORK/.snap-ident"
assert_rc "changed serial resume" "$(run_execute interrupted)" 2
assert_no_mutations "changed serial resume"
assert_state_preserved "changed serial resume" "$WORK/.snap-ident"

# --- §4.2 concurrency and external-writer race -------------------------------

# Concurrent O3K installers: the second invocation receives busy and performs
# no inspection of the transaction-owned LVM state and no mutation.
reset_fake; fresh_config
mkfifo "$FAKE_GATE"
FAKE_PVCREATE=slow
( run_execute fresh >"$WORK/.bg-rc" 2>"$WORK/.bg-err" ) &
bg_pid=$!
# Wait until the first installer holds the lock and blocks in pvcreate.
for _ in $(seq 1 200); do
  [[ -s "$FAKE_LOG" ]] && break
  sleep 0.05
done
[[ -s "$FAKE_LOG" ]] || fail_case "concurrency: first installer did not reach pvcreate"
log_lines_before="$(wc -l <"$FAKE_LOG")"
assert_rc "concurrent second installer" "$(run_execute interrupted)" 3
[[ "$(wc -l <"$FAKE_LOG")" == "$log_lines_before" ]] || fail_case "concurrent second installer inspected LVM: $(cat "$FAKE_LOG")"
printf 'go\n' >"$FAKE_GATE"
wait "$bg_pid" || fail_case "concurrency: first installer failed: $(cat "$WORK/.bg-err")"
[[ "$(cat "$WORK/.bg-rc")" == 0 ]] || fail_case "concurrency: first installer rc=$(cat "$WORK/.bg-rc")"
rm -f "$FAKE_GATE"
assert_grep_count "concurrency first" "$FAKE_LOG" "pvcreate " 1
assert_grep_count "concurrency first" "$FAKE_LOG" "vgcreate " 1
assert_grep_count "concurrency first" "$FAKE_LOG" "lvcreate " 1

# External writer between preflight and mutation: the post-lock recheck sees
# the new signature and stops before pvcreate.
reset_fake; fresh_config
o3k_check_raw_storage_device "$DEVICE" || fail_case "race: preflight unexpectedly failed"
printf 'ext4\n' >"$FAKE_STATE/signatures"
snapshot_state "$WORK/.snap-race"
assert_rc "external writer race" "$(run_execute fresh)" 2
assert_no_mutations "external writer race"
assert_state_preserved "external writer race" "$WORK/.snap-race"

# --- §4.3 foreign/ambiguous state is preserved and rejected ------------------

for sig in partition signature mount swap existing-pv; do
  reset_fake; fresh_config
  case "$sig" in
    partition) printf 'part' >"$FAKE_STATE/disk-type" ;;
    signature) printf 'ext4\n' >"$FAKE_STATE/signatures" ;;
    mount) printf '/data' >"$FAKE_STATE/mount" ;;
    swap) printf '[SWAP]' >"$FAKE_STATE/mount" ;;
    existing-pv) printf 'i00001-0001-0001-0001-0001-000001' >"$FAKE_STATE/pv-uuid" ;;
  esac
  snapshot_state "$WORK/.snap-foreign"
  assert_rc "foreign $sig" "$(run_execute fresh)" 2
  assert_no_mutations "foreign $sig"
  assert_state_preserved "foreign $sig" "$WORK/.snap-foreign"
done

# Raw unclaimed disk admission rejects /proc/swaps use and any sysfs holder
# before the first PV mutation; an owned continuation rejects swap use but
# accepts the thin pool's own device-mapper holders.
reset_fake; fresh_config
printf 'Filename\tType\tSize\tUsed\tPriority\n/dev/vdb\tpartition\t1024\t0\t-2\n' >"$WORK/swaps"
snapshot_state "$WORK/.snap-swapuse"
assert_rc "raw disk swap use" "$(run_execute fresh)" 2
assert_no_mutations "raw disk swap use"
assert_state_preserved "raw disk swap use" "$WORK/.snap-swapuse"
: >"$WORK/swaps"

reset_fake; fresh_config
: >"$WORK/holders/dm-0"
snapshot_state "$WORK/.snap-holder"
assert_rc "raw disk holder" "$(run_execute fresh)" 2
assert_no_mutations "raw disk holder"
assert_state_preserved "raw disk holder" "$WORK/.snap-holder"
rm -f -- "$WORK/holders/dm-0"

reset_fake; fresh_config
assert_rc "holder continuation setup" "$(run_execute fresh)" 0
: >"$WORK/holders/dm-0"
: >"$FAKE_LOG"
assert_rc "owned continuation accepts own holders" "$(run_execute existing)" 0
assert_no_mutations "owned continuation accepts own holders"
printf 'Filename\tType\tSize\tUsed\tPriority\n/dev/vdb\tpartition\t1024\t0\t-2\n' >"$WORK/swaps"
snapshot_state "$WORK/.snap-ownedswap"
assert_rc "owned continuation rejects swap" "$(run_execute existing)" 2
assert_no_mutations "owned continuation rejects swap"
assert_state_preserved "owned continuation rejects swap" "$WORK/.snap-ownedswap"
: >"$WORK/swaps"
rm -f -- "$WORK/holders/dm-0"

# Foreign VG already holding the expected name (owned by another device):
# never adopted, never retagged; the installer's own blank-disk PV is the
# only legitimate write before the collision is detected pre-vgcreate.
reset_fake; fresh_config
printf 'i00009-0009-0009-0009-0009-000009' >"$FAKE_STATE/vg-uuid"
snapshot_state "$WORK/.snap-vgname"
assert_rc "foreign vg name collision" "$(run_execute fresh)" 2
assert_grep_count "foreign vg name collision" "$FAKE_LOG" "vgcreate " 0
assert_grep_count "foreign vg name collision" "$FAKE_LOG" "lvcreate " 0
[[ "$(cat "$FAKE_STATE/vg-uuid")" == 'i00009-0009-0009-0009-0009-000009' ]] || fail_case "foreign vg name collision: foreign VG changed"

# Failed inspection is unknown, never blank: no mutation, state preserved.
reset_fake; fresh_config
FAKE_PVS_RC=7
snapshot_state "$WORK/.snap-pvsfail"
assert_rc "pvs failure" "$(run_execute fresh)" 2
assert_no_mutations "pvs failure"
assert_state_preserved "pvs failure" "$WORK/.snap-pvsfail"

reset_fake; fresh_config
FAKE_PVS_MALFORMED=1
assert_rc "malformed pvs" "$(run_execute fresh)" 2
assert_no_mutations "malformed pvs"

# Failed or unparseable vgs/lvs inspection during an owned/interrupted resume
# is unknown state: fail closed before any LVM mutation and preserve state.
for spec in FAKE_VGS_RC=7 FAKE_VGS_MALFORMED=1 FAKE_LVS_RC=9 FAKE_LVS_MALFORMED=1; do
  reset_fake; fresh_config
  assert_rc "inspection setup $spec" "$(run_execute fresh)" 0
  snapshot_state "$WORK/.snap-inspect"
  snapshot_config_state "$WORK/.snap-config-inspect"
  : >"$FAKE_LOG"
  assert_rc "failed resume inspection $spec" "$( ( export "$spec"; run_execute interrupted ) )" 2
  assert_no_mutations "failed resume inspection $spec"
  assert_state_preserved "failed resume inspection $spec" "$WORK/.snap-inspect"
  assert_config_state_preserved "failed resume inspection $spec" "$WORK/.snap-config-inspect"
done

# Duplicate rows are ambiguous, never empty.
reset_fake; fresh_config
printf 'i00001-0001-0001-0001-0001-000001' >"$FAKE_STATE/pv-uuid"
FAKE_PVS_DUP=1
assert_rc "duplicate pvs rows" "$(run_execute fresh)" 2
assert_no_mutations "duplicate pvs rows"

# Extra membership in the created VG stops the transaction before lvcreate.
reset_fake; fresh_config
FAKE_VGCREATE=multi-pv
vgcreate() {
  printf 'vgcreate %s\n' "$*" >>"$FAKE_LOG"
  local -a tags=() args=()
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --addtag) tags+=("$2"); shift 2 ;;
      -*) shift ;;
      *) args+=("$1"); shift ;;
    esac
  done
  printf '%s' "$(fake_next_uuid)" >"$FAKE_STATE/vg-uuid"
  printf '%s /dev/vdc' "$DEVICE" >"$FAKE_STATE/vg-pvs"
  printf '%s' "${args[0]}" >"$FAKE_STATE/pv-vg"
  : >"$FAKE_STATE/vg-tags"
  local t
  for t in "${tags[@]}"; do printf '%s,' "$t" >>"$FAKE_STATE/vg-tags"; done
  return 0
}
assert_rc "extra vg member" "$(run_execute fresh)" 2
assert_grep_count "extra vg member" "$FAKE_LOG" "lvcreate " 0
vgcreate() { vgcreate_default "$@"; }

# --- §4.4 termination and unknown outcomes at every boundary -----------------

for boundary in disk-selected tag-before-mutation pv-created vg-created pool-created; do
  reset_fake; fresh_config
  FAKE_FAULT_AT="$boundary"
  rc="$(run_execute fresh)"
  [[ "$rc" == 97 ]] || fail_case "terminate at $boundary: rc=$rc"
  FAKE_FAULT_AT=""
  assert_rc "resume after $boundary" "$(run_execute interrupted)" 0
  apply_scope_tags
  assert_rc "own after $boundary" "$(run_own)" 0
  [[ "$(tx_phase)" == owned ]] || fail_case "resume after $boundary: phase=$(tx_phase)"
  # No possibly-completed mutation was reissued across the restart.
  assert_grep_count "resume after $boundary" "$FAKE_LOG" "pvcreate " 1
  assert_grep_count "resume after $boundary" "$FAKE_LOG" "vgcreate " 1
  assert_grep_count "resume after $boundary" "$FAKE_LOG" "lvcreate " 1
done

# Termination at the owned boundary: the owned phase record is authoritative;
# a retry observes it and converges without new LVM mutations or new attempts.
reset_fake; fresh_config
assert_rc "owned setup execute" "$(run_execute fresh)" 0
apply_scope_tags
: >"$FAKE_LOG"
FAKE_FAULT_AT=owned
rc="$(run_own)"
[[ "$rc" == 97 ]] || fail_case "terminate at owned: rc=$rc"
FAKE_FAULT_AT=""
files_before_owned_retry="$(find "$CONFIG_DIR/storage/.transaction" -maxdepth 1 -type f -printf '%f\n' | sort)"
: >"$FAKE_LOG"
assert_rc "retry after owned termination" "$(run_execute existing)" 0
assert_no_mutations "retry after owned termination"
assert_rc "own after owned termination" "$(run_own)" 0
files_after_owned_retry="$(find "$CONFIG_DIR/storage/.transaction" -maxdepth 1 -type f -printf '%f\n' | sort)"
[[ "$files_before_owned_retry" == "$files_after_owned_retry" ]] || fail_case "own retry after owned termination created files"
assert_no_mutations "own after owned termination"
[[ "$(tx_phase)" == owned ]] || fail_case "owned retry: phase=$(tx_phase)"

# Unknown outcomes: the mutation wrote state but the result is lost. Recovery
# must fail closed, must not reissue the mutation, and must not clean up.
reset_fake; fresh_config
FAKE_PVCREATE=partial
assert_rc "unknown pvcreate" "$(run_execute fresh)" 2
assert_grep_count "unknown pvcreate" "$FAKE_LOG" "pvcreate " 1
FAKE_PVCREATE=
snapshot_state "$WORK/.snap-partial-pv"
assert_rc "resume after unknown pvcreate" "$(run_execute interrupted)" 2
assert_grep_count "resume after unknown pvcreate" "$FAKE_LOG" "pvcreate " 1
assert_grep_count "resume after unknown pvcreate" "$FAKE_LOG" "vgcreate " 0
assert_state_preserved "resume after unknown pvcreate" "$WORK/.snap-partial-pv"

reset_fake; fresh_config
FAKE_VGCREATE=partial
assert_rc "unknown vgcreate" "$(run_execute fresh)" 2
assert_grep_count "unknown vgcreate" "$FAKE_LOG" "vgcreate " 1
FAKE_VGCREATE=
assert_rc "resume after unknown vgcreate" "$(run_execute interrupted)" 2
assert_grep_count "resume after unknown vgcreate" "$FAKE_LOG" "vgcreate " 1
assert_grep_count "resume after unknown vgcreate" "$FAKE_LOG" "lvcreate " 0

reset_fake; fresh_config
FAKE_LVCREATE=partial
assert_rc "unknown lvcreate" "$(run_execute fresh)" 2
assert_grep_count "unknown lvcreate" "$FAKE_LOG" "lvcreate " 1
FAKE_LVCREATE=
assert_rc "resume after unknown lvcreate" "$(run_execute interrupted)" 2
assert_grep_count "resume after unknown lvcreate" "$FAKE_LOG" "lvcreate " 1

# Scope-tag helper interruption points: each leaves a durable intent/record
# chain that converges without reissuing an already-completed mutation.
for fault in tag-before-intent tag-after-intent tag-after-mutation tag-after-record; do
  reset_fake; fresh_config
  assert_rc "scope fault setup $fault" "$(run_execute fresh)" 0
  : >"$FAKE_LOG"
  FAKE_FAULT_AT="$fault"
  rc="$(run_apply_scope_tags)"
  [[ "$rc" == 97 ]] || fail_case "scope tag fault $fault: rc=$rc"
  FAKE_FAULT_AT=""
  assert_rc "scope tag recover $fault" "$(run_apply_scope_tags)" 0
  [[ "$(tx_phase)" == pool-created ]] || fail_case "scope tag recovery $fault: phase=$(tx_phase)"
  [[ "$(grep -c -- '--addtag o3k_storage_' "$FAKE_LOG" || true)" == 1 ]] || fail_case "scope fault $fault: VG scope mutation count=$(grep -c -- '--addtag o3k_storage_' "$FAKE_LOG" || true)"
  [[ "$(grep -c -- '--addtag o3k_pool_' "$FAKE_LOG" || true)" == 1 ]] || fail_case "scope fault $fault: pool scope mutation count=$(grep -c -- '--addtag o3k_pool_' "$FAKE_LOG" || true)"
  assert_rc "scope tag own $fault" "$(run_own)" 0
  [[ "$(tx_phase)" == owned ]] || fail_case "scope tag own $fault: phase=$(tx_phase)"
done

# Tags alone do not authorize ownership: missing or forged installation scope
# markers fail closed even when transaction tags look plausible.
reset_fake; fresh_config
assert_rc "missing scope own setup" "$(run_execute fresh)" 0
: >"$FAKE_LOG"
assert_rc "missing scope markers own" "$(run_own)" 2
assert_no_mutations "missing scope markers own"

reset_fake; fresh_config
assert_rc "forged scope setup" "$(run_execute fresh)" 0
apply_scope_tags
: >"$FAKE_LOG"
printf ',o3k_storage_forged' >>"$FAKE_STATE/vg-tags"
assert_rc "forged vg scope marker" "$(run_execute interrupted)" 2
assert_no_mutations "forged vg scope marker"

reset_fake; fresh_config
assert_rc "forged pool scope setup" "$(run_execute fresh)" 0
apply_scope_tags
: >"$FAKE_LOG"
printf ',o3k_pool_forged' >>"$FAKE_STATE/lv-tags"
assert_rc "forged pool scope marker" "$(run_execute interrupted)" 2
assert_no_mutations "forged pool scope marker"

# Continuations reject changed installation/site authority, changed device
# dev_t/sysfs binding, and a different VG or thin-pool retry target.
reset_fake; fresh_config
assert_rc "identity mismatch setup" "$(run_execute fresh)" 0
: >"$FAKE_LOG"
write_identity "$FOREIGN_INSTALL_ID"
assert_rc "changed installation identity" "$(run_execute interrupted)" 2
assert_no_mutations "changed installation identity"
write_identity "$INSTALL_ID" "$FOREIGN_SITE_ID"
assert_rc "changed site identity" "$(run_execute interrupted)" 2
assert_no_mutations "changed site identity"
reset_fake; fresh_config
assert_rc "device binding setup" "$(run_execute fresh)" 0
: >"$FAKE_LOG"
printf '8:32' >"$FAKE_STATE/dev-t"
assert_rc "changed device dev_t" "$(run_execute interrupted)" 2
assert_no_mutations "changed device dev_t"
printf '%s' "$DEV_T" >"$FAKE_STATE/dev-t"
printf '/sys/devices/pci0000:00/block/vdc' >"$FAKE_STATE/sysfs"
assert_rc "changed device sysfs" "$(run_execute interrupted)" 2
assert_no_mutations "changed device sysfs"
reset_fake; fresh_config
assert_rc "retry scope setup" "$(run_execute fresh)" 0
: >"$FAKE_LOG"
rc=0
( o3k_storage_transaction_execute "$CONFIG_DIR" "$DEVICE" unrelated-vg "$POOL" "$ARTIFACT" interrupted ) || rc=$?
[[ "$rc" == 2 ]] || fail_case "unrelated VG retry: rc=$rc"
assert_no_mutations "unrelated VG retry"
rc=0
( o3k_storage_transaction_execute "$CONFIG_DIR" "$DEVICE" "$VG" unrelated-pool "$ARTIFACT" interrupted ) || rc=$?
[[ "$rc" == 2 ]] || fail_case "unrelated thin-pool retry: rc=$rc"
assert_no_mutations "unrelated thin-pool retry"

# --- §4.5 tag/UUID/name/type/membership/identity/phase mismatches ------------

reset_fake; fresh_config
assert_rc "tags setup" "$(run_execute fresh)" 0
: >"$FAKE_LOG"
: >"$FAKE_STATE/vg-tags"
snapshot_state "$WORK/.snap-tagstrip"
assert_rc "stripped vg tag resume" "$(run_execute interrupted)" 2
assert_no_mutations "stripped vg tag resume"
assert_state_preserved "stripped vg tag resume" "$WORK/.snap-tagstrip"

reset_fake; fresh_config
assert_rc "forged tag setup" "$(run_execute fresh)" 0
: >"$FAKE_LOG"
printf 'o3k_tx_forged,o3k_inst_forged' >"$FAKE_STATE/vg-tags"
assert_rc "forged vg tag resume" "$(run_execute interrupted)" 2
assert_no_mutations "forged vg tag resume"

reset_fake; fresh_config
assert_rc "wrong uuid setup" "$(run_execute fresh)" 0
: >"$FAKE_LOG"
pv_uuid_orig="$(sed -n 's/^pv_uuid=//p' "$(tx_file)")"
# Same native grammar, different value: continuation must fail on the mismatch.
sed -i "s/^pv_uuid=.*/pv_uuid=i99999-9999-9999-9999-9999-9999-999999/" "$(tx_file)"
assert_rc "wrong pv uuid resume" "$(run_execute interrupted)" 2
assert_no_mutations "wrong pv uuid resume"
sed -i "s/^pv_uuid=.*/pv_uuid=$pv_uuid_orig/" "$(tx_file)"

# Live native object replacement: tags, names, and transaction record stay
# valid, but the observed PV/VG/thin-pool UUID differs from the recorded UUID.
alt_live_uuid='i77777-7777-7777-7777-7777-7777-777777'
for uuid_file in pv-uuid vg-uuid lv-uuid; do
  reset_fake; fresh_config
  assert_rc "live uuid setup $uuid_file" "$(run_execute fresh)" 0
  : >"$FAKE_LOG"
  printf '%s\n' "$alt_live_uuid" >"$FAKE_STATE/$uuid_file"
  snapshot_state "$WORK/.snap-live-$uuid_file"
  snapshot_config_state "$WORK/.snap-config-live-$uuid_file"
  assert_rc "live $uuid_file mismatch resume" "$(run_execute interrupted)" 2
  assert_no_mutations "live $uuid_file mismatch resume"
  assert_state_preserved "live $uuid_file mismatch resume" "$WORK/.snap-live-$uuid_file"
  assert_config_state_preserved "live $uuid_file mismatch resume" "$WORK/.snap-config-live-$uuid_file"
done

# Durable transaction UUID fields for VG and thin pool are likewise bound to
# the live native objects (pv_uuid record tamper is covered above).
alt_tx_uuid='i88888-8888-8888-8888-8888-8888-888888'
for field in vg_uuid pool_uuid; do
  reset_fake; fresh_config
  assert_rc "record uuid setup $field" "$(run_execute fresh)" 0
  : >"$FAKE_LOG"
  sed -i "s/^${field}=.*/${field}=$alt_tx_uuid/" "$(tx_file)"
  snapshot_state "$WORK/.snap-rec-$field"
  snapshot_config_state "$WORK/.snap-config-rec-$field"
  assert_rc "record $field mismatch resume" "$(run_execute interrupted)" 2
  assert_no_mutations "record $field mismatch resume"
  assert_state_preserved "record $field mismatch resume" "$WORK/.snap-rec-$field"
  assert_config_state_preserved "record $field mismatch resume" "$WORK/.snap-config-rec-$field"
done

reset_fake; fresh_config
assert_rc "artifact setup" "$(run_execute fresh)" 0
: >"$FAKE_LOG"
rc=0
( o3k_storage_transaction_execute "$CONFIG_DIR" "$DEVICE" "$VG" "$POOL" "$FOREIGN_ARTIFACT" interrupted ) || rc=$?
[[ "$rc" == 2 ]] || fail_case "changed artifact resume: rc=$rc"
assert_no_mutations "changed artifact resume"

reset_fake; fresh_config
assert_rc "phase regression setup" "$(run_execute fresh)" 0
: >"$FAKE_LOG"
sed -i 's/^phase=pool-created/phase=pv-created/' "$(tx_file)"
assert_rc "stale phase resume" "$(run_execute interrupted)" 2
assert_no_mutations "stale phase resume"

# The lock file is never auto-broken: a stale lock from a dead process is
# simply acquired; a replaced, symlinked, missing, or permission-invalid lock
# fails closed once a transaction exists.
reset_fake; fresh_config
assert_rc "lock acquire execute" "$(run_execute fresh)" 0
chmod 0644 "$CONFIG_DIR/storage/.transaction/o3k-storage-transaction.lock"
assert_rc "permission-invalid lock" "$(run_execute interrupted)" 2
chmod 0600 "$CONFIG_DIR/storage/.transaction/o3k-storage-transaction.lock"
rm -f "$CONFIG_DIR/storage/.transaction/o3k-storage-transaction.lock"
assert_rc "missing lock with existing transaction" "$(run_execute interrupted)" 2
[[ ! -e "$CONFIG_DIR/storage/.transaction/o3k-storage-transaction.lock" ]] || fail_case "missing lock must not be recreated on a continuation"
ln -s /tmp "$CONFIG_DIR/storage/.transaction/o3k-storage-transaction.lock"
assert_rc "symlink lock resume" "$(run_execute interrupted)" 2
[[ -L "$CONFIG_DIR/storage/.transaction/o3k-storage-transaction.lock" ]] || fail_case "symlink lock was followed"
rm -f "$CONFIG_DIR/storage/.transaction/o3k-storage-transaction.lock"
mkdir "$CONFIG_DIR/storage/.transaction/o3k-storage-transaction.lock"
assert_rc "directory lock resume" "$(run_execute interrupted)" 2
[[ -d "$CONFIG_DIR/storage/.transaction/o3k-storage-transaction.lock" && ! -L "$CONFIG_DIR/storage/.transaction/o3k-storage-transaction.lock" ]] || fail_case "directory lock was replaced"
rmdir "$CONFIG_DIR/storage/.transaction/o3k-storage-transaction.lock"
# A user-writable parent fails closed.
chmod 0777 "$CONFIG_DIR/storage"
assert_rc "user-writable parent" "$(run_execute interrupted)" 2
chmod 0750 "$CONFIG_DIR/storage"

# Hard-linked, replaced, and raced lock paths fail closed. A validated lock
# descriptor held by the active holder is not redirected by a path swap and
# release never unlinks the replacement path.
reset_fake; fresh_config
assert_rc "lock replacement setup" "$(run_execute fresh)" 0
: >"$FAKE_LOG"
lock_path="$CONFIG_DIR/storage/.transaction/o3k-storage-transaction.lock"
ln "$lock_path" "$WORK/lock-hardlink"
snapshot_state "$WORK/.snap-lock"
assert_rc "hard-linked lock" "$(run_execute interrupted)" 2
assert_no_mutations "hard-linked lock"
assert_state_preserved "hard-linked lock" "$WORK/.snap-lock"
rm -f "$WORK/lock-hardlink"

reset_fake; fresh_config
assert_rc "lock active setup" "$(run_execute fresh)" 0
: >"$FAKE_LOG"
o3k_storage_transaction_dir_prepare "$CONFIG_DIR/storage" 0 || fail_case "lock active prepare"
o3k_storage_transaction_lock_acquire "$lock_path" existing || fail_case "lock active acquire"
mv -f "$lock_path" "$lock_path.replaced"
ln -s /tmp "$lock_path"
rc=0
( o3k_storage_transaction_lock_acquire "$lock_path" existing ) || rc=$?
[[ "$rc" == 2 ]] || fail_case "lock path swap: rc=$rc"
o3k_storage_transaction_release
[[ -L "$lock_path" && -f "$lock_path.replaced" ]] || fail_case "lock release followed or deleted the replacement path"
rm -f "$lock_path" "$lock_path.replaced"
assert_rc "lock after replacement cleanup" "$(run_execute interrupted)" 2
assert_no_mutations "lock after replacement cleanup"
# A currently locked fresh helper detects concurrency (busy = 3) without
# inspection or mutation.
reset_fake; fresh_config
: >"$FAKE_LOG"
o3k_storage_transaction_dir_prepare "$CONFIG_DIR/storage" 1 || fail_case "lock busy prepare"
o3k_storage_transaction_lock_acquire "$lock_path" fresh || fail_case "lock busy acquire"
assert_rc "busy lock helper" "$(run_execute fresh)" 3
o3k_storage_transaction_release
assert_rc "lock busy release" "$(run_execute fresh)" 0
assert_grep_count "lock busy release" "$FAKE_LOG" "pvcreate " 1

# Ownership-tag and scope-tag helpers serialize on the same exclusive lock:
# a held lock yields busy (3) before any LVM inspection or mutation.
lock_path="$CONFIG_DIR/storage/.transaction/o3k-storage-transaction.lock"
reset_fake; fresh_config
assert_rc "own busy setup" "$(run_execute fresh)" 0
: >"$FAKE_LOG"
o3k_storage_transaction_lock_acquire "$lock_path" existing || fail_case "own busy acquire"
snapshot_config_state "$WORK/.snap-config-busy"
assert_rc "busy transaction own" "$( ( unset O3K_STORAGE_LOCK_IN O3K_STORAGE_LOCK_OUT O3K_STORAGE_LOCK_PID; run_own ) )" 3
assert_rc "busy apply scope tags" "$( ( unset O3K_STORAGE_LOCK_IN O3K_STORAGE_LOCK_OUT O3K_STORAGE_LOCK_PID; run_apply_scope_tags ) )" 3
o3k_storage_transaction_release
assert_no_mutations "busy ownership helpers"
assert_config_state_preserved "busy ownership helpers" "$WORK/.snap-config-busy"

# --- §4.7 transaction directory type, mode, parent chain, and root posture ---

reset_fake; fresh_config
assert_rc "transaction posture setup" "$(run_execute fresh)" 0
: >"$FAKE_LOG"
chmod 0755 "$CONFIG_DIR/storage/.transaction"
snapshot_state "$WORK/.snap-txmode"
assert_rc ".transaction wrong mode" "$(run_execute interrupted)" 2
assert_no_mutations ".transaction wrong mode"
assert_state_preserved ".transaction wrong mode" "$WORK/.snap-txmode"
chmod 0770 "$CONFIG_DIR/storage/.transaction"
assert_rc ".transaction group-writable mode" "$(run_execute interrupted)" 2
assert_no_mutations ".transaction group-writable mode"
chmod 0700 "$CONFIG_DIR/storage/.transaction"
assert_rc ".transaction restored mode" "$(run_execute interrupted)" 0

reset_fake; fresh_config
assert_rc "transaction type setup" "$(run_execute fresh)" 0
: >"$FAKE_LOG"
mv -f "$CONFIG_DIR/storage/.transaction" "$WORK/transaction-backup"
printf 'not-a-directory
' >"$CONFIG_DIR/storage/.transaction"
snapshot_state "$WORK/.snap-txtype"
assert_rc ".transaction regular file" "$(run_execute interrupted)" 2
assert_no_mutations ".transaction regular file"
[[ -f "$CONFIG_DIR/storage/.transaction" && ! -L "$CONFIG_DIR/storage/.transaction" ]] || fail_case ".transaction regular file was replaced"
assert_state_preserved ".transaction regular file" "$WORK/.snap-txtype"
rm -f "$CONFIG_DIR/storage/.transaction"

reset_fake; fresh_config
assert_rc "transaction symlink setup" "$(run_execute fresh)" 0
: >"$FAKE_LOG"
mv -f "$CONFIG_DIR/storage/.transaction" "$WORK/transaction-real"
ln -s "$WORK/transaction-real" "$CONFIG_DIR/storage/.transaction"
snapshot_state "$WORK/.snap-txsymlink"
assert_rc ".transaction symlink" "$(run_execute interrupted)" 2
assert_no_mutations ".transaction symlink"
[[ -L "$CONFIG_DIR/storage/.transaction" ]] || fail_case ".transaction symlink was replaced"
assert_state_preserved ".transaction symlink" "$WORK/.snap-txsymlink"
rm -f "$CONFIG_DIR/storage/.transaction"

reset_fake; fresh_config
assert_rc "ancestor symlink setup" "$(run_execute fresh)" 0
: >"$FAKE_LOG"
mv -f "$CONFIG_DIR/storage" "$CONFIG_DIR/storage.real"
ln -s storage.real "$CONFIG_DIR/storage"
snapshot_state "$WORK/.snap-parentsymlink"
assert_rc "symlink parent chain" "$(run_execute interrupted)" 2
assert_no_mutations "symlink parent chain"
[[ -L "$CONFIG_DIR/storage" ]] || fail_case "parent symlink was replaced"
assert_state_preserved "symlink parent chain" "$WORK/.snap-parentsymlink"
rm -f "$CONFIG_DIR/storage"
mv "$CONFIG_DIR/storage.real" "$CONFIG_DIR/storage"
chmod 0750 "$CONFIG_DIR/storage"
chmod 0775 "$CONFIG_DIR"
: >"$FAKE_LOG"
assert_rc "group-writable ancestor" "$(run_execute interrupted)" 2
assert_no_mutations "group-writable ancestor"
chmod 0755 "$CONFIG_DIR"

# Production posture is root-owned: outside the isolated test seam a
# non-root owner/mode on the transaction directory or record fails closed.
reset_fake; fresh_config
assert_rc "root posture setup" "$(run_execute fresh)" 0
: >"$FAKE_LOG"
if [[ "$EUID" == 0 ]]; then
  chown 65534:65534 "$CONFIG_DIR/storage/.transaction"
  assert_rc "non-root transaction directory owner" "$(run_execute interrupted)" 2
  assert_no_mutations "non-root transaction directory owner"
  chown 0:0 "$CONFIG_DIR/storage/.transaction"
  chown 65534:65534 "$(tx_file)"
  rc=0
  O3K_TRANSACTION_TESTING=0 o3k_validate_storage_transaction "$(tx_file)" \
    "$ARTIFACT" "$INSTALL_ID" "$SITE_ID" "$DEVICE" "$DEV_T" "$SYSFS" \
    "ID_SERIAL=TESTDISK0001" "$VG" "$POOL" || rc=$?
  [[ "$rc" == 2 ]] || fail_case "non-root transaction record owner: rc=$rc"
  assert_no_mutations "non-root transaction record owner"
  chown 0:0 "$(tx_file)"
else
  rc=0
  O3K_TRANSACTION_TESTING=0 o3k_storage_transaction_execute "$CONFIG_DIR" "$DEVICE" \
    "$VG" "$POOL" "$ARTIFACT" interrupted >/dev/null 2>&1 || rc=$?
  [[ "$rc" == 2 ]] || fail_case "non-root production posture execute: rc=$rc"
  assert_no_mutations "non-root production posture execute"
fi

# --- §4.7 typed root-only disposable rebuild action --------------------------

rebuild_script="$ROOT/packaging/o3k-storage-disposable-rebuild.sh"
bash -n "$rebuild_script"
if grep -Eq -- '(lvremove|vgremove|pvremove)[^|]*(--force|-f([^a-z]|$))' "$rebuild_script"; then
  fail_case "disposable rebuild script invokes a force option"
fi
grep -Fq 'lvremove --yes "$vg/$pool"' "$rebuild_script" || fail_case "rebuild lv target is not exact"
grep -Fq 'vgremove --yes "$vg"' "$rebuild_script" || fail_case "rebuild vg target is not exact"
grep -Fq 'pvremove --yes "$device_path"' "$rebuild_script" || fail_case "rebuild pv target is not exact"

rebuild_setup() {
  owned_setup
}

write_rebuild_payload() {
  local out="$1" mode="${2:-valid}"
  REBUILD_CANONICAL="$(python3 - "$out" "$CONFIG_DIR" "$mode" <<'PY'
import json, sys, time
out, config_dir, mode = sys.argv[1:4]
tx_path = f"{config_dir}/storage/.transaction/o3k-storage-transaction"
tx = {}
for line in open(tx_path, encoding="utf-8").read().splitlines()[1:]:
    key, value = line.split("=", 1)
    tx[key] = value
scope = json.load(open(f"{config_dir}/storage/o3k-storage-scope-v1.json", encoding="utf-8"))
device = scope["device"]
payload = {
    "operation": "o3k-disposable-rebuild-v1",
    "config_root": config_dir,
    "device": {
        "path": device["path"],
        "dev_t": device["dev_t"],
        "sysfs_path": device["sysfs_path"],
        "identity_kind": device["identity_kind"],
        "identity_value": device["identity_value"],
    },
    "transaction_id": tx["transaction_id"],
    "pv_uuid": tx["pv_uuid"],
    "vg_uuid": tx["vg_uuid"],
    "pool_uuid": tx["pool_uuid"],
    "reason": "disposable test rebuild",
    "expiry_unix": int(time.time()) + 3600,
}
if mode == "expired":
    payload["expiry_unix"] = int(time.time()) - 1
elif mode == "wrong_pv":
    payload["pv_uuid"] = "i99999-9999-9999-9999-9999-9999-999999"
elif mode == "wrong_device":
    payload["device"]["dev_t"] = "8:32"
elif mode == "wrong_tx":
    payload["transaction_id"] = "f" * 64
elif mode == "wildcard":
    payload["device"]["path"] = "/dev/vd*"
elif mode == "name_only":
    payload["device"]["path"] = "ea-vg"
elif mode == "duplicate":
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    text = canonical[:-1] + ',"reason":"duplicate"}'
    open(out, "w", encoding="utf-8").write(text)
    print(text)
    raise SystemExit(0)
canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
open(out, "w", encoding="utf-8").write(canonical)
print(canonical)
PY
)" || fail_case "rebuild payload fixture"
  chmod 0600 "$out"
}

export FAKE_STATE FAKE_LOG FAKE_GATE DEVICE DEV_T SYSFS VG POOL US WORK O3K_STORAGE_PY_MODULE
export_all_functions() {
  local line name
  while IFS= read -r line; do
    name="${line##* }"
    export -f "$name"
  done < <(declare -F)
}

run_rebuild_child() { # payload confirmation [extra args...]
  local payload="$1" confirmation="$2"
  shift 2
  export FAKE_STATE FAKE_LOG FAKE_GATE DEVICE DEV_T SYSFS VG POOL US
  export_all_functions
  printf '%s\n' "$confirmation" | O3K_TRANSACTION_TESTING=1 \
    bash -c 'exec bash "$1" --payload "$2" "${@:3}"' _ \
    "$rebuild_script" "$payload" "$@"
}

o3k_rebuild_test_support() {
  local point="$1"
  case "${O3K_TEST_REBUILD_HOOK:-}" in
    sleep-after-started)
      [[ "$point" == after-started ]] && sleep 1.1
      ;;
    expire-at-confirmation)
      if [[ "$point" == awaiting-confirmation && -n "${O3K_TEST_REBUILD_CLOCK:-}" ]]; then
        printf '%s\n' "$O3K_TEST_REBUILD_CLOCK" >"${O3K_REBUILD_TEST_CLOCK_FILE:?}"
      fi
      ;;
    signal-INT|signal-TERM|signal-HUP)
      if [[ "$point" == after-started ]]; then
        kill "-${O3K_TEST_REBUILD_HOOK#signal-}" "$$"
      fi
      ;;
    signal-after-completed)
      if [[ "$point" == after-audit-completed ]]; then
        kill -TERM "$$"
      fi
      ;;
    set-e-fail)
      [[ "$point" == after-started ]] && return 1
      ;;
  esac
  return 0
}

assert_rebuild_audit_summaries() { # name expected
  local name="$1" expected="$2" got
  got="$(python3 - "$CONFIG_DIR/storage/.transaction" <<'PY'
import glob, json, os, re, sys

files = sorted(glob.glob(os.path.join(sys.argv[1], "rebuild-audit-*.json")))
print(len(files))
for path in files:
    base = os.path.basename(path)
    if not re.fullmatch(r"rebuild-audit-[0-9a-f]{64}-[0-9]+-[0-9]+-[0-9]+\.json", base):
        raise SystemExit(f"malformed audit name: {base}")
    if os.path.islink(path) or not os.path.isfile(path):
        raise SystemExit(f"unsafe audit entry: {base}")
    record = json.load(open(path, encoding="utf-8"))
    print(f"{record.get('result')}:{record.get('phase')}")
PY
)" || fail_case "$name: audit inspection failed"
  [[ "$got" == "$expected" ]] || fail_case "$name: audit summaries '$got' != '$expected'"
}

rebuild_setup
rebuild_payload="$WORK/rebuild-payload.json"
write_rebuild_payload "$rebuild_payload"
: >"$FAKE_LOG"
rc=0
export O3K_TEST_REBUILD_HOOK=sleep-after-started
run_rebuild_child "$rebuild_payload" "$REBUILD_CANONICAL" >/tmp/rebuild.out 2>&1 || rc=$?
unset O3K_TEST_REBUILD_HOOK
[[ "$rc" == 0 ]] || fail_case "valid disposable rebuild failed: $(cat /tmp/rebuild.out)"
assert_grep_count "rebuild lvremove" "$FAKE_LOG" "lvremove --yes $VG/$POOL" 1
assert_grep_count "rebuild vgremove" "$FAKE_LOG" "vgremove --yes $VG" 1
assert_grep_count "rebuild pvremove" "$FAKE_LOG" "pvremove --yes $DEVICE" 1
if grep -Eq -- '(^| )(-f|--force)( |$)' "$FAKE_LOG"; then
  fail_case "disposable rebuild issued a force option"
fi
[[ -z "$(cat "$FAKE_STATE/lv-name")" && -z "$(cat "$FAKE_STATE/vg-uuid")" && -z "$(cat "$FAKE_STATE/pv-uuid")" ]] || fail_case "disposable rebuild did not remove exact proved objects"
audit_files=( "$CONFIG_DIR/storage/.transaction"/rebuild-audit-*.json )
[[ "${#audit_files[@]}" == 2 ]] || fail_case "disposable rebuild audit count=${#audit_files[@]}"
for audit in "${audit_files[@]}"; do
  [[ -f "$audit" && ! -L "$audit" ]] || fail_case "disposable rebuild audit entry unsafe"
  python3 - "$audit" <<'PY'
import os, stat, sys
st = os.lstat(sys.argv[1])
if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or stat.S_IMODE(st.st_mode) != 0o600:
    raise SystemExit("audit final posture invalid")
PY
done
[[ "${audit_files[0]}" != "${audit_files[1]}" ]] || fail_case "disposable rebuild audit files not distinct"
if find "$CONFIG_DIR/storage/.transaction" -maxdepth 1 -name '.o3k-rebuild-audit-tmp-*' | grep -q .; then
  fail_case "successful disposable rebuild left an audit temp file"
fi
# Atomic publication must never overwrite an existing final audit record.
first_audit="${audit_files[0]}"
first_audit_name="$(basename "$first_audit")"
first_audit_content="$(cat "$first_audit")"
if o3k_storage_py rebuild-audit "$CONFIG_DIR/storage/.transaction" "$first_audit_name" "$first_audit_content" >/dev/null 2>&1; then
  fail_case "rebuild-audit overwrote an existing final audit record"
fi
[[ "$(cat "$first_audit")" == "$first_audit_content" ]] || fail_case "existing audit record changed after no-replace rejection"
python3 - "$first_audit" <<'PY'
import os, stat, sys
st = os.lstat(sys.argv[1])
if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or stat.S_IMODE(st.st_mode) != 0o600:
    raise SystemExit("existing audit posture changed after no-replace rejection")
PY
if find "$CONFIG_DIR/storage/.transaction" -maxdepth 1 -name '.o3k-rebuild-audit-tmp-*' | grep -q .; then
  fail_case "rejected audit publication left an audit temp file"
fi
PYAUDIT="$rebuild_payload" PYAUDITSTART="${audit_files[0]}" PYAUDITDONE="${audit_files[1]}" python3 - <<'PY'
import hashlib, json, os, re
payload_bytes = open(os.environ["PYAUDIT"], "rb").read()
digest = hashlib.sha256(payload_bytes).hexdigest()
records = []
epochs = []
seqs = []
for env, expected_result, expected_phase in (
    ("PYAUDITSTART", "started", "proof-verified"),
    ("PYAUDITDONE", "completed", "objects-removed"),
):
    path = os.environ[env]
    match = re.fullmatch(r"rebuild-audit-([0-9a-f]{64})-([0-9]+)-([0-9]+)-([0-9]+)\.json", os.path.basename(path))
    if not match:
        raise SystemExit("audit filename malformed")
    epochs.append(int(match.group(2)))
    seqs.append(int(match.group(4)))
    record = json.load(open(path, encoding="utf-8"))
    if record.get("schema") != "o3k-disposable-rebuild-audit-v1":
        raise SystemExit("audit schema mismatch")
    if record.get("result") != expected_result or record.get("phase") != expected_phase:
        raise SystemExit("audit phase/result mismatch")
    if record.get("payload_digest") != digest:
        raise SystemExit("audit digest mismatch")
    for key in ("actor", "timestamp", "transaction_id", "pv_uuid", "vg_uuid", "pool_uuid", "reason", "expiry_unix"):
        if not record.get(key):
            raise SystemExit(f"audit lacks {key}")
    device = record.get("device") or {}
    for key in ("path", "dev_t", "sysfs_path", "identity_kind", "identity_value"):
        if not device.get(key):
            raise SystemExit(f"audit device lacks {key}")
    records.append(record)
started, completed = records
if not (started["timestamp"] < completed["timestamp"]):
    raise SystemExit("audit timestamps are not strictly ordered per record")
if epochs != sorted(set(epochs)) or epochs[0] >= epochs[1]:
    raise SystemExit("audit filename epochs were not recomputed per record")
if seqs != [1, 2]:
    raise SystemExit("audit sequence numbers are not monotonic per record")
PY

# A failure reported immediately after the atomic no-replace rename still
# leaves the complete final record single-linked and removes the temp name.
post_failure_name="rebuild-audit-$(tx_id)-9999999999-99999-99.json"
post_failure_path="$CONFIG_DIR/storage/.transaction/$post_failure_name"
post_failure_content="$(cat "${audit_files[1]}")"
marker="$WORK/audit-hook-fail-final-once.marker"
rm -f "$marker"
if O3K_REBUILD_AUDIT_HOOK="fail-final-once:completed" \
    O3K_REBUILD_AUDIT_HOOK_MARKER="$marker" \
    o3k_storage_py rebuild-audit "$CONFIG_DIR/storage/.transaction" \
    "$post_failure_name" "$post_failure_content" >/dev/null 2>&1; then
  fail_case "post-publish audit failure hook did not fail"
fi
[[ -e "$marker" ]] || fail_case "post-publish audit failure hook marker was not consumed"
python3 - "$post_failure_path" <<'PY'
import json, os, stat, sys
path = sys.argv[1]
st = os.lstat(path)
if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or stat.S_IMODE(st.st_mode) != 0o600:
    raise SystemExit("post-publish failed audit final posture invalid")
record = json.load(open(path, encoding="utf-8"))
if record.get("result") != "completed" or record.get("phase") != "objects-removed":
    raise SystemExit("post-publish failed audit final content incomplete")
PY
if find "$CONFIG_DIR/storage/.transaction" -maxdepth 1 -name '.o3k-rebuild-audit-tmp-*' | grep -q .; then
  fail_case "post-publish failed audit left an audit temp file"
fi
rm -f -- "$post_failure_path"

for mode in expired wrong_pv wrong_device wrong_tx wildcard name_only duplicate; do
  rebuild_setup
  write_rebuild_payload "$WORK/rebuild-bad.json" "$mode"
  : >"$FAKE_LOG"
  if run_rebuild_child "$WORK/rebuild-bad.json" "$REBUILD_CANONICAL" >/dev/null 2>&1; then
    fail_case "disposable rebuild accepted invalid payload mode $mode"
  fi
  assert_no_mutations "disposable rebuild rejection $mode"
done

rebuild_setup
write_rebuild_payload "$WORK/rebuild-good.json"
: >"$FAKE_LOG"
if run_rebuild_child "$WORK/rebuild-good.json" 'wrong confirmation' >/dev/null 2>&1; then
  fail_case "disposable rebuild accepted mismatched second confirmation"
fi
assert_no_mutations "disposable rebuild mismatched confirmation"
if run_rebuild_child "$WORK/rebuild-good.json" "$REBUILD_CANONICAL" --force >/dev/null 2>&1; then
  fail_case "disposable rebuild accepted --force"
fi
assert_no_mutations "disposable rebuild force flag"
chmod 0644 "$WORK/rebuild-good.json"
if run_rebuild_child "$WORK/rebuild-good.json" "$REBUILD_CANONICAL" >/dev/null 2>&1; then
  fail_case "disposable rebuild accepted a world-readable payload"
fi
assert_no_mutations "disposable rebuild unsafe payload posture"

rebuild_setup
write_rebuild_payload "$WORK/rebuild-audit-fail.json"
: >"$FAKE_LOG"
rc=0
O3K_REBUILD_AUDIT_FAIL=1 run_rebuild_child "$WORK/rebuild-audit-fail.json" "$REBUILD_CANONICAL" >/dev/null 2>&1 || rc=$?
[[ "$rc" != 0 ]] || fail_case "disposable rebuild ignored a fatal audit write failure"
assert_no_mutations "disposable rebuild audit write failure"
assert_rebuild_audit_summaries "rebuild pre-start audit failure" '0'

# Expiry that passes the initial check but elapses during the confirmation wait
# must fail closed after `started` with a terminal audit record and zero
# mutations.
rebuild_setup
write_rebuild_payload "$WORK/rebuild-expire.json"
rebuild_expiry="$(python3 - "$WORK/rebuild-expire.json" <<'PY'
import json, sys
print(json.load(open(sys.argv[1], encoding="utf-8"))["expiry_unix"])
PY
)"
clock_file="$WORK/rebuild-clock"
printf '%s\n' "$((rebuild_expiry - 3600))" >"$clock_file"
: >"$FAKE_LOG"
rc=0
export O3K_REBUILD_TEST_CLOCK_FILE="$clock_file"
export O3K_TEST_REBUILD_HOOK=expire-at-confirmation
export O3K_TEST_REBUILD_CLOCK="$rebuild_expiry"
run_rebuild_child "$WORK/rebuild-expire.json" "$REBUILD_CANONICAL" >/dev/null 2>&1 || rc=$?
unset O3K_TEST_REBUILD_HOOK O3K_TEST_REBUILD_CLOCK O3K_REBUILD_TEST_CLOCK_FILE
[[ "$rc" != 0 ]] || fail_case "disposable rebuild accepted expiry elapsed during confirmation"
assert_no_mutations "expiry elapsed during confirmation"
assert_rebuild_audit_summaries "expiry during confirmation" \
  $'2\nstarted:proof-verified\nfailed:expiry-recheck'

# Signals and unexpected set -e failures after `started` append exactly one
# terminal failed/interrupted record and never a false completed record.
for specification in "signal-INT:130" "signal-TERM:143" "signal-HUP:129" "set-e-fail:1"; do
  hook="${specification%%:*}"
  expected_rc="${specification##*:}"
  rebuild_setup
  write_rebuild_payload "$WORK/rebuild-signal.json"
  : >"$FAKE_LOG"
  rc=0
  export O3K_TEST_REBUILD_HOOK="$hook"
  run_rebuild_child "$WORK/rebuild-signal.json" "$REBUILD_CANONICAL" >/dev/null 2>&1 || rc=$?
  unset O3K_TEST_REBUILD_HOOK
  [[ "$rc" == "$expected_rc" ]] || fail_case "rebuild $hook: rc=$rc, want $expected_rc"
  assert_no_mutations "rebuild $hook"
  assert_rebuild_audit_summaries "rebuild $hook" \
    $'2\nstarted:proof-verified\nfailed:interrupted'
done

# Failure to append the completed audit record after mutations is fatal, and
# cleanup appends one terminal failed/interrupted result instead of falsely
# reporting completion.
rebuild_setup
write_rebuild_payload "$WORK/rebuild-audit-after-start.json"
: >"$FAKE_LOG"
rc=0
O3K_REBUILD_AUDIT_FAIL=completed run_rebuild_child \
  "$WORK/rebuild-audit-after-start.json" "$REBUILD_CANONICAL" >/dev/null 2>&1 || rc=$?
[[ "$rc" != 0 ]] || fail_case "disposable rebuild ignored completed audit write failure"
assert_rebuild_audit_summaries "completed audit write failure" \
  $'2\nstarted:proof-verified\nfailed:interrupted'

# Failure to append a terminal failure record is itself fatal and cannot emit a
# duplicate result or false completion.
rebuild_setup
write_rebuild_payload "$WORK/rebuild-terminal-audit-fail.json"
rebuild_expiry="$(python3 - "$WORK/rebuild-terminal-audit-fail.json" <<'PY'
import json, sys
print(json.load(open(sys.argv[1], encoding="utf-8"))["expiry_unix"])
PY
)"
printf '%s\n' "$((rebuild_expiry - 3600))" >"$clock_file"
: >"$FAKE_LOG"
rc=0
export O3K_REBUILD_TEST_CLOCK_FILE="$clock_file"
export O3K_TEST_REBUILD_HOOK=expire-at-confirmation
export O3K_TEST_REBUILD_CLOCK="$rebuild_expiry"
O3K_REBUILD_AUDIT_FAIL=expiry-recheck run_rebuild_child \
  "$WORK/rebuild-terminal-audit-fail.json" "$REBUILD_CANONICAL" >/dev/null 2>&1 || rc=$?
unset O3K_TEST_REBUILD_HOOK O3K_TEST_REBUILD_CLOCK O3K_REBUILD_TEST_CLOCK_FILE
[[ "$rc" == 2 ]] || fail_case "disposable rebuild terminal audit write failure: rc=$rc"
assert_no_mutations "terminal audit write failure"
# The phase-specific failure prevents the requested terminal phase, but
# cleanup re-derives durable state (started) and closes the terminal outcome.
assert_rebuild_audit_summaries "terminal audit write failure" \
  $'2\nstarted:proof-verified\nfailed:interrupted'

# A signal after durable completed publication (inside the audit write boundary,
# before the rebuild command returns) must not append a false failed/interrupted
# terminal record derived from stale in-memory state.
rebuild_setup
write_rebuild_payload "$WORK/rebuild-signal-completed.json"
: >"$FAKE_LOG"
rc=0
export O3K_TEST_REBUILD_HOOK=signal-after-completed
run_rebuild_child "$WORK/rebuild-signal-completed.json" "$REBUILD_CANONICAL" >/dev/null 2>&1 || rc=$?
unset O3K_TEST_REBUILD_HOOK
[[ "$rc" == 143 ]] || fail_case "signal after completed publication: rc=$rc, want 143"
[[ -z "$(cat "$FAKE_STATE/lv-name")" && -z "$(cat "$FAKE_STATE/vg-uuid")" && -z "$(cat "$FAKE_STATE/pv-uuid")" ]] \
  || fail_case "signal after completed publication lost object removal"
assert_rebuild_audit_summaries "signal after completed publication" \
  $'2\nstarted:proof-verified\ncompleted:objects-removed'

# Terminal failure publication is retried by durable-state cleanup when the
# first write fails before publication, and leaves only a complete ignored temp.
rebuild_setup
write_rebuild_payload "$WORK/rebuild-terminal-fail-retry.json"
rebuild_expiry="$(python3 - "$WORK/rebuild-terminal-fail-retry.json" <<'PY'
import json, sys
print(json.load(open(sys.argv[1], encoding="utf-8"))["expiry_unix"])
PY
)"
printf '%s\n' "$((rebuild_expiry - 3600))" >"$clock_file"
: >"$FAKE_LOG"
marker="$WORK/audit-hook-fail-once.marker"
rm -f "$marker"
rc=0
export O3K_REBUILD_TEST_CLOCK_FILE="$clock_file"
export O3K_TEST_REBUILD_HOOK=expire-at-confirmation
export O3K_TEST_REBUILD_CLOCK="$rebuild_expiry"
export O3K_REBUILD_AUDIT_HOOK="fail-once:failed"
export O3K_REBUILD_AUDIT_HOOK_MARKER="$marker"
run_rebuild_child "$WORK/rebuild-terminal-fail-retry.json" "$REBUILD_CANONICAL" >/dev/null 2>&1 || rc=$?
unset O3K_TEST_REBUILD_HOOK O3K_TEST_REBUILD_CLOCK O3K_REBUILD_TEST_CLOCK_FILE \
  O3K_REBUILD_AUDIT_HOOK O3K_REBUILD_AUDIT_HOOK_MARKER
[[ "$rc" == 2 ]] || fail_case "terminal failed publication retry: rc=$rc, want 2"
assert_no_mutations "terminal failed publication retry"
assert_rebuild_audit_summaries "terminal failed publication retry" \
  $'2\nstarted:proof-verified\nfailed:interrupted'
[[ -e "$marker" ]] || fail_case "terminal failed publication hook marker was not consumed"

# An interrupted terminal write before publication leaves only the ignored temp
# file; cleanup scans durable final state and closes with one interrupted result.
rebuild_setup
write_rebuild_payload "$WORK/rebuild-terminal-temp-once.json"
rebuild_expiry="$(python3 - "$WORK/rebuild-terminal-temp-once.json" <<'PY'
import json, sys
print(json.load(open(sys.argv[1], encoding="utf-8"))["expiry_unix"])
PY
)"
printf '%s\n' "$((rebuild_expiry - 3600))" >"$clock_file"
: >"$FAKE_LOG"
marker="$WORK/audit-hook-temp-once.marker"
rm -f "$marker"
rc=0
export O3K_REBUILD_TEST_CLOCK_FILE="$clock_file"
export O3K_TEST_REBUILD_HOOK=expire-at-confirmation
export O3K_TEST_REBUILD_CLOCK="$rebuild_expiry"
export O3K_REBUILD_AUDIT_HOOK="leave-temp-once:failed"
export O3K_REBUILD_AUDIT_HOOK_MARKER="$marker"
run_rebuild_child "$WORK/rebuild-terminal-temp-once.json" "$REBUILD_CANONICAL" >/dev/null 2>&1 || rc=$?
unset O3K_TEST_REBUILD_HOOK O3K_TEST_REBUILD_CLOCK O3K_REBUILD_TEST_CLOCK_FILE \
  O3K_REBUILD_AUDIT_HOOK O3K_REBUILD_AUDIT_HOOK_MARKER
[[ "$rc" == 2 ]] || fail_case "terminal failed publication temp-once: rc=$rc, want 2"
assert_no_mutations "terminal failed publication temp-once"
assert_rebuild_audit_summaries "terminal failed publication temp-once" \
  $'2\nstarted:proof-verified\nfailed:interrupted'
temp_count="$(find "$CONFIG_DIR/storage/.transaction" -maxdepth 1 -type f \
  -name '.o3k-rebuild-audit-tmp-*' | wc -l | tr -d ' ')"
[[ "$temp_count" == 1 ]] || fail_case "terminal failed publication temp-once temp count=$temp_count"
temp_file="$(find "$CONFIG_DIR/storage/.transaction" -maxdepth 1 -type f \
  -name '.o3k-rebuild-audit-tmp-*')"
python3 - "$temp_file" <<'PY'
import json, os, re, stat, sys
path = sys.argv[1]
base = os.path.basename(path)
if not re.fullmatch(r"\.o3k-rebuild-audit-tmp-[0-9a-f]{24}", base):
    raise SystemExit("audit temp name malformed")
st = os.lstat(path)
if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or stat.S_IMODE(st.st_mode) != 0o600:
    raise SystemExit("audit temp posture invalid")
record = json.load(open(path, encoding="utf-8"))
if record.get("result") != "failed" or record.get("phase") != "expiry-recheck":
    raise SystemExit("audit temp content is not the complete interrupted record")
PY
[[ "$(o3k_storage_py rebuild-audit-state "$CONFIG_DIR/storage/.transaction" "$(tx_id)")" == interrupted ]] \
  || fail_case "audit state parser did not ignore temp files"

# Permanent terminal publication failure is fatal and never leaves a started-only
# false success or a truncated final record.
for permanent in hook env; do
  rebuild_setup
  write_rebuild_payload "$WORK/rebuild-terminal-permanent.json"
  rebuild_expiry="$(python3 - "$WORK/rebuild-terminal-permanent.json" <<'PY'
import json, sys
print(json.load(open(sys.argv[1], encoding="utf-8"))["expiry_unix"])
PY
)"
  printf '%s\n' "$((rebuild_expiry - 3600))" >"$clock_file"
  : >"$FAKE_LOG"
  marker="$WORK/audit-hook-temp-always.marker"
  rm -f "$marker"
  rc=0
  export O3K_REBUILD_TEST_CLOCK_FILE="$clock_file"
  export O3K_TEST_REBUILD_HOOK=expire-at-confirmation
  export O3K_TEST_REBUILD_CLOCK="$rebuild_expiry"
  if [[ "$permanent" == hook ]]; then
    export O3K_REBUILD_AUDIT_HOOK="leave-temp-always:failed"
    export O3K_REBUILD_AUDIT_HOOK_MARKER="$marker"
  else
    export O3K_REBUILD_AUDIT_FAIL=failed
  fi
  run_rebuild_child "$WORK/rebuild-terminal-permanent.json" "$REBUILD_CANONICAL" >/dev/null 2>&1 || rc=$?
  unset O3K_TEST_REBUILD_HOOK O3K_TEST_REBUILD_CLOCK O3K_REBUILD_TEST_CLOCK_FILE \
    O3K_REBUILD_AUDIT_HOOK O3K_REBUILD_AUDIT_HOOK_MARKER O3K_REBUILD_AUDIT_FAIL
  [[ "$rc" == 2 ]] || fail_case "permanent terminal failure $permanent: rc=$rc, want 2"
  assert_no_mutations "permanent terminal failure $permanent"
  assert_rebuild_audit_summaries "permanent terminal failure $permanent" \
    $'1\nstarted:proof-verified'
  [[ "$(o3k_storage_py rebuild-audit-state "$CONFIG_DIR/storage/.transaction" "$(tx_id)")" == started ]] \
    || fail_case "permanent terminal failure $permanent state is not started"
done

# Interrupted completed publication leaves only a temp file; cleanup records the
# truthful interrupted terminal outcome instead of a false completion.
rebuild_setup
write_rebuild_payload "$WORK/rebuild-completed-temp-once.json"
: >"$FAKE_LOG"
marker="$WORK/audit-hook-completed-once.marker"
rm -f "$marker"
rc=0
export O3K_REBUILD_AUDIT_HOOK="leave-temp-once:completed"
export O3K_REBUILD_AUDIT_HOOK_MARKER="$marker"
run_rebuild_child "$WORK/rebuild-completed-temp-once.json" "$REBUILD_CANONICAL" >/dev/null 2>&1 || rc=$?
unset O3K_REBUILD_AUDIT_HOOK O3K_REBUILD_AUDIT_HOOK_MARKER
[[ "$rc" == 2 ]] || fail_case "completed publication temp-once: rc=$rc, want 2"
[[ -z "$(cat "$FAKE_STATE/lv-name")" && -z "$(cat "$FAKE_STATE/vg-uuid")" && -z "$(cat "$FAKE_STATE/pv-uuid")" ]] \
  || fail_case "completed publication temp-once lost object removal"
assert_rebuild_audit_summaries "completed publication temp-once" \
  $'2\nstarted:proof-verified\nfailed:interrupted'
temp_count="$(find "$CONFIG_DIR/storage/.transaction" -maxdepth 1 -type f \
  -name '.o3k-rebuild-audit-tmp-*' | wc -l | tr -d ' ')"
[[ "$temp_count" == 1 ]] || fail_case "completed publication temp-once temp count=$temp_count"

# Interruption immediately after the atomic no-replace rename (before the
# directory fsync) leaves only the complete single-link final record and no
# temporary name; a hard-link publication would expose an unusable nlink==2
# final at this exact boundary.
rebuild_setup
write_rebuild_payload "$WORK/rebuild-completed-final-once.json"
: >"$FAKE_LOG"
marker="$WORK/audit-hook-completed-final-once.marker"
rm -f "$marker"
rc=0
export O3K_REBUILD_AUDIT_HOOK="leave-final-once:completed"
export O3K_REBUILD_AUDIT_HOOK_MARKER="$marker"
run_rebuild_child "$WORK/rebuild-completed-final-once.json" "$REBUILD_CANONICAL" >/dev/null 2>&1 || rc=$?
unset O3K_REBUILD_AUDIT_HOOK O3K_REBUILD_AUDIT_HOOK_MARKER
[[ "$rc" == 2 ]] || fail_case "completed publication final-once: rc=$rc, want 2"
[[ -e "$marker" ]] || fail_case "completed publication final-once hook marker was not consumed"
[[ -z "$(cat "$FAKE_STATE/lv-name")" && -z "$(cat "$FAKE_STATE/vg-uuid")" && -z "$(cat "$FAKE_STATE/pv-uuid")" ]] \
  || fail_case "completed publication final-once lost object removal"
assert_rebuild_audit_summaries "completed publication final-once" \
  $'2\nstarted:proof-verified\ncompleted:objects-removed'
if find "$CONFIG_DIR/storage/.transaction" -maxdepth 1 -name '.o3k-rebuild-audit-tmp-*' | grep -q .; then
  fail_case "completed publication final-once left an audit temp file"
fi
completed_final="$(find "$CONFIG_DIR/storage/.transaction" -maxdepth 1 -type f \
  -name 'rebuild-audit-*.json' -exec grep -l '"result":"completed"' {} +)"
[[ "$(printf '%s\n' "$completed_final" | wc -l | tr -d ' ')" == 1 ]] \
  || fail_case "completed publication final-once completed record count invalid"
python3 - "$completed_final" <<'PY'
import json, os, stat, sys
path = sys.argv[1]
st = os.lstat(path)
if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or stat.S_IMODE(st.st_mode) != 0o600:
    raise SystemExit("completed publication final-once final posture invalid")
record = json.load(open(path, encoding="utf-8"))
if record.get("result") != "completed" or record.get("phase") != "objects-removed":
    raise SystemExit("completed publication final-once final content incomplete")
PY
[[ "$(o3k_storage_py rebuild-audit-state "$CONFIG_DIR/storage/.transaction" "$(tx_id)")" == completed ]] \
  || fail_case "completed publication final-once durable state is not completed"

# The durable audit-state scanner ignores temp files but rejects malformed final
# names, malformed JSON content, and invalid record grammar.
rebuild_setup
scan_tx_dir="$CONFIG_DIR/storage/.transaction"
scan_tx_id="$(tx_id)"
scan_temp="$scan_tx_dir/.o3k-rebuild-audit-tmp-0123456789abcdef01234567"
printf 'not-json\n' >"$scan_temp"
chmod 0600 "$scan_temp"
[[ "$(o3k_storage_py rebuild-audit-state "$scan_tx_dir" "$scan_tx_id")" == none ]] \
  || fail_case "audit-state did not ignore temp file without final records"
bad_final="$scan_tx_dir/rebuild-audit-${scan_tx_id}-1-2-3.json"
printf '{}\n' >"$bad_final"
chmod 0600 "$bad_final"
if o3k_storage_py rebuild-audit-state "$scan_tx_dir" "$scan_tx_id" >/dev/null 2>&1; then
  fail_case "audit-state accepted malformed final record JSON"
fi
rm -f "$bad_final"
bad_name="$scan_tx_dir/rebuild-audit-bad.json"
printf '{}\n' >"$bad_name"
chmod 0600 "$bad_name"
if o3k_storage_py rebuild-audit-state "$scan_tx_dir" "$scan_tx_id" >/dev/null 2>&1; then
  fail_case "audit-state accepted malformed final record name"
fi
rm -f "$bad_name"
for bad_temp_name in \
  .o3k-rebuild-audit-tmp-0123456789abcdef0123456 \
  .o3k-rebuild-audit-tmp-0123456789ABCDEF01234567 \
  .o3k-rebuild-audit-tmp-nothex; do
  bad_temp="$scan_tx_dir/$bad_temp_name"
  printf '{}\n' >"$bad_temp"
  chmod 0600 "$bad_temp"
  if o3k_storage_py rebuild-audit-state "$scan_tx_dir" "$scan_tx_id" >/dev/null 2>&1; then
    fail_case "audit-state accepted malformed temp name: $bad_temp_name"
  fi
  rm -f "$bad_temp"
done
rm -f "$scan_temp"

# --- §4.8 durable owned teardown and partial-provision rollback --------------

teardown_faults=(
  teardown-vg-deactivate-before-intent
  teardown-vg-deactivate-after-intent
  teardown-vg-deactivate-after-mutation
  teardown-vg-deactivate-after-record
  teardown-vg-remove-before-intent
  teardown-vg-remove-after-intent
  teardown-vg-remove-after-mutation
  teardown-vg-remove-after-record
  teardown-pv-remove-before-intent
  teardown-pv-remove-after-intent
  teardown-pv-remove-after-mutation
  teardown-pv-remove-after-record
)

assert_objects_absent() {
  [[ -z "$(cat "$FAKE_STATE/lv-name")" && -z "$(cat "$FAKE_STATE/lv-uuid")" \
    && -z "$(cat "$FAKE_STATE/vg-uuid")" && -z "$(cat "$FAKE_STATE/pv-uuid")" ]] \
    || fail_case "$1: transaction-owned objects remain"
}

assert_teardown_status_completed() { # name phase transaction_id
  local name="$1" phase="$2" txid="$3" output op target
  while read -r op target; do
    [[ -n "$op" ]] || continue
    output="$(o3k_storage_py teardown-status "$CONFIG_DIR/storage/.transaction" \
      "$txid" "$phase" "$op" "$target")" || fail_case "$name: status read failed for $op"
    [[ "$output" =~ ^completed\ [0-9a-f]{16}\ [1-9][0-9]*$ ]] \
      || fail_case "$name: $op status=$output"
  done <<<"vg-deactivate $VG
vg-remove $VG
pv-remove $DEVICE"
}

owned_setup
: >"$FAKE_LOG"
before_files="$(tx_attempt_file_count)"
assert_rc "owned teardown success" "$(run_teardown_owned)" 0
after_files="$(tx_attempt_file_count)"
[[ "$((after_files - before_files))" == 6 ]] \
  || fail_case "owned teardown attempt files: $before_files -> $after_files"
assert_grep_count "owned teardown vgchange" "$FAKE_LOG" "vgchange --yes -an $VG" 1
assert_grep_count "owned teardown vgremove" "$FAKE_LOG" "vgremove --yes $VG" 1
assert_grep_count "owned teardown pvremove" "$FAKE_LOG" "pvremove --yes $DEVICE" 1
assert_no_force_in_log "owned teardown"
assert_objects_absent "owned teardown"
[[ "$(tx_phase)" == owned ]] || fail_case "owned teardown changed phase: $(tx_phase)"
assert_teardown_status_completed "owned teardown" owned "$(tx_id)"
: >"$FAKE_LOG"
before_files="$(tx_attempt_file_count)"
assert_rc "owned teardown retry" "$(run_teardown_owned)" 0
assert_no_mutations "owned teardown retry"
[[ "$(tx_attempt_file_count)" == "$before_files" ]] \
  || fail_case "owned teardown retry created attempt files"

for fault in "${teardown_faults[@]}"; do
  owned_setup
  before_files="$(tx_attempt_file_count)"
  : >"$FAKE_LOG"
  FAKE_FAULT_AT="$fault"
  rc="$(run_teardown_owned)"
  [[ "$rc" == 97 ]] || fail_case "owned teardown fault $fault: rc=$rc"
  FAKE_FAULT_AT=""
  assert_rc "owned teardown retry $fault" "$(run_teardown_owned)" 0
  after_files="$(tx_attempt_file_count)"
  [[ "$((after_files - before_files))" == 6 ]] \
    || fail_case "owned teardown fault $fault attempt files: $before_files -> $after_files"
  assert_grep_count "owned teardown fault $fault vgremove" "$FAKE_LOG" "vgremove --yes $VG" 1
  assert_grep_count "owned teardown fault $fault pvremove" "$FAKE_LOG" "pvremove --yes $DEVICE" 1
  assert_grep_count "owned teardown fault $fault vgchange" "$FAKE_LOG" "vgchange --yes -an $VG" 1
  assert_no_force_in_log "owned teardown fault $fault"
  assert_objects_absent "owned teardown fault $fault"
  assert_teardown_status_completed "owned teardown fault $fault" owned "$(tx_id)"
done

# Partial-provision rollback uses the same durable teardown authority and
# converges from a live pool-created transaction and interrupted cleanup.
reset_fake; fresh_config
assert_rc "partial teardown setup execute" "$(run_execute fresh)" 0
before_files="$(tx_attempt_file_count)"
: >"$FAKE_LOG"
assert_rc "partial teardown success" "$(run_teardown_partial)" 0
after_files="$(tx_attempt_file_count)"
[[ "$((after_files - before_files))" == 6 ]] \
  || fail_case "partial teardown attempt files: $before_files -> $after_files"
assert_grep_count "partial teardown vgchange" "$FAKE_LOG" "vgchange --yes -an $VG" 1
assert_grep_count "partial teardown vgremove" "$FAKE_LOG" "vgremove --yes $VG" 1
assert_grep_count "partial teardown pvremove" "$FAKE_LOG" "pvremove --yes $DEVICE" 1
assert_no_force_in_log "partial teardown"
assert_objects_absent "partial teardown"
[[ "$(tx_phase)" == pool-created ]] || fail_case "partial teardown changed phase: $(tx_phase)"
assert_teardown_status_completed "partial teardown" pool-created "$(tx_id)"
: >"$FAKE_LOG"
before_files="$(tx_attempt_file_count)"
assert_rc "partial teardown retry" "$(run_teardown_partial)" 0
assert_no_mutations "partial teardown retry"
[[ "$(tx_attempt_file_count)" == "$before_files" ]] \
  || fail_case "partial teardown retry created attempt files"

for fault in "${teardown_faults[@]}"; do
  reset_fake; fresh_config
  assert_rc "partial fault $fault setup" "$(run_execute fresh)" 0
  before_files="$(tx_attempt_file_count)"
  : >"$FAKE_LOG"
  FAKE_FAULT_AT="$fault"
  rc="$(run_teardown_partial)"
  [[ "$rc" == 97 ]] || fail_case "partial teardown fault $fault: rc=$rc"
  FAKE_FAULT_AT=""
  if [[ "$fault" == teardown-vg-remove-after-mutation ]]; then
    [[ -z "$(cat "$FAKE_STATE/vg-uuid")" && -z "$(cat "$FAKE_STATE/lv-name")" \
      && -n "$(cat "$FAKE_STATE/pv-uuid")" && -z "$(cat "$FAKE_STATE/pv-vg")" ]] \
      || fail_case "partial teardown fault $fault did not reach VG-removed/PV-present state"
  fi
  assert_rc "partial teardown retry $fault" "$(run_teardown_partial)" 0
  after_files="$(tx_attempt_file_count)"
  [[ "$((after_files - before_files))" == 6 ]] \
    || fail_case "partial teardown fault $fault attempt files: $before_files -> $after_files"
  assert_grep_count "partial teardown fault $fault vgremove" "$FAKE_LOG" "vgremove --yes $VG" 1
  assert_grep_count "partial teardown fault $fault pvremove" "$FAKE_LOG" "pvremove --yes $DEVICE" 1
  assert_grep_count "partial teardown fault $fault vgchange" "$FAKE_LOG" "vgchange --yes -an $VG" 1
  assert_no_force_in_log "partial teardown fault $fault"
  assert_objects_absent "partial teardown fault $fault"
  [[ "$(tx_phase)" == pool-created ]] || fail_case "partial teardown fault $fault phase=$(tx_phase)"
  assert_teardown_status_completed "partial teardown fault $fault" pool-created "$(tx_id)"
done

# The deactivation observation must prove the exact inactive live state. A
# vgchange command that reports success while the pool remains active fails
# closed without recording vg-deactivated or issuing later destructive commands;
# a pending-intent retry observes first and reissues under the same attempt.
owned_setup
: >"$FAKE_LOG"
FAKE_VGCHANGE_DEACTIVATE_NOOP=1
rc="$(run_teardown_owned)"
FAKE_VGCHANGE_DEACTIVATE_NOOP=
[[ "$rc" == 2 ]] || fail_case "owned vgchange active-noop: rc=$rc, want 2"
assert_grep_count "owned vgchange active-noop vgchange" "$FAKE_LOG" "vgchange --yes -an $VG" 1
assert_grep_count "owned vgchange active-noop vgremove" "$FAKE_LOG" "vgremove --yes $VG" 0
assert_grep_count "owned vgchange active-noop pvremove" "$FAKE_LOG" "pvremove --yes $DEVICE" 0
[[ "$(cat "$FAKE_STATE/lv-active")" == active && -n "$(cat "$FAKE_STATE/lv-name")" \
  && -n "$(cat "$FAKE_STATE/vg-uuid")" && -n "$(cat "$FAKE_STATE/pv-uuid")" ]] \
  || fail_case "owned vgchange active-noop changed object state"
pending_output="$(o3k_storage_py teardown-status "$CONFIG_DIR/storage/.transaction" \
  "$(tx_id)" owned vg-deactivate "$VG")" || fail_case "owned active-noop pending status unavailable"
read -r pending_kind pending_id pending_seq <<<"$pending_output"
[[ "$pending_kind" == pending && "$pending_id" =~ ^[0-9a-f]{16}$ && "$pending_seq" =~ ^[1-9][0-9]*$ ]] \
  || fail_case "owned active-noop did not leave a pending intent: $pending_output"
assert_rc "owned pending active retry" "$(run_teardown_owned)" 0
assert_grep_count "owned pending active retry vgchange" "$FAKE_LOG" "vgchange --yes -an $VG" 2
assert_grep_count "owned pending active retry vgremove" "$FAKE_LOG" "vgremove --yes $VG" 1
assert_grep_count "owned pending active retry pvremove" "$FAKE_LOG" "pvremove --yes $DEVICE" 1
assert_objects_absent "owned pending active retry"
completed_output="$(o3k_storage_py teardown-status "$CONFIG_DIR/storage/.transaction" \
  "$(tx_id)" owned vg-deactivate "$VG")" || fail_case "owned active retry status unavailable"
read -r completed_kind completed_id completed_seq <<<"$completed_output"
[[ "$completed_kind" == completed && "$completed_id" == "$pending_id" && "$completed_seq" == "$pending_seq" ]] \
  || fail_case "owned pending active retry did not converge the same attempt: $completed_output"
assert_teardown_status_completed "owned pending active retry" owned "$(tx_id)"

# Malformed, missing, duplicated, unexpected, or foreign activation observations
# fail closed before any new intent, mutation, or vg-deactivated record.
for spec in "FAKE_LVS_ACTIVE_MALFORMED=1" "FAKE_LVS_ACTIVE_RC=2" \
  "FAKE_LVS_ACTIVE_OVERRIDE=unknown" "FAKE_LVS_ACTIVE_OVERRIDE=0" \
  "FAKE_LVS_ACTIVE_DUP=1" "FAKE_LVS_ACTIVE_EXTRA=1"; do
  owned_setup
  before_files="$(tx_attempt_file_count)"
  snapshot_state "$WORK/owned-activation-snap"
  : >"$FAKE_LOG"
  export "$spec"
  rc="$(run_teardown_owned)"
  unset "${spec%%=*}"
  [[ "$rc" == 2 ]] || fail_case "owned activation observation $spec: rc=$rc, want 2"
  assert_no_mutations "owned activation observation $spec"
  assert_state_preserved "owned activation observation $spec" "$WORK/owned-activation-snap"
  [[ "$(tx_attempt_file_count)" == "$before_files" ]] \
    || fail_case "owned activation observation $spec created attempt state"
  output="$(o3k_storage_py teardown-status "$CONFIG_DIR/storage/.transaction" \
    "$(tx_id)" owned vg-deactivate "$VG")" || fail_case "owned observation $spec status unavailable"
  [[ "$output" == none ]] || fail_case "owned activation observation $spec recorded status: $output"
  [[ "$(cat "$FAKE_STATE/lv-active")" == active ]] \
    || fail_case "owned activation observation $spec changed activation state"
done

# A pending intent with a malformed activation observation also fails closed
# without a new record or mutation, and remains retryable after the fault clears.
owned_setup
: >"$FAKE_LOG"
FAKE_FAULT_AT=teardown-vg-deactivate-after-intent
rc="$(run_teardown_owned)"
FAKE_FAULT_AT=
[[ "$rc" == 97 ]] || fail_case "owned pending malformed setup: rc=$rc, want 97"
pending_output="$(o3k_storage_py teardown-status "$CONFIG_DIR/storage/.transaction" \
  "$(tx_id)" owned vg-deactivate "$VG")" || fail_case "owned pending malformed status unavailable"
read -r pending_kind pending_id pending_seq <<<"$pending_output"
[[ "$pending_kind" == pending ]] || fail_case "owned pending malformed status=$pending_output"
pending_files="$(tx_attempt_file_count)"
snapshot_state "$WORK/owned-pending-activation-snap"
: >"$FAKE_LOG"
export FAKE_LVS_ACTIVE_DUP=1
rc="$(run_teardown_owned)"
unset FAKE_LVS_ACTIVE_DUP
[[ "$rc" == 2 ]] || fail_case "owned pending malformed observation: rc=$rc, want 2"
assert_no_mutations "owned pending malformed observation"
assert_state_preserved "owned pending malformed observation" "$WORK/owned-pending-activation-snap"
[[ "$(tx_attempt_file_count)" == "$pending_files" ]] \
  || fail_case "owned pending malformed observation changed attempt state"
output="$(o3k_storage_py teardown-status "$CONFIG_DIR/storage/.transaction" \
  "$(tx_id)" owned vg-deactivate "$VG")" || fail_case "owned pending malformed recheck unavailable"
[[ "$output" == "pending $pending_id $pending_seq" ]] \
  || fail_case "owned pending malformed observation changed status: $output"
assert_rc "owned pending malformed retry" "$(run_teardown_owned)" 0
assert_grep_count "owned pending malformed retry vgchange" "$FAKE_LOG" "vgchange --yes -an $VG" 1
assert_objects_absent "owned pending malformed retry"
assert_teardown_status_completed "owned pending malformed retry" owned "$(tx_id)"

# Partial-provision rollback has the same activation-state observation rules.
reset_fake; fresh_config
assert_rc "partial active-noop setup" "$(run_execute fresh)" 0
: >"$FAKE_LOG"
FAKE_VGCHANGE_DEACTIVATE_NOOP=1
rc="$(run_teardown_partial)"
FAKE_VGCHANGE_DEACTIVATE_NOOP=
[[ "$rc" == 2 ]] || fail_case "partial vgchange active-noop: rc=$rc, want 2"
assert_grep_count "partial vgchange active-noop vgchange" "$FAKE_LOG" "vgchange --yes -an $VG" 1
assert_grep_count "partial vgchange active-noop vgremove" "$FAKE_LOG" "vgremove --yes $VG" 0
assert_grep_count "partial vgchange active-noop pvremove" "$FAKE_LOG" "pvremove --yes $DEVICE" 0
[[ "$(cat "$FAKE_STATE/lv-active")" == active && -n "$(cat "$FAKE_STATE/lv-name")" \
  && -n "$(cat "$FAKE_STATE/vg-uuid")" && -n "$(cat "$FAKE_STATE/pv-uuid")" ]] \
  || fail_case "partial vgchange active-noop changed object state"
pending_output="$(o3k_storage_py teardown-status "$CONFIG_DIR/storage/.transaction" \
  "$(tx_id)" pool-created vg-deactivate "$VG")" || fail_case "partial active-noop pending status unavailable"
read -r pending_kind pending_id pending_seq <<<"$pending_output"
[[ "$pending_kind" == pending && "$pending_id" =~ ^[0-9a-f]{16}$ && "$pending_seq" =~ ^[1-9][0-9]*$ ]] \
  || fail_case "partial active-noop did not leave a pending intent: $pending_output"
assert_rc "partial pending active retry" "$(run_teardown_partial)" 0
assert_grep_count "partial pending active retry vgchange" "$FAKE_LOG" "vgchange --yes -an $VG" 2
assert_grep_count "partial pending active retry vgremove" "$FAKE_LOG" "vgremove --yes $VG" 1
assert_grep_count "partial pending active retry pvremove" "$FAKE_LOG" "pvremove --yes $DEVICE" 1
assert_objects_absent "partial pending active retry"
[[ "$(tx_phase)" == pool-created ]] || fail_case "partial pending active retry changed phase: $(tx_phase)"
completed_output="$(o3k_storage_py teardown-status "$CONFIG_DIR/storage/.transaction" \
  "$(tx_id)" pool-created vg-deactivate "$VG")" || fail_case "partial active retry status unavailable"
read -r completed_kind completed_id completed_seq <<<"$completed_output"
[[ "$completed_kind" == completed && "$completed_id" == "$pending_id" && "$completed_seq" == "$pending_seq" ]] \
  || fail_case "partial pending active retry did not converge the same attempt: $completed_output"
assert_teardown_status_completed "partial pending active retry" pool-created "$(tx_id)"

for spec in "FAKE_LVS_ACTIVE_MALFORMED=1" "FAKE_LVS_ACTIVE_RC=2" \
  "FAKE_LVS_ACTIVE_OVERRIDE=unknown" "FAKE_LVS_ACTIVE_OVERRIDE=0" \
  "FAKE_LVS_ACTIVE_DUP=1" "FAKE_LVS_ACTIVE_EXTRA=1"; do
  reset_fake; fresh_config
  assert_rc "partial activation $spec setup" "$(run_execute fresh)" 0
  before_files="$(tx_attempt_file_count)"
  snapshot_state "$WORK/partial-activation-snap"
  : >"$FAKE_LOG"
  export "$spec"
  rc="$(run_teardown_partial)"
  unset "${spec%%=*}"
  [[ "$rc" == 2 ]] || fail_case "partial activation observation $spec: rc=$rc, want 2"
  assert_no_mutations "partial activation observation $spec"
  assert_state_preserved "partial activation observation $spec" "$WORK/partial-activation-snap"
  [[ "$(tx_attempt_file_count)" == "$before_files" ]] \
    || fail_case "partial activation observation $spec created attempt state"
  output="$(o3k_storage_py teardown-status "$CONFIG_DIR/storage/.transaction" \
    "$(tx_id)" pool-created vg-deactivate "$VG")" || fail_case "partial observation $spec status unavailable"
  [[ "$output" == none ]] || fail_case "partial activation observation $spec recorded status: $output"
  [[ "$(cat "$FAKE_STATE/lv-active")" == active ]] \
    || fail_case "partial activation observation $spec changed activation state"
done

# Unpersisted partial creation phases reconcile only with exact live tags/UUIDs
# and the matching durable creation intent, then remove through teardown authority.
reset_fake; fresh_config
FAKE_PVCREATE=partial
assert_rc "partial pvcreate unknown outcome" "$(run_execute fresh)" 2
FAKE_PVCREATE=
[[ "$(tx_phase)" == disk-selected && -n "$(cat "$FAKE_STATE/pv-uuid")" ]] \
  || fail_case "partial pvcreate fixture state mismatch"
before_files="$(tx_attempt_file_count)"
: >"$FAKE_LOG"
assert_rc "partial pvcreate rollback" "$(run_teardown_partial)" 0
[[ "$(tx_phase)" == pv-created ]] || fail_case "partial pvcreate rollback phase=$(tx_phase)"
[[ "$(tx_attempt_file_count)" -gt "$before_files" ]] || fail_case "partial pvcreate rollback recorded no observations"
assert_grep_count "partial pvcreate rollback pvremove" "$FAKE_LOG" "pvremove --yes $DEVICE" 1
assert_grep_count "partial pvcreate rollback vgremove" "$FAKE_LOG" "vgremove --yes $VG" 0
assert_objects_absent "partial pvcreate rollback"
assert_no_force_in_log "partial pvcreate rollback"

for reconcile_fault in teardown-reconcile-pv-before-intent \
  teardown-reconcile-pv-after-intent teardown-reconcile-pv-after-record; do
  reset_fake; fresh_config
  FAKE_PVCREATE=partial
  assert_rc "partial reconcile $reconcile_fault setup" "$(run_execute fresh)" 2
  FAKE_PVCREATE=
  : >"$FAKE_LOG"
  FAKE_FAULT_AT="$reconcile_fault"
  rc="$(run_teardown_partial)"
  [[ "$rc" == 97 ]] || fail_case "partial reconcile fault $reconcile_fault: rc=$rc"
  FAKE_FAULT_AT=""
  assert_rc "partial reconcile retry $reconcile_fault" "$(run_teardown_partial)" 0
  [[ "$(tx_phase)" == pv-created ]] || fail_case "partial reconcile fault $reconcile_fault phase=$(tx_phase)"
  assert_objects_absent "partial reconcile fault $reconcile_fault"
done

reset_fake; fresh_config
FAKE_VGCREATE=partial
assert_rc "partial vgcreate unknown outcome" "$(run_execute fresh)" 2
FAKE_VGCREATE=
[[ "$(tx_phase)" == pv-created && -n "$(cat "$FAKE_STATE/vg-uuid")" ]] \
  || fail_case "partial vgcreate fixture state mismatch"
: >"$FAKE_LOG"
assert_rc "partial vgcreate rollback" "$(run_teardown_partial)" 0
[[ "$(tx_phase)" == vg-created ]] || fail_case "partial vgcreate rollback phase=$(tx_phase)"
assert_grep_count "partial vgcreate rollback vgchange" "$FAKE_LOG" "vgchange --yes -an $VG" 1
assert_grep_count "partial vgcreate rollback vgremove" "$FAKE_LOG" "vgremove --yes $VG" 1
assert_grep_count "partial vgcreate rollback pvremove" "$FAKE_LOG" "pvremove --yes $DEVICE" 1
assert_objects_absent "partial vgcreate rollback"

reset_fake; fresh_config
FAKE_LVCREATE=partial
assert_rc "partial lvcreate unknown outcome" "$(run_execute fresh)" 2
FAKE_LVCREATE=
[[ "$(tx_phase)" == vg-created && -n "$(cat "$FAKE_STATE/lv-uuid")" ]] \
  || fail_case "partial lvcreate fixture state mismatch"
: >"$FAKE_LOG"
assert_rc "partial lvcreate rollback" "$(run_teardown_partial)" 0
[[ "$(tx_phase)" == pool-created ]] || fail_case "partial lvcreate rollback phase=$(tx_phase)"
assert_grep_count "partial lvcreate rollback vgchange" "$FAKE_LOG" "vgchange --yes -an $VG" 1
assert_grep_count "partial lvcreate rollback vgremove" "$FAKE_LOG" "vgremove --yes $VG" 1
assert_grep_count "partial lvcreate rollback pvremove" "$FAKE_LOG" "pvremove --yes $DEVICE" 1
assert_objects_absent "partial lvcreate rollback"

# Foreign/unproven state is preserved with zero mutations by both cleanup paths.
owned_setup
printf ',o3k_storage_forged' >>"$FAKE_STATE/vg-tags"
snapshot_state "$WORK/.snap-teardown-forged"
: >"$FAKE_LOG"
assert_rc "owned teardown forged tag" "$(run_teardown_owned)" 2
assert_no_mutations "owned teardown forged tag"
assert_state_preserved "owned teardown forged tag" "$WORK/.snap-teardown-forged"

owned_setup
printf '8:32' >"$FAKE_STATE/dev-t"
snapshot_state "$WORK/.snap-teardown-device"
: >"$FAKE_LOG"
assert_rc "owned teardown device swap" "$(run_teardown_owned)" 2
assert_no_mutations "owned teardown device swap"
assert_state_preserved "owned teardown device swap" "$WORK/.snap-teardown-device"

owned_setup
rm -f "$CONFIG_DIR/storage/o3k-storage-scope-v1.json"
snapshot_state "$WORK/.snap-teardown-scope"
: >"$FAKE_LOG"
assert_rc "owned teardown missing scope" "$(run_teardown_owned)" 2
assert_no_mutations "owned teardown missing scope"
assert_state_preserved "owned teardown missing scope" "$WORK/.snap-teardown-scope"

reset_fake; fresh_config
assert_rc "partial forged tag setup" "$(run_execute fresh)" 0
printf ',o3k_pool_forged' >>"$FAKE_STATE/lv-tags"
snapshot_state "$WORK/.snap-partial-forged"
: >"$FAKE_LOG"
assert_rc "partial teardown forged tag" "$(run_teardown_partial)" 2
assert_no_mutations "partial teardown forged tag"
assert_state_preserved "partial teardown forged tag" "$WORK/.snap-partial-forged"

reset_fake; fresh_config
FAKE_PVCREATE=partial
assert_rc "partial unproven pv fixture" "$(run_execute fresh)" 2
FAKE_PVCREATE=
rm -f "$CONFIG_DIR/storage/.transaction"/attempt-*.intent
snapshot_state "$WORK/.snap-partial-unproven-pv"
: >"$FAKE_LOG"
assert_rc "partial teardown unproven PV" "$(run_teardown_partial)" 2
assert_no_mutations "partial teardown unproven PV"
assert_state_preserved "partial teardown unproven PV" "$WORK/.snap-partial-unproven-pv"

# --- §4.6 no destructive capability in any install/retry path ----------------

for script in packaging/install.sh packaging/reset.sh packaging/uninstall.sh; do
  if grep -Eq 'pvremove|vgremove|lvremove' "$ROOT/$script"; then
    fail_case "$script contains a destructive LVM removal command"
  fi
done
for script in packaging/install.sh packaging/reset.sh packaging/uninstall.sh packaging/ea-storage-admission.sh; do
  if grep -Eq 'wipefs( |$)' "$ROOT/$script" && ! grep -Eq 'wipefs --no-act' "$ROOT/$script"; then
    fail_case "$script contains a mutating wipefs invocation"
  fi
done
# The admission helper owns the only destructive teardown commands: exact
# --yes targets, never force options, and unreachable from install/retry.
if grep -Eq -- '(pvremove|vgremove|lvremove|vgchange)[^|]*(--force|-f([^a-z]|$))' "$ROOT/packaging/ea-storage-admission.sh"; then
  fail_case "an admission LVM removal command uses a force option"
fi
python3 - "$ROOT/docs/adr/ADR-0193-proposed-ea-installer-managed-native-storage.md" <<'DOC_PY'
from pathlib import Path
import sys
text = " ".join(Path(sys.argv[1]).read_text(encoding="utf-8").split())
for phrase in (
    "`--yes` prompt-suppression option is distinct from the forbidden force options `--force`/`-f`",
    "`--yes` only suppresses noninteractive confirmation prompts",
):
    if phrase not in text:
        raise SystemExit("ADR-0193 lacks --yes versus force-option clarification")
DOC_PY
python3 - "$ROOT/packaging/ea-storage-admission.sh" <<'PY'
from pathlib import Path
import re, sys
lines = Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()
allowed = {
    'vgchange --yes -an "$vg" >/dev/null || return 2',
    'vgremove --yes "$vg" >/dev/null || return 2',
    'pvremove --yes "$device" >/dev/null || return 2',
}
found = []
for line in lines:
    stripped = line.strip()
    if stripped.startswith("#"):
        continue
    if re.search(r"(^|[|;&( ])(pvremove|vgremove|lvremove|vgchange)( |$)", stripped):
        if "addtag" in stripped:
            continue
        found.append(stripped)
for line in found:
    if line not in allowed:
        raise SystemExit(f"unexpected destructive LVM command in admission helper: {line!r}")
if len(found) != 6:
    raise SystemExit(f"expected exactly six exact teardown mutations, found {len(found)}")
PY
if grep -Eq 'teardown_owned|teardown_partial' "$ROOT/packaging/install.sh"; then
  fail_case "the installer calls destructive teardown helpers"
fi
if grep -Eq 'lvcreate[^|]*--force|vgcreate[^|]*--force|pvcreate[^|]*--force' "$ROOT/packaging/install.sh" "$ROOT/packaging/ea-storage-admission.sh"; then
  fail_case "an LVM creation command uses a force option"
fi
if grep -Fq 'o3k-disposable-rebuild-v1' "$ROOT/packaging/install.sh"; then
  fail_case "the typed disposable rebuild action is reachable from the installer"
fi

echo 'EA storage transaction negative matrix: PASS'

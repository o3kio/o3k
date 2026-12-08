#!/usr/bin/env bash
# EA storage transaction negative matrix (ADR-0193 §4), portable, no root/LVM.
#
# The suite runs the installer's real transaction helper
# (packaging/ea-storage-admission.sh) against a STATEFUL FAKE at the command
# boundary: the fake models one disposable whole disk and its LVM objects in a
# state directory and answers lsblk/udevadm/findmnt/blkid/wipefs/pvs/vgs/lvs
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
assert_no_mutations() { [[ ! -s "$FAKE_LOG" ]] || fail_case "$1: unexpected mutations: $(tr '\n' ' ' <"$FAKE_LOG")"; }

# --- stateful command-boundary fake -----------------------------------------

fake_next_uuid() {
  local c=1
  [[ -f "$FAKE_STATE/counter" ]] && c=$(( $(cat "$FAKE_STATE/counter") + 1 ))
  printf '%s' "$c" >"$FAKE_STATE/counter"
  printf 'i%05d-%04d-%04d-%04d-%04d-%04d-%06d' "$c" "$c" "$c" "$c" "$c" "$c" "$c"
}

o3k_storage_is_block_device() { [[ "$1" == "$DEVICE" ]]; }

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

udevadm_default() {
  local dev="${!#}"
  [[ "$dev" == "$DEVICE" ]] || return 1
  local serial wwn
  serial="$(cat "$FAKE_STATE/serial")"
  wwn="$(cat "$FAKE_STATE/wwn")"
  [[ -n "$serial" ]] && printf 'ID_SERIAL=%s\n' "$serial"
  [[ -n "$serial" && "${FAKE_DUP_SERIAL:-0}" == 1 ]] && printf 'ID_SERIAL=%s\n' "$serial"
  [[ -n "$wwn" ]] && printf 'ID_WWN=%s\n' "$wwn"
  return 0
}
udevadm() { udevadm_default "$@"; }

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
  fake_select_vg="${sel#vg_name=}"
  fake_select_vg="${fake_select_vg%%[[:space:]]*}"
  [[ "$sel" == *lv_name=* ]] && fake_select_lv="${sel##*lv_name=}"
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
  [[ -z "${FAKE_PVS_MALFORMED:-}" ]] || { printf 'garbage-not-a-report\n;;;\n' ; return 0; }
  local pv_uuid pv_vg
  pv_uuid="$(cat "$FAKE_STATE/pv-uuid")"
  pv_vg="$(cat "$FAKE_STATE/pv-vg")"
  [[ -n "$pv_uuid" ]] || return 0
  [[ -z "$dev" || "$dev" == "$DEVICE" ]] || return 0
  if [[ -n "$sel" ]]; then
    fake_parse_select "$sel"
    [[ "$pv_vg" == "$fake_select_vg" ]] || return 0
  fi
  case "$opts" in
    pv_uuid) printf '  %s  \n' "$pv_uuid" ;;
    pv_name) printf '  %s  \n' "$DEVICE" ;;
    pv_name,vg_name,pv_uuid)
      if [[ "${FAKE_PVS_DUP:-0}" == 1 ]]; then
        printf '  %s    %s\n  %s    %s\n' "$DEVICE" "$pv_uuid" "$DEVICE" "$pv_uuid"
      elif [[ -n "$pv_vg" ]]; then
        printf '  %s %s %s\n' "$DEVICE" "$pv_vg" "$pv_uuid"
      else
        # Real LVM collapses the empty vg_name column for an orphan PV.
        printf '  %s    %s\n' "$DEVICE" "$pv_uuid"
      fi ;;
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
  local vg_uuid
  vg_uuid="$(cat "$FAKE_STATE/vg-uuid")"
  [[ -n "$vg_uuid" ]] || return 0
  if [[ -n "$sel" ]]; then
    fake_parse_select "$sel"
    [[ "$VG" == "$fake_select_vg" ]] || return 0
  fi
  local pv_count=1
  [[ "$(cat "$FAKE_STATE/vg-pvs")" == *" "* ]] && pv_count=2
  case "$opts" in
    vg_uuid) printf '  %s\n' "$vg_uuid" ;;
    vg_uuid,pv_count) printf '  %s   %s\n' "$vg_uuid" "$pv_count" ;;
    tags) cat "$FAKE_STATE/vg-tags" ;;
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
  local lv_name lv_uuid lv_attr
  lv_name="$(cat "$FAKE_STATE/lv-name")"
  lv_uuid="$(cat "$FAKE_STATE/lv-uuid")"
  lv_attr="$(cat "$FAKE_STATE/lv-attr")"
  [[ -n "$lv_name" ]] || return 0
  if [[ -n "$sel" ]]; then
    fake_parse_select "$sel"
    [[ "$VG" == "$fake_select_vg" ]] || return 0
    [[ -z "$fake_select_lv" || "$lv_name" == "$fake_select_lv" ]] || return 0
  fi
  case "$opts" in
    lv_uuid) printf '  %s\n' "$lv_uuid" ;;
    lv_name,lv_attr) printf '  %s %s\n' "$lv_name" "$lv_attr" ;;
    lv_name,vg_name,lv_uuid,lv_attr) printf '  %s %s %s %s\n' "$lv_name" "$VG" "$lv_uuid" "$lv_attr" ;;
    tags) cat "$FAKE_STATE/lv-tags" ;;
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
  : >"$FAKE_STATE/vg-tags"
  local t
  for t in "${tags[@]}"; do printf '%s,' "$t" >>"$FAKE_STATE/vg-tags"; done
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
  : >"$FAKE_STATE/lv-tags"
  local t
  for t in "${tags[@]}"; do printf '%s,' "$t" >>"$FAKE_STATE/lv-tags"; done
  [[ "${FAKE_LVCREATE:-}" == partial ]] && return 1
  return 0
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
  : >"$FAKE_STATE/pv-uuid" : >"$FAKE_STATE/pv-vg"
  : >"$FAKE_STATE/vg-uuid" : >"$FAKE_STATE/vg-pvs"
  : >"$FAKE_STATE/lv-name" : >"$FAKE_STATE/lv-uuid" : >"$FAKE_STATE/lv-attr"
  : >"$FAKE_STATE/vg-tags" : >"$FAKE_STATE/lv-tags"
  : >"$FAKE_STATE/counter"
  : >"$FAKE_LOG"
  unset FAKE_PVCREATE FAKE_VGCREATE FAKE_LVCREATE FAKE_PVS_RC FAKE_VGS_RC FAKE_LVS_RC \
    FAKE_PVS_MALFORMED FAKE_PVS_DUP FAKE_DUP_SERIAL FAKE_READLINK_TARGET FAKE_FAULT_AT || true
}

fresh_config() {
  rm -rf "$CONFIG_DIR"
  mkdir -p "$CONFIG_DIR/storage"
  printf '{"payload":{"installation_id":"install-test"}}\n' >"$CONFIG_DIR/installation-identity.json"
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

tx_file() { printf '%s' "$CONFIG_DIR/storage/.transaction/o3k-storage-transaction"; }
tx_phase() { sed -n 's/^phase=//p' "$(tx_file)"; }
tx_id() { sed -n 's/^transaction_id=//p' "$(tx_file)"; }
attempt_files() { find "$CONFIG_DIR/storage/.transaction" -name "attempt-*.${1:?}" | wc -l; }

# --- §4 control: a full fresh transaction reaches owned exactly -------------

reset_fake
fresh_config
assert_rc "control execute" "$(run_execute fresh)" 0
assert_rc "control own" "$(run_own)" 0
[[ "$(tx_phase)" == owned ]] || fail_case "control: phase=$(tx_phase)"
assert_grep_count "control" "$FAKE_LOG" "pvcreate " 1
assert_grep_count "control" "$FAKE_LOG" "vgcreate " 1
assert_grep_count "control" "$FAKE_LOG" "lvcreate " 1
grep -Fq -- "--addtag o3k_tx_$(tx_id)" "$FAKE_LOG" || fail_case "control: vgcreate lacks transaction tag"
[[ "$(attempt_files intent)" == 4 ]] || fail_case "control: intent count=$(attempt_files intent)"
[[ "$(attempt_files record)" == 4 ]] || fail_case "control: record count=$(attempt_files record)"
grep -Fqx "attempt_seq=4" "$(tx_file)" || fail_case "control: attempt_seq missing"
[[ "$(stat -c '%a' "$CONFIG_DIR/storage/.transaction")" == 700 ]] || fail_case "control: .transaction mode"
[[ -f "$CONFIG_DIR/storage/.transaction/o3k-storage-transaction.lock" ]] || fail_case "control: lock missing"
# Re-running a completed transaction must converge without re-mutation.
: >"$FAKE_LOG"
assert_rc "control rerun execute" "$(run_execute existing)" 0
assert_no_mutations "control rerun execute"
assert_rc "control rerun own" "$(run_own)" 0
[[ "$(attempt_files record)" == 5 ]] || fail_case "control rerun: expected one new owned attempt"

# --- §4.1 stable identity and path negatives ---------------------------------

reset_fake; fresh_config
: >"$FAKE_STATE/serial"
assert_rc "missing serial" "$(run_execute fresh)" 2
assert_no_mutations "missing serial"

reset_fake; fresh_config
printf 'ID_SERIAL=\n' >"$FAKE_STATE/serial.raw"
# Empty value: the stub prints the line with an empty value.
udevadm() { printf 'ID_SERIAL=\n'; }
assert_rc "empty serial" "$(run_execute fresh)" 2
assert_no_mutations "empty serial"
udevadm() { udevadm_default "$@"; }

reset_fake; fresh_config
FAKE_DUP_SERIAL=1
assert_rc "duplicate serial" "$(run_execute fresh)" 2
assert_no_mutations "duplicate serial"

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

for boundary in disk-selected pv-created vg-created; do
  reset_fake; fresh_config
  FAKE_FAULT_AT="$boundary"
  rc="$(run_execute fresh)"
  [[ "$rc" == 97 ]] || fail_case "terminate at $boundary: rc=$rc"
  FAKE_FAULT_AT=""
  assert_rc "resume after $boundary" "$(run_execute interrupted)" 0
  assert_rc "own after $boundary" "$(run_own)" 0
  [[ "$(tx_phase)" == owned ]] || fail_case "resume after $boundary: phase=$(tx_phase)"
  # No possibly-completed mutation was reissued across the restart.
  assert_grep_count "resume after $boundary" "$FAKE_LOG" "pvcreate " 1
  assert_grep_count "resume after $boundary" "$FAKE_LOG" "vgcreate " 1
  assert_grep_count "resume after $boundary" "$FAKE_LOG" "lvcreate " 1
done

# Termination at the owned boundary: the owned phase record is authoritative;
# a retry observes it and converges without new LVM mutations.
reset_fake; fresh_config
assert_rc "owned setup execute" "$(run_execute fresh)" 0
FAKE_FAULT_AT=owned
rc="$(run_own)"
[[ "$rc" == 97 ]] || fail_case "terminate at owned: rc=$rc"
FAKE_FAULT_AT=""
: >"$FAKE_LOG"
assert_rc "retry after owned termination" "$(run_execute existing)" 0
assert_no_mutations "retry after owned termination"
assert_rc "own after owned termination" "$(run_own)" 0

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
printf 'o3k_tx_forged,o3k_inst_forged,' >"$FAKE_STATE/vg-tags"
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
# A user-writable parent fails closed.
chmod 0777 "$CONFIG_DIR/storage"
assert_rc "user-writable parent" "$(run_execute interrupted)" 2
chmod 0750 "$CONFIG_DIR/storage"

# --- §4.6 no destructive capability in any install/retry path ----------------

for script in packaging/install.sh packaging/reset.sh packaging/uninstall.sh packaging/ea-storage-admission.sh; do
  if grep -Eq 'pvremove|vgremove|lvremove' "$ROOT/$script"; then
    fail_case "$script contains a destructive LVM removal command"
  fi
  if grep -Eq 'wipefs( |$)' "$ROOT/$script" && ! grep -Eq 'wipefs --no-act' "$ROOT/$script"; then
    fail_case "$script contains a mutating wipefs invocation"
  fi
done
if grep -Eq 'lvcreate[^|]*--force|vgcreate[^|]*--force|pvcreate[^|]*--force' "$ROOT/packaging/install.sh" "$ROOT/packaging/ea-storage-admission.sh"; then
  fail_case "an LVM creation command uses a force option"
fi
if grep -Fq 'o3k-disposable-rebuild-v1' "$ROOT/packaging/install.sh"; then
  fail_case "the typed disposable rebuild action is reachable from the installer"
fi

echo 'EA storage transaction negative matrix: PASS'

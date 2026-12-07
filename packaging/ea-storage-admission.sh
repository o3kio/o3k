#!/usr/bin/env bash
# Sourced by install.sh; this is the authoritative pre-LVM storage admission
# boundary. Arguments: mode config-dir selected-vg selected-pool namespace.
o3k_storage_scope_digest() {
  local identity_file="$1" ownership_key_file="$2" namespace="$3" kind="$4"
  [[ "$kind" == storage || "$kind" == pool ]] || return 2
  python3 - "$identity_file" "$ownership_key_file" "$namespace" "$kind" <<'PY'
import hashlib, hmac, json, pathlib, sys
identity = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding='utf-8'))
payload = identity.get('payload') if isinstance(identity, dict) else None
installation_id = payload.get('installation_id') if isinstance(payload, dict) else None
if not isinstance(installation_id, str) or not installation_id:
    raise SystemExit('installation identity lacks installation_id')
secret = pathlib.Path(sys.argv[2]).read_text(encoding='utf-8').strip().encode()
namespace = sys.argv[3].encode()
kind = sys.argv[4].encode()
if len(secret) != 64:
    raise SystemExit('storage ownership key has invalid length')
print(hmac.new(secret, installation_id.encode() + b'\0' + namespace + b'\0' + kind + b'\0', hashlib.sha256).hexdigest())
PY
}

# Read-only LVM fence run before the installer publishes payload, identities,
# ownership records, or service configuration. The later storage phase repeats
# the checks immediately before adding ownership tags to close the TOCTOU gap.
o3k_check_lvm_pre_admission() {
  local mode="$1" config_dir="$2" vg="$3" pool="$4" namespace="$5"
  local inventory vg_tags pool_tags expected_vg expected_pool tag vg_owned=0 pool_owned=0
  command -v lvs >/dev/null && command -v vgs >/dev/null || {
    echo "LVM inspection tools are required for Early Access storage admission" >&2
    return 2
  }
  inventory="$(lvs --noheadings --options lv_name,lv_attr --select "vg_name='${vg}'" 2>/dev/null | awk 'NF {print $1 ":" $2}')" || {
    echo "unable to inspect configured storage VG before installer publication" >&2
    return 2
  }
  [[ -n "$inventory" ]] || { echo "configured storage VG has no logical volume" >&2; return 2; }
  # A fresh invocation cannot establish that an already-populated untagged VG
  # was created for this transaction.  Refuse adoption; fresh storage must use
  # the blank, stable-identity device path so the installer can create and bind
  # the PV/VG/thin-pool transactionally.  Existing/interrupted invocations are
  # admitted only through the authenticated ownership markers below.
  if [[ "$mode" == fresh ]]; then
    echo "fresh storage admission cannot adopt a pre-created untagged VG; use a blank authorized storage device" >&2
    return 2
  fi
  # For an authenticated continuation, the selected scope is admissible only
  # when its complete inventory is exactly the requested thin pool; any other
  # LV is foreign/ambiguous.
  while IFS=: read -r tag attr; do
    [[ "$tag" == "$pool" && "$attr" == t* ]] || {
      echo "configured storage VG contains foreign or non-thin-pool logical volume" >&2
      return 2
    }
  done <<<"$inventory"
  vg_tags="$(vgs --noheadings --options tags --select "vg_name='${vg}'" 2>/dev/null | tr ',' '\n' | awk 'NF {print $1}')" || {
    echo "unable to inspect configured storage VG ownership markers" >&2
    return 2
  }
  pool_tags="$(lvs --noheadings --options tags --select "vg_name='${vg}' && lv_name='${pool}'" 2>/dev/null | tr ',' '\n' | awk 'NF {print $1}')" || {
    echo "unable to inspect configured thin-pool ownership markers" >&2
    return 2
  }
  if [[ -f "$config_dir/installation-identity.json" && ! -L "$config_dir/installation-identity.json" \
    && -f "$config_dir/storage/ownership.key" && ! -L "$config_dir/storage/ownership.key" ]]; then
    expected_vg="o3k_storage_$(o3k_storage_scope_digest "$config_dir/installation-identity.json" "$config_dir/storage/ownership.key" "$namespace" storage)" || return 2
    expected_pool="o3k_pool_$(o3k_storage_scope_digest "$config_dir/installation-identity.json" "$config_dir/storage/ownership.key" "$namespace" pool)" || return 2
  else
    expected_vg=''
    expected_pool=''
  fi
  if [[ "$mode" != fresh && ( -z "$expected_vg" || -z "$expected_pool" ) ]]; then
    echo "existing storage admission lacks authenticated installation identity and ownership key" >&2
    return 2
  fi
  while IFS= read -r tag; do
    [[ -z "$tag" ]] && continue
    if [[ "$tag" == o3k_storage_* ]]; then
      [[ -n "$expected_vg" && "$tag" == "$expected_vg" ]] || {
        echo "configured VG has a conflicting or unverifiable O3K ownership marker" >&2
        return 2
      }
      vg_owned=1
    fi
  done <<<"$vg_tags"
  while IFS= read -r tag; do
    [[ -z "$tag" ]] && continue
    if [[ "$tag" == o3k_pool_* ]]; then
      [[ -n "$expected_pool" && "$tag" == "$expected_pool" ]] || {
        echo "configured thin pool has a conflicting or unverifiable O3K ownership marker" >&2
        return 2
      }
      pool_owned=1
    fi
  done <<<"$pool_tags"
  # A tag publication is not atomic across the VG and thin pool.  An
  # interrupted transaction may therefore have published either tag first.
  # For an authenticated interrupted transaction, accept only the expected
  # tags when at least one marker proves that this VG/pool was claimed by this
  # installation.  A zero-tag scope is ambiguous (it may be foreign state)
  # and must use the documented clean rebuild. Completed invocations require
  # both markers; they must never silently repair an incomplete scope.
  if [[ "$mode" == existing && ( "$vg_owned" != 1 || "$pool_owned" != 1 ) ]]; then
    echo "continuation storage scope is missing its authenticated VG or thin-pool ownership tag" >&2
    return 2
  fi
  if [[ "$mode" == interrupted && "$vg_owned" != 1 && "$pool_owned" != 1 ]]; then
    echo "interrupted storage scope has no authenticated ownership marker; clean rebuild is required" >&2
    return 2
  fi
  [[ "$mode" == fresh || "$mode" == existing || "$mode" == interrupted ]] || return 2
}

# Raw-device fence for the proposed installer-managed fresh-storage
# transaction. This performs no mutation and must be repeated immediately
# before PV publication. Pre-created VG adoption remains unsupported.
o3k_valid_lvm_uuid() {
  [[ "${1:-}" =~ ^[A-Za-z0-9!#]{6}(-[A-Za-z0-9!#]{4}){5}-[A-Za-z0-9!#]{6}$ ]]
}

# Keep LVM report failures distinct from empty successful reports. Callers may
# treat a successful empty optional query as absent metadata; a failed report
# is always an unknown state and must stop the transaction.
o3k_lvm_report() {
  "$@" 2>/dev/null
}

o3k_lvm_optional_value() {
  local output="$1"
  output="${output#"${output%%[![:space:]]*}"}"
  output="${output%"${output##*[![:space:]]}"}"
  [[ -z "$output" || ( "$output" != *[[:space:]]* && "$output" =~ ^[A-Za-z0-9!#-]+$ ) ]] || return 2
  printf '%s' "$output"
}

# pvs --noheadings retains column padding. Normalize a single device path while
# rejecting additional rows or malformed report text before membership checks.
o3k_lvm_single_device_path() {
  local output="$1"
  output="${output#"${output%%[![:space:]]*}"}"
  output="${output%"${output##*[![:space:]]}"}"
  [[ "$output" =~ ^/dev/[A-Za-z0-9._/+:-]+$ && "$output" != */..* ]] || return 2
  printf '%s' "$output"
}

o3k_storage_command_empty() {
  local output
  output="$("$@" 2>/dev/null)" || return 2
  [[ -z "${output//[[:space:]]/}" ]]
}

o3k_storage_findmnt_empty() {
  local output rc
  if output="$(findmnt -rn -S "$1" -o TARGET 2>/dev/null)"; then
    [[ -z "${output//[[:space:]]/}" ]]
  else
    rc=$?
    [[ "$rc" == 1 && -z "${output//[[:space:]]/}" ]]
  fi
}

o3k_storage_blkid_empty() {
  local output rc
  if output="$(blkid --probe --output export -- "$1" 2>/dev/null)"; then
    return 2
  else
    rc=$?
    [[ "$rc" == 2 && -z "${output//[[:space:]]/}" ]]
  fi
}

# Indirection so isolated command-boundary tests can model a whole disk
# without root or loop devices; production uses the real -b test.
o3k_storage_is_block_device() {
  [[ -b "$1" ]]
}

o3k_check_raw_storage_device() {
  local device="$1"
  [[ "$device" =~ ^/dev/[A-Za-z0-9._/-]+$ && "$device" != */..* ]] || return 2
  o3k_storage_is_block_device "$device" || return 2
  local canonical
  canonical="$(readlink -f -- "$device" 2>/dev/null)" || return 2
  o3k_storage_is_block_device "$canonical" || return 2
  local output rc
  output="$(lsblk -nrpo TYPE -- "$canonical" 2>/dev/null)" || return 2
  [[ "$output" == disk ]] || return 2
  output="$(lsblk -nrpo NAME -- "$canonical" 2>/dev/null)" || return 2
  [[ "$output" == "$canonical" ]] || return 2

  # findmnt uses 1 for a successful query with no matching mount. Other
  # errors are not evidence that the disk is unused.
  o3k_storage_findmnt_empty "$canonical" || return 2
  o3k_storage_command_empty wipefs --no-act --noheadings --output TYPE -- "$canonical" || return 2
  # blkid -p returns 2 only when no signature is found. I/O and usage errors
  # remain admission failures.
  o3k_storage_blkid_empty "$canonical" || return 2
  o3k_storage_command_empty pvs --readonly --noheadings --options pv_name --devices "$canonical" || return 2

  output="$(udevadm info --query=property --name "$canonical" 2>/dev/null)" || return 2
  [[ "$output" == *$'\n'* || -n "$output" ]] || return 2
  grep -Eq '^(ID_SERIAL|ID_WWN)=[^[:space:]]+$' <<<"$output" || return 2
  return 0
}

o3k_write_storage_transaction() {
  local path="$1" artifact="$2" installation="$3" transaction_id="$4" device="$5" device_identity="$6" vg="$7" pool="$8"
  [[ "$path" = /* && "$artifact" =~ ^[0-9a-f]{64}$ && -n "$installation" ]] || return 2
  [[ "$transaction_id" =~ ^[0-9a-f]{64}$ ]] || return 2
  [[ "$device_identity" =~ ^(ID_SERIAL|ID_WWN)=[^[:space:]]+$ ]] || return 2
  mkdir -p "$(dirname "$path")" || return 2
  chmod 0700 "$(dirname "$path")" || return 2
  umask 077
  printf 'o3k-storage-transaction-v2\nartifact_sha256=%s\ninstallation_id=%s\ntransaction_id=%s\ndevice=%s\ndevice_identity=%s\nvg=%s\npool=%s\nphase=disk-selected\n' \
    "$artifact" "$installation" "$transaction_id" "$device" "$device_identity" "$vg" "$pool" >"$path" || return 2
  if [[ "$EUID" == 0 ]]; then chown root:root "$path" || return 2; fi
  chmod 0600 "$path" || return 2
  sync -d "$path" 2>/dev/null || return 2
  sync -d "$(dirname -- "$path")" 2>/dev/null || return 2
}

# The installer runs as root on the EA host; the isolated test seam relaxes
# ownership checks to the mode bits so the same code paths run unprivileged.
o3k_storage_testing_mode() {
  [[ "${O3K_TRANSACTION_TESTING:-0}" == 1 ]]
}

o3k_storage_path_stat() {
  stat -c '%u:%g:%a' "$1" 2>/dev/null
}

# Dedicated root-only transaction directory. The sibling storage directory
# keeps the non-secret provider projection; transaction, intent, phase, lock,
# and audit records live only under .transaction (ADR-0193 §3.2).
o3k_storage_transaction_dir_prepare() {
  local parent="$1" dir="$1/.transaction"
  [[ -d "$parent" && ! -L "$parent" ]] || return 2
  local parent_mode
  parent_mode="$(stat -c '%a' "$parent" 2>/dev/null)" || return 2
  # The projection's parent must never be group/world-writable.
  [[ $((8#$parent_mode & 8#022)) == 0 ]] || return 2
  if ! o3k_storage_testing_mode; then
    [[ "$(stat -c '%u' "$parent" 2>/dev/null)" == 0 ]] || return 2
  fi
  if [[ -L "$dir" ]]; then
    return 2
  elif [[ -e "$dir" ]]; then
    [[ -d "$dir" ]] || return 2
    local dir_stat
    dir_stat="$(o3k_storage_path_stat "$dir")" || return 2
    if o3k_storage_testing_mode; then
      [[ "${dir_stat##*:}" == 700 ]] || return 2
    else
      [[ "$dir_stat" == "0:0:700" ]] || return 2
    fi
  else
    umask 077
    mkdir -- "$dir" || return 2
    chmod 0700 "$dir" || return 2
    if [[ "$EUID" == 0 ]]; then chown root:root "$dir" || return 2; fi
    sync -d "$parent" 2>/dev/null || return 2
  fi
}

o3k_storage_transaction_lock_validate() {
  local lock="$1" lock_stat
  [[ -f "$lock" && ! -L "$lock" ]] || return 2
  lock_stat="$(o3k_storage_path_stat "$lock")" || return 2
  if o3k_storage_testing_mode; then
    [[ "${lock_stat##*:}" == 600 ]] || return 2
  else
    [[ "$lock_stat" == "0:0:600" ]] || return 2
  fi
}

# Create the installation-scoped lock atomically (O_CREAT|O_EXCL via noclobber).
# An existing lock is admitted only when it validates; a missing, replaced,
# non-regular, or permission-invalid lock fails closed. No stale-lock break
# procedure exists: the kernel releases the advisory flock on process exit.
o3k_storage_transaction_lock_create() {
  local lock="$1"
  # noclobber gives O_EXCL semantics for >; the lock is an empty regular file,
  # so creation and truncate are equivalent. A dangling symlink also fails
  # with EEXIST and is never followed.
  if ( set -o noclobber; umask 077; : >"$lock" ) 2>/dev/null; then
    chmod 0600 "$lock" || return 2
    if [[ "$EUID" == 0 ]]; then chown root:root "$lock" || return 2; fi
  fi
  o3k_storage_transaction_lock_validate "$lock" || return 2
  sync -d "$lock" 2>/dev/null || return 2
  sync -d "$(dirname -- "$lock")" 2>/dev/null || return 2
}

# Acquire the bounded non-blocking exclusive lock on fd 9. Returns 3 (busy)
# when another O3K installer holds it; the caller must not inspect or mutate
# through the competing transaction.
o3k_storage_transaction_lock_acquire() {
  local lock="$1"
  exec 9>>"$lock" || return 2
  flock -n 9 || return 3
}

o3k_storage_transaction_release() {
  flock -u 9 2>/dev/null || true
  exec 9>&- 2>/dev/null || true
}

o3k_validate_storage_transaction() {
  local path="$1" artifact="$2" installation="$3" device="$4" vg="$5" pool="$6"
  [[ -f "$path" && ! -L "$path" ]] || return 2
  if o3k_storage_testing_mode; then
    [[ "$(o3k_storage_path_stat "$path")" == *:600 ]] || return 2
  else
    [[ "$(o3k_storage_path_stat "$path")" == '0:0:600' ]] || return 2
  fi
  awk -F= -v artifact="$artifact" -v installation="$installation" \
    -v device="$device" -v vg="$vg" -v pool="$pool" '
    BEGIN { allowed["artifact_sha256"]=1; allowed["installation_id"]=1; allowed["transaction_id"]=1; allowed["device"]=1; allowed["device_identity"]=1; allowed["vg"]=1; allowed["pool"]=1; allowed["phase"]=1; allowed["pv_uuid"]=1; allowed["vg_uuid"]=1; allowed["pool_uuid"]=1; allowed["attempt_id"]=1; allowed["attempt_seq"]=1; }
    NR == 1 { if ($0 != "o3k-storage-transaction-v2") exit 2; next }
    NF < 2 || !allowed[$1] || seen[$1]++ { exit 2 }
    { value[$1]=substr($0, index($0, "=") + 1) }
    END {
      if (value["artifact_sha256"] != artifact || value["installation_id"] != installation || value["device"] != device || value["vg"] != vg || value["pool"] != pool) exit 2
      if (value["transaction_id"] !~ /^[0-9a-f]{64}$/) exit 2
      if (value["phase"] !~ /^(disk-selected|pv-created|vg-created|pool-created|owned)$/) exit 2
      if (value["device_identity"] !~ /^(ID_SERIAL|ID_WWN)=[^[:space:]]+$/) exit 2
      if (value["phase"] == "disk-selected" && (seen["pv_uuid"] || seen["vg_uuid"] || seen["pool_uuid"] || seen["attempt_id"] || seen["attempt_seq"])) exit 2
      if (value["phase"] == "pv-created" && (seen["vg_uuid"] || seen["pool_uuid"])) exit 2
      if (value["phase"] == "vg-created" && seen["pool_uuid"]) exit 2
      if (seen["attempt_id"] && value["attempt_id"] !~ /^[0-9a-f]{16}$/) exit 2
      if (seen["attempt_seq"] && value["attempt_seq"] !~ /^[0-9]+$/) exit 2
      if (value["phase"] ~ /^(pv-created|vg-created|pool-created|owned)$/ && (!seen["attempt_id"] || !seen["attempt_seq"] || value["attempt_seq"] < 1)) exit 2
      if (value["phase"] ~ /^(pv-created|vg-created|pool-created|owned)$/ && value["pv_uuid"] !~ /^[A-Za-z0-9!#]{6}(-[A-Za-z0-9!#]{4}){5}-[A-Za-z0-9!#]{6}$/) exit 2
      if (value["phase"] ~ /^(vg-created|pool-created|owned)$/ && value["vg_uuid"] !~ /^[A-Za-z0-9!#]{6}(-[A-Za-z0-9!#]{4}){5}-[A-Za-z0-9!#]{6}$/) exit 2
      if (value["phase"] ~ /^(pool-created|owned)$/ && value["pool_uuid"] !~ /^[A-Za-z0-9!#]{6}(-[A-Za-z0-9!#]{4}){5}-[A-Za-z0-9!#]{6}$/) exit 2
    }
  ' "$path"
}

o3k_update_storage_transaction() {
  local path="$1" phase="$2" attempt_id="${3:-}" key="${4:-}" value="${5:-}" tmp
  [[ "$phase" =~ ^(disk-selected|pv-created|vg-created|pool-created|owned)$ ]] || return 2
  [[ -f "$path" && ! -L "$path" ]] || return 2
  [[ -z "$attempt_id" || "$attempt_id" =~ ^[0-9a-f]{16}$ ]] || return 2
  local attempt_seq=""
  if [[ -n "$attempt_id" ]]; then
    # The phase record carries the same durable sequence as the attempt's own
    # intent; a phase advance without a prior intent fails closed.
    attempt_seq="$(sed -n 's/^seq=//p' "$(dirname -- "$path")/attempt-$attempt_id.intent" 2>/dev/null)"
    [[ "$attempt_seq" =~ ^[0-9]+$ ]] || return 2
  fi
  tmp="$(mktemp "${path}.tmp.XXXXXX")" || return 2
  awk -v phase="$phase" -v attempt="$attempt_id" -v seq="$attempt_seq" -v key="$key" -v value="$value" '
    BEGIN { phase_done=0; attempt_done=0; seq_done=0; key_done=0 }
    /^phase=/ { if (!phase_done) { print "phase=" phase; phase_done=1 }; next }
    (attempt != "" && /^attempt_id=/) { if (!attempt_done) { print "attempt_id=" attempt; attempt_done=1 }; next }
    (seq != "" && /^attempt_seq=/) { if (!seq_done) { print "attempt_seq=" seq; seq_done=1 }; next }
    (key != "" && index($0, key "=") == 1) { if (!key_done) { print key "=" value; key_done=1 }; next }
    { print }
    END {
      if (!phase_done) print "phase=" phase
      if (attempt != "" && !attempt_done) print "attempt_id=" attempt
      if (seq != "" && !seq_done) print "attempt_seq=" seq
      if (key != "" && !key_done) print key "=" value
    }
  ' "$path" >"$tmp" || { rm -f -- "$tmp"; return 2; }
  chmod 0600 "$tmp" || { rm -f -- "$tmp"; return 2; }
  if [[ "$EUID" == 0 ]]; then chown root:root "$tmp" || { rm -f -- "$tmp"; return 2; }; fi
  sync -d "$tmp" 2>/dev/null || { rm -f -- "$tmp"; return 2; }
  mv -f -- "$tmp" "$path" || { rm -f -- "$tmp"; return 2; }
  sync -d "$(dirname -- "$path")" 2>/dev/null || return 2
}

# Upsert the durable attempt sequence counter before the next external
# mutation; the intent record below references this exact sequence number.
o3k_storage_transaction_set_attempt_seq() {
  local path="$1" seq="$2" tmp
  [[ "$seq" =~ ^[0-9]+$ && "$seq" -ge 1 ]] || return 2
  [[ -f "$path" && ! -L "$path" ]] || return 2
  tmp="$(mktemp "${path}.tmp.XXXXXX")" || return 2
  awk -v seq="$seq" '
    BEGIN { done=0 }
    /^attempt_seq=/ { if (!done) { print "attempt_seq=" seq; done=1 }; next }
    { print }
    END { if (!done) print "attempt_seq=" seq }
  ' "$path" >"$tmp" || { rm -f -- "$tmp"; return 2; }
  chmod 0600 "$tmp" || { rm -f -- "$tmp"; return 2; }
  if [[ "$EUID" == 0 ]]; then chown root:root "$tmp" || { rm -f -- "$tmp"; return 2; }; fi
  sync -d "$tmp" 2>/dev/null || { rm -f -- "$tmp"; return 2; }
  mv -f -- "$tmp" "$path" || { rm -f -- "$tmp"; return 2; }
  sync -d "$(dirname -- "$path")" 2>/dev/null || return 2
}

# Durable mutation intent (ADR-0193 §3.2): a unique attempt ID, the exact
# operation and target identity, and the expected phase are flushed to stable
# storage before the LVM command may run. Prints the attempt ID on stdout.
o3k_storage_attempt_begin() {
  local dir="$1" transaction_id="$2" operation="$3" target="$4" next_phase="$5"
  local tx="$dir/o3k-storage-transaction"
  [[ "$next_phase" =~ ^(pv-created|vg-created|pool-created|owned)$ ]] || return 2
  [[ "$operation" =~ ^[a-z-]+$ && -n "$target" && "$target" != *[[:space:]]* ]] || return 2
  local attempt_id seq tmp final
  attempt_id="$(openssl rand -hex 8 2>/dev/null)" || return 2
  [[ "$attempt_id" =~ ^[0-9a-f]{16}$ ]] || return 2
  seq="$(sed -n 's/^attempt_seq=//p' "$tx" 2>/dev/null)"
  [[ -z "$seq" || "$seq" =~ ^[0-9]+$ ]] || return 2
  seq=$(( seq + 1 ))
  o3k_storage_transaction_set_attempt_seq "$tx" "$seq" || return 2
  final="$dir/attempt-$attempt_id.intent"
  tmp="$final.tmp-$$"
  {
    printf 'o3k-storage-intent-v1\n'
    printf 'transaction_id=%s\n' "$transaction_id"
    printf 'attempt_id=%s\n' "$attempt_id"
    printf 'seq=%s\n' "$seq"
    printf 'operation=%s\n' "$operation"
    printf 'target=%s\n' "$target"
    printf 'phase=%s\n' "$next_phase"
  } >"$tmp" || { rm -f -- "$tmp"; return 2; }
  chmod 0600 "$tmp" || { rm -f -- "$tmp"; return 2; }
  if [[ "$EUID" == 0 ]]; then chown root:root "$tmp" || { rm -f -- "$tmp"; return 2; }; fi
  sync -d "$tmp" 2>/dev/null || { rm -f -- "$tmp"; return 2; }
  mv -f -- "$tmp" "$final" || { rm -f -- "$tmp"; return 2; }
  sync -d "$dir" 2>/dev/null || return 2
  printf '%s' "$attempt_id"
}

# Post-observation recovery record: the observed result of exactly one attempt.
# The sequence number is inherited from the attempt's own durable intent.
o3k_storage_attempt_record() {
  local dir="$1" attempt_id="$2" transaction_id="$3" phase="$4" result_key="$5" result_value="$6"
  local final tmp seq_no
  [[ "$phase" =~ ^(pv-created|vg-created|pool-created|owned)$ ]] || return 2
  [[ "$result_key" =~ ^(pv_uuid|vg_uuid|pool_uuid|observed)$ ]] || return 2
  [[ "$attempt_id" =~ ^[0-9a-f]{16}$ && "$transaction_id" =~ ^[0-9a-f]{64}$ ]] || return 2
  seq_no="$(sed -n 's/^seq=//p' "$dir/attempt-$attempt_id.intent" 2>/dev/null)"
  [[ "$seq_no" =~ ^[0-9]+$ ]] || return 2
  final="$dir/attempt-$attempt_id.record"
  [[ ! -e "$final" && ! -L "$final" ]] || return 2
  tmp="$final.tmp-$$"
  {
    printf 'o3k-storage-attempt-v1\n'
    printf 'transaction_id=%s\n' "$transaction_id"
    printf 'attempt_id=%s\n' "$attempt_id"
    printf 'seq=%s\n' "$seq_no"
    printf 'phase=%s\n' "$phase"
    printf '%s=%s\n' "$result_key" "$result_value"
  } >"$tmp" || { rm -f -- "$tmp"; return 2; }
  chmod 0600 "$tmp" || { rm -f -- "$tmp"; return 2; }
  if [[ "$EUID" == 0 ]]; then chown root:root "$tmp" || { rm -f -- "$tmp"; return 2; }; fi
  sync -d "$tmp" 2>/dev/null || { rm -f -- "$tmp"; return 2; }
  mv -f -- "$tmp" "$final" || { rm -f -- "$tmp"; return 2; }
  sync -d "$dir" 2>/dev/null || return 2
}

# Recovery grammar (ADR-0193 §3.2): every record carries the same transaction
# identity; attempt IDs and sequence numbers are unique across intents and
# records; recorded phases strictly increase with the durable sequence; the
# transaction phase equals the highest recorded phase. Intents without a
# matching record are crash debris from attempts whose mutation may or may not
# have completed: they never authorize continuation by themselves (the phase
# records and the live-state rechecks do), so they are validated for identity
# and sequence consistency only. Phase regression, duplicate attempt, or
# identity mismatch is malformed and blocks continuation.
o3k_storage_attempts_validate() {
  local dir="$1" transaction_id="$2" current_phase="$3"
  local -A phase_rank=([disk-selected]=1 [pv-created]=2 [vg-created]=3 [pool-created]=4 [owned]=5)
  local file attempt_id seq_no phase tx_id header
  local max_seq=0 max_seq_phase="" prev_rank=0 rank seq
  local -A seq_owner=() record_phase=() record_seen=()
  [[ -n "${phase_rank[$current_phase]:-}" ]] || return 2
  local tx_seq
  tx_seq="$(sed -n 's/^attempt_seq=//p' "$dir/o3k-storage-transaction" 2>/dev/null)"
  tx_seq="${tx_seq:-0}"
  [[ "$tx_seq" =~ ^[0-9]+$ ]] || return 2
  for file in "$dir"/attempt-*.record; do
    [[ -e "$file" ]] || continue
    [[ ! -L "$file" ]] || return 2
    header="$(head -n 1 "$file")"
    [[ "$header" == 'o3k-storage-attempt-v1' ]] || return 2
    tx_id="$(awk -F= '$1 == "transaction_id" {sub(/^[^=]*=/, ""); print; exit}' "$file")"
    attempt_id="$(awk -F= '$1 == "attempt_id" {sub(/^[^=]*=/, ""); print; exit}' "$file")"
    seq_no="$(awk -F= '$1 == "seq" {sub(/^[^=]*=/, ""); print; exit}' "$file")"
    phase="$(awk -F= '$1 == "phase" {sub(/^[^=]*=/, ""); print; exit}' "$file")"
    [[ "$tx_id" == "$transaction_id" && "$attempt_id" =~ ^[0-9a-f]{16}$ \
      && "$seq_no" =~ ^[0-9]+$ && -n "${phase_rank[$phase]:-}" ]] || return 2
    # Recovery records are written only after a successful observed mutation,
    # so their sequence can never exceed the durable counter.
    [[ "$seq_no" -le "$tx_seq" ]] || return 2
    [[ -z "${seq_owner[$seq_no]:-}" || "${seq_owner[$seq_no]}" == "$attempt_id" ]] || return 2
    seq_owner["$seq_no"]="$attempt_id"
    record_phase["$attempt_id"]="$phase"
    record_seen["$attempt_id"]=1
    if [[ "$seq_no" -gt "$max_seq" ]]; then
      max_seq="$seq_no"
      max_seq_phase="$phase"
    fi
  done
  for seq in $(printf '%s\n' "${!seq_owner[@]}" | sort -n); do
    [[ -n "${record_phase[${seq_owner[$seq]}]:-}" ]] || continue
    rank="${phase_rank[${record_phase[${seq_owner[$seq]}]}]}"
    [[ "$rank" -gt "$prev_rank" ]] || return 2
    prev_rank="$rank"
  done
  if [[ "$max_seq" -gt 0 ]]; then
    [[ "$max_seq_phase" == "$current_phase" ]] || return 2
  else
    [[ "$current_phase" == 'disk-selected' ]] || return 2
  fi
  for file in "$dir"/attempt-*.intent; do
    [[ -e "$file" ]] || continue
    [[ ! -L "$file" ]] || return 2
    header="$(head -n 1 "$file")"
    [[ "$header" == 'o3k-storage-intent-v1' ]] || return 2
    tx_id="$(awk -F= '$1 == "transaction_id" {sub(/^[^=]*=/, ""); print; exit}' "$file")"
    attempt_id="$(awk -F= '$1 == "attempt_id" {sub(/^[^=]*=/, ""); print; exit}' "$file")"
    seq_no="$(awk -F= '$1 == "seq" {sub(/^[^=]*=/, ""); print; exit}' "$file")"
    phase="$(awk -F= '$1 == "phase" {sub(/^[^=]*=/, ""); print; exit}' "$file")"
    [[ "$tx_id" == "$transaction_id" && "$attempt_id" =~ ^[0-9a-f]{16}$ \
      && "$seq_no" =~ ^[0-9]+$ && -n "${phase_rank[$phase]:-}" ]] || return 2
    [[ "$seq_no" -le "$tx_seq" ]] || return 2
    [[ -z "${seq_owner[$seq_no]:-}" || "${seq_owner[$seq_no]}" == "$attempt_id" ]] || return 2
    seq_owner["$seq_no"]="$attempt_id"
    # A completed attempt's intent must agree with its recovery record.
    if [[ -n "${record_seen[$attempt_id]:-}" ]]; then
      [[ "${record_phase[$attempt_id]}" == "$phase" ]] || return 2
    fi
  done
}

o3k_check_storage_admission() {
  local mode="$1" root="$2" vg="$3" pool="$4" namespace="$5" path
  if [[ "$mode" == fresh ]]; then
    for path in "$root/installation-identity.json" "$root/storage/ownership.key" "$root/storage/o3k-storage.env" "$root/storage/.transaction"; do
      [[ -e "$path" || -L "$path" ]] && { echo "pre-existing storage identity transaction blocks fresh admission: $path" >&2; return 2; }
    done
    return 0
  fi
  for path in "$root/installation-identity.json" "$root/storage/ownership.key" "$root/storage/o3k-storage.env" "$root/.o3k-config-files"; do
    [[ -f "$path" && ! -L "$path" ]] || { echo "incomplete storage ownership state: $path" >&2; return 2; }
  done
  [[ "$(stat -c '%u:%g:%a' "$root/storage/ownership.key" 2>/dev/null)" == 0:0:600 ]] || return 2
  python3 - "$root/installation-identity.json" "$root/.o3k-config-files" "$root" "$vg" "$pool" "$namespace" <<'PY'
import hashlib, json, pathlib, re, sys
identity = pathlib.Path(sys.argv[1])
ledger = pathlib.Path(sys.argv[2])
root = pathlib.Path(sys.argv[3])
vg, pool, namespace = sys.argv[4:7]
try:
    value = json.loads(identity.read_text())
except (OSError, ValueError) as error:
    raise SystemExit(f'malformed installation identity: {error}')
payload = value.get('payload') if isinstance(value, dict) else None
if not isinstance(payload, dict) or not isinstance(payload.get('installation_id'), str) or not payload['installation_id']:
    raise SystemExit('installation identity lacks installation_id')
env = (root / 'storage/o3k-storage.env').read_text().splitlines()
expected = {
    'O3K_STORAGE_VOLUME_GROUP': vg,
    'O3K_STORAGE_THIN_POOL': pool,
    'O3K_STORAGE_NAMESPACE': namespace,
    'O3K_STORAGE_OWNERSHIP_KEY_FILE': str(root / 'storage/ownership.key'),
    'O3K_STORAGE_INSTALLATION_ID_FILE': str(identity),
}
for key, expected_value in expected.items():
    if f'{key}={expected_value}' not in env:
        raise SystemExit(f'storage binding mismatch: {key}')
rows = {}
for line in ledger.read_text().splitlines():
    parts = line.split('\t')
    if len(parts) == 3 and parts[0] in ('o3k-config-file-v1', 'o3k-config-file-v2'):
        rows[parts[1]] = (parts[0], parts[2])
for rel in ('installation-identity.json', 'storage/ownership.key', 'storage/o3k-storage.env'):
    record = rows.get(rel)
    if record is None:
        raise SystemExit(f'ledger mismatch: {rel}')
    marker, expected = record
    content = (root / rel).read_bytes()
    if marker == 'o3k-config-file-v2' and rel == 'storage/o3k-storage.env':
        key = b'O3K_STORAGE_AGENT_EPOCH='
        lines = []
        matches = 0
        for line in content.splitlines(keepends=True):
            if line.rstrip(b'\r\n').startswith(key):
                value = line.rstrip(b'\r\n')[len(key):].decode('ascii', 'strict')
                if not re.fullmatch(r'[A-Za-z0-9_-]+', value):
                    raise SystemExit(f'malformed storage epoch: {rel}')
                matches += 1
                line = key + b'<epoch>\n'
            lines.append(line)
        if matches != 1:
            raise SystemExit(f'malformed storage epoch configuration: {rel}')
        content = b''.join(lines)
    if hashlib.sha256(content).hexdigest() != expected:
        raise SystemExit(f'ledger mismatch: {rel}')
PY
}

# Caller-supplied interruption seam (install.sh maps this to its deterministic
# fault injection; isolated tests may define it to model process termination).
o3k_storage_fault() {
  if declare -F storage_fault_phase >/dev/null 2>&1; then
    storage_fault_phase "$1"
  fi
}

o3k_storage_transaction_tags() {
  local transaction_id="$1" installation_id="$2"
  [[ "$transaction_id" =~ ^[0-9a-f]{64}$ && -n "$installation_id" ]] || return 2
  local installation_digest
  installation_digest="$(printf '%s' "$installation_id" | sha256sum | awk '{print $1}')" || return 2
  printf 'o3k_tx_%s\no3k_inst_%s\n' "$transaction_id" "$installation_digest"
}

# Run the installer-managed fresh-storage transaction (ADR-0193 §3) for the
# explicitly selected whole disk: durable disk-selected record under the
# root-only .transaction directory, bounded exclusive lock, immediate identity
# rechecks, durable intent before every mutation, native UUID observation, and
# the corroborating transaction tags in the creation operations that support
# them. Returns 0 when pool-created is durably reached (lock still held),
# 2 fail-closed, 3 busy. The caller publishes the provider scope and then
# invokes o3k_storage_transaction_own.
o3k_storage_transaction_execute() {
  local config_dir="$1" device="$2" vg="$3" pool="$4" artifact="$5" mode="$6"
  local tx_dir="$config_dir/storage/.transaction"
  local storage_transaction="$tx_dir/o3k-storage-transaction"
  local lock="$tx_dir/o3k-storage-transaction.lock"
  [[ "$mode" == fresh || "$mode" == interrupted || "$mode" == existing ]] || return 2
  o3k_storage_transaction_dir_prepare "$config_dir/storage" || return 2
  local installation_id
  installation_id="$(python3 - "$config_dir/installation-identity.json" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as stream:
    value = json.load(stream)
payload = value.get("payload", {})
print(payload.get("installation_id", ""))
PY
)" || return 2
  [[ "$installation_id" =~ ^[A-Za-z0-9._:-]+$ ]] || return 2
  local raw_device raw_device_properties raw_device_identity
  raw_device="$(readlink -f -- "$device")" || return 2
  raw_device_properties="$(udevadm info --query=property --name "$raw_device" 2>/dev/null)" || return 2
  # Stable identity: prefer the one udev ID_SERIAL, else the one ID_WWN. A
  # missing, empty, or duplicated stable identifier is an admission failure;
  # a reusable path alone is not stable identity (ADR-0193 §2).
  raw_device_identity=""
  local identity_kind identity_count
  for identity_kind in ID_SERIAL ID_WWN; do
    identity_count="$(grep -Ec "^${identity_kind}=[^[:space:]]+$" <<<"$raw_device_properties" || true)"
    [[ "$identity_count" == 1 ]] && {
      raw_device_identity="$identity_kind=$(grep -E "^${identity_kind}=[^[:space:]]+$" <<<"$raw_device_properties" | head -n 1 | cut -d= -f2-)"
      break
    }
    [[ "$identity_count" -gt 1 ]] && return 2
  done
  [[ "$raw_device_identity" =~ ^(ID_SERIAL|ID_WWN)=[^[:space:]]+$ ]] || return 2
  # The lock is created once during the first authenticated fresh
  # initialization; on any continuation a missing, replaced, or non-regular
  # lock path fails closed (ADR-0193 §3.2).
  if [[ "$mode" != fresh && ( ! -f "$lock" || -L "$lock" ) ]]; then
    return 2
  fi
  o3k_storage_transaction_lock_create "$lock" || return 2
  o3k_storage_transaction_lock_acquire "$lock" || return 3
  local transaction_id=""
  if [[ "$mode" == fresh ]]; then
    # Post-lock admission recheck before binding: the lock excludes concurrent
    # O3K installers but does not fence an unrelated privileged writer, so the
    # whole-disk proof is repeated from inside the transaction boundary.
    o3k_check_raw_storage_device "$raw_device" || return 2
    [[ ! -e "$storage_transaction" && ! -L "$storage_transaction" ]] || return 2
    transaction_id="$(openssl rand -hex 32 2>/dev/null)" || return 2
    o3k_write_storage_transaction "$storage_transaction" "$artifact" "$installation_id" \
      "$transaction_id" "$raw_device" "$raw_device_identity" "$vg" "$pool" || return 2
  else
    o3k_validate_storage_transaction "$storage_transaction" "$artifact" "$installation_id" \
      "$raw_device" "$vg" "$pool" || return 2
    grep -Fxq "device_identity=$raw_device_identity" "$storage_transaction" || return 2
    transaction_id="$(sed -n 's/^transaction_id=//p' "$storage_transaction")"
    [[ "$transaction_id" =~ ^[0-9a-f]{64}$ ]] || return 2
  fi
  local storage_phase
  storage_phase="$(sed -n 's/^phase=//p' "$storage_transaction")"
  o3k_storage_attempts_validate "$tx_dir" "$transaction_id" "$storage_phase" || return 2
  o3k_storage_fault disk-selected
  if [[ "$storage_phase" == disk-selected ]]; then
    # A transaction interrupted before PV publication must still prove a blank
    # disk: any signature or PV now present is unprovable state and is never
    # force-overwritten.
    o3k_check_raw_storage_device "$raw_device" || return 2
  fi
  local tx_tags storage_tx_tag storage_inst_tag
  tx_tags="$(o3k_storage_transaction_tags "$transaction_id" "$installation_id")" || return 2
  storage_tx_tag="${tx_tags%%$'\n'*}"
  storage_inst_tag="${tx_tags##*$'\n'}"
  [[ "$storage_tx_tag" == o3k_tx_* && "$storage_inst_tag" == o3k_inst_* ]] || return 2
  export O3K_STORAGE_TX_TAG="$storage_tx_tag" O3K_STORAGE_INST_TAG="$storage_inst_tag" \
    O3K_STORAGE_TRANSACTION_ID="$transaction_id" O3K_STORAGE_TX_DIR="$tx_dir" \
    O3K_STORAGE_TRANSACTION="$storage_transaction"
  if [[ "$storage_phase" == disk-selected ]]; then
    # Recheck immediately before the mutation. Never use --force: changed or
    # ambiguous state must not be overwritten after initial admission.
    o3k_check_raw_storage_device "$raw_device" || return 2
    local attempt_id
    attempt_id="$(o3k_storage_attempt_begin "$tx_dir" "$transaction_id" pvcreate "$raw_device" pv-created)" || return 2
    pvcreate --yes "$raw_device" >/dev/null || return 2
    local pv_report pv_uuid
    pv_report="$(o3k_lvm_report pvs --readonly --noheadings --options pv_uuid --devices "$raw_device")" || return 2
    pv_uuid="$(o3k_lvm_optional_value "$pv_report")" || return 2
    o3k_valid_lvm_uuid "$pv_uuid" || return 2
    o3k_storage_attempt_record "$tx_dir" "$attempt_id" "$transaction_id" pv-created pv_uuid "$pv_uuid" || return 2
    o3k_update_storage_transaction "$storage_transaction" pv-created "$attempt_id" pv_uuid "$pv_uuid" || return 2
    storage_phase=pv-created
    o3k_storage_fault pv-created
  fi
  if [[ "$storage_phase" == pv-created ]]; then
    local pv_uuid pv_report pv_name pv_vg pv_observed_uuid pv_extra attempt_id
    pv_uuid="$(sed -n 's/^pv_uuid=//p' "$storage_transaction")"
    pv_report="$(o3k_lvm_report pvs --readonly --noheadings --options pv_name,vg_name,pv_uuid --devices "$raw_device")" || return 2
    [[ "$pv_report" != *$'\n'* ]] || return 2
    read -r pv_name pv_vg pv_observed_uuid pv_extra <<<"$pv_report"
    # Real LVM collapses an empty vg_name column, so an orphan PV row reads
    # as two fields (name, uuid) and the uuid lands in pv_vg. Normalize that
    # explicit grammar before the membership check; any other shape (foreign
    # VG membership, extra columns, ambiguous output) fails closed below.
    if [[ -z "${pv_extra:-}" && -z "$pv_observed_uuid" && "$pv_vg" == "$pv_uuid" ]]; then
      pv_observed_uuid="$pv_vg"
      pv_vg=''
    fi
    [[ -z "${pv_extra:-}" && "$pv_name" == "$raw_device" && -z "$pv_vg" && "$pv_observed_uuid" == "$pv_uuid" ]] || return 2
    o3k_valid_lvm_uuid "$pv_uuid" || return 2
    local existing_vg_report existing_vg_uuid
    existing_vg_report="$(o3k_lvm_report vgs --readonly --noheadings --options vg_uuid --select "vg_name=${vg}")" || return 2
    existing_vg_uuid="$(o3k_lvm_optional_value "$existing_vg_report")" || return 2
    [[ -z "$existing_vg_uuid" ]] || return 2
    attempt_id="$(o3k_storage_attempt_begin "$tx_dir" "$transaction_id" vgcreate "$vg" vg-created)" || return 2
    vgcreate --addtag "$storage_tx_tag" --addtag "$storage_inst_tag" "$vg" "$raw_device" >/dev/null || return 2
    local vg_report vg_uuid vg_pv_count vg_extra2
    vg_report="$(o3k_lvm_report vgs --readonly --noheadings --options vg_uuid,pv_count --select "vg_name=${vg}")" || return 2
    [[ "$vg_report" != *$'\n'* ]] || return 2
    read -r vg_uuid vg_pv_count vg_extra2 <<<"$vg_report"
    [[ -z "${vg_extra2:-}" && "$vg_pv_count" == 1 ]] || return 2
    o3k_valid_lvm_uuid "$vg_uuid" || return 2
    local vg_members_report vg_member
    vg_members_report="$(o3k_lvm_report pvs --readonly --noheadings --options pv_name --select "vg_name=${vg}")" || return 2
    vg_member="$(o3k_lvm_single_device_path "$vg_members_report")" || return 2
    [[ "$vg_member" == "$raw_device" ]] || return 2
    o3k_storage_attempt_record "$tx_dir" "$attempt_id" "$transaction_id" vg-created vg_uuid "$vg_uuid" || return 2
    o3k_update_storage_transaction "$storage_transaction" vg-created "$attempt_id" vg_uuid "$vg_uuid" || return 2
    storage_phase=vg-created
    o3k_storage_fault vg-created
  fi
  if [[ "$storage_phase" == vg-created ]]; then
    local vg_uuid vg_report observed_vg_uuid vg_pv_count vg_extra attempt_id
    vg_uuid="$(sed -n 's/^vg_uuid=//p' "$storage_transaction")"
    vg_report="$(o3k_lvm_report vgs --readonly --noheadings --options vg_uuid,pv_count --select "vg_name=${vg}")" || return 2
    [[ "$vg_report" != *$'\n'* ]] || return 2
    read -r observed_vg_uuid vg_pv_count vg_extra <<<"$vg_report"
    [[ -z "${vg_extra:-}" && "$observed_vg_uuid" == "$vg_uuid" && "$vg_pv_count" == 1 ]] || return 2
    o3k_valid_lvm_uuid "$vg_uuid" || return 2
    local vg_members_report vg_member
    vg_members_report="$(o3k_lvm_report pvs --readonly --noheadings --options pv_name --select "vg_name=${vg}")" || return 2
    vg_member="$(o3k_lvm_single_device_path "$vg_members_report")" || return 2
    [[ "$vg_member" == "$raw_device" ]] || return 2
    # Corroborating tags must still be attached to the live VG before the
    # next mutation is permitted (ADR-0193 §3).
    local observed_vg_tags vg_tag_line
    observed_vg_tags="$(o3k_lvm_report vgs --readonly --noheadings --options tags --select "vg_name=${vg}")" || return 2
    [[ "$observed_vg_tags" != *$'\n'* ]] || return 2
    for vg_tag_line in "$storage_tx_tag" "$storage_inst_tag"; do
      tr ',' '\n' <<<"$observed_vg_tags" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' | grep -Fqx "$vg_tag_line" || return 2
    done
    local existing_pool_report existing_pool_uuid
    existing_pool_report="$(o3k_lvm_report lvs --readonly --noheadings --options lv_uuid --select "vg_name=${vg} && lv_name=${pool}")" || return 2
    existing_pool_uuid="$(o3k_lvm_optional_value "$existing_pool_report")" || return 2
    if [[ -n "$existing_pool_uuid" ]]; then
      return 2
    fi
    attempt_id="$(o3k_storage_attempt_begin "$tx_dir" "$transaction_id" lvcreate "$vg/$pool" pool-created)" || return 2
    lvcreate --addtag "$storage_tx_tag" --addtag "$storage_inst_tag" --type thin-pool --zero y --yes -l 90%FREE -n "$pool" "$vg" >/dev/null || return 2
    local pool_report pool_uuid pool_extra
    pool_report="$(o3k_lvm_report lvs --readonly --noheadings --options lv_name,vg_name,lv_uuid,lv_attr --select "vg_name=${vg}")" || return 2
    [[ "$pool_report" != *$'\n'* ]] || return 2
    read -r observed_pool_name observed_pool_vg pool_uuid pool_attr pool_extra <<<"$pool_report"
    [[ -z "${pool_extra:-}" && "$observed_pool_name" == "$pool" && "$observed_pool_vg" == "$vg" && "${pool_attr:0:1}" == t ]] || return 2
    o3k_valid_lvm_uuid "$pool_uuid" || return 2
    o3k_storage_attempt_record "$tx_dir" "$attempt_id" "$transaction_id" pool-created pool_uuid "$pool_uuid" || return 2
    o3k_update_storage_transaction "$storage_transaction" pool-created "$attempt_id" pool_uuid "$pool_uuid" || return 2
    o3k_storage_fault pool-created
  fi
  # Reached pool-created, freshly or by exact continuation: prove the full
  # identity, membership, and tag contract read-only before the caller
  # publishes the provider scope.
  o3k_storage_transaction_verify "$tx_dir" "$raw_device" "$vg" "$pool" || return 2
  return 0
}

# Read-only pre-handoff proof (ADR-0193 §3/§3.1): exactly one PV on the
# selected device bound to the expected sole-PV VG, whose only logical volume
# is the expected thin pool with the recorded native UUIDs, and whose objects
# still carry this transaction's corroborating tags. Tags never grant
# ownership; their absence or contradiction fails closed like any mismatch.
o3k_storage_transaction_verify() {
  local tx_dir="$1" raw_device="$2" vg="$3" pool="$4"
  local storage_transaction="$tx_dir/o3k-storage-transaction"
  local transaction_id installation_id
  transaction_id="$(sed -n 's/^transaction_id=//p' "$storage_transaction")"
  installation_id="$(sed -n 's/^installation_id=//p' "$storage_transaction")"
  [[ "$transaction_id" =~ ^[0-9a-f]{64}$ && -n "$installation_id" ]] || return 2
  local tx_tags storage_tx_tag storage_inst_tag
  tx_tags="$(o3k_storage_transaction_tags "$transaction_id" "$installation_id")" || return 2
  storage_tx_tag="${tx_tags%%$'\n'*}"
  storage_inst_tag="${tx_tags##*$'\n'}"
  local tag
  local observed_vg_tags observed_pool_tags
  observed_vg_tags="$(o3k_lvm_report vgs --readonly --noheadings --options tags --select "vg_name=${vg}")" || return 2
  [[ "$observed_vg_tags" != *$'\n'* ]] || return 2
  for tag in "$storage_tx_tag" "$storage_inst_tag"; do
    tr ',' '\n' <<<"$observed_vg_tags" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' | grep -Fqx "$tag" || return 2
  done
  observed_pool_tags="$(o3k_lvm_report lvs --readonly --noheadings --options tags --select "vg_name=${vg} && lv_name=${pool}")" || return 2
  [[ "$observed_pool_tags" != *$'\n'* ]] || return 2
  for tag in "$storage_tx_tag" "$storage_inst_tag"; do
    tr ',' '\n' <<<"$observed_pool_tags" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' | grep -Fqx "$tag" || return 2
  done
  local pv_uuid vg_uuid pool_uuid
  pv_uuid="$(sed -n 's/^pv_uuid=//p' "$storage_transaction")"
  vg_uuid="$(sed -n 's/^vg_uuid=//p' "$storage_transaction")"
  pool_uuid="$(sed -n 's/^pool_uuid=//p' "$storage_transaction")"
  local pv_report pv_name pv_vg observed_pv_uuid pv_extra
  pv_report="$(o3k_lvm_report pvs --readonly --noheadings --options pv_name,vg_name,pv_uuid --devices "$raw_device")" || return 2
  [[ "$pv_report" != *$'\n'* ]] || return 2
  read -r pv_name pv_vg observed_pv_uuid pv_extra <<<"$pv_report"
  [[ -z "${pv_extra:-}" && "$pv_name" == "$raw_device" && "$pv_vg" == "$vg" && "$observed_pv_uuid" == "$pv_uuid" ]] || return 2
  o3k_valid_lvm_uuid "$pv_uuid" || return 2
  local vg_report observed_vg_uuid vg_pv_count vg_extra
  vg_report="$(o3k_lvm_report vgs --readonly --noheadings --options vg_uuid,pv_count --select "vg_name=${vg}")" || return 2
  [[ "$vg_report" != *$'\n'* ]] || return 2
  read -r observed_vg_uuid vg_pv_count vg_extra <<<"$vg_report"
  [[ -z "${vg_extra:-}" && "$observed_vg_uuid" == "$vg_uuid" && "$vg_pv_count" == 1 ]] || return 2
  o3k_valid_lvm_uuid "$vg_uuid" || return 2
  local vg_members_report vg_member
  vg_members_report="$(o3k_lvm_report pvs --readonly --noheadings --options pv_name --select "vg_name=${vg}")" || return 2
  vg_member="$(o3k_lvm_single_device_path "$vg_members_report")" || return 2
  [[ "$vg_member" == "$raw_device" ]] || return 2
  local pool_report observed_pool_name observed_pool_vg observed_pool_uuid pool_attr pool_extra
  pool_report="$(o3k_lvm_report lvs --readonly --noheadings --options lv_name,vg_name,lv_uuid,lv_attr --select "vg_name=${vg}")" || return 2
  [[ "$pool_report" != *$'\n'* ]] || return 2
  read -r observed_pool_name observed_pool_vg observed_pool_uuid pool_attr pool_extra <<<"$pool_report"
  [[ -z "${pool_extra:-}" && "$observed_pool_name" == "$pool" && "$observed_pool_vg" == "$vg" \
    && "$observed_pool_uuid" == "$pool_uuid" && "${pool_attr:0:1}" == t ]] || return 2
  o3k_valid_lvm_uuid "$pool_uuid" || return 2
}

# Final pre-handoff proof and durable `owned` phase (ADR-0193 §3): revalidate
# PV/VG/thin-pool identity, type, tags, and sole membership read-only, then
# record the owned phase with a fresh attempt. Lock remains held; the caller
# invokes o3k_storage_transaction_release after the scope handoff.
o3k_storage_transaction_own() {
  local tx_dir="${O3K_STORAGE_TX_DIR:-$1}"
  local raw_device="$2" vg="$3" pool="$4"
  local storage_transaction="$tx_dir/o3k-storage-transaction"
  local transaction_id="${O3K_STORAGE_TRANSACTION_ID:-}"
  [[ -n "$transaction_id" ]] || transaction_id="$(sed -n 's/^transaction_id=//p' "$storage_transaction")"
  [[ "$transaction_id" =~ ^[0-9a-f]{64}$ ]] || return 2
  o3k_storage_transaction_verify "$tx_dir" "$raw_device" "$vg" "$pool" || return 2
  local attempt_id
  attempt_id="$(o3k_storage_attempt_begin "$tx_dir" "$transaction_id" scope-handoff "$vg/$pool" owned)" || return 2
  o3k_storage_attempt_record "$tx_dir" "$attempt_id" "$transaction_id" owned observed "sole-pv=$raw_device sole-thin-pool=$vg/$pool" || return 2
  o3k_update_storage_transaction "$storage_transaction" owned "$attempt_id" || return 2
  o3k_storage_fault owned
}

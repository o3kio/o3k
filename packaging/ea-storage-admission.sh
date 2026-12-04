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

o3k_check_raw_storage_device() {
  local device="$1"
  [[ "$device" =~ ^/dev/[A-Za-z0-9._/-]+$ && "$device" != */..* ]] || return 2
  [[ -b "$device" ]] || return 2
  local canonical
  canonical="$(readlink -f -- "$device" 2>/dev/null)" || return 2
  [[ -b "$canonical" ]] || return 2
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
  local path="$1" artifact="$2" installation="$3" device="$4" vg="$5" pool="$6"
  [[ "$path" = /* && "$artifact" =~ ^[0-9a-f]{64}$ && -n "$installation" ]] || return 2
  mkdir -p "$(dirname "$path")" || return 2
  chmod 0700 "$(dirname "$path")" || return 2
  umask 077
  printf 'o3k-storage-transaction-v2\nartifact_sha256=%s\ninstallation_id=%s\ndevice=%s\nvg=%s\npool=%s\nphase=disk-selected\n' \
    "$artifact" "$installation" "$device" "$vg" "$pool" >"$path" || return 2
  if [[ "$EUID" == 0 ]]; then chown root:root "$path" || return 2; fi
  chmod 0600 "$path" || return 2
  sync -d "$path" 2>/dev/null || return 2
  sync -d "$(dirname -- "$path")" 2>/dev/null || return 2
}

o3k_validate_storage_transaction() {
  local path="$1" artifact="$2" installation="$3" device="$4" vg="$5" pool="$6"
  [[ -f "$path" && ! -L "$path" ]] || return 2
  [[ "$(stat -c '%u:%a' "$path" 2>/dev/null)" == '0:600' ]] || return 2
  awk -F= -v artifact="$artifact" -v installation="$installation" \
    -v device="$device" -v vg="$vg" -v pool="$pool" '
    BEGIN { allowed["artifact_sha256"]=1; allowed["installation_id"]=1; allowed["device"]=1; allowed["device_identity"]=1; allowed["vg"]=1; allowed["pool"]=1; allowed["phase"]=1; allowed["pv_uuid"]=1; allowed["vg_uuid"]=1; allowed["pool_uuid"]=1; }
    NR == 1 { if ($0 != "o3k-storage-transaction-v2") exit 2; next }
    NF < 2 || !allowed[$1] || seen[$1]++ { exit 2 }
    { value[$1]=substr($0, index($0, "=") + 1) }
    END {
      if (value["artifact_sha256"] != artifact || value["installation_id"] != installation || value["device"] != device || value["vg"] != vg || value["pool"] != pool) exit 2
      if (value["phase"] !~ /^(disk-selected|pv-created|vg-created|pool-created|owned)$/) exit 2
      if (value["device_identity"] !~ /^(ID_SERIAL|ID_WWN)=[^[:space:]]+$/) exit 2
      if (value["phase"] == "disk-selected" && (seen["pv_uuid"] || seen["vg_uuid"] || seen["pool_uuid"])) exit 2
      if (value["phase"] == "pv-created" && (seen["vg_uuid"] || seen["pool_uuid"])) exit 2
      if (value["phase"] == "vg-created" && seen["pool_uuid"]) exit 2
      if (value["phase"] ~ /^(pv-created|vg-created|pool-created|owned)$/ && value["pv_uuid"] !~ /^[A-Za-z0-9!#]{6}(-[A-Za-z0-9!#]{4}){5}-[A-Za-z0-9!#]{6}$/) exit 2
      if (value["phase"] ~ /^(vg-created|pool-created|owned)$/ && value["vg_uuid"] !~ /^[A-Za-z0-9!#]{6}(-[A-Za-z0-9!#]{4}){5}-[A-Za-z0-9!#]{6}$/) exit 2
      if (value["phase"] ~ /^(pool-created|owned)$/ && value["pool_uuid"] !~ /^[A-Za-z0-9!#]{6}(-[A-Za-z0-9!#]{4}){5}-[A-Za-z0-9!#]{6}$/) exit 2
    }
  ' "$path"
}

o3k_update_storage_transaction() {
  local path="$1" phase="$2" key="${3:-}" value="${4:-}" tmp
  [[ "$phase" =~ ^(disk-selected|pv-created|vg-created|pool-created|owned)$ ]] || return 2
  [[ -f "$path" && ! -L "$path" ]] || return 2
  tmp="$(mktemp "${path}.tmp.XXXXXX")" || return 2
  awk -v phase="$phase" -v key="$key" -v value="$value" '
    BEGIN { phase_done=0; key_done=0 }
    /^phase=/ { if (!phase_done) { print "phase=" phase; phase_done=1 }; next }
    (key != "" && index($0, key "=") == 1) { if (!key_done) { print key "=" value; key_done=1 }; next }
    { print }
    END { if (!phase_done) print "phase=" phase; if (key != "" && !key_done) print key "=" value }
  ' "$path" >"$tmp" || { rm -f -- "$tmp"; return 2; }
  chmod 0600 "$tmp" || { rm -f -- "$tmp"; return 2; }
  if [[ "$EUID" == 0 ]]; then chown root:root "$tmp" || { rm -f -- "$tmp"; return 2; }; fi
  sync -d "$tmp" 2>/dev/null || { rm -f -- "$tmp"; return 2; }
  mv -f -- "$tmp" "$path" || { rm -f -- "$tmp"; return 2; }
  sync -d "$(dirname -- "$path")" 2>/dev/null || return 2
}

o3k_check_storage_admission() {
  local mode="$1" root="$2" vg="$3" pool="$4" namespace="$5" path
  if [[ "$mode" == fresh ]]; then
    for path in "$root/installation-identity.json" "$root/storage/ownership.key" "$root/storage/o3k-storage.env"; do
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

#!/usr/bin/env bash
# Real-LVM storage fault-phase interruption runner for #1268 / #1436.
#
# Runs ONE fault phase on ONE fresh disposable Ubuntu 24.04 KVM guest. The guest
# itself is discarded by the host campaign driver after evidence retrieval:
# this runner never runs pvremove/vgremove/lvremove, wipefs, uninstall.sh,
# o3k-storage-disposable-rebuild.sh, or losetup -d. The foreign canary VG lives
# only on a guest-local loop file in a private mktemp directory under /var/tmp
# and is intentionally left attached until the disposable guest is destroyed.
#
# Required environment:
#   O3K_TEST_BUNDLE                  absolute non-symlink release bundle dir
#   O3K_TEST_DEVICE                  canonical /dev/... raw blank disk
#   O3K_TEST_DEVICE_ATTESTATION      non-symlink file with exact 3 lines:
#                                    authorized_disposable=true
#                                    canonical_device=<readlink -f device>
#                                    stable_id=<udevadm ID_SERIAL or ID_WWN>
#   O3K_TEST_FAULT_PHASE             disk-selected | pv-created | vg-created |
#                                    pool-created | owned
#   O3K_EA_SOURCE_SHA                40 lowercase hex (candidate commit)
#   O3K_EA_TREE_SHA                  40 lowercase hex (candidate tree)
#   O3K_RELEASE_ARTIFACT_SHA256      64 lowercase hex (release artifact digest)
#   O3K_EXPECTED_INSTALLER_SHA256    64 lowercase hex (manifest.installer_sha256,
#                                    i.e. outer get-o3k.sh installer asset sha)
#   O3K_INTERRUPTION_EVIDENCE_DIR    fresh unused absolute path outside /etc
#   O3K_LVM_VOLUME_GROUP             dedicated O3K VG (safe LVM charset)
#   O3K_LVM_THIN_POOL                dedicated thin pool (distinct from VG)
# Source binding (exactly one mode required; bundle manifest.json source_commit,
# source_tree, and installer_sha256 are ALWAYS verified against these pins):
#   O3K_EA_CANDIDATE_REPO            git checkout whose HEAD and HEAD^{tree}
#                                    equal O3K_EA_SOURCE_SHA / O3K_EA_TREE_SHA
#                                    (mode: git-checkout-and-bundle-manifest)
#   O3K_EA_BIND_FROM_MANIFEST=1      explicit bundle-manifest-only binding when
#                                    no git checkout exists on the guest
#                                    (mode: bundle-manifest; mutually exclusive
#                                    with O3K_EA_CANDIDATE_REPO)
# Optional CLI:
#   --fault-phase PHASE              overrides O3K_TEST_FAULT_PHASE
#   --help                           prints usage and exits 0
# Bundle packaging/install.sh SHA-256 is also verified by bundle SHA256SUMS and
# recorded separately as candidate.bundle_installer_script_sha256. The sibling
# tests/validate-lvm-interruption-evidence.py must sit beside this script.
# Exit codes: 0 verified PASS; 77 NOT_RUN (missing prerequisite, non-root,
# non-Ubuntu-24.04, non-block/non-blank device, unavailable loop); 2 FAIL
# (forged/mismatched attestation, manifest or digest, missing source binding or
# validator, invariant violation, fault seam not reached, unexpected retry
# result, canary or foreign-LVM mutation).
set -Eeuo pipefail

LVM_IR_ARTIFACT_TYPE="o3k-lvm-interruption-evidence-v1"
LVM_IR_PHASES="disk-selected pv-created vg-created pool-created owned"

usage() {
  awk 'NR == 1 {next} /^#/ {sub(/^# ?/, ""); print; next} {exit}' "${BASH_SOURCE[0]}"
}

is_root_user() { [[ "${EUID}" == 0 ]]; }
is_block_device() { [[ -b "$1" ]]; }
os_release_file() { printf '/etc/os-release'; }
runner_config_dir() { printf '/etc/o3k'; }
install_prefix() { printf '/usr/local'; }
scratch_root_dir() { printf '/var/tmp'; }
loop_control_path() { printf '/dev/loop-control'; }
os_release_field() {
  [[ -r "$2" ]] || return 1
  awk -F= -v key="$1" '$1 == key {sub(/^[^=]*=/, ""); gsub(/^"|"$/, ""); print; exit}' "$2"
}
check_os() {
  local file="${1:-$(os_release_file)}" os_id os_version
  os_id="$(os_release_field ID "$file" || true)"
  os_version="$(os_release_field VERSION_ID "$file" || true)"
  [[ "$os_id" == ubuntu && "$os_version" == 24.04 ]] || {
    echo "guest must be Ubuntu 24.04 (found ID=$os_id VERSION_ID=$os_version)" >&2
    return 1
  }
}
read_stable_id() {
  udevadm info --query=property --name "$1" 2>/dev/null | awk -F= '/^(ID_SERIAL|ID_WWN)=/{print $2; exit}'
}
loop_prereq_available() {
  local tool
  for tool in truncate losetup pvcreate vgcreate lvcreate pvs vgs lvs; do
    command -v "$tool" >/dev/null 2>&1 || return 1
  done
  [[ -e "$(loop_control_path)" ]]
}
raw_storage_admission() {
  local bundle="$1" device="$2"
  if ! declare -F o3k_check_raw_storage_device >/dev/null 2>&1; then
    # shellcheck source=packaging/ea-storage-admission.sh
    source "$bundle/packaging/ea-storage-admission.sh"
  fi
  declare -F o3k_check_raw_storage_device >/dev/null 2>&1 || return 2
  o3k_check_raw_storage_device "$device"
}
canary_lv_device_path() { printf '/dev/%s/%s' "$LVM_IR_CANARY_VG" "$LVM_IR_CANARY_LV"; }

# Full 16 MiB canary LV (-L 16M); hashes cover the entire LV, not a prefix.
canary_write_pattern() {
  python3 -B - "$1" <<'PY'
import hashlib, sys
path = sys.argv[1]
size = 16 * 1024 * 1024
seed = b"o3k-lvm-foreign-canary-fixed-seed-v1"
out = bytearray()
counter = 0
while len(out) < size:
    out.extend(hashlib.sha256(seed + counter.to_bytes(4, "big")).digest())
    counter += 1
with open(path, "wb") as stream:
    stream.write(out[:size])
    stream.flush()
PY
}

canary_read_sha() {
  python3 -B - "$1" <<'PY'
import hashlib, sys
size = 16 * 1024 * 1024
buf = bytearray()
with open(sys.argv[1], "rb", buffering=0) as stream:
    while len(buf) < size:
        chunk = stream.read(size - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
if len(buf) != size:
    raise SystemExit(2)
print(hashlib.sha256(buf).hexdigest())
PY
}

redact_log() {
  python3 -B - "$1" "$2" <<'PY'
import os, re, sys
raw = open(sys.argv[1], "rb").read().decode("utf-8", errors="replace")
pattern = re.compile(r"(?i)\b((?:[A-Za-z0-9]+_)*(?:password|passwd|token|secret|api_key))\s*[=:]\s*[^\s'\"]+")
cleaned = pattern.sub(lambda m: m.group(1) + "=<redacted>", raw)
tmp = sys.argv[2] + ".tmp"
with open(tmp, "w", encoding="utf-8") as stream:
    stream.write(cleaned)
    stream.flush()
    os.fsync(stream.fileno())
os.chmod(tmp, 0o600)
os.replace(tmp, sys.argv[2])
PY
}

combined_log_sha() {
  python3 -B - "$1" "$2" <<'PY'
import hashlib, sys
data = open(sys.argv[1], "rb").read() + b"\n--stderr--\n" + open(sys.argv[2], "rb").read()
print(hashlib.sha256(data).hexdigest())
PY
}

snapshot_lvm() {
  local label="$1" dir="$LVM_IR_EVIDENCE_DIR"
  pvs --readonly --reportformat json --units b --nosuffix --options pv_name,vg_name,pv_uuid,pv_size \
    >"$dir/${label}-pvs.json" 2>/dev/null || return 2
  vgs --readonly --reportformat json --units b --nosuffix --options vg_name,vg_uuid,vg_size,vg_attr \
    >"$dir/${label}-vgs.json" 2>/dev/null || return 2
  lvs --readonly --reportformat json --units b --nosuffix --options lv_name,vg_name,lv_uuid,lv_attr,lv_size \
    >"$dir/${label}-lvs.json" 2>/dev/null || return 2
  chmod 0600 "$dir/${label}-pvs.json" "$dir/${label}-vgs.json" "$dir/${label}-lvs.json"
}

# mode: foreign (everything outside selected O3K VG) or owned (inside O3K VG)
lvm_set_hash() {
  python3 -B - "$1" "$2" "$3" "$4" "$5" "$6" <<'PY'
import hashlib, json, sys
pvs_p, vgs_p, lvs_p, mode, o3k_vg, raw_dev = sys.argv[1:7]
def rows(path, key):
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
    report = doc.get("report", [])
    return list(report[0].get(key, [])) if report else []
def keep_vg(row_vg):
    return row_vg != o3k_vg if mode == "foreign" else row_vg == o3k_vg
def keep_pv(row):
    return (row.get("pv_name") != raw_dev) if mode == "foreign" else (row.get("pv_name") == raw_dev)
pvs = sorted((r.get("pv_name", ""), r.get("vg_name", ""), r.get("pv_uuid", ""), r.get("pv_size", ""))
             for r in rows(pvs_p, "pv") if keep_pv(r))
vgs = sorted((r.get("vg_name", ""), r.get("vg_uuid", ""), r.get("vg_size", ""), r.get("vg_attr", ""))
             for r in rows(vgs_p, "vg") if keep_vg(r.get("vg_name", "")))
lvs = sorted((r.get("vg_name", ""), r.get("lv_name", ""), r.get("lv_uuid", ""), r.get("lv_attr", ""), r.get("lv_size", ""))
             for r in rows(lvs_p, "lv") if keep_vg(r.get("vg_name", "")))
payload = json.dumps({"pvs": pvs, "vgs": vgs, "lvs": lvs}, sort_keys=True, separators=(",", ":"))
print(hashlib.sha256(payload.encode()).hexdigest())
PY
}

extract_canary_uuids() {
  python3 -B - "$1" "$2" "$3" "$LVM_IR_CANARY_VG" "$LVM_IR_CANARY_LV" <<'PY'
import json, sys
pvs_p, vgs_p, lvs_p, vg, lv = sys.argv[1:6]
def rows(path, key):
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
    report = doc.get("report", [])
    return list(report[0].get(key, [])) if report else []
vgs = [r for r in rows(vgs_p, "vg") if r.get("vg_name") == vg]
lvs = [r for r in rows(lvs_p, "lv") if r.get("vg_name") == vg and r.get("lv_name") == lv]
pvs = [r for r in rows(pvs_p, "pv") if r.get("vg_name") == vg]
if len(vgs) != 1 or len(lvs) != 1 or len(pvs) != 1:
    raise SystemExit(2)
print(vgs[0]["vg_uuid"], pvs[0]["pv_uuid"], lvs[0]["lv_uuid"])
PY
}

tx_path() { printf '%s/storage/.transaction/o3k-storage-transaction' "$LVM_IR_CONFIG_DIR"; }
config_marker_path() { printf '%s/.o3k-installed' "$LVM_IR_CONFIG_DIR"; }
prefix_marker_path() { printf '%s/share/o3k/.o3k-installed' "$LVM_IR_PREFIX"; }
completion_marker_present() { [[ -f "$(config_marker_path)" || -f "$(prefix_marker_path)" ]]; }
tx_sha() {
  local path; path="$(tx_path)"
  if [[ -f "$path" && ! -L "$path" ]]; then sha256sum -- "$path" | awk '{print $1}'; else printf 'absent'; fi
}
tx_field() {
  local path; path="$(tx_path)"
  [[ -f "$path" && ! -L "$path" ]] || return 2
  awk -F= -v key="$2" '$1 == key {sub(/^[^=]*=/, ""); print; exit}' "$path"
}

write_status_summary() {
  local result="$1" reason="${2:-}"
  [[ -n "${LVM_IR_EVIDENCE_DIR:-}" && -d "${LVM_IR_EVIDENCE_DIR:-}" ]] || return 0
  {
    printf 'result=%s\n' "$result"
    printf 'status=%s\n' "$result"
    [[ -n "$reason" ]] && printf 'reason=%s\n' "${reason//$'\n'/ }"
    printf 'fault_phase=%s\n' "${LVM_IR_PHASE:-}"
    printf 'first_status=%s\n' "${LVM_IR_FAULT_RC:-}"
    printf 'retry_status=%s\n' "${LVM_IR_RETRY_RC:-}"
    printf 'retry_outcome=%s\n' "${LVM_IR_RETRY_OUTCOME:-}"
    printf 'fault_reached=%s\n' "${LVM_IR_FAULT_REACHED:-false}"
    printf 'canary_unchanged=%s\n' "${LVM_IR_CANARY_UNCHANGED:-false}"
    printf 'foreign_lvm_unchanged=%s\n' "${LVM_IR_FOREIGN_UNCHANGED:-false}"
  } >"$LVM_IR_EVIDENCE_DIR/status.tmp"
  chmod 0600 "$LVM_IR_EVIDENCE_DIR/status.tmp"
  mv -fT -- "$LVM_IR_EVIDENCE_DIR/status.tmp" "$LVM_IR_EVIDENCE_DIR/status"
}

write_nonpass_evidence() {
  local result="$1" reason="$2"
  [[ -n "${LVM_IR_EVIDENCE_DIR:-}" && -d "${LVM_IR_EVIDENCE_DIR:-}" ]] || return 0
  python3 -B - "$LVM_IR_EVIDENCE_DIR/evidence.json" "$LVM_IR_ARTIFACT_TYPE" "$result" "$reason" <<'PY'
import json, os, sys
target, artifact, result, reason = sys.argv[1:5]
payload = {"artifact_type": artifact, "schema_version": 1, "result": result, "reason": reason}
tmp = target + ".tmp"
with open(tmp, "w", encoding="utf-8") as f:
    json.dump(payload, f, sort_keys=True, indent=2)
    f.write("\n")
    f.flush()
    os.fsync(f.fileno())
os.chmod(tmp, 0o600)
os.replace(tmp, target)
PY
  write_status_summary "$result" "$reason"
  write_sha256_manifest || true
}

write_sha256_manifest() {
  [[ -n "${LVM_IR_EVIDENCE_DIR:-}" && -d "$LVM_IR_EVIDENCE_DIR" ]] || return 1
  (
    cd -- "$LVM_IR_EVIDENCE_DIR" || exit 1
    find . -maxdepth 1 -type f ! -name SHA256SUMS ! -name '*.tmp' -printf '%P\n' | LC_ALL=C sort |
      while IFS= read -r name; do sha256sum -- "$name"; done >SHA256SUMS.tmp
    mv -fT -- SHA256SUMS.tmp SHA256SUMS
    chmod 0600 SHA256SUMS
  )
}

not_run_exit() {
  local msg="$1"
  echo "NOT_RUN: $msg" >&2
  write_nonpass_evidence "NOT_RUN" "$msg" || true
  exit 77
}

fail_exit() {
  local msg="$1"
  echo "FAIL: $msg" >&2
  write_nonpass_evidence "FAIL" "$msg" || true
  exit 2
}

cleanup_scratch() {
  local dir="${LVM_IR_LOCAL_TMP:-}" root="${LVM_IR_SCRATCH_ROOT:-/var/tmp}"
  if [[ -n "$dir" && "$dir" == "$root"/o3k-lvm-scratch.* && -d "$dir" && ! -L "$dir" ]]; then
    rm -rf -- "$dir"
  fi
}

# mode: fault or retry
run_bundle_install() {
  local mode="$1" bundle="$2" out="$3" err="$4"
  local -a common_env=(
    "O3K_RELEASE_ARTIFACT_SHA256=$O3K_RELEASE_ARTIFACT_SHA256"
    "O3K_STORAGE_DEVICE=$LVM_IR_CANONICAL_DEVICE"
    "O3K_LVM_VOLUME_GROUP=$LVM_IR_VG"
    "O3K_LVM_THIN_POOL=$LVM_IR_POOL"
  )
  local -a args=(
    --role controller --profile libvirt
    --installation-security-profile early-access-v1
    --release-artifact-sha256 "$O3K_RELEASE_ARTIFACT_SHA256"
    --defer-compute-start --noninteractive
    --binary "$bundle/bin/o3kd"
    --compute-binary "$bundle/bin/o3k-compute"
    --o3k-binary "$bundle/bin/o3k"
  )
  if [[ "$mode" == fault ]]; then
    env -u O3K_TRANSACTION_TESTING "${common_env[@]}" \
      O3K_INSTALL_FAULT_INJECTION=1 O3K_INSTALL_FAULT_PHASE="$LVM_IR_PHASE" \
      bash "$bundle/packaging/install.sh" "${args[@]}" >"$out" 2>"$err"
  else
    unset O3K_INSTALL_FAULT_INJECTION O3K_INSTALL_FAULT_PHASE
    env -u O3K_TRANSACTION_TESTING -u O3K_INSTALL_FAULT_INJECTION -u O3K_INSTALL_FAULT_PHASE \
      "${common_env[@]}" bash "$bundle/packaging/install.sh" "${args[@]}" >"$out" 2>"$err"
  fi
}

write_pass_evidence() {
  python3 -B - \
    "$LVM_IR_EVIDENCE_DIR/evidence.json" "$LVM_IR_ARTIFACT_TYPE" \
    "$O3K_EA_SOURCE_SHA" "$O3K_EA_TREE_SHA" "$O3K_RELEASE_ARTIFACT_SHA256" \
    "$O3K_EXPECTED_INSTALLER_SHA256" "$LVM_IR_MANIFEST_SHA" "$LVM_IR_SUMS_SHA" \
    "$LVM_IR_PHASE" "$LVM_IR_FAULT_LOG_SHA" "$LVM_IR_RETRY_RC" "$LVM_IR_RETRY_OUTCOME" "$LVM_IR_RETRY_LOG_SHA" \
    "$LVM_IR_CANONICAL_DEVICE" "$LVM_IR_STABLE_ID_SHA" \
    "$LVM_IR_TX_ID" "$LVM_IR_INSTALLATION_ID" "$LVM_IR_TX_PHASE_BEFORE" "$LVM_IR_TX_PHASE_AFTER" "$LVM_IR_TX_SHA_BEFORE" \
    "$LVM_IR_CANARY_VG" "$LVM_IR_CANARY_LV" "$LVM_IR_CANARY_PV_UUID" "$LVM_IR_CANARY_VG_UUID" "$LVM_IR_CANARY_LV_UUID" \
    "$LVM_IR_CANARY_SHA_BEFORE" "$LVM_IR_CANARY_SHA_AFTER" \
    "$LVM_IR_BUNDLE_INSTALLER_SHA" "$LVM_IR_SOURCE_BINDING_MODE" "$LVM_IR_RELEASE_ARTIFACT_IN_MANIFEST" <<'PY'
import json, os, sys
a = sys.argv[1:]
target = a[0]
doc = {
    "artifact_type": a[1],
    "schema_version": 1,
    "candidate": {
        "source_sha": a[2], "tree_sha": a[3], "artifact_sha256": a[4],
        "installer_sha256": a[5], "bundle_installer_script_sha256": a[27],
        "bundle_manifest_sha256": a[6], "bundle_sha256sums_sha256": a[7],
        "source_binding_mode": a[28], "release_artifact_sha256_in_manifest": a[29] == "true",
    },
    "fault": {"phase": a[8], "first_status": 97, "fault_reached": True, "log_sha256": a[9]},
    "retry": {"status": int(a[10]), "outcome": a[11], "log_sha256": a[12]},
    "storage": {"device": a[13], "stable_id_sha256": a[14]},
    "transaction": {
        "transaction_id": a[15], "installation_id": a[16],
        "phase_before_retry": a[17], "phase_after_retry": a[18],
        "record_sha256_before_retry": a[19],
    },
    "canary": {
        "vg": a[20], "lv": a[21], "pv_uuid": a[22], "vg_uuid": a[23], "lv_uuid": a[24],
        "byte_sha256_before": a[25], "byte_sha256_after": a[26], "unchanged": True,
    },
    "foreign_lvm_unchanged": True,
    "result": "PASS",
    "single_host_phase_evidence": True,
    "reboot_recovery_proven": False,
    "cross_host_evidence": "NOT_RUN",
}
tmp = target + ".tmp"
with open(tmp, "w", encoding="utf-8") as f:
    json.dump(doc, f, sort_keys=True, indent=2)
    f.write("\n")
    f.flush()
    os.fsync(f.fileno())
os.chmod(tmp, 0o600)
os.replace(tmp, target)
PY
}

main() {
  umask 077
  LVM_IR_EVIDENCE_DIR=""
  LVM_IR_LOCAL_TMP=""
  LVM_IR_SCRATCH_ROOT="$(scratch_root_dir)"
  LVM_IR_FAULT_RC=""
  LVM_IR_RETRY_RC=""
  LVM_IR_RETRY_OUTCOME=""
  LVM_IR_FAULT_REACHED=false
  LVM_IR_CANARY_UNCHANGED=false
  LVM_IR_FOREIGN_UNCHANGED=false

  local cli_phase=""
  while (($#)); do
    case "$1" in
      --help) usage; return 0 ;;
      --fault-phase) [[ $# -ge 2 ]] || fail_exit "--fault-phase requires a value"; cli_phase="$2"; shift 2 ;;
      *) fail_exit "unknown argument: $1" ;;
    esac
  done

  is_root_user || not_run_exit "runner must run as root on the disposable guest"
  check_os || not_run_exit "guest OS is not Ubuntu 24.04"

  local required_name
  for required_name in O3K_TEST_BUNDLE O3K_TEST_DEVICE O3K_TEST_DEVICE_ATTESTATION \
    O3K_EA_SOURCE_SHA O3K_EA_TREE_SHA O3K_RELEASE_ARTIFACT_SHA256 \
    O3K_EXPECTED_INSTALLER_SHA256 O3K_INTERRUPTION_EVIDENCE_DIR \
    O3K_LVM_VOLUME_GROUP O3K_LVM_THIN_POOL; do
    [[ -n "${!required_name:-}" ]] || not_run_exit "missing required environment variable $required_name"
  done

  LVM_IR_PHASE="${cli_phase:-${O3K_TEST_FAULT_PHASE:-}}"
  [[ -n "$LVM_IR_PHASE" ]] || not_run_exit "missing required environment variable O3K_TEST_FAULT_PHASE"
  local phase_ok=0 p
  for p in $LVM_IR_PHASES; do [[ "$p" == "$LVM_IR_PHASE" ]] && phase_ok=1; done
  [[ "$phase_ok" == 1 ]] || fail_exit "O3K_TEST_FAULT_PHASE is not in the exact 5-phase allowlist: $LVM_IR_PHASE"

  [[ "$O3K_EA_SOURCE_SHA" =~ ^[0-9a-f]{40}$ && ! "$O3K_EA_SOURCE_SHA" =~ ^0+$ ]] || fail_exit "O3K_EA_SOURCE_SHA malformed"
  [[ "$O3K_EA_TREE_SHA" =~ ^[0-9a-f]{40}$ && ! "$O3K_EA_TREE_SHA" =~ ^0+$ ]] || fail_exit "O3K_EA_TREE_SHA malformed"
  [[ "$O3K_RELEASE_ARTIFACT_SHA256" =~ ^[0-9a-f]{64}$ && ! "$O3K_RELEASE_ARTIFACT_SHA256" =~ ^0+$ ]] || fail_exit "O3K_RELEASE_ARTIFACT_SHA256 malformed"
  [[ "$O3K_EXPECTED_INSTALLER_SHA256" =~ ^[0-9a-f]{64}$ && ! "$O3K_EXPECTED_INSTALLER_SHA256" =~ ^0+$ ]] || fail_exit "O3K_EXPECTED_INSTALLER_SHA256 malformed"

  [[ "$O3K_LVM_VOLUME_GROUP" =~ ^[A-Za-z0-9][A-Za-z0-9_.+-]*$ ]] || fail_exit "O3K_LVM_VOLUME_GROUP has unsafe characters"
  [[ "$O3K_LVM_THIN_POOL" =~ ^[A-Za-z0-9][A-Za-z0-9_.+-]*$ ]] || fail_exit "O3K_LVM_THIN_POOL has unsafe characters"
  [[ "$O3K_LVM_VOLUME_GROUP" != "$O3K_LVM_THIN_POOL" ]] || fail_exit "VG and thin pool names must differ"
  LVM_IR_VG="$O3K_LVM_VOLUME_GROUP"
  LVM_IR_POOL="$O3K_LVM_THIN_POOL"

  LVM_IR_BUNDLE="${O3K_TEST_BUNDLE%/}"
  [[ "$LVM_IR_BUNDLE" == /* && -d "$LVM_IR_BUNDLE" && ! -L "$LVM_IR_BUNDLE" ]] || {
    [[ -d "$LVM_IR_BUNDLE" ]] && fail_exit "O3K_TEST_BUNDLE must be a non-symlink directory" || not_run_exit "O3K_TEST_BUNDLE is not an existing directory"
  }
  LVM_IR_CONFIG_DIR="$(runner_config_dir)"
  LVM_IR_PREFIX="$(install_prefix)"
  LVM_IR_DEVICE="$O3K_TEST_DEVICE"
  LVM_IR_VALIDATOR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/validate-lvm-interruption-evidence.py"
  [[ -f "$LVM_IR_VALIDATOR" && ! -L "$LVM_IR_VALIDATOR" ]] || fail_exit "sibling validate-lvm-interruption-evidence.py is required"

  local ev="$O3K_INTERRUPTION_EVIDENCE_DIR"
  [[ "$ev" == /* && "$ev" != /etc && "$ev" != /etc/* && "$ev" != */../* && "$ev" != */.. && "$ev" != */ ]] ||
    fail_exit "O3K_INTERRUPTION_EVIDENCE_DIR must be a clean absolute path outside /etc"
  [[ ! -e "$ev" && ! -L "$ev" ]] || fail_exit "O3K_INTERRUPTION_EVIDENCE_DIR must be a fresh unused path"
  [[ -d "$(dirname -- "$ev")" && ! -L "$(dirname -- "$ev")" ]] || fail_exit "evidence parent directory is missing or symlinked"
  mkdir -m 0700 -- "$ev" || fail_exit "unable to create evidence directory"
  chmod 0700 "$ev" || fail_exit "unable to set evidence directory mode"
  LVM_IR_EVIDENCE_DIR="$ev"

  [[ -f "$LVM_IR_BUNDLE/packaging/install.sh" && ! -L "$LVM_IR_BUNDLE/packaging/install.sh" ]] || fail_exit "bundle packaging/install.sh missing or symlinked"
  [[ -f "$LVM_IR_BUNDLE/packaging/get-o3k.sh" && ! -L "$LVM_IR_BUNDLE/packaging/get-o3k.sh" ]] || fail_exit "bundle packaging/get-o3k.sh missing or symlinked"
  [[ -f "$LVM_IR_BUNDLE/manifest.json" && ! -L "$LVM_IR_BUNDLE/manifest.json" ]] || fail_exit "bundle manifest.json missing or symlinked"
  [[ -f "$LVM_IR_BUNDLE/SHA256SUMS" && ! -L "$LVM_IR_BUNDLE/SHA256SUMS" ]] || fail_exit "bundle SHA256SUMS missing or symlinked"
  [[ -f "$LVM_IR_BUNDLE/packaging/verify-release-bundle.sh" ]] || fail_exit "bundle verifier missing"
  bash "$LVM_IR_BUNDLE/packaging/verify-release-bundle.sh" "$LVM_IR_BUNDLE" >/dev/null 2>&1 || fail_exit "full release bundle verification failed"
  bash "$LVM_IR_BUNDLE/packaging/verify-release-bundle.sh" "$LVM_IR_BUNDLE" --integrity-only >/dev/null 2>&1 || fail_exit "release bundle integrity verification failed"

  # O3K_EXPECTED_INSTALLER_SHA256 binds manifest.installer_sha256 (sha of the
  # outer get-o3k.sh installer asset), cross-checked against bundle get-o3k.sh.
  # bundle packaging/install.sh is separately hashed and covered by SHA256SUMS.
  LVM_IR_BUNDLE_INSTALLER_SHA="$(sha256sum -- "$LVM_IR_BUNDLE/packaging/install.sh" | awk '{print $1}')"
  local get_o3k_sha
  get_o3k_sha="$(sha256sum -- "$LVM_IR_BUNDLE/packaging/get-o3k.sh" | awk '{print $1}')"
  LVM_IR_RELEASE_ARTIFACT_IN_MANIFEST="$(python3 -B - \
    "$LVM_IR_BUNDLE/manifest.json" "$O3K_EA_SOURCE_SHA" "$O3K_EA_TREE_SHA" \
    "$O3K_EXPECTED_INSTALLER_SHA256" "$get_o3k_sha" "$O3K_RELEASE_ARTIFACT_SHA256" <<'PY'
import json, sys
def no_dup(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise ValueError(f"duplicate manifest key: {k}")
        d[k] = v
    return d
with open(sys.argv[1], encoding="utf-8") as f:
    m = json.load(f, object_pairs_hook=no_dup)
if not isinstance(m, dict):
    raise SystemExit("bundle manifest is not a JSON object")
if m.get("source_commit") != sys.argv[2]:
    raise SystemExit("manifest source_commit does not match O3K_EA_SOURCE_SHA")
if m.get("source_tree") != sys.argv[3]:
    raise SystemExit("manifest source_tree does not match O3K_EA_TREE_SHA")
if m.get("installer_sha256") != sys.argv[4] or sys.argv[4] != sys.argv[5]:
    raise SystemExit("manifest installer_sha256 / get-o3k.sh digest mismatch")
if "release_artifact_sha256" in m:
    if m["release_artifact_sha256"] != sys.argv[6]:
        raise SystemExit("manifest release_artifact_sha256 mismatch")
    print("true")
else:
    print("false")
PY
)" || fail_exit "bundle manifest.json binding verification failed"
  [[ "$LVM_IR_RELEASE_ARTIFACT_IN_MANIFEST" == true || "$LVM_IR_RELEASE_ARTIFACT_IN_MANIFEST" == false ]] || fail_exit "unexpected manifest binding output"

  LVM_IR_MANIFEST_SHA="$(sha256sum -- "$LVM_IR_BUNDLE/manifest.json" | awk '{print $1}')"
  LVM_IR_SUMS_SHA="$(sha256sum -- "$LVM_IR_BUNDLE/SHA256SUMS" | awk '{print $1}')"

  local candidate_repo="${O3K_EA_CANDIDATE_REPO:-}" checkout_root=""
  if [[ -n "$candidate_repo" ]]; then
    [[ "${O3K_EA_BIND_FROM_MANIFEST:-0}" != 1 ]] || fail_exit "O3K_EA_CANDIDATE_REPO and O3K_EA_BIND_FROM_MANIFEST=1 are mutually exclusive"
    checkout_root="$(git -C "$candidate_repo" rev-parse --show-toplevel 2>/dev/null)" || fail_exit "candidate repository is not a git checkout"
    local head_sha tree_sha
    head_sha="$(git -C "$checkout_root" rev-parse HEAD 2>/dev/null)" || fail_exit "cannot resolve candidate HEAD"
    tree_sha="$(git -C "$checkout_root" rev-parse 'HEAD^{tree}' 2>/dev/null)" || fail_exit "cannot resolve candidate tree"
    [[ "$head_sha" == "$O3K_EA_SOURCE_SHA" && "$tree_sha" == "$O3K_EA_TREE_SHA" ]] || fail_exit "candidate checkout HEAD/tree does not match source/tree pins"
    LVM_IR_SOURCE_BINDING_MODE="git-checkout-and-bundle-manifest"
  else
    [[ "${O3K_EA_BIND_FROM_MANIFEST:-0}" == 1 ]] || fail_exit "set O3K_EA_CANDIDATE_REPO or explicitly opt into bundle-only binding with O3K_EA_BIND_FROM_MANIFEST=1"
    LVM_IR_SOURCE_BINDING_MODE="bundle-manifest"
  fi

  [[ "$LVM_IR_DEVICE" == /dev/* && "$LVM_IR_DEVICE" != */..* ]] || fail_exit "O3K_TEST_DEVICE must be a /dev path without .."
  is_block_device "$LVM_IR_DEVICE" || not_run_exit "O3K_TEST_DEVICE is not a block device"
  LVM_IR_CANONICAL_DEVICE="$(readlink -f -- "$LVM_IR_DEVICE")" || not_run_exit "cannot canonicalize O3K_TEST_DEVICE"
  is_block_device "$LVM_IR_CANONICAL_DEVICE" || not_run_exit "canonical O3K_TEST_DEVICE is not a block device"
  LVM_IR_STABLE_ID="$(read_stable_id "$LVM_IR_CANONICAL_DEVICE")"
  [[ -n "$LVM_IR_STABLE_ID" ]] || not_run_exit "device lacks udev ID_SERIAL/ID_WWN stable identity"
  LVM_IR_STABLE_ID_SHA="$(printf '%s' "$LVM_IR_STABLE_ID" | sha256sum | awk '{print $1}')"

  local att="$O3K_TEST_DEVICE_ATTESTATION"
  [[ -f "$att" && ! -L "$att" ]] || fail_exit "device attestation must be a regular non-symlink file"
  python3 -B - "$att" "$LVM_IR_CANONICAL_DEVICE" "$LVM_IR_STABLE_ID" <<'PY' || fail_exit "device attestation lines are missing, extra, or mismatched"
import sys
lines = open(sys.argv[1], encoding="utf-8").read().splitlines()
expected = {"authorized_disposable=true", f"canonical_device={sys.argv[2]}", f"stable_id={sys.argv[3]}"}
if len(lines) != 3 or set(lines) != expected:
    raise SystemExit(2)
PY

  raw_storage_admission "$LVM_IR_BUNDLE" "$LVM_IR_CANONICAL_DEVICE" || not_run_exit "raw storage device failed blank/unclaimed admission"
  if completion_marker_present; then
    fail_exit "completion marker already present; guest is not a fresh pre-install baseline"
  fi
  export O3K_STORAGE_DEVICE="$LVM_IR_CANONICAL_DEVICE"

  loop_prereq_available || not_run_exit "loop device tooling or /dev/loop-control unavailable for mandatory canary"
  [[ -d "$LVM_IR_SCRATCH_ROOT" ]] || fail_exit "scratch root $LVM_IR_SCRATCH_ROOT missing"
  LVM_IR_LOCAL_TMP="$(mktemp -d "$LVM_IR_SCRATCH_ROOT/o3k-lvm-scratch.XXXXXX")" || fail_exit "mktemp failed"
  chmod 0700 "$LVM_IR_LOCAL_TMP"
  trap cleanup_scratch EXIT

  LVM_IR_CANARY_LV="foreignlv"
  local suffix canary_collision
  for suffix in $(seq 0 20); do
    LVM_IR_CANARY_VG="o3kforeign$(printf '%04x' "$suffix")"
    [[ "$LVM_IR_CANARY_VG" != "$O3K_LVM_VOLUME_GROUP" ]] || continue
    canary_collision="$(vgs --readonly --reportformat json --units b --nosuffix --options vg_name,vg_uuid 2>/dev/null | python3 -B -c '
import json,sys
name=sys.argv[1]
d=json.load(sys.stdin)
print(sum(1 for r in (d.get("report") or [{}])[0].get("vg", []) if r.get("vg_name")==name))
' "$LVM_IR_CANARY_VG")" || fail_exit "cannot query existing VGs for canary collision check"
    [[ "$canary_collision" == 0 ]] && break
    LVM_IR_CANARY_VG=""
  done
  [[ -n "$LVM_IR_CANARY_VG" ]] || fail_exit "no collision-free foreign canary VG name available"

  LVM_IR_CANARY_DIR="$(mktemp -d "$LVM_IR_SCRATCH_ROOT/o3k-lvm-canary.XXXXXX")" || fail_exit "canary mktemp failed"
  chmod 0700 "$LVM_IR_CANARY_DIR"
  LVM_IR_CANARY_IMG="$LVM_IR_CANARY_DIR/canary.img"
  truncate -s 96M -- "$LVM_IR_CANARY_IMG" || fail_exit "cannot create canary backing file"
  LVM_IR_CANARY_LOOP_DEV="$(losetup --find --show -- "$LVM_IR_CANARY_IMG" 2>/dev/null)" || not_run_exit "losetup could not attach guest-local canary loop file"
  [[ "$LVM_IR_CANARY_LOOP_DEV" == /dev/loop* ]] || fail_exit "losetup returned non-loop path: $LVM_IR_CANARY_LOOP_DEV"
  pvcreate --yes "$LVM_IR_CANARY_LOOP_DEV" >/dev/null 2>&1 || fail_exit "canary pvcreate failed"
  vgcreate "$LVM_IR_CANARY_VG" "$LVM_IR_CANARY_LOOP_DEV" >/dev/null 2>&1 || fail_exit "canary vgcreate failed"
  lvcreate --yes -L 16M -n "$LVM_IR_CANARY_LV" "$LVM_IR_CANARY_VG" >/dev/null 2>&1 || fail_exit "canary lvcreate failed"
  LVM_IR_CANARY_LV_PATH="$(canary_lv_device_path)"
  canary_write_pattern "$LVM_IR_CANARY_LV_PATH" || fail_exit "cannot write deterministic canary pattern"
  LVM_IR_CANARY_SHA_BEFORE="$(canary_read_sha "$LVM_IR_CANARY_LV_PATH")" || fail_exit "cannot hash canary bytes before run"

  snapshot_lvm lvm-before || fail_exit "before LVM snapshot failed"
  local canary_ids
  canary_ids="$(extract_canary_uuids "$ev/lvm-before-pvs.json" "$ev/lvm-before-vgs.json" "$ev/lvm-before-lvs.json")" || fail_exit "canary LVM objects missing after setup"
  read -r LVM_IR_CANARY_VG_UUID LVM_IR_CANARY_PV_UUID LVM_IR_CANARY_LV_UUID <<<"$canary_ids"
  local foreign_before_hash
  foreign_before_hash="$(lvm_set_hash "$ev/lvm-before-pvs.json" "$ev/lvm-before-vgs.json" "$ev/lvm-before-lvs.json" foreign "$LVM_IR_VG" "$LVM_IR_CANONICAL_DEVICE")" || fail_exit "cannot compute before foreign LVM hash"

  # FAULT RUN
  local fault_raw_out="$LVM_IR_LOCAL_TMP/fault.stdout.raw" fault_raw_err="$LVM_IR_LOCAL_TMP/fault.stderr.raw"
  local fault_rc=0
  run_bundle_install fault "$LVM_IR_BUNDLE" "$fault_raw_out" "$fault_raw_err" || fault_rc=$?
  LVM_IR_FAULT_RC="$fault_rc"
  redact_log "$fault_raw_out" "$ev/fault.stdout.log" || fail_exit "cannot redact fault stdout"
  redact_log "$fault_raw_err" "$ev/fault.stderr.log" || fail_exit "cannot redact fault stderr"
  rm -f -- "$fault_raw_out" "$fault_raw_err"
  LVM_IR_FAULT_LOG_SHA="$(combined_log_sha "$ev/fault.stdout.log" "$ev/fault.stderr.log")"
  snapshot_lvm lvm-after-fault || fail_exit "post-fault LVM snapshot failed"
  local tx_file; tx_file="$(tx_path)"
  LVM_IR_TX_SHA_BEFORE="$(tx_sha)"
  LVM_IR_TX_PHASE_BEFORE="$(tx_field "$tx_file" phase || true)"
  LVM_IR_TX_ID="$(tx_field "$tx_file" transaction_id || true)"
  LVM_IR_INSTALLATION_ID="$(tx_field "$tx_file" installation_id || true)"
  local tx_sha_at_after_fault="$LVM_IR_TX_SHA_BEFORE"

  local canary_sha_after_fault
  canary_sha_after_fault="$(canary_read_sha "$LVM_IR_CANARY_LV_PATH")" || fail_exit "cannot hash canary after fault"
  [[ "$canary_sha_after_fault" == "$LVM_IR_CANARY_SHA_BEFORE" ]] || { LVM_IR_CANARY_SHA_AFTER="$canary_sha_after_fault"; fail_exit "canary LV bytes changed during fault run"; }

  if [[ "$fault_rc" != 97 ]] || ! grep -Fq "deterministic installer fault at $LVM_IR_PHASE" "$ev/fault.stderr.log" "$ev/fault.stdout.log" 2>/dev/null; then
    fail_exit "fault seam not reached: fault_rc=$fault_rc expected 97 with deterministic fault banner (fault_reached=false)"
  fi
  LVM_IR_FAULT_REACHED=true
  [[ "$LVM_IR_TX_PHASE_BEFORE" == "$LVM_IR_PHASE" ]] || fail_exit "durable storage tx phase after fault is $LVM_IR_TX_PHASE_BEFORE, expected $LVM_IR_PHASE"
  [[ "$LVM_IR_TX_ID" =~ ^[0-9a-f]{64}$ && -n "$LVM_IR_INSTALLATION_ID" ]] || fail_exit "durable storage tx identity malformed after fault"
  local marker_after_fault=false
  completion_marker_present && marker_after_fault=true

  # RETRY RUN — same guest, same parameters, fault env explicitly unset.
  local retry_raw_out="$LVM_IR_LOCAL_TMP/retry.stdout.raw" retry_raw_err="$LVM_IR_LOCAL_TMP/retry.stderr.raw"
  local retry_rc=0
  run_bundle_install retry "$LVM_IR_BUNDLE" "$retry_raw_out" "$retry_raw_err" || retry_rc=$?
  LVM_IR_RETRY_RC="$retry_rc"
  redact_log "$retry_raw_out" "$ev/retry.stdout.log" || fail_exit "cannot redact retry stdout"
  redact_log "$retry_raw_err" "$ev/retry.stderr.log" || fail_exit "cannot redact retry stderr"
  rm -f -- "$retry_raw_out" "$retry_raw_err"
  LVM_IR_RETRY_LOG_SHA="$(combined_log_sha "$ev/retry.stdout.log" "$ev/retry.stderr.log")"
  snapshot_lvm lvm-after-retry || fail_exit "post-retry LVM snapshot failed"
  LVM_IR_TX_PHASE_AFTER="$(tx_field "$tx_file" phase || true)"
  local tx_id_after tx_inst_after tx_sha_after
  tx_id_after="$(tx_field "$tx_file" transaction_id || true)"
  tx_inst_after="$(tx_field "$tx_file" installation_id || true)"
  tx_sha_after="$(tx_sha)"

  local canary_sha_after_retry
  canary_sha_after_retry="$(canary_read_sha "$LVM_IR_CANARY_LV_PATH")" || fail_exit "cannot hash canary after retry"
  LVM_IR_CANARY_SHA_AFTER="$canary_sha_after_retry"
  local foreign_after_hash
  foreign_after_hash="$(lvm_set_hash "$ev/lvm-after-retry-pvs.json" "$ev/lvm-after-retry-vgs.json" "$ev/lvm-after-retry-lvs.json" foreign "$LVM_IR_VG" "$LVM_IR_CANONICAL_DEVICE")" || fail_exit "cannot compute after foreign LVM hash"
  local o3k_before_hash o3k_after_hash
  o3k_before_hash="$(lvm_set_hash "$ev/lvm-after-fault-pvs.json" "$ev/lvm-after-fault-vgs.json" "$ev/lvm-after-fault-lvs.json" owned "$LVM_IR_VG" "$LVM_IR_CANONICAL_DEVICE")"
  o3k_after_hash="$(lvm_set_hash "$ev/lvm-after-retry-pvs.json" "$ev/lvm-after-retry-vgs.json" "$ev/lvm-after-retry-lvs.json" owned "$LVM_IR_VG" "$LVM_IR_CANONICAL_DEVICE")"
  local canary_ids_after
  canary_ids_after="$(extract_canary_uuids "$ev/lvm-after-retry-pvs.json" "$ev/lvm-after-retry-vgs.json" "$ev/lvm-after-retry-lvs.json")" || fail_exit "canary LVM UUIDs missing after retry"
  [[ "$canary_ids_after" == "$LVM_IR_CANARY_VG_UUID $LVM_IR_CANARY_PV_UUID $LVM_IR_CANARY_LV_UUID" ]] || fail_exit "canary LVM UUIDs changed"
  [[ "$canary_sha_after_retry" == "$LVM_IR_CANARY_SHA_BEFORE" ]] || fail_exit "canary LV bytes changed after retry"
  LVM_IR_CANARY_UNCHANGED=true
  [[ "$foreign_after_hash" == "$foreign_before_hash" ]] || { LVM_IR_FOREIGN_UNCHANGED=false; fail_exit "foreign LVM object set changed"; }
  LVM_IR_FOREIGN_UNCHANGED=true

  local marker_after_retry=false
  completion_marker_present && marker_after_retry=true

  if [[ "$retry_rc" == 0 ]]; then
    [[ "$marker_after_retry" == true ]] || fail_exit "retry exited 0 but completion marker is absent"
    [[ "$LVM_IR_TX_PHASE_AFTER" == owned ]] || fail_exit "retry exited 0 but durable tx phase is $LVM_IR_TX_PHASE_AFTER (expected owned)"
    [[ "$tx_id_after" == "$LVM_IR_TX_ID" && "$tx_inst_after" == "$LVM_IR_INSTALLATION_ID" ]] || fail_exit "retry changed transaction_id or installation_id binding"
    LVM_IR_RETRY_OUTCOME="resumed"
  elif [[ "$retry_rc" == 2 ]] && grep -Eqi 'clean[ _-]rebuild is required|clean_rebuild_required' "$ev/retry.stderr.log" "$ev/retry.stdout.log"; then
    [[ "$tx_sha_after" == "$tx_sha_at_after_fault" ]] || fail_exit "clean-rebuild refusal rewrote transaction record"
    [[ "$o3k_after_hash" == "$o3k_before_hash" ]] || fail_exit "clean-rebuild refusal mutated owned/O3K LVM state"
    [[ "$marker_after_fault" == "$marker_after_retry" ]] || fail_exit "clean-rebuild refusal changed completion marker state"
    LVM_IR_RETRY_OUTCOME="clean_rebuild_required"
  else
    fail_exit "retry outcome incoherent: retry_rc=$retry_rc outcome not a verified resumed or clean_rebuild_required terminal state"
  fi

  write_pass_evidence || fail_exit "cannot write evidence.json"
  write_status_summary "PASS"
  write_sha256_manifest || fail_exit "cannot write SHA256SUMS manifest"
  python3 -B "$LVM_IR_VALIDATOR" "$ev/evidence.json" >/dev/null || fail_exit "on-disk PASS evidence validation failed"
  echo "PASS: LVM interruption phase=$LVM_IR_PHASE outcome=$LVM_IR_RETRY_OUTCOME evidence=$ev"
  return 0
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi

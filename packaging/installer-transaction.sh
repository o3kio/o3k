#!/usr/bin/env bash

# EA installation transaction primitives. This file is sourced by install.sh
# and by the isolated fault-injection contract; it must not perform work when
# executed directly.
o3k_transaction_reject_publication_temps() {
  local final temporary directory base name suffix found=0
  local -A reported=()
  o3k_reject_publication_temp() {
    if [[ -z "${reported[$1]:-}" ]]; then
      reported["$1"]=1
      echo "unpublished Early Access installation state blocks retry: $1" >&2
      found=1
    fi
  }
  for final in "$@"; do
    [[ -n "$final" ]] || return 1
    directory="${final%/*}"
    if [[ "$directory" == "$final" ]]; then
      directory='.'
    fi
    base="${final##*/}"
    for temporary in "$final".tmp-*; do
      [[ -e "$temporary" || -L "$temporary" ]] || continue
      o3k_reject_publication_temp "$temporary"
    done
    # Exact legacy helper publication temporaries in the target directory.
    # Only the precise random-name grammar is rejected so unrelated
    # similarly-named operator files are never treated as installation state.
    for temporary in "$directory"/.o3k-tmp-* "$directory"/.o3k-replace-* \
      "$directory"/.o3k-scope-tmp-*; do
      [[ -e "$temporary" || -L "$temporary" ]] || continue
      name="${temporary##*/}"
      if [[ "$name" =~ ^\.o3k-(tmp|replace|scope-tmp)-[0-9a-f]{24}$ ]]; then
        o3k_reject_publication_temp "$temporary"
      fi
    done
    case "$base" in
      installation-identity.json|installation-local.key)
        for temporary in "$directory/.${base}."*.tmp; do
          [[ -e "$temporary" || -L "$temporary" ]] || continue
          name="${temporary##*/}"
          suffix="${name#.${base}.}"
          suffix="${suffix%.tmp}"
          if [[ "$suffix" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$ ]]; then
            o3k_reject_publication_temp "$temporary"
          fi
        done
        ;;
      doctor-profile.json)
        for temporary in "$directory"/.doctor-profile.*; do
          [[ -e "$temporary" || -L "$temporary" ]] || continue
          name="${temporary##*/}"
          if [[ "$name" =~ ^\.doctor-profile\.[A-Za-z0-9]{6}$ ]]; then
            o3k_reject_publication_temp "$temporary"
          fi
        done
        ;;
      compute-client-ca.pem)
        for temporary in "$directory"/.compute-client-ca.*; do
          [[ -e "$temporary" || -L "$temporary" ]] || continue
          name="${temporary##*/}"
          if [[ "$name" =~ ^\.compute-client-ca\.[A-Za-z0-9]{6}$ ]]; then
            o3k_reject_publication_temp "$temporary"
          fi
        done
        ;;
      o3k-storage.env|o3kd.env|o3k-compute.env|o3k-network.env)
        for temporary in "$directory/.${base}."* "$directory/${base}.tmp."*; do
          [[ -e "$temporary" || -L "$temporary" ]] || continue
          name="${temporary##*/}"
          if [[ "$name" == ".${base}."* ]]; then
            suffix="${name#.${base}.}"
            [[ "$suffix" =~ ^[a-z0-9_]{8}$ ]] || continue
            o3k_reject_publication_temp "$temporary"
          elif [[ "$name" == "${base}.tmp."* ]]; then
            suffix="${name#${base}.tmp.}"
            [[ "$suffix" =~ ^[0-9]+$ ]] || continue
            o3k_reject_publication_temp "$temporary"
          fi
        done
        ;;
      release-manifest.json)
        for temporary in "$directory"/.o3k-release-manifest.*; do
          [[ -e "$temporary" || -L "$temporary" ]] || continue
          name="${temporary##*/}"
          if [[ "$name" =~ ^\.o3k-release-manifest\.[A-Za-z0-9]{6}$ ]]; then
            o3k_reject_publication_temp "$temporary"
          fi
        done
        ;;
    esac
    case "$base" in
      o3k-storage.env|o3kd.env|o3k-compute.env)
        for temporary in "$directory"/.epoch.*; do
          [[ -e "$temporary" || -L "$temporary" ]] || continue
          name="${temporary##*/}"
          if [[ "$name" =~ ^\.epoch\.[A-Za-z0-9]{6}$ ]]; then
            o3k_reject_publication_temp "$temporary"
          fi
        done
        ;;
    esac
    if [[ "$base" == ".transaction" || "$base" == "o3k-storage-transaction" || "${directory##*/}" == ".transaction" ]]; then
      local scan_dir="$directory"
      if [[ "$base" == ".transaction" ]]; then
        scan_dir="$final"
      fi
      for temporary in "$scan_dir"/attempt-*.tmp-*; do
        [[ -e "$temporary" || -L "$temporary" ]] || continue
        name="${temporary##*/}"
        if [[ "$name" =~ ^attempt-[0-9a-f]{16}\.(intent|record)\.tmp-.+$ ]]; then
          o3k_reject_publication_temp "$temporary"
        fi
      done
    fi
  done
  [[ "$found" == 0 ]]
}

# All Early Access publication targets whose sibling temporaries must block
# fresh, interrupted, and completed admission before any mutation.
o3k_transaction_reject_installer_publication_temps() {
  local prefix="$1" config_dir="$2"
  local lvm_dropin="${3:-/etc/systemd/system/o3k-storage.service.d/lvm-devices.conf}"
  local -a targets=(
    "$prefix/share/o3k/.o3k-install-transaction"
    "$prefix/share/o3k/.o3k-installed"
    "$prefix/share/o3k/release-manifest.json"
    "$config_dir/.o3k-config-files"
    "$config_dir/installation-identity.json"
    "$config_dir/installation-local.key"
    "$config_dir/storage/ownership.key"
    "$config_dir/storage/o3k-storage.env"
    "$config_dir/storage/o3k-storage-scope-v1.json"
    "$config_dir/storage/.transaction"
    "$config_dir/storage/.transaction/o3k-storage-transaction"
    "$config_dir/o3kd.env"
    "$config_dir/o3k-compute.env"
    "$config_dir/o3k-network.env"
    "$config_dir/doctor-profile.json"
    "$config_dir/ea/compute-client-ca.pem"
    "$lvm_dropin"
  )
  o3k_transaction_reject_publication_temps "${targets[@]}"
}

o3k_transaction_validate() {
  [[ "$EA_INSTALL" == 1 ]] || return 0
  [[ -f "$INSTALL_TRANSACTION" && ! -L "$INSTALL_TRANSACTION" ]] || return 1
  local ownership
  ownership="$(stat -c '%u:%g:%a' "$INSTALL_TRANSACTION")"
  if [[ "${O3K_TRANSACTION_TESTING:-0}" == 1 ]]; then
    [[ "${ownership##*:}" == 600 ]] || return 1
  else
    [[ "$ownership" == "0:0:600" ]] || return 1
  fi
  grep -Fqx "o3k-install-transaction-v1 prefix=$PREFIX" "$INSTALL_TRANSACTION" || return 1
  grep -Fqx "artifact_sha256=$RELEASE_ARTIFACT_SHA256" "$INSTALL_TRANSACTION" || return 1
  [[ "$RELEASE_ARTIFACT_SHA256" =~ ^[0-9a-fA-F]{64}$ ]] || return 1
  grep -Fqx 'profile=o3k-early-access-v1 authority=installation-local' "$INSTALL_TRANSACTION" || return 1
  local line path header_count=0 artifact_count=0 profile_count=0 phase_count=0
  local storage_vg_count=0 storage_thin_pool_count=0
  declare -A seen=()
  while IFS= read -r line; do
    case "$line" in
      'o3k-install-transaction-v1 prefix='*) header_count=$((header_count + 1)) ;;
      "artifact_sha256=$RELEASE_ARTIFACT_SHA256") artifact_count=$((artifact_count + 1)) ;;
      'profile=o3k-early-access-v1 authority=installation-local') profile_count=$((profile_count + 1)) ;;
      "storage_vg=${O3K_LVM_VOLUME_GROUP:-}") storage_vg_count=$((storage_vg_count + 1)) ;;
      "storage_thin_pool=${O3K_LVM_THIN_POOL:-}") storage_thin_pool_count=$((storage_thin_pool_count + 1)) ;;
      'phase=payload') phase_count=$((phase_count + 1)) ;;
      path=*)
        path="${line#path=}"
        [[ -n "$path" && -z "${seen[$path]:-}" ]] || return 1
        seen["$path"]=1
        ;;
      *) return 1 ;;
    esac
  done <"$INSTALL_TRANSACTION"
  [[ "$header_count" == 1 && "$artifact_count" == 1 && "$profile_count" == 1 \
    && "$storage_vg_count" == 1 && "$storage_thin_pool_count" == 1 && "$phase_count" == 1 ]]
}

# A payload interruption can happen after the release manifest has been
# atomically published but before the installed-file ownership ledger exists.
# Admit that state only when the root-owned transaction marker and the
# published manifest both identify this exact authenticated EA artifact.
o3k_transaction_resume_admission() {
  local release_manifest="$1" installed_ledger="$2"
  [[ -e "$INSTALL_TRANSACTION" && -n "$RELEASE_ARTIFACT_SHA256" ]] || return 1
  o3k_transaction_validate || return 1
  [[ -f "$release_manifest" && ! -L "$release_manifest" ]] || return 1
  if [[ -e "$installed_ledger" || -L "$installed_ledger" ]]; then
    [[ -f "$installed_ledger" && ! -L "$installed_ledger" ]] || return 1
  fi
  python3 - "$release_manifest" "$RELEASE_ARTIFACT_SHA256" <<'PY'
import json, sys

def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate release manifest key")
        result[key] = value
    return result

try:
    with open(sys.argv[1], encoding="utf-8") as stream:
        value = json.load(stream, object_pairs_hook=unique_object)
except (OSError, ValueError):
    raise SystemExit(1)

if (value.get("profile_id"), value.get("installation_security_profile"),
    value.get("installation_authority"), value.get("release_artifact_sha256")) != (
        "o3k-early-access-v1", "early-access-v1", "installation-local", sys.argv[2]):
    raise SystemExit(1)
PY
}

o3k_transaction_begin() {
  [[ "$EA_INSTALL" == 1 ]] || return 0
  if [[ -e "$INSTALL_TRANSACTION" ]]; then
    o3k_transaction_validate || return 1
    return 0
  fi
  local temporary="$INSTALL_TRANSACTION.tmp-$$"
  {
    printf 'o3k-install-transaction-v1 prefix=%s\n' "$PREFIX"
    printf 'artifact_sha256=%s\n' "$RELEASE_ARTIFACT_SHA256"
    printf 'profile=o3k-early-access-v1 authority=installation-local\n'
    printf 'storage_vg=%s\n' "${O3K_LVM_VOLUME_GROUP:-}"
    printf 'storage_thin_pool=%s\n' "${O3K_LVM_THIN_POOL:-}"
    printf 'phase=payload\n'
  } >"$temporary"
  chmod 0600 "$temporary"
  mv -f -- "$temporary" "$INSTALL_TRANSACTION"
}

o3k_transaction_record_paths() {
  [[ "$EA_INSTALL" == 1 ]] || return 0
  local temporary="$INSTALL_TRANSACTION.tmp-$$"
  cp --no-preserve=mode,ownership "$INSTALL_TRANSACTION" "$temporary"
  chmod 0600 "$temporary"
  local path
  for path in "${O3K_TRANSACTION_ALLOWED_PATHS[@]}"; do
    grep -Fqx "path=$path" "$temporary" || printf 'path=%s\n' "$path" >>"$temporary"
  done
  mv -f -- "$temporary" "$INSTALL_TRANSACTION"
}

o3k_transaction_owns() {
  [[ "$EA_INSTALL" == 1 ]] || return 1
  local path="$1" allowed
  for allowed in "${O3K_TRANSACTION_ALLOWED_PATHS[@]}"; do
    [[ "$allowed" == "$path" ]] || continue
    grep -Fqx "path=$path" "$INSTALL_TRANSACTION"
    return
  done
  return 1
}

o3k_transaction_complete() {
  [[ "$EA_INSTALL" == 1 ]] || return 0
  rm -f -- "$INSTALL_TRANSACTION"
}

# Development-only interruption seam. It is deliberately inert unless both
# test mode and the transaction test guard are explicitly enabled; production
# installs cannot turn this into an admission or ownership bypass.
o3k_test_fault_boundary() {
  local boundary="${1:-}"
  [[ "${O3K_INSTALLER_TEST_MODE:-0}" == 1 ]] || return 0
  [[ "${O3K_TRANSACTION_TESTING:-0}" == 1 ]] || {
    echo "installer fault injection requires transaction test mode" >&2
    return 2
  }
  [[ "${O3K_INSTALLER_FAULT_BOUNDARY:-}" == "$boundary" ]] || return 0
  local evidence="${O3K_INSTALLER_FAULT_EVIDENCE_DIR:-}"
  [[ -n "$evidence" && "$evidence" != / && "$evidence" != /etc* \
    && "$evidence" != /usr* && "$evidence" != /var* ]] || {
    echo "installer fault evidence directory must be an isolated test path" >&2
    return 2
  }
  mkdir -p -- "$evidence" || return 2
  printf 'boundary=%s\ntransaction=%s\n' "$boundary" "${INSTALL_TRANSACTION:-}" >"$evidence/interrupted"
  echo "test-only installer interruption at boundary=$boundary" >&2
  exit 97
}

# Validate the ownership record before any EA host mutation. The caller may
# later compare it with the artifact's exact installed-file set, once that
# set has been derived from the selected profile.
o3k_install_manifest_syntax_validate() {
  local manifest="$1" prefix="$2" expected_header line component
  local -a manifest_lines=() components=()
  local -A seen=()
  [[ -f "$manifest" && ! -L "$manifest" ]] || return 1
  local manifest_stat
  manifest_stat="$(stat -c '%u:%g:%a' "$manifest")" || return 1
  if [[ "${O3K_TRANSACTION_TESTING:-0}" == 1 ]]; then
    [[ "${manifest_stat##*:}" == 644 ]] || return 1
  else
    [[ "$manifest_stat" == "0:0:644" ]] || return 1
  fi
  mapfile -t manifest_lines < "$manifest" || return 1
  expected_header="o3k-installed-v1 prefix=$prefix"
  [[ "${#manifest_lines[@]}" -ge 2 && "${manifest_lines[0]:-}" == "$expected_header" ]] || return 1
  for line in "${manifest_lines[@]:1}"; do
    [[ -n "$line" && "$line" != /* && "$line" != *$'\r'* && "$line" != *$'\t'* \
      && "$line" =~ ^[A-Za-z0-9._/-]+$ ]] || return 1
    [[ -z "${seen[$line]:-}" ]] || return 1
    IFS=/ read -ra components <<< "$line"
    for component in "${components[@]}"; do
      [[ -n "$component" && "$component" != . && "$component" != .. ]] || return 1
    done
    seen["$line"]=1
  done
}

# The installed-file manifest is the authority for replacing files during a
# completed-install rerun. Validate the whole ordered record against the
# authenticated artifact's expected file set before consulting it. A matching
# header alone is not proof of ownership: a truncated or edited list could
# otherwise grant overwrite authority to a path the installer never
# published. This is intentionally limited to exact-artifact EA reruns.
o3k_install_manifest_validate() {
  local manifest="$1" prefix="$2" expected_header index component
  shift 2
  local -a expected_files=("$@")
  local -a manifest_lines=() components=()
  o3k_install_manifest_syntax_validate "$manifest" "$prefix" || return 1
  expected_header="o3k-installed-v1 prefix=$prefix"
  mapfile -t manifest_lines < "$manifest" || return 1
  [[ "${#manifest_lines[@]}" == "$((${#expected_files[@]} + 1))" \
    && "${manifest_lines[0]:-}" == "$expected_header" ]] || return 1
  for index in "${!expected_files[@]}"; do
    local line="${manifest_lines[$((index + 1))]}"
    [[ -n "$line" && "$line" != /* && "$line" != *$'\r'* && "$line" != *$'\t'* ]] || return 1
    IFS=/ read -ra components <<< "$line"
    for component in "${components[@]}"; do
      [[ -n "$component" && "$component" != . && "$component" != .. ]] || return 1
    done
    [[ "$line" == "${expected_files[$index]}" ]] || return 1
    local destination="$prefix/$line" mode expected_owner
    [[ -f "$destination" && ! -L "$destination" ]] || return 1
    mode="$(stat -c '%a' "$destination")" || return 1
    if [[ "$line" == bin/* ]]; then
      [[ "$mode" == 755 ]] || return 1
    else
      [[ "$mode" == 644 ]] || return 1
    fi
    expected_owner="$(stat -c '%u:%g' "$destination")" || return 1
    if [[ "${O3K_TRANSACTION_TESTING:-0}" != 1 ]]; then
      [[ "$expected_owner" == 0:0 ]] || return 1
    fi
  done
  return 0
}

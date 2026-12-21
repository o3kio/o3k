#!/usr/bin/env bash

# EA installation transaction primitives. This file is sourced by install.sh
# and by the isolated fault-injection contract; it must not perform work when
# executed directly.
_o3k_transaction_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if ! declare -F o3k_verify_config_ledger >/dev/null 2>&1; then
  # shellcheck source=packaging/config-env.sh
  source "$_o3k_transaction_dir/config-env.sh"
fi
unset _o3k_transaction_dir

o3k_fresh_target_parent_safe() {
  local target="$1" component current=""
  local -a components=()
  [[ -n "$target" && "$target" == /* && "$target" != / ]] || return 1
  IFS=/ read -r -a components <<< "${target#/}"
  local index
  for ((index = 0; index < ${#components[@]} - 1; index++)); do
    component="${components[$index]}"
    [[ -n "$component" && "$component" != . && "$component" != .. ]] || return 1
    if [[ -z "$current" ]]; then
      current="/$component"
    else
      current="$current/$component"
    fi
    if [[ -L "$current" ]]; then
      echo "Early Access refuses symlink installation parent: $current" >&2
      return 1
    fi
    if [[ -e "$current" ]]; then
      [[ -d "$current" ]] || {
        echo "Early Access refuses non-directory installation parent: $current" >&2
        return 1
      }
      o3k_publication_parent_directory_safe "$current" || return 1
    else
      break
    fi
  done
  return 0
}

o3k_require_fresh_absent_target() {
  local target="$1"
  o3k_fresh_target_parent_safe "$target" || return 1
  if [[ -e "$target" || -L "$target" ]]; then
    echo "Early Access requires a fresh target; existing installation/recovery state blocks admission: $target" >&2
    return 1
  fi
  return 0
}

# A fresh Early Access install starts from the exact bootstrap output: a
# bootstrap-owned configuration root containing only the ownership marker and
# the bootstrap TLS tree (plus any optional per-agent bootstrap directories).
# Everything else is foreign state and blocks admission read-only.
o3k_validate_fresh_bootstrap_config_root() {
  local config_dir="$1"
  local marker="$config_dir/.o3k-owned"
  local tls_dir="$config_dir/tls"
  local entry name required agents_seen=0 agent_dir
  if [[ ! -d "$config_dir" || -L "$config_dir" ]]; then
    echo "Early Access requires a bootstrap-owned configuration root: $config_dir" >&2
    return 1
  fi
  if [[ ! -f "$marker" || -L "$marker" ]]; then
    echo "Early Access requires a bootstrap ownership marker: $marker" >&2
    return 1
  fi
  if ! printf 'o3k-owned-v1 path=%s\n' "$config_dir" | cmp -s - "$marker"; then
    echo "Early Access refuses unrecognized bootstrap ownership marker: $marker" >&2
    return 1
  fi
  while IFS= read -r -d '' entry; do
    name="${entry##*/}"
    case "$name" in
      .o3k-owned) ;;
      tls)
        [[ -d "$entry" && ! -L "$entry" ]] || {
          echo "Early Access requires a safe bootstrap TLS directory: $entry" >&2
          return 1
        }
        ;;
      *)
        echo "unexpected pre-existing configuration entry blocks fresh Early Access admission: $entry" >&2
        return 1
        ;;
    esac
  done < <(find "$config_dir" -mindepth 1 -maxdepth 1 -print0)
  [[ -d "$tls_dir" && ! -L "$tls_dir" ]] || {
    echo "Early Access requires a complete bootstrap TLS directory: $tls_dir" >&2
    return 1
  }
  for required in ca.pem server.pem server-key.pem agent.pem agent-key.pem agent-id agent-fingerprint; do
    [[ -f "$tls_dir/$required" && ! -L "$tls_dir/$required" && -s "$tls_dir/$required" ]] || {
      echo "Early Access bootstrap TLS input is missing or unsafe: $tls_dir/$required" >&2
      return 1
    }
  done
  while IFS= read -r -d '' entry; do
    name="${entry##*/}"
    case "$name" in
      ca.pem|server.pem|server-key.pem|agent.pem|agent-key.pem|agent-id|agent-fingerprint) ;;
      agents)
        [[ -d "$entry" && ! -L "$entry" ]] || {
          echo "Early Access bootstrap agents path is unsafe: $entry" >&2
          return 1
        }
        agents_seen=1
        ;;
      *)
        echo "unexpected entry under bootstrap TLS directory blocks fresh Early Access admission: $entry" >&2
        return 1
        ;;
    esac
  done < <(find "$tls_dir" -mindepth 1 -maxdepth 1 -print0)
  if [[ "$agents_seen" == 1 ]]; then
    while IFS= read -r -d '' agent_dir; do
      name="${agent_dir##*/}"
      if [[ "$name" == . || "$name" == .. || ! "$name" =~ ^[A-Za-z0-9._-]{1,128}$ ]]; then
        echo "unexpected bootstrap agent identity directory: $agent_dir" >&2
        return 1
      fi
      [[ -d "$agent_dir" && ! -L "$agent_dir" ]] || {
        echo "bootstrap agent identity path is unsafe: $agent_dir" >&2
        return 1
      }
      for required in agent.pem agent-key.pem agent-id agent-fingerprint; do
        [[ -f "$agent_dir/$required" && ! -L "$agent_dir/$required" && -s "$agent_dir/$required" ]] || {
          echo "bootstrap agent TLS input is missing or unsafe: $agent_dir/$required" >&2
          return 1
        }
      done
      while IFS= read -r -d '' entry; do
        name="${entry##*/}"
        case "$name" in
          agent.pem|agent-key.pem|agent-id|agent-fingerprint) ;;
          *)
            echo "unexpected entry under bootstrap agent directory: $entry" >&2
            return 1
            ;;
        esac
      done < <(find "$agent_dir" -mindepth 1 -maxdepth 1 -print0)
    done < <(find "$tls_dir/agents" -mindepth 1 -maxdepth 1 -print0)
  fi
  return 0
}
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
    "$config_dir/storage/controller-client.pem"
    "$config_dir/storage/controller-client-key.pem"
    "$config_dir/storage/.transaction"
    "$config_dir/storage/.transaction/o3k-storage-transaction"
    "$config_dir/o3kd.env"
    "$config_dir/o3k-compute.env"
    "$config_dir/o3k-network.env"
    "$config_dir/admin-openrc"
    "$config_dir/clouds.yaml"
    "$config_dir/doctor-profile.json"
    "$config_dir/ea/compute-client-ca.pem"
    "$lvm_dropin"
  )
  o3k_transaction_reject_publication_temps "${targets[@]}"
}

o3k_transaction_validate_marker() {
  local marker="$1"
  [[ -f "$marker" && ! -L "$marker" ]] || return 1
  local ownership
  ownership="$(stat -c '%u:%g:%a' "$marker")" || return 1
  if [[ "${O3K_TRANSACTION_TESTING:-0}" == 1 ]]; then
    [[ "${ownership##*:}" == 600 ]] || return 1
  else
    [[ "$ownership" == "0:0:600" ]] || return 1
  fi
  [[ "$RELEASE_ARTIFACT_SHA256" =~ ^[0-9a-fA-F]{64}$ ]] || return 1
  local -a lines=() allowed_paths=() expected_metadata=(
    "o3k-install-transaction-v1 prefix=$PREFIX"
    "artifact_sha256=$RELEASE_ARTIFACT_SHA256"
    'profile=o3k-early-access-v1 authority=installation-local'
    "storage_vg=${O3K_LVM_VOLUME_GROUP:-}"
    "storage_thin_pool=${O3K_LVM_THIN_POOL:-}"
    'phase=payload'
  )
  mapfile -t lines <"$marker" || return 1
  ((${#lines[@]} >= ${#expected_metadata[@]})) || return 1
  local index
  for index in "${!expected_metadata[@]}"; do
    [[ "${lines[$index]}" == "${expected_metadata[$index]}" ]] || return 1
  done
  allowed_paths=("${O3K_TRANSACTION_ALLOWED_PATHS[@]}")
  local path_count=$((${#lines[@]} - ${#expected_metadata[@]}))
  # A marker created by o3k_transaction_begin has metadata only and no path
  # records. o3k_transaction_record_paths atomically adds the complete allowed
  # path set; partial, duplicate, foreign, or reordered path records are
  # therefore corruption/tampering and fail closed.
  ((path_count == 0)) && return 0
  ((path_count == ${#allowed_paths[@]})) || return 1
  local -A seen=()
  local path line
  for index in "${!allowed_paths[@]}"; do
    path="${allowed_paths[$index]}"
    [[ -n "$path" && "$path" != *$'\n'* && "$path" != *$'\r'* ]] || return 1
    [[ -z "${seen[$path]:-}" ]] || return 1
    seen["$path"]=1
    line="${lines[$((${#expected_metadata[@]} + index))]}"
    [[ "$line" == "path=$path" ]] || return 1
  done
}

o3k_transaction_validate() {
  [[ "$EA_INSTALL" == 1 ]] || return 0
  [[ -n "${PREFIX:-}" ]] || return 1
  o3k_transaction_validate_marker "$INSTALL_TRANSACTION"
}

# A payload interruption can happen after the release manifest has been
# atomically published but before the installed-file ownership ledger exists.
# Admit that state only when the root-owned transaction marker and the
# published manifest both identify this exact authenticated EA artifact.
o3k_transaction_resume_admission() {
  local release_manifest="$1" installed_ledger="$2"
  [[ ( -e "$INSTALL_TRANSACTION" || -L "$INSTALL_TRANSACTION" ) && -n "$RELEASE_ARTIFACT_SHA256" ]] || return 1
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
  o3k_require_publication_parent_chain_safe "$INSTALL_TRANSACTION" || return 1
  if [[ -e "$INSTALL_TRANSACTION" || -L "$INSTALL_TRANSACTION" ]]; then
    o3k_transaction_validate || return 1
    return 0
  fi
  local temporary target_before
  target_before="$(o3k_publication_target_snapshot "$INSTALL_TRANSACTION")" || return 1
  [[ "$target_before" == absent ]] || return 1
  temporary="$(mktemp "$INSTALL_TRANSACTION.tmp-XXXXXX")" || return 1
  {
    printf 'o3k-install-transaction-v1 prefix=%s\n' "$PREFIX"
    printf 'artifact_sha256=%s\n' "$RELEASE_ARTIFACT_SHA256"
    printf 'profile=o3k-early-access-v1 authority=installation-local\n'
    printf 'storage_vg=%s\n' "${O3K_LVM_VOLUME_GROUP:-}"
    printf 'storage_thin_pool=%s\n' "${O3K_LVM_THIN_POOL:-}"
    printf 'phase=payload\n'
  } >"$temporary" || { rm -f -- "$temporary"; return 1; }
  chmod 0600 "$temporary" || { rm -f -- "$temporary"; return 1; }
  if ! o3k_require_publication_parent_chain_safe "$INSTALL_TRANSACTION" \
    || ! o3k_publication_target_posture_safe "$temporary" \
    || ! o3k_revalidate_publication_target "$INSTALL_TRANSACTION" "$target_before"; then
    rm -f -- "$temporary"
    return 1
  fi
  mv -fT -- "$temporary" "$INSTALL_TRANSACTION" || { rm -f -- "$temporary"; return 1; }
}

o3k_transaction_record_paths() {
  [[ "$EA_INSTALL" == 1 ]] || return 0
  o3k_require_publication_parent_chain_safe "$INSTALL_TRANSACTION" || return 1
  o3k_transaction_validate || return 1
  local temporary target_before
  target_before="$(o3k_publication_target_snapshot "$INSTALL_TRANSACTION")" || return 1
  o3k_publication_target_posture_safe "$INSTALL_TRANSACTION" || return 1
  temporary="$(mktemp "$INSTALL_TRANSACTION.tmp-XXXXXX")" || return 1
  cp --no-dereference --no-preserve=mode,ownership "$INSTALL_TRANSACTION" "$temporary" \
    || { rm -f -- "$temporary"; return 1; }
  chmod 0600 "$temporary" || { rm -f -- "$temporary"; return 1; }
  local path
  for path in "${O3K_TRANSACTION_ALLOWED_PATHS[@]}"; do
    grep -Fqx "path=$path" "$temporary" || printf 'path=%s\n' "$path" >>"$temporary"
  done
  # Re-validate the parent chain, source marker, and staged copy immediately
  # before replacing the marker. Any concurrent symlink/non-regular substitution
  # or target change fails closed.
  if ! o3k_require_publication_parent_chain_safe "$INSTALL_TRANSACTION" \
    || ! o3k_revalidate_publication_target "$INSTALL_TRANSACTION" "$target_before" \
    || ! o3k_publication_target_posture_safe "$temporary"; then
    rm -f -- "$temporary"
    return 1
  fi
  o3k_transaction_validate || { rm -f -- "$temporary"; return 1; }
  o3k_transaction_validate_marker "$temporary" || { rm -f -- "$temporary"; return 1; }
  mv -fT -- "$temporary" "$INSTALL_TRANSACTION" || { rm -f -- "$temporary"; return 1; }
}

# Atomically publish a staged same-directory sibling temporary after verifying
# parent-chain and target posture, that the staged file is a safe regular file,
# and that an existing target is a readable regular file with identical bytes.
# Symlinks (including dangling symlinks), writable/untrusted targets, changed
# targets, and foreign content fail closed without replacing them.
o3k_publish_verified_rename() {
  local temporary="$1" destination="$2" target_before
  [[ -n "$temporary" && -n "$destination" ]] || return 1
  [[ "$temporary" == /* && "$destination" == /* ]] || return 1
  [[ "$temporary" != */ && "$destination" != */ ]] || return 1
  [[ "${temporary%/*}" == "${destination%/*}" ]] || return 1
  o3k_require_publication_parent_chain_safe "$destination" || return 1
  [[ -f "$temporary" && ! -L "$temporary" ]] || return 1
  o3k_publication_target_posture_safe "$temporary" || return 1
  o3k_publication_target_posture_safe "$destination" || return 1
  target_before="$(o3k_publication_target_snapshot "$destination")" || return 1
  if [[ "$target_before" != absent ]]; then
    [[ -f "$destination" && ! -L "$destination" && -r "$destination" ]] || return 1
    cmp -s -- "$temporary" "$destination" || return 1
  fi
  o3k_require_publication_parent_chain_safe "$destination" || return 1
  o3k_revalidate_publication_target "$destination" "$target_before" || return 1
  [[ -f "$temporary" && ! -L "$temporary" ]] || return 1
  o3k_publication_target_posture_safe "$temporary" || return 1
  mv -fT -- "$temporary" "$destination"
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
      && "$line" =~ ^[A-Za-z0-9._@/-]+$ ]] || return 1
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
    case "$line" in
      bin/*|share/o3k/*.sh) [[ "$mode" == 755 ]] || return 1 ;;
      *) [[ "$mode" == 644 ]] || return 1 ;;
    esac
    expected_owner="$(stat -c '%u:%g' "$destination")" || return 1
    if [[ "${O3K_TRANSACTION_TESTING:-0}" != 1 ]]; then
      [[ "$expected_owner" == 0:0 ]] || return 1
    fi
  done
  return 0
}

# Return success only when the existing installed-file ledger is a complete,
# exact record for the provenance-owning layout passed by the caller and both
# provenance files remain safe regular non-symlinks. This is deliberately
# read-only and fail-closed: a lone source file, a lone ledger row, an edited
# or truncated ledger, and a symlink/non-regular provenance target must not
# turn a repo-tree/partial rerun into a provenance owner.
o3k_install_existing_bundle_provenance_owned() {
  local manifest="$1" prefix="$2" index relative destination
  shift 2
  local -a expected_files=("$@")
  local -a manifest_lines=()

  [[ -n "$manifest" && "$prefix" == /* && "$prefix" != / ]] || return 1
  # Reading the ledger must not follow a symlink or trust an unsafe target.
  # The publication posture helper also rejects hardlinks and group/world
  # writable files; the owner may be root or the invoking account.
  [[ -f "$manifest" && ! -L "$manifest" ]] || return 1
  o3k_publication_target_posture_safe "$manifest" 2>/dev/null || return 1
  mapfile -t manifest_lines < "$manifest" || return 1
  [[ "${#manifest_lines[@]}" == "$((${#expected_files[@]} + 1))" ]] || return 1
  [[ "${manifest_lines[0]:-}" == "o3k-installed-v1 prefix=$prefix" ]] || return 1
  for index in "${!expected_files[@]}"; do
    [[ "${manifest_lines[$((index + 1))]}" == "${expected_files[$index]}" ]] || return 1
  done

  for relative in share/o3k/release-manifest.json share/o3k/SHA256SUMS; do
    destination="$prefix/$relative"
    [[ -f "$destination" && ! -L "$destination" ]] || return 1
    o3k_publication_target_posture_safe "$destination" 2>/dev/null || return 1
  done
  return 0
}

# Classify an existing installed-file ledger's release-provenance claim
# without mutating state. Status is 0 when the ledger records either
# provenance path (including an edited provenance-like row), 1 when a
# valid-header ledger records neither (including no ledger), and 2 when the
# ledger exists but cannot be inspected safely or has an unrecognized header
# without a provenance claim. A claim is ownership authority: callers must
# prove the exact prior layout and files or fail closed, never normalize the
# claim away.
o3k_install_existing_ledger_provenance_state() {
  local manifest="$1" prefix="$2" line header_matches=0
  local -a manifest_lines=()
  [[ -n "$manifest" && "$prefix" == /* && "$prefix" != / ]] || return 2
  if [[ ! -e "$manifest" && ! -L "$manifest" ]]; then
    return 1
  fi
  [[ -f "$manifest" && ! -L "$manifest" ]] || return 2
  o3k_publication_target_posture_safe "$manifest" 2>/dev/null || return 2
  mapfile -t manifest_lines < "$manifest" || return 2
  [[ "${manifest_lines[0]:-}" == "o3k-installed-v1 prefix=$prefix" ]] \
    || header_matches=1
  for line in "${manifest_lines[@]:1}"; do
    case "$line" in
      *share/o3k/release-manifest.json*|*share/o3k/SHA256SUMS*) return 0 ;;
    esac
  done
  [[ "$header_matches" == 0 ]] || return 2
  return 1
}

# Derive the exact installed-file set and installer-owned transaction paths
# from the selected profile/storage mode. install.sh and the executable
# admission contract both call this helper so manifest validation and marker
# path authority cannot drift from the files the installer actually publishes.
o3k_install_derive_file_sets() {
  local -a core_files=(
    bin/o3kd
    bin/o3k
    share/o3k/o3kd.service
    share/o3k/reset.sh
    share/o3k/uninstall.sh
    share/o3k/diagnose.sh
    share/o3k/preflight.sh
    share/o3k/bootstrap-certs.sh
    share/o3k/bootstrap-testlab.sh
    share/o3k/generate-passwords.sh
  )
  # Preserve the established full-bundle ledger order: provenance precedes
  # backup-trust.example.json. Existing installs are validated against this
  # exact order during non-bundle reruns and EA admission.
  local -a provenance_files=(
    share/o3k/release-manifest.json
    share/o3k/SHA256SUMS
  )
  local -a post_provenance_files=(
    share/o3k/backup-trust.example.json
  )
  local -a profile_files=()
  if [[ "$EA_INSTALL" == 1 ]]; then
    profile_files+=(
      bin/o3k-enrollment-issuer
      share/o3k/o3k-enrollment-issuer@.service
      share/o3k/o3k-enrollment-issuer.socket
    )
  fi
  if [[ "$PROFILE" == libvirt ]]; then
    profile_files+=(
      bin/o3k-compute share/o3k/o3k-compute.service share/o3k/50-o3k-libvirt.rules
      bin/o3k-network share/o3k/o3k-network.service
    )
  fi
  if [[ "$STORAGE_ENABLED" == 1 ]]; then
    profile_files+=(bin/o3k-storage-bin share/o3k/o3k-storage.service)
  fi

  # A complete bundle publishes provenance and records ownership. A
  # repo-tree/partial rerun keeps that existing ownership only when the exact
  # prior ledger proves this is the same provenance-owning layout and both
  # installed files remain safe. Fresh/partial operator files are not claimed.
  local owns_provenance=0
  if [[ "${RELEASE_BUNDLE:-0}" == 1 ]]; then
    owns_provenance=1
  elif [[ "$EA_INSTALL" != 1 ]]; then
    local -a prior_owned_layout=(
      "${core_files[@]}" "${provenance_files[@]}" \
      "${post_provenance_files[@]}" "${profile_files[@]}"
    )
    local prior_ledger="${PREFIX:-}/share/o3k/.o3k-installed"
    local provenance_claim=0
    o3k_install_existing_ledger_provenance_state \
      "$prior_ledger" "${PREFIX:-}" || provenance_claim=$?
    case "$provenance_claim" in
      0)
        if o3k_install_existing_bundle_provenance_owned \
          "$prior_ledger" "${PREFIX:-}" "${prior_owned_layout[@]}"; then
          owns_provenance=1
        else
          echo "refusing to relinquish release provenance ownership recorded in $prior_ledger; restore the exact prior profile/layout and safe provenance files, or remove the old installation explicitly" >&2
          return 2
        fi
        ;;
      1)
        # No prior provenance claim: fresh/operator files stay unclaimed.
        # Legacy migration residual: pre-fix repo-tree ledgers may list
        # provenance even though the files were never published. Such a
        # ledger is indistinguishable from a legacy bundle ledger; when both
        # safe files now exist it remains prior ownership, while absent or
        # unsafe files fail closed above.
        ;;
      *)
        echo "refusing to inspect existing installation ownership ledger for release provenance: $prior_ledger" >&2
        return 2
        ;;
    esac
  fi
  if [[ "$owns_provenance" == 1 ]]; then
    INSTALLED_FILES=(
      "${core_files[@]}" "${provenance_files[@]}" \
      "${post_provenance_files[@]}" "${profile_files[@]}"
    )
  else
    INSTALLED_FILES=(
      "${core_files[@]}" "${post_provenance_files[@]}" "${profile_files[@]}"
    )
  fi
  O3K_TRANSACTION_ALLOWED_PATHS=("${INSTALLED_FILES[@]}")
  if [[ "$EA_INSTALL" == 1 ]]; then
    O3K_TRANSACTION_ALLOWED_PATHS+=(
      "$CONFIG_DIR/o3kd.env" "$CONFIG_DIR/doctor-profile.json"
      "$CONFIG_DIR/admin-openrc" "$CONFIG_DIR/clouds.yaml"
      "$CONFIG_DIR/.o3k-config-files" "$CONFIG_DIR/installation-identity.json"
      "$CONFIG_DIR/installation-local.key"
      "$CONFIG_DIR/o3k-compute.env" "$CONFIG_DIR/o3k-network.env"
      "$CONFIG_DIR/ea/compute-client-ca.pem"
    )
    if [[ "$STORAGE_ENABLED" == 1 ]]; then
      O3K_TRANSACTION_ALLOWED_PATHS+=(
        "$CONFIG_DIR/storage/ownership.key"
        "$CONFIG_DIR/storage/o3k-storage.env"
        "$CONFIG_DIR/storage/o3k-storage-scope-v1.json"
        "$CONFIG_DIR/storage/controller-client.pem"
        "$CONFIG_DIR/storage/controller-client-key.pem"
        "/etc/systemd/system/o3k-storage.service.d/lvm-devices.conf"
        "/usr/local/libexec/o3k-sync-storage-epoch" "/etc/sudoers.d/o3k-sync-storage-epoch"
      )
    fi
  fi
}

# Storage client credentials are published before the configuration ownership
# ledger. A completed retry may replace them only when the ledger records their
# exact digest; an interrupted retry may replace them only when the transaction
# claims the path and the existing bytes still match the authenticated TLS
# identity. Symlinks and non-regular files always fail closed.
o3k_ea_validate_storage_client_credentials() {
  local mode="$1"
  [[ "$STORAGE_ENABLED" == 1 ]] || return 0
  local pem="$CONFIG_DIR/storage/controller-client.pem"
  local key="$CONFIG_DIR/storage/controller-client-key.pem"
  local source_pem="$CONFIG_DIR/tls/agent.pem"
  local source_key="$CONFIG_DIR/tls/agent-key.pem"
  case "$mode" in
    completed)
      local path pair source relative
      for path in "$pem" "$key"; do
        [[ -f "$path" && ! -L "$path" ]] || {
          echo "existing Early Access installation has missing or unsafe storage client credential: $path" >&2
          return 2
        }
      done
      # The published client credentials are installation-local copies of the
      # current bootstrap agent TLS identity. A changed agent certificate/key
      # is a rotation, not an ordinary retry: reject it read-only before any
      # publication could overwrite the recorded credentials.
      for pair in "$pem:$source_pem" "$key:$source_key"; do
        path="${pair%%:*}"
        source="${pair#*:}"
        [[ -f "$source" && ! -L "$source" ]] || {
          echo "existing Early Access installation has missing or unsafe TLS source for storage client credential: $source" >&2
          return 2
        }
        cmp -s -- "$source" "$path" || {
          echo "existing storage client credential does not match current TLS source; rotation requires an explicit rotation procedure: $path" >&2
          return 2
        }
      done
      [[ -f "$CONFIG_FILE_LEDGER" && ! -L "$CONFIG_FILE_LEDGER" ]] || {
        echo "existing Early Access installation is missing configuration ownership ledger" >&2
        return 2
      }
      if ! o3k_verify_config_ledger "$CONFIG_DIR"; then
        echo "existing Early Access storage client credentials do not match configuration ownership ledger" >&2
        return 2
      fi
      for relative in storage/controller-client.pem storage/controller-client-key.pem; do
        o3k_config_ledger_has_entry "$CONFIG_DIR" "$relative" || {
          echo "existing Early Access storage client credentials do not match configuration ownership ledger: $relative" >&2
          return 2
        }
      done
      ;;
    interrupted)
      local pair destination source
      for pair in "$pem:$source_pem" "$key:$source_key"; do
        destination="${pair%%:*}"
        source="${pair#*:}"
        [[ -f "$source" && ! -L "$source" ]] || {
          echo "interrupted installation has missing or unsafe TLS source for storage client credential: $source" >&2
          return 2
        }
        if [[ -e "$destination" || -L "$destination" ]]; then
          [[ -f "$destination" && ! -L "$destination" ]] || {
            echo "unsafe interrupted storage client credential: $destination" >&2
            return 2
          }
          grep -Fqx "path=$destination" "$INSTALL_TRANSACTION" || {
            echo "unowned interrupted storage client credential: $destination" >&2
            return 2
          }
          cmp -s -- "$source" "$destination" || {
            echo "foreign interrupted storage client credential: $destination" >&2
            return 2
          }
        fi
      done
      ;;
    *) return 2 ;;
  esac
  return 0
}

# Completed Early Access installations always retain the common configuration
# ownership ledger, installation identity, and bootstrap TLS tree, regardless
# of whether native storage was selected. Validate all of them read-only before
# any retry mutation or storage admission boundary.
o3k_ea_validate_completed_common_state() {
  local relative path
  local -a common_files=(
    installation-identity.json
    installation-local.key
    o3kd.env
    doctor-profile.json
    admin-openrc
    clouds.yaml
  )
  [[ -f "$CONFIG_FILE_LEDGER" && ! -L "$CONFIG_FILE_LEDGER" ]] || {
    echo "existing Early Access installation is missing configuration ownership ledger" >&2
    return 2
  }
  o3k_verify_config_ledger "$CONFIG_DIR" || {
    echo "existing Early Access installation has invalid configuration ownership ledger" >&2
    return 2
  }
  if [[ "$PROFILE" == libvirt ]]; then
    common_files+=(
      o3k-compute.env
      tls/ca.pem
      tls/server.pem
      tls/server-key.pem
      tls/agent.pem
      tls/agent-key.pem
      tls/agent-id
      tls/agent-fingerprint
    )
  fi
  for relative in "${common_files[@]}"; do
    path="$CONFIG_DIR/$relative"
    if [[ ! -f "$path" || -L "$path" ]]; then
      echo "existing Early Access installation has missing or unsafe common configuration: $path" >&2
      return 2
    fi
    if [[ "$relative" == tls/* && ! -s "$path" ]]; then
      echo "existing Early Access installation has incomplete bootstrap TLS configuration: $path" >&2
      return 2
    fi
    o3k_config_ledger_has_entry "$CONFIG_DIR" "$relative" || {
      echo "existing Early Access configuration ownership ledger is missing: $relative" >&2
      return 2
    }
  done
  return 0
}

# Read-only Early Access admission. This runs before account creation,
# directory ownership marking, transaction marker rewriting, or payload and
# storage publication. It only inspects durable state and the installed
# verifier; every rejection exits before any host mutation.
o3k_ea_install_admission_state() {
  local path storage_admission_mode storage_identity_path state_path
  local identity_path identity_key_path
  local storage_vg="${O3K_LVM_VOLUME_GROUP:-}"
  local storage_thin_pool="${O3K_LVM_THIN_POOL:-}"
  local system_prefix=""
  if [[ "${O3K_TRANSACTION_TESTING:-0}" == 1 && -n "${O3K_INSTALLER_TEST_SYSTEM_PREFIX:-}" ]]; then
    system_prefix="${O3K_INSTALLER_TEST_SYSTEM_PREFIX}"
    [[ "$system_prefix" == /* && "$system_prefix" != / && "$system_prefix" != *$'\n'* ]] || {
      echo "invalid test system prefix: $system_prefix" >&2
      exit 2
    }
    system_prefix="${system_prefix%/}"
  fi
  o3k_install_derive_file_sets
  EA_INSTALL_STATE=fresh
  INSTALLED_RELEASE="$PREFIX/share/o3k/release-manifest.json"
  INSTALLED_LEDGER="$PREFIX/share/o3k/.o3k-installed"
  INSTALL_TRANSACTION="$PREFIX/share/o3k/.o3k-install-transaction"
  INSTALL_MANIFEST="$PREFIX/share/o3k/.o3k-installed"
  CONFIG_FILE_LEDGER="$CONFIG_DIR/.o3k-config-files"
  if ! o3k_transaction_reject_installer_publication_temps "$PREFIX" "$CONFIG_DIR" \
    "${system_prefix}/etc/systemd/system/o3k-storage.service.d/lvm-devices.conf"; then
    echo "unpublished Early Access state requires deterministic clean rebuild; refusing fresh admission" >&2
    exit 2
  fi
  if [[ -e "$INSTALLED_RELEASE" || -L "$INSTALLED_RELEASE" \
    || -e "$INSTALLED_LEDGER" || -L "$INSTALLED_LEDGER" ]]; then
    if [[ -e "$INSTALL_TRANSACTION" || -L "$INSTALL_TRANSACTION" ]]; then
      o3k_transaction_resume_admission "$INSTALLED_RELEASE" "$INSTALLED_LEDGER" || {
        echo "interrupted Early Access publication does not match this exact transaction and artifact" >&2
        exit 1
      }
      if [[ -e "$INSTALLED_LEDGER" || -L "$INSTALLED_LEDGER" ]]; then
        o3k_install_manifest_validate "$INSTALLED_LEDGER" "$PREFIX" "${INSTALLED_FILES[@]}" || {
          echo "corrupt Early Access installed-file ownership manifest blocks admission: $INSTALLED_LEDGER" >&2
          exit 2
        }
      fi
    else
      [[ -f "$INSTALLED_RELEASE" && ! -L "$INSTALLED_RELEASE" \
        && -f "$INSTALLED_LEDGER" && ! -L "$INSTALLED_LEDGER" \
        && -x "$PREFIX/bin/o3k" && -n "$RELEASE_ARTIFACT_SHA256" ]] || {
        echo "incomplete or foreign installation state blocks Early Access admission" >&2
        exit 1
      }
      o3k_install_manifest_validate "$INSTALLED_LEDGER" "$PREFIX" "${INSTALLED_FILES[@]}" || {
        echo "corrupt Early Access installed-file ownership manifest blocks admission: $INSTALLED_LEDGER" >&2
        exit 2
      }
      python3 - "$INSTALLED_RELEASE" "$RELEASE_ARTIFACT_SHA256" <<'PY'
import json, sys
def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate installed manifest key")
        result[key] = value
    return result
try:
    with open(sys.argv[1], encoding="utf-8") as stream:
        value = json.load(stream, object_pairs_hook=unique_object)
except (OSError, ValueError) as error:
    raise SystemExit(f"O3K installer: installed release manifest is malformed: {error}")
if (value.get("profile_id"), value.get("installation_security_profile"),
    value.get("installation_authority"), value.get("release_artifact_sha256")) != (
        "o3k-early-access-v1", "early-access-v1", "installation-local", sys.argv[2]):
    raise SystemExit("O3K installer: existing installation is not this exact Early Access artifact")
PY
      "$PREFIX/bin/o3k" installation-local-verify --data-root "$DATA_DIR" \
        || { echo "existing Early Access installation identity is invalid" >&2; exit 1; }
      EA_INSTALL_STATE=completed
    fi
  fi
  if [[ "$EA_INSTALL_STATE" == fresh \
    && ( -e "$INSTALL_TRANSACTION" || -L "$INSTALL_TRANSACTION" ) ]]; then
    o3k_transaction_validate || {
      echo "interrupted installation belongs to a different artifact or authority" >&2
      exit 1
    }
    EA_INSTALL_STATE=interrupted
  fi
  if [[ "$EA_INSTALL_STATE" == fresh ]]; then
    local -a fresh_targets=(
      "$PREFIX/share/o3k/.o3k-install-transaction"
      "$PREFIX/share/o3k/release-manifest.json"
      "$PREFIX/share/o3k/.o3k-installed"
      "$CONFIG_DIR/installation-policy.json"
      "$CONFIG_DIR/recovery-trust.json"
      "$CONFIG_DIR/installation-identity.json"
      "$CONFIG_DIR/installation-local.key"
      "$CONFIG_DIR/o3kd.env"
      "$CONFIG_DIR/doctor-profile.json"
      "$CONFIG_DIR/admin-openrc"
      "$CONFIG_DIR/clouds.yaml"
      "$CONFIG_DIR/.o3k-config-files"
      "$CONFIG_DIR/ea"
      "$CONFIG_DIR/ea/compute-client-ca.pem"
      "$PREFIX/bin/o3k-enrollment-issuer"
      "$PREFIX/share/o3k/o3k-enrollment-issuer@.service"
      "$PREFIX/share/o3k/o3k-enrollment-issuer.socket"
      "${system_prefix}/etc/systemd/system/o3k-enrollment-issuer@.service"
      "${system_prefix}/etc/systemd/system/o3k-enrollment-issuer.socket"
      "$PREFIX/bin" "$PREFIX/share/o3k"
      "$CONFIG_DIR" "$DATA_DIR" "$LOG_DIR"
      "${system_prefix}/var/lib/o3k-recovery" "${system_prefix}/var/lib/o3k-recovery-state"
    )
    if [[ "$STORAGE_ENABLED" == 1 ]]; then
      fresh_targets+=(
        "$CONFIG_DIR/storage/ownership.key"
        "$CONFIG_DIR/storage/o3k-storage.env"
        "$CONFIG_DIR/storage/o3k-storage-scope-v1.json"
        "$CONFIG_DIR/storage/.transaction"
        "$CONFIG_DIR/storage/controller-client.pem"
        "$CONFIG_DIR/storage/controller-client-key.pem"
        "${system_prefix}/etc/systemd/system/o3k-storage.service"
        "${system_prefix}/etc/systemd/system/o3k-storage.service.d"
        "${system_prefix}/etc/systemd/system/o3k-storage.service.d/lvm-devices.conf"
        "${system_prefix}/usr/local/libexec/o3k-sync-storage-epoch"
        "${system_prefix}/etc/sudoers.d/o3k-sync-storage-epoch"
      )
    fi
    local relative
    for relative in "${INSTALLED_FILES[@]}"; do
      fresh_targets+=("$PREFIX/$relative")
    done
    if [[ "$PROFILE" == libvirt ]]; then
      fresh_targets+=(
        "$CONFIG_DIR/o3k-compute.env" "$CONFIG_DIR/o3k-network.env"
        "${system_prefix}/etc/systemd/system/o3kd.service" \
        "${system_prefix}/etc/systemd/system/o3k-compute.service" \
        "${system_prefix}/etc/systemd/system/o3k-network.service" \
        "${system_prefix}/etc/polkit-1/rules.d/50-o3k-libvirt.rules"
      )
    fi
    # The fresh configuration root may contain only the exact bootstrap-certs
    # output (ownership marker plus complete TLS identity tree). Every known
    # output target below must still be absent, then each parent chain is
    # checked for symlinks and non-directory components before any host mutation.
    o3k_validate_fresh_bootstrap_config_root "$CONFIG_DIR" || exit 1
    if [[ -e "$LOG_DIR" || -L "$LOG_DIR" ]]; then
      [[ -d "$LOG_DIR" && ! -L "$LOG_DIR" ]] || {
        echo "Early Access requires a safe fresh log directory: $LOG_DIR" >&2
        exit 1
      }
      if find "$LOG_DIR" -mindepth 1 -maxdepth 1 -print -quit | grep -q .; then
        echo "Early Access requires an empty fresh log directory: $LOG_DIR" >&2
        exit 1
      fi
    fi
    if [[ -e "$DATA_DIR" || -L "$DATA_DIR" ]]; then
      [[ -d "$DATA_DIR" && ! -L "$DATA_DIR" ]] || {
        echo "Early Access requires a safe fresh state directory: $DATA_DIR" >&2
        exit 1
      }
      if find "$DATA_DIR" -mindepth 1 -maxdepth 1 -print -quit | grep -q .; then
        echo "Early Access requires an empty fresh state directory: $DATA_DIR" >&2
        exit 1
      fi
    fi
    for path in "${fresh_targets[@]}"; do
      case "$path" in
        "$CONFIG_DIR"|"$DATA_DIR"|"$LOG_DIR"|"$PREFIX/bin"|"$PREFIX/share/o3k")
          o3k_fresh_target_parent_safe "$path" || exit 1
          if [[ "$path" != "$CONFIG_DIR" && ( -e "$path" || -L "$path" ) ]]; then
            [[ -d "$path" && ! -L "$path" ]] || {
              echo "Early Access requires a safe fresh installation directory: $path" >&2
              exit 1
            }
          fi
          ;;
        *)
          o3k_require_fresh_absent_target "$path" || exit 1
          ;;
      esac
    done
    if [[ "$STORAGE_ENABLED" == 1 ]]; then
      o3k_check_storage_admission fresh "$CONFIG_DIR" "$storage_vg" "$storage_thin_pool" o3k
      # A fresh EA admission must not consume a half-published storage
      # ownership transaction.  Check both directory entries and symlinks before
      # installing any payload or touching the host; recovery is an explicit
      # clean rebuild and never deletes foreign state.
      for storage_identity_path in \
        "$CONFIG_DIR/installation-identity.json" \
        "$CONFIG_DIR/storage/ownership.key" \
        "$CONFIG_DIR/storage/o3k-storage.env"; do
        o3k_fresh_target_parent_safe "$storage_identity_path" || exit 2
        if [[ -e "$storage_identity_path" || -L "$storage_identity_path" ]]; then
          echo "pre-existing Early Access storage identity transaction blocks fresh admission: $storage_identity_path" >&2
          exit 2
        fi
      done
    fi
  else
    if [[ "$EA_INSTALL_STATE" == completed || "$EA_INSTALL_STATE" == interrupted ]]; then
      storage_admission_mode=existing
      [[ "$EA_INSTALL_STATE" == interrupted ]] && storage_admission_mode=interrupted
      if [[ "$STORAGE_ENABLED" == 1 ]]; then
        o3k_ea_validate_storage_client_credentials "$EA_INSTALL_STATE" || exit 2
      fi
      if [[ "$EA_INSTALL_STATE" == completed ]]; then
        o3k_ea_validate_completed_common_state || exit 2
      fi
      if [[ "$STORAGE_ENABLED" == 1 ]]; then
        o3k_check_storage_admission "$storage_admission_mode" "$CONFIG_DIR" \
          "$storage_vg" "$storage_thin_pool" o3k || exit 2
      fi
    fi
    if [[ "$EA_INSTALL_STATE" == completed ]]; then
      if [[ "$STORAGE_ENABLED" == 1 ]]; then
        # Existing EA retries must have a complete, immutable storage scope
        # before any payload/system or LVM mutation.  Missing, replaced,
        # malformed, or ledger-divergent state is ambiguous and fails closed.
        for storage_identity_path in \
          "$CONFIG_DIR/installation-identity.json" \
          "$CONFIG_DIR/storage/ownership.key" \
          "$CONFIG_DIR/storage/o3k-storage.env" \
          "$CONFIG_DIR/storage/o3k-storage-scope-v1.json" \
          "$CONFIG_DIR/storage/controller-client.pem" \
          "$CONFIG_DIR/storage/controller-client-key.pem" \
          "$CONFIG_DIR/.o3k-config-files"; do
          [[ -f "$storage_identity_path" && ! -L "$storage_identity_path" ]] || {
            echo "existing Early Access installation has incomplete storage ownership state: $storage_identity_path" >&2
            exit 2
          }
        done
        o3k_storage_py ownership-key-validate "$CONFIG_DIR/storage/ownership.key" || {
          echo "existing storage ownership key is malformed or has unsafe owner/group/mode" >&2
          exit 2
        }
        grep -Fqx "O3K_STORAGE_VOLUME_GROUP=$storage_vg" "$CONFIG_DIR/storage/o3k-storage.env" || {
          echo "existing storage scope VG differs from requested VG" >&2
          exit 2
        }
        grep -Fqx "O3K_STORAGE_THIN_POOL=$storage_thin_pool" "$CONFIG_DIR/storage/o3k-storage.env" || {
          echo "existing storage scope thin pool differs from requested thin pool" >&2
          exit 2
        }
        grep -Fqx "O3K_STORAGE_NAMESPACE=o3k" "$CONFIG_DIR/storage/o3k-storage.env" || {
          echo "existing storage scope namespace differs from Early Access authority" >&2
          exit 2
        }
        grep -Fqx "O3K_STORAGE_OWNERSHIP_KEY_FILE=$CONFIG_DIR/storage/ownership.key" "$CONFIG_DIR/storage/o3k-storage.env" || {
          echo "existing storage scope key binding differs from installation" >&2
          exit 2
        }
        grep -Fqx "O3K_STORAGE_INSTALLATION_ID_FILE=$CONFIG_DIR/installation-identity.json" "$CONFIG_DIR/storage/o3k-storage.env" || {
          echo "existing storage scope identity binding differs from installation" >&2
          exit 2
        }
        for relative in storage/ownership.key \
          storage/o3k-storage.env storage/o3k-storage-scope-v1.json; do
          o3k_config_ledger_has_entry "$CONFIG_DIR" "$relative" || {
            echo "ledger mismatch: $relative" >&2
            exit 2
          }
        done
      fi
      # No-storage completed installs deliberately omit all storage-only state;
      # only the common configuration ledger/identity/TLS checks above apply.
    else
      # A validated in-flight transaction may not have published storage
      # state yet. Any state that is present must be complete, regular, and
      # explicitly listed by the transaction marker; ambiguous partial state
      # is blocked.
      local -a interrupted_state_paths=(
        "$CONFIG_DIR/installation-identity.json"
        "$CONFIG_DIR/installation-local.key"
        "$CONFIG_DIR/.o3k-config-files"
        "$CONFIG_DIR/o3kd.env" "$CONFIG_DIR/doctor-profile.json"
        "$CONFIG_DIR/admin-openrc" "$CONFIG_DIR/clouds.yaml"
        "$CONFIG_DIR/o3k-compute.env" "$CONFIG_DIR/o3k-network.env"
        "$CONFIG_DIR/ea/compute-client-ca.pem"
      )
      if [[ "$STORAGE_ENABLED" == 1 ]]; then
        interrupted_state_paths+=(
          "$CONFIG_DIR/storage/ownership.key" "$CONFIG_DIR/storage/o3k-storage.env"
          "$CONFIG_DIR/storage/o3k-storage-scope-v1.json"
          "$CONFIG_DIR/storage/controller-client.pem"
          "$CONFIG_DIR/storage/controller-client-key.pem"
        )
      fi
      for state_path in "${interrupted_state_paths[@]}"; do
        if [[ -e "$state_path" || -L "$state_path" ]]; then
          [[ -f "$state_path" && ! -L "$state_path" ]] || { echo "unsafe interrupted state: $state_path" >&2; exit 2; }
          grep -Fqx "path=$state_path" "$INSTALL_TRANSACTION" || { echo "unowned interrupted state: $state_path" >&2; exit 2; }
        fi
      done
      { [[ -f "$CONFIG_DIR/installation-identity.json" && -f "$CONFIG_DIR/installation-local.key" ]] ||
        [[ ! -e "$CONFIG_DIR/installation-identity.json" && ! -e "$CONFIG_DIR/installation-local.key" ]]; } || {
        echo "partial interrupted installation identity" >&2; exit 2;
      }
      if [[ "$STORAGE_ENABLED" == 1 && -e "$CONFIG_DIR/storage/o3k-storage.env" ]]; then
        [[ -e "$CONFIG_DIR/storage/ownership.key" ]] || { echo "storage env without ownership key" >&2; exit 2; }
        [[ "$(stat -c '%u:%g:%a' "$CONFIG_DIR/storage/ownership.key")" == "0:0:600" ]] || exit 2
        grep -Fqx "O3K_STORAGE_VOLUME_GROUP=$storage_vg" "$CONFIG_DIR/storage/o3k-storage.env" || exit 2
        grep -Fqx "O3K_STORAGE_THIN_POOL=$storage_thin_pool" "$CONFIG_DIR/storage/o3k-storage.env" || exit 2
        grep -Fqx 'O3K_STORAGE_NAMESPACE=o3k' "$CONFIG_DIR/storage/o3k-storage.env" || exit 2
        grep -Fqx "O3K_STORAGE_OWNERSHIP_KEY_FILE=$CONFIG_DIR/storage/ownership.key" "$CONFIG_DIR/storage/o3k-storage.env" || exit 2
        grep -Fqx "O3K_STORAGE_INSTALLATION_ID_FILE=$CONFIG_DIR/installation-identity.json" "$CONFIG_DIR/storage/o3k-storage.env" || exit 2
      fi
      if [[ -e "$CONFIG_DIR/.o3k-config-files" || -L "$CONFIG_DIR/.o3k-config-files" ]]; then
        o3k_verify_config_ledger "$CONFIG_DIR" || {
          echo "interrupted Early Access configuration ownership ledger is invalid" >&2
          exit 2
        }
        if [[ "$STORAGE_ENABLED" == 1 ]]; then
          for relative in installation-identity.json storage/ownership.key \
            storage/o3k-storage.env storage/o3k-storage-scope-v1.json; do
            if [[ -e "$CONFIG_DIR/$relative" || -L "$CONFIG_DIR/$relative" ]]; then
              o3k_config_ledger_has_entry "$CONFIG_DIR" "$relative" || {
                echo "ledger mismatch: $relative" >&2
                exit 2
              }
            fi
          done
        fi
      fi
    fi
  fi
  # Interrupted EA transactions must authenticate the already-published
  # installation identity during read-only admission, before this invocation
  # creates directories, rewrites the marker, or writes any payload. The
  # existing installed binary is the only authority permitted for this check;
  # a partial identity or an invalid binding fails closed before mutation.
  if [[ "$EA_INSTALL_STATE" == interrupted ]]; then
    identity_path="$CONFIG_DIR/installation-identity.json"
    identity_key_path="$CONFIG_DIR/installation-local.key"
    [[ -f "$PREFIX/bin/o3k" && ! -L "$PREFIX/bin/o3k" ]] || {
      echo "interrupted Early Access transaction lacks installed verifier; clean rebuild is required" >&2
      exit 2
    }
    [[ -f "$identity_path" && ! -L "$identity_path" \
      && -f "$identity_key_path" && ! -L "$identity_key_path" ]] || {
      echo "partial Early Access installation identity blocks payload publication" >&2
      exit 2
    }
    "$PREFIX/bin/o3k" installation-local-verify --data-root "$DATA_DIR" || {
      echo "interrupted Early Access installation-local identity verification failed before payload publication" >&2
      exit 1
    }
  fi
}

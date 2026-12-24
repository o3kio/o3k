#!/usr/bin/env bash
# uninstall.sh — remove an O3K installation.
#
# Removes only O3K-owned state: the install.sh ownership-manifest files
# (binaries, units, helper scripts), and, with --purge, the data/config/log
# roots after ownership and live-state fencing. PP.4 (#973): also removes the
# Araf demo deployment material the one-line installer copied into
# /usr/local/share/o3k/araf-demo/ (path-fenced like every other removal). The
# Araf demo RUNTIME (state dir, containers, /etc/hosts entries, o3kd OIDC
# federation block) is owned by o3k-araf-demo.sh uninstall/purge — run that
# first; this script only drops the static demo material from the share dir.
set -Eeuo pipefail
PREFIX=/usr/local
DATA_DIR=/var/lib/o3k
CONFIG_DIR=/etc/o3k
LOG_DIR=/var/log/o3k
PURGE=0
CONFIRM=0
while (($#)); do case "$1" in --prefix) PREFIX="$2"; shift 2;; --data-dir) DATA_DIR="$2"; shift 2;; --config-dir) CONFIG_DIR="$2"; shift 2;; --log-dir) LOG_DIR="$2"; shift 2;; --purge) PURGE=1; shift;; --yes) CONFIRM=1; shift;; *) echo "unknown option: $1" >&2; exit 2;; esac; done
[[ $PURGE -eq 0 || $CONFIRM -eq 1 ]] || { echo "--purge requires --yes" >&2; exit 2; }
validate_path() {
  local name="$1" path="$2"
  [[ -n "$path" && "$path" == /* && "$path" != / ]] || {
    echo "$name must be an absolute non-root path: $path" >&2
    exit 2
  }
  local current=/ component
  while IFS= read -r component; do
    [[ -n "$component" ]] || continue
    case "$component" in
      .|..)
        echo "$name must not contain lexical dot components: $path" >&2
        exit 2
        ;;
    esac
    current="$current/$component"
    if [[ -L "$current" ]]; then
      echo "refusing symlink uninstall path for $name: $path" >&2
      exit 2
    fi
  done < <(tr '/' '\n' <<< "${path#/}")
}
validate_path prefix "$PREFIX"
for path in "$PREFIX/bin" "$PREFIX/share" "$PREFIX/share/o3k"; do
  if [[ -L "$path" ]]; then
    echo "refusing symlink uninstall path: $path" >&2
    exit 2
  fi
  if [[ -e "$path" && ! -d "$path" ]]; then
    echo "uninstall path is not a directory: $path" >&2
    exit 2
  fi
done
INSTALL_MANIFEST="$PREFIX/share/o3k/.o3k-installed"
INSTALL_TRANSACTION="$PREFIX/share/o3k/.o3k-install-transaction"
# Pre-manifest recovery applies only when .o3k-installed is absent and the
# root-owned installer transaction marker proves the exact derived installer
# path set. The marker records path authority, not file content digests: a
# same-path regular-file replacement inside that set is removed as owned path
# state, while unlisted state and all existing content-fenced system/config
# purge rules remain unchanged. The helper is intentionally required next to
# this script so the schema and allowed path set are never duplicated; the
# installed share copy has no adjacent helper and therefore fails closed.
PREMANIFEST_RECOVERY=0
PREMANIFEST_PATHS=()
MANIFEST_FILES=()
premanifest_marker_has_path() {
  local target="$1" path
  for path in "${PREMANIFEST_PATHS[@]}"; do
    [[ "$path" == "$target" ]] && return 0
  done
  return 1
}
premanifest_allows_path() {
  [[ "$PREMANIFEST_RECOVERY" -eq 0 ]] && return 0
  premanifest_marker_has_path "$1"
}
validate_premanifest_marker() {
  local marker="$1" script_dir helper config_helper marker_stat
  [[ -f "$marker" && ! -L "$marker" && -r "$marker" ]] || return 1
  marker_stat="$(stat -c '%u:%g:%a' "$marker")" || return 1
  [[ "$marker_stat" == "0:0:600" ]] || return 1
  script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)" || return 1
  helper="$script_dir/installer-transaction.sh"
  config_helper="$script_dir/config-env.sh"
  if [[ ! -f "$helper" || -L "$helper" || ! -r "$helper" ]]; then
    echo "refusing pre-manifest uninstall: installer transaction helper is unavailable: $helper" >&2
    return 1
  fi
  if [[ ! -f "$config_helper" || -L "$config_helper" || ! -r "$config_helper" ]]; then
    echo "refusing pre-manifest uninstall: installer configuration helper is unavailable: $config_helper" >&2
    return 1
  fi
  # Reuse the installer transaction parser and the exact derived allow-list
  # rather than maintaining a second marker schema here. The pre-manifest
  # branch is only entered when no installation ownership manifest exists.
  # The adjacent helpers are trusted inputs from an extracted release bundle
  # or repository tree; this script only enforces their regular, non-symlink
  # posture before sourcing them.
  # shellcheck source=packaging/installer-transaction.sh
  source "$helper" || return 1
  declare -F o3k_verify_config_ledger >/dev/null 2>&1 || return 1
  declare -F o3k_install_derive_file_sets >/dev/null 2>&1 || return 1
  declare -F o3k_transaction_validate_marker >/dev/null 2>&1 || return 1
  local -a lines=()
  mapfile -t lines < "$marker" || return 1
  # A metadata-only marker is valid as resumable installer state but is not
  # sufficient ownership authority to remove anything.
  (( ${#lines[@]} > 6 )) || return 1
  [[ "${lines[0]}" == "o3k-install-transaction-v1 prefix=$PREFIX" ]] || return 1
  [[ "${lines[1]}" =~ ^artifact_sha256=([0-9a-fA-F]{64})$ ]] || return 1
  local artifact_sha256="${BASH_REMATCH[1]}"
  [[ "${lines[2]}" == "profile=o3k-early-access-v1 authority=installation-local" ]] || return 1
  [[ "${lines[3]}" =~ ^storage_vg=([A-Za-z0-9_.+~-]*)$ ]] || return 1
  local storage_vg="${BASH_REMATCH[1]}"
  [[ "${lines[4]}" =~ ^storage_thin_pool=([A-Za-z0-9_.+~-]*)$ ]] || return 1
  local storage_thin_pool="${BASH_REMATCH[1]}"
  [[ "${lines[5]}" == "phase=payload" ]] || return 1
  local storage_enabled=0
  if [[ -n "$storage_vg" || -n "$storage_thin_pool" ]]; then
    [[ -n "$storage_vg" && -n "$storage_thin_pool" ]] || return 1
    storage_enabled=1
  fi
  local line
  for line in "${lines[@]:6}"; do
    [[ "$line" == path=* ]] || return 1
  done
  RELEASE_ARTIFACT_SHA256="$artifact_sha256"
  O3K_LVM_VOLUME_GROUP="$storage_vg"
  O3K_LVM_THIN_POOL="$storage_thin_pool"
  EA_INSTALL=1
  PROFILE=libvirt
  RELEASE_BUNDLE=1
  STORAGE_ENABLED="$storage_enabled"
  o3k_install_derive_file_sets || return 1
  o3k_transaction_validate_marker "$marker" || return 1
  # Use the helper's validated ordered allow-list rather than rereading the
  # marker a second time, eliminating any validation/use mismatch window.
  PREMANIFEST_PATHS=("${O3K_TRANSACTION_ALLOWED_PATHS[@]}")
  (( ${#PREMANIFEST_PATHS[@]} > 0 )) || return 1
  return 0
}
validate_premanifest_targets() {
  local path destination current component
  local -a components
  for path in "${PREMANIFEST_PATHS[@]}"; do
    case "$path" in
      /*) destination="$path" ;;
      *) destination="$PREFIX/$path" ;;
    esac
    validate_path pre-manifest-target "$destination"
    IFS=/ read -r -a components <<< "${destination#/}"
    current=""
    for ((i = 0; i < ${#components[@]} - 1; i++)); do
      component="${components[$i]}"
      current="$current/$component"
      if [[ -e "$current" && ! -d "$current" ]]; then
        echo "refusing non-directory pre-manifest parent: $current" >&2
        return 1
      fi
    done
    if [[ -L "$destination" ]]; then
      echo "refusing symlink pre-manifest target: $destination" >&2
      return 1
    fi
    if [[ -e "$destination" && ! -f "$destination" ]]; then
      echo "refusing non-regular pre-manifest target: $destination" >&2
      return 1
    fi
  done
  return 0
}
if [[ -e "$INSTALL_MANIFEST" || -L "$INSTALL_MANIFEST" ]]; then
  [[ -f "$INSTALL_MANIFEST" && ! -L "$INSTALL_MANIFEST" ]] || {
    echo "refusing to remove files without an installation ownership manifest: $INSTALL_MANIFEST" >&2
    exit 2
  }
  MANIFEST_HEADER="o3k-installed-v1 prefix=$PREFIX"
  [[ "$(head -n 1 "$INSTALL_MANIFEST")" == "$MANIFEST_HEADER" ]] || {
    echo "refusing unrecognized installation ownership manifest: $INSTALL_MANIFEST" >&2
    exit 2
  }
  while IFS= read -r line; do
    [[ -n "$line" ]] || { echo "refusing malformed installation ownership manifest: $INSTALL_MANIFEST" >&2; exit 2; }
    [[ "$line" == "$MANIFEST_HEADER" ]] && continue
    case "$line" in
      bin/o3kd|bin/o3k|bin/o3k-compute|bin/o3k-network|bin/o3k-storage-bin|bin/o3k-enrollment-issuer|share/o3k/o3kd.service|share/o3k/o3k-compute.service|share/o3k/o3k-network.service|share/o3k/o3k-storage.service|share/o3k/o3k-enrollment-issuer@.service|share/o3k/o3k-enrollment-issuer.socket|share/o3k/50-o3k-libvirt.rules|share/o3k/release-manifest.json|share/o3k/SHA256SUMS|share/o3k/backup-trust.example.json|share/o3k/reset.sh|share/o3k/uninstall.sh|share/o3k/diagnose.sh|share/o3k/preflight.sh|share/o3k/bootstrap-certs.sh|share/o3k/bootstrap-testlab.sh|share/o3k/generate-passwords.sh)
        MANIFEST_FILES+=("$line")
        ;;
      *)
        echo "refusing unrecognized installation ownership entry: $line" >&2
        exit 2
        ;;
    esac
  done < "$INSTALL_MANIFEST"
  (( ${#MANIFEST_FILES[@]} > 0 )) || {
    echo "refusing empty installation ownership manifest: $INSTALL_MANIFEST" >&2
    exit 2
  }
else
  if [[ ! -e "$INSTALL_TRANSACTION" && ! -L "$INSTALL_TRANSACTION" ]]; then
    echo "refusing to remove files without an installation ownership manifest: $INSTALL_MANIFEST" >&2
    exit 2
  fi
  if [[ ! -f "$INSTALL_TRANSACTION" || -L "$INSTALL_TRANSACTION" ]]; then
    echo "refusing invalid installation transaction marker: $INSTALL_TRANSACTION" >&2
    exit 2
  fi
  validate_premanifest_marker "$INSTALL_TRANSACTION" || {
    echo "refusing pre-manifest uninstall without a valid installation transaction marker: $INSTALL_TRANSACTION" >&2
    exit 2
  }
  PREMANIFEST_RECOVERY=1
  for path in "${PREMANIFEST_PATHS[@]}"; do
    case "$path" in
      /*) ;;
      *) MANIFEST_FILES+=("$path") ;;
    esac
  done
  (( ${#MANIFEST_FILES[@]} > 0 )) || {
    echo "refusing pre-manifest uninstall with no recorded installer files: $INSTALL_TRANSACTION" >&2
    exit 2
  }
fi
owned_marker() { [[ -f "$1/.o3k-owned" && ! -L "$1/.o3k-owned" ]] && grep -Fqx "o3k-owned-v1 path=$1" "$1/.o3k-owned"; }
SYSTEM_INSTALL=0
if [[ "$PREFIX" == /usr/local && "$DATA_DIR" == /var/lib/o3k && "$CONFIG_DIR" == /etc/o3k && "$LOG_DIR" == /var/log/o3k ]]; then SYSTEM_INSTALL=1; fi
if [[ $PREMANIFEST_RECOVERY -eq 1 ]]; then
  validate_premanifest_targets || exit 2
fi
if [[ $PURGE -eq 1 ]]; then
  for path in "$DATA_DIR" "$CONFIG_DIR" "$LOG_DIR"; do
    validate_path purge-target "$path"
    if [[ -e "$path" ]] && ! owned_marker "$path"; then
      echo "refusing purge of unowned path: $path" >&2
      exit 2
    fi
  done
fi

assert_no_owned_host_state() {
  local compute_service=false
  if printf '%s\n' "${MANIFEST_FILES[@]}" | grep -Fqx 'share/o3k/o3k-compute.service'; then
    compute_service=true
  fi
  local compute_root="$DATA_DIR/compute"

  if [[ "$compute_service" == true ]]; then
    command -v virsh >/dev/null 2>&1 || {
      echo "refusing purge: libvirt inspection tool is unavailable" >&2
      return 1
    }
    virsh -c qemu:///system uri >/dev/null 2>&1 || {
      echo "refusing purge: libvirt state could not be inspected" >&2
      return 1
    }
    while IFS= read -r domain; do
      [[ -n "$domain" ]] || continue
      local xml
      xml="$(virsh -c qemu:///system dumpxml "$domain" 2>/dev/null)" || {
        echo "refusing purge: domain inspection failed for $domain" >&2
        return 1
      }
      if grep -Fq 'managed_by="o3k-compute"' <<<"$xml" \
        && grep -Fq '<o3k:domain' <<<"$xml"; then
        echo "refusing purge while O3K-owned libvirt domain exists: $domain" >&2
        return 1
      fi
    done < <(virsh -c qemu:///system list --all --name 2>/dev/null) || {
      echo "refusing purge: libvirt domain listing failed" >&2
      return 1
    }

    local network_manifest="$compute_root/network/ownership.json"
    if [[ -e "$network_manifest" ]]; then
      [[ -f "$network_manifest" && ! -L "$network_manifest" ]] || {
        echo "refusing purge: network ownership manifest is unsafe" >&2
        return 1
      }
      command -v python3 >/dev/null 2>&1 || {
        echo "refusing purge: cannot inspect network ownership manifest" >&2
        return 1
      }
      local network_names
      network_names="$(python3 - "$network_manifest" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as stream:
    manifest = json.load(stream)
bridge = manifest.get("bridge") or {}
if bridge.get("created_by_o3k") and bridge.get("name"):
    print(bridge["name"])
for name, record in (manifest.get("taps") or {}).items():
    if record.get("created_by_o3k") and name:
        print(name)
PY
      )" || {
        echo "refusing purge: network ownership manifest is corrupt" >&2
        return 1
      }
      if [[ -n "$network_names" ]]; then
        command -v ip >/dev/null 2>&1 || {
          echo "refusing purge: network inspection tool is unavailable" >&2
          return 1
        }
        local links
        links="$(ip -o link show 2>/dev/null)" || {
          echo "refusing purge: network state could not be inspected" >&2
          return 1
        }
        while IFS= read -r name; do
          [[ -n "$name" ]] || continue
          if grep -Eq "^[0-9]+: ${name}(@[^:]+)?:" <<<"$links"; then
            echo "refusing purge while O3K-owned network link exists: $name" >&2
            return 1
          fi
        done <<<"$network_names"
      fi
    fi

    local dhcp_root="$compute_root/dhcp"
    if [[ -d "$dhcp_root" && ! -L "$dhcp_root" ]]; then
      while IFS= read -r pidfile; do
        [[ -n "$pidfile" ]] || continue
        local pid raw cmdline
        raw="$(<"$pidfile")" || return 1
        [[ "$raw" =~ ^[0-9]+$ ]] || {
          echo "refusing purge: malformed DHCP pidfile $pidfile" >&2
          return 1
        }
        pid="$raw"
        if kill -0 "$pid" 2>/dev/null; then
          cmdline="$(tr '\0' ' ' <"/proc/$pid/cmdline" 2>/dev/null)" || {
            echo "refusing purge: DHCP process identity is unreadable" >&2
            return 1
          }
          if [[ "$cmdline" == *"$dhcp_root"* ]]; then
            echo "refusing purge while O3K DHCP process exists: $pid" >&2
            return 1
          fi
          echo "refusing purge: DHCP pidfile points to an unverified live process: $pid" >&2
          return 1
        fi
      done < <(find "$dhcp_root" -maxdepth 1 -type f -name 'dnsmasq-*.pid' -print)
    elif [[ -e "$dhcp_root" ]]; then
      echo "refusing purge: DHCP state root is unsafe" >&2
      return 1
    fi
  fi
}
if [[ $PURGE -eq 1 ]]; then
  assert_no_owned_host_state || exit 2
fi
if [[ $SYSTEM_INSTALL -eq 1 ]]; then
  if printf '%s\n' "${MANIFEST_FILES[@]}" | grep -Fqx 'share/o3k/o3k-enrollment-issuer.socket'; then
    command -v systemctl >/dev/null 2>&1 && systemctl disable --now o3k-enrollment-issuer.socket 2>/dev/null || true
    command -v systemctl >/dev/null 2>&1 && systemctl stop 'o3k-enrollment-issuer@*.service' 2>/dev/null || true
  fi
  if premanifest_allows_path share/o3k/o3kd.service; then
    command -v systemctl >/dev/null 2>&1 && systemctl disable --now o3kd.service 2>/dev/null || true
  fi
  if premanifest_allows_path share/o3k/o3k-compute.service; then
    command -v systemctl >/dev/null 2>&1 && systemctl disable --now o3k-compute.service 2>/dev/null || true
  fi
  if premanifest_allows_path share/o3k/o3k-storage.service; then
    command -v systemctl >/dev/null 2>&1 && systemctl disable --now o3k-storage.service 2>/dev/null || true
  fi
  if premanifest_allows_path /usr/local/libexec/o3k-sync-storage-epoch \
    && [[ -f /usr/local/libexec/o3k-sync-storage-epoch && ! -L /usr/local/libexec/o3k-sync-storage-epoch ]] \
    && [[ "$(stat -c '%u:%a' /usr/local/libexec/o3k-sync-storage-epoch 2>/dev/null)" == "0:755" ]]; then rm -f /usr/local/libexec/o3k-sync-storage-epoch; fi
  if premanifest_allows_path /etc/sudoers.d/o3k-sync-storage-epoch \
    && [[ -f /etc/sudoers.d/o3k-sync-storage-epoch && ! -L /etc/sudoers.d/o3k-sync-storage-epoch ]] \
    && [[ "$(stat -c '%u:%a' /etc/sudoers.d/o3k-sync-storage-epoch 2>/dev/null)" == "0:440" ]] \
    && grep -Fqx 'o3k ALL=(root) NOPASSWD: /usr/local/libexec/o3k-sync-storage-epoch *' /etc/sudoers.d/o3k-sync-storage-epoch; then rm -f /etc/sudoers.d/o3k-sync-storage-epoch; fi
  command -v systemctl >/dev/null 2>&1 && systemctl daemon-reload 2>/dev/null || true
fi
remove_owned_system_file() {
  local source="$1" destination="$2"
  [[ ! -e "$destination" && ! -L "$destination" ]] && return 0
  if [[ -f "$source" && ! -L "$source" && -f "$destination" && ! -L "$destination" ]] \
    && cmp -s "$source" "$destination"; then
    rm -f -- "$destination"
  else
    echo "preserving foreign system file: $destination" >&2
  fi
}
if [[ $PURGE -eq 1 ]]; then
  purge_empty_owned_dir() {
    local path="$1"
    [[ -d "$path" && ! -L "$path" ]] || return 0
    if find "$path" -mindepth 1 -maxdepth 1 ! -name .o3k-owned -print -quit | grep -q .; then
      echo "refusing purge of non-empty state root with unclassified entries: $path" >&2
      exit 2
    fi
    rm -f -- "$path/.o3k-owned"
    rmdir -- "$path" 2>/dev/null || true
  }
  # Runtime data and logs are intentionally not recursively deleted: their
  # children have no independent installer ledger, so an unknown child may be
  # foreign state. Operators can reset/reconcile it explicitly first.
  purge_empty_owned_dir "$DATA_DIR"
  purge_empty_owned_dir "$LOG_DIR"
  if [[ -d "$CONFIG_DIR" && ! -L "$CONFIG_DIR" ]]; then
    # Config files are removed only by exact, non-symlink paths created by the
    # installer and whose bytes still match the install-time content ledger.
    # A same-path operator or foreign replacement is preserved.
    CONFIG_FILE_LEDGER="$CONFIG_DIR/.o3k-config-files"
    config_file_unverified=false
    config_file_owned() {
      local relative="$1" target="$CONFIG_DIR/$1" expected actual row marker parent
      [[ -f "$CONFIG_FILE_LEDGER" && ! -L "$CONFIG_FILE_LEDGER" ]] || return 1
      if [[ "$relative" == */* ]]; then
        parent="$CONFIG_DIR/${relative%%/*}"
        [[ -d "$parent" && ! -L "$parent" ]] || return 1
      fi
      [[ -f "$target" && ! -L "$target" ]] || return 1
      row="$(awk -F $'\t' -v key="$relative" \
        '$2 == key { print $1 "\t" $3; exit }' "$CONFIG_FILE_LEDGER")"
      marker="${row%%$'\t'*}"; expected="${row#*$'\t'}"
      [[ "$expected" =~ ^[0-9a-f]{64}$ ]] || return 1
      if [[ "$marker" == o3k-config-file-v2 && "$relative" == "o3kd.env" ]]; then
        actual="$(python3 - "$target" <<'PY'
from hashlib import sha256
from pathlib import Path
import re, sys
content = Path(sys.argv[1]).read_bytes()
content = re.sub(rb'(?m)^O3K_STORAGE_AGENT_EPOCH=[A-Za-z0-9_-]+(?:\r?\n|$)', b'O3K_STORAGE_AGENT_EPOCH=<epoch>\n', content, count=1)
print(sha256(content).hexdigest())
PY
)"
      elif [[ "$marker" == o3k-config-file-v2 && ( "$relative" == "o3k-compute.env" || "$relative" == "storage/o3k-storage.env" ) ]]; then
        actual="$(python3 - "$target" "$relative" <<'PY'
from hashlib import sha256
from pathlib import Path
import re, sys
key = b'O3K_COMPUTE_AGENT_EPOCH' if sys.argv[2] == 'o3k-compute.env' else b'O3K_STORAGE_AGENT_EPOCH'
content = Path(sys.argv[1]).read_bytes()
pattern = rb'(?m)^' + key + rb'=[A-Za-z0-9_-]+(?:\r?\n|$)'
content, matches = re.subn(pattern, key + b'=<epoch>\n', content, count=1)
if matches == 0 and sys.argv[2] == 'o3k-compute.env':
    content += key + b'=<epoch>\n'
print(sha256(content).hexdigest())
PY
)"
      else
        [[ "$marker" == o3k-config-file-v1 ]] || return 1
        actual="$(sha256sum "$target" | awk '{print $1}')"
      fi
      [[ "$actual" == "$expected" ]]
    }
    # Admin/testlab client credential files, the disposable testlab key, and
    # the testlab flavor ownership record are ledger-owned too (install.sh
    # and bootstrap-testlab.sh record them), so purge removes them under the
    # same digest-verification fence.
    for file in o3kd.env doctor-profile.json o3kd.env.lock o3k-compute.env admin-openrc clouds.yaml testlab-key.pem testlab-flavor-id \
      installation-identity.json installation-local.key \
      storage/ownership.key storage/o3k-storage.env storage/o3k-storage-scope-v1.json \
      storage/controller-client.pem storage/controller-client-key.pem; do
      if config_file_owned "$file"; then
        rm -f -- "$CONFIG_DIR/$file"
      elif [[ -e "$CONFIG_DIR/$file" || -L "$CONFIG_DIR/$file" ]]; then
        echo "preserving unverified config file: $CONFIG_DIR/$file" >&2
        config_file_unverified=true
      fi
    done
    # The dedicated transaction directory holds only root-owned diagnostics
    # for installer-managed native storage. Remove only exact known regular
    # records there; never follow or delete a symlink/wrong-type entry and
    # preserve any unrecognized state.
    if [[ -d "$CONFIG_DIR/storage" && ! -L "$CONFIG_DIR/storage" ]]; then
      if [[ -e "$CONFIG_DIR/storage/.transaction" || -L "$CONFIG_DIR/storage/.transaction" ]]; then
        if [[ -d "$CONFIG_DIR/storage/.transaction" && ! -L "$CONFIG_DIR/storage/.transaction" ]]; then
          for file in "$CONFIG_DIR/storage/.transaction"/o3k-storage-transaction \
            "$CONFIG_DIR/storage/.transaction"/o3k-storage-transaction.lock \
            "$CONFIG_DIR/storage/.transaction"/attempt-*.intent \
            "$CONFIG_DIR/storage/.transaction"/attempt-*.record \
            "$CONFIG_DIR/storage/.transaction"/rebuild-audit-*.json \
            "$CONFIG_DIR/storage/.transaction"/.o3k-rebuild-audit-tmp-*; do
            [[ -e "$file" || -L "$file" ]] || continue
            base="${file##*/}"
            if [[ -f "$file" && ! -L "$file" ]] && {
              [[ "$base" == o3k-storage-transaction || "$base" == o3k-storage-transaction.lock ]] \
                || [[ "$base" =~ ^attempt-[0-9a-f]{16}\.(intent|record)$ ]] \
                || [[ "$base" =~ ^rebuild-audit-[0-9a-f]{64}-[0-9]+-[0-9]+-[0-9]+\.json$ ]] \
                || [[ "$base" =~ ^\.o3k-rebuild-audit-tmp-[0-9a-f]{24}$ ]]
            }; then
              rm -f -- "$file"
            else
              echo "preserving unverified storage transaction entry: $file" >&2
              config_file_unverified=true
            fi
          done
          rmdir -- "$CONFIG_DIR/storage/.transaction" 2>/dev/null || {
            echo "preserving unknown storage transaction state: $CONFIG_DIR/storage/.transaction" >&2
            config_file_unverified=true
          }
        else
          echo "preserving unsafe storage transaction path: $CONFIG_DIR/storage/.transaction" >&2
          config_file_unverified=true
        fi
      fi
      rmdir -- "$CONFIG_DIR/storage" 2>/dev/null || true
    elif [[ -e "$CONFIG_DIR/storage" || -L "$CONFIG_DIR/storage" ]]; then
      echo "preserving unsafe storage config path: $CONFIG_DIR/storage" >&2
      config_file_unverified=true
    fi
    if [[ -d "$CONFIG_DIR/tls" && ! -L "$CONFIG_DIR/tls" ]]; then
      for file in ca.pem server.pem server-key.pem agent.pem agent-key.pem agent-id agent-fingerprint; do
        if config_file_owned "tls/$file"; then
          rm -f -- "$CONFIG_DIR/tls/$file"
        elif [[ -e "$CONFIG_DIR/tls/$file" ]]; then
          echo "preserving unverified TLS file: $CONFIG_DIR/tls/$file" >&2
          config_file_unverified=true
        fi
      done
      rmdir -- "$CONFIG_DIR/tls" 2>/dev/null || true
    fi
    if find "$CONFIG_DIR" -mindepth 1 -maxdepth 1 ! -name .o3k-owned ! -name .o3k-config-files -print -quit | grep -q .; then
      echo "preserving unknown config state: $CONFIG_DIR" >&2
    else
      rm -f -- "$CONFIG_FILE_LEDGER"
      rm -f -- "$CONFIG_DIR/.o3k-owned"
      rmdir -- "$CONFIG_DIR" 2>/dev/null || true
    fi
    if [[ "$config_file_unverified" == true ]]; then
      echo "refusing purge while unverified configuration remains" >&2
      exit 2
    fi
  fi
  # The libvirt-profile polkit rule applied by install.sh is O3K-applied
  # state: purge removes it (issue #90). The rule is inert on hosts whose
  # libvirtd uses auth_unix_rw = "none" (Ubuntu 24.04) and is scoped to the
  # o3k user only, so removing it restores the host's default posture.
  # install.sh only applies the rule when EUID == 0; mirror that guard so a
  # sandboxed non-root purge (packaging tests) never touches host paths.
  if [[ $PREMANIFEST_RECOVERY -eq 1 && $SYSTEM_INSTALL -ne 1 ]]; then
    echo "skipping /etc/polkit-1/rules.d/50-o3k-libvirt.rules removal (not a system installation)" >&2
  elif [[ $EUID -ne 0 ]]; then
    echo "skipping /etc/polkit-1/rules.d/50-o3k-libvirt.rules removal (not root)" >&2
  elif ! premanifest_allows_path share/o3k/50-o3k-libvirt.rules; then
    echo "preserving unrecorded system file: /etc/polkit-1/rules.d/50-o3k-libvirt.rules" >&2
  else
    remove_owned_system_file "$PREFIX/share/o3k/50-o3k-libvirt.rules" \
      /etc/polkit-1/rules.d/50-o3k-libvirt.rules
  fi
fi

if [[ $SYSTEM_INSTALL -eq 1 ]]; then
  if premanifest_allows_path share/o3k/o3kd.service; then
    remove_owned_system_file "$PREFIX/share/o3k/o3kd.service" /etc/systemd/system/o3kd.service
  fi
  if premanifest_allows_path share/o3k/o3k-compute.service; then
    remove_owned_system_file "$PREFIX/share/o3k/o3k-compute.service" /etc/systemd/system/o3k-compute.service
  fi
  if premanifest_allows_path share/o3k/o3k-network.service; then
    remove_owned_system_file "$PREFIX/share/o3k/o3k-network.service" /etc/systemd/system/o3k-network.service
  fi
  if printf '%s\n' "${MANIFEST_FILES[@]}" | grep -Fqx 'share/o3k/o3k-enrollment-issuer.socket'; then
    remove_owned_system_file "$PREFIX/share/o3k/o3k-enrollment-issuer@.service" /etc/systemd/system/o3k-enrollment-issuer@.service
    remove_owned_system_file "$PREFIX/share/o3k/o3k-enrollment-issuer.socket" /etc/systemd/system/o3k-enrollment-issuer.socket
  fi
  if premanifest_allows_path share/o3k/o3k-storage.service; then
    remove_owned_system_file "$PREFIX/share/o3k/o3k-storage.service" /etc/systemd/system/o3k-storage.service
  fi
  if premanifest_allows_path /etc/systemd/system/o3k-storage.service.d/lvm-devices.conf; then
    if [[ $PREMANIFEST_RECOVERY -eq 0 ]] || [[ ! -L /etc/systemd/system/o3k-storage.service.d/lvm-devices.conf ]]; then
      if [[ -f /etc/systemd/system/o3k-storage.service.d/lvm-devices.conf ]]; then
        rm -f -- /etc/systemd/system/o3k-storage.service.d/lvm-devices.conf
        rmdir --ignore-fail-on-non-empty /etc/systemd/system/o3k-storage.service.d 2>/dev/null || true
      fi
    fi
  fi
fi
for relative in "${MANIFEST_FILES[@]}"; do
  destination="$PREFIX/$relative"
  if [[ -L "$destination" ]]; then
    echo "refusing to remove symlink installation target: $destination" >&2
    exit 2
  fi
  if [[ -e "$destination" && ! -f "$destination" ]]; then
    echo "refusing to remove non-file installation target: $destination" >&2
    exit 2
  fi
  [[ -e "$destination" ]] && rm -f -- "$destination"
done
if [[ $PREMANIFEST_RECOVERY -eq 1 ]]; then
  [[ -f "$INSTALL_TRANSACTION" && ! -L "$INSTALL_TRANSACTION" ]] || {
    echo "refusing to remove missing or unsafe pre-manifest transaction marker: $INSTALL_TRANSACTION" >&2
    exit 2
  }
  rm -f -- "$INSTALL_TRANSACTION"
else
  rm -f -- "$INSTALL_MANIFEST"
fi
# PP.4 (#973): the one-line installer copies the Araf demo deployment material
# (orchestrator + compose material) into this O3K-owned share path; it is not
# part of the install.sh ownership ledger, so it is removed here under the
# same fencing (validate_path refuses symlink components; the tree itself is
# O3K-owned demo material).
DEMO_SHARE_DIR="$PREFIX/share/o3k/araf-demo"
if [[ $PREMANIFEST_RECOVERY -eq 0 && ( -e "$DEMO_SHARE_DIR" || -L "$DEMO_SHARE_DIR" ) ]]; then
  validate_path demo-share-dir "$DEMO_SHARE_DIR"
  if [[ -L "$DEMO_SHARE_DIR" ]]; then
    echo "refusing to remove symlink demo material path: $DEMO_SHARE_DIR" >&2
    exit 2
  fi
  if docker ps --format '{{.Names}}' 2>/dev/null | grep -q '^o3k-araf-demo-'; then
    echo "refusing to remove the Araf demo material while the demo stack is running;" >&2
    echo "  run: sudo $DEMO_SHARE_DIR/o3k-araf-demo.sh uninstall" >&2
    exit 2
  fi
  # Remove only the files this installer owns; anything else under the tree is
  # operator state and is preserved (the directory is left in place).
  demo_removed=0
  for demo_file in o3k-araf-demo.sh araf-demo/compose.yaml araf-demo/nginx.conf \
    araf-demo/api-relay.conf araf-demo/realm.json araf-demo/README.md; do
    if [[ -f "$DEMO_SHARE_DIR/$demo_file" ]]; then
      rm -f -- "$DEMO_SHARE_DIR/$demo_file"
      demo_removed=$((demo_removed + 1))
    fi
  done
  rmdir "$DEMO_SHARE_DIR/araf-demo" "$DEMO_SHARE_DIR" 2>/dev/null || {
    echo "preserved operator files under $DEMO_SHARE_DIR (not owned by the installer)"
  }
fi
if [[ $PURGE -eq 1 ]]; then
  echo "o3k binaries, helper files, and owned state removed"
else
  echo "o3k binaries and helper files removed; data/config/logs preserved (use --purge --yes to remove them)"
fi

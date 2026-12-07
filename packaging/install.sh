#!/usr/bin/env bash
set -Eeuo pipefail
source "$(dirname "$0")/ea-storage-admission.sh"
PREFIX=/usr/local
DATA_DIR=/var/lib/o3k
CONFIG_DIR=/etc/o3k
LOG_DIR=/var/log/o3k
BINARY=
COMPUTE_BINARY=
O3K_BINARY=
C1_POLICY_INPUT=
C1_STATE_INPUT=
C1_TRUST_INPUT=
C1_PREPARE_ONLY=0
C1_MIGRATE=0
C1_BACKEND=sqlite
EA_INSTALL=0
NETWORK_BINARY=
STORAGE_BINARY=
PROFILE=fake
ROLE=controller
CONTROLLER_ENDPOINT=https://127.0.0.1:50051
AGENT_ID=
CONTROLLER_CA=
AUTHORIZED_AGENTS=()
NONINTERACTIVE=0
# The digest of the release tarball that the outer installer verified before
# extraction (packaging/get-o3k.sh). It is persisted into the installed
# release manifest so backup artifacts can bind the exact release artifact.
RELEASE_ARTIFACT_SHA256="${O3K_RELEASE_ARTIFACT_SHA256:-}"
AUGMENTED_MANIFEST=
cleanup_augmented_manifest() {
  [[ -z "$AUGMENTED_MANIFEST" ]] || rm -f -- "$AUGMENTED_MANIFEST"
}
trap cleanup_augmented_manifest EXIT
trap 'cleanup_augmented_manifest; exit 130' INT
trap 'cleanup_augmented_manifest; exit 143' TERM
trap 'cleanup_augmented_manifest; exit 129' HUP
# Canonical-bootstrap orchestration (PP.2, contracts/installer-v1.yaml
# invoke_canonical_init_join): the outer installer runs `o3k init` and the
# authenticated `o3k join` BEFORE the compute agent's first control-plane
# registration (the NodeRegistry epoch lease fences a live agent's
# replacement; join must win the race). With this flag the unit is enabled
# but not started; the outer installer starts it after canonical join.
DEFER_COMPUTE_START=0
while (($#)); do
  case "$1" in
    --prefix) PREFIX="$2"; shift 2;;
    --data-dir) DATA_DIR="$2"; shift 2;;
    --config-dir) CONFIG_DIR="$2"; shift 2;;
    --log-dir) LOG_DIR="$2"; shift 2;;
    --binary) BINARY="$2"; shift 2;;
    --compute-binary) COMPUTE_BINARY="$2"; shift 2;;
    --o3k-binary) O3K_BINARY="$2"; shift 2;;
    --c1-policy) C1_POLICY_INPUT="$2"; shift 2;;
    --c1-state) C1_STATE_INPUT="$2"; shift 2;;
    --c1-trust) C1_TRUST_INPUT="$2"; shift 2;;
    --c1-prepare-only) C1_PREPARE_ONLY=1; shift;;
    --c1-migrate) C1_MIGRATE=1; shift;;
    --c1-backend) C1_BACKEND="$2"; shift 2;;
    --installation-security-profile)
      [[ "$2" == early-access-v1 ]] || { echo "unsupported installation security profile: $2" >&2; exit 2; }
      EA_INSTALL=1; shift 2;;
    --network-binary) NETWORK_BINARY="$2"; shift 2;;
    --storage-binary) STORAGE_BINARY="$2"; shift 2;;
    --profile) PROFILE="$2"; shift 2;;
    --role) ROLE="$2"; shift 2;;
    --controller-endpoint) CONTROLLER_ENDPOINT="$2"; shift 2;;
    --agent-id) AGENT_ID="$2"; shift 2;;
    --controller-ca) CONTROLLER_CA="$2"; shift 2;;
    --authorized-agent) AUTHORIZED_AGENTS+=("$2"); shift 2;;
    --release-artifact-sha256) RELEASE_ARTIFACT_SHA256="$2"; shift 2;;
    --noninteractive) NONINTERACTIVE=1; shift;;
    --defer-compute-start) DEFER_COMPUTE_START=1; shift;;
    *) echo "unknown option: $1" >&2; exit 2;;
  esac
done
[[ "$PROFILE" == fake || "$PROFILE" == libvirt ]] || { echo "profile must be fake or libvirt" >&2; exit 2; }
[[ "$ROLE" == controller || "$ROLE" == compute ]] || { echo "role must be controller or compute" >&2; exit 2; }
if [[ "$ROLE" == compute && "$PROFILE" != libvirt ]]; then
  echo "compute role requires the libvirt profile" >&2
  exit 2
fi
if [[ "$ROLE" == compute ]]; then
  echo "compute role is unavailable: authenticated remote enrollment (ADR-0194) requires the operator-managed init/issue/join flow; the installer orchestration for a remote compute role remains disabled by default" >&2
  exit 2
fi
if [[ ! "$CONTROLLER_ENDPOINT" =~ ^https://([^/:]+|\[[0-9A-Fa-f:]+\])(:[0-9]{1,5})?(/[^[:space:]]*)?$ ]]; then
  echo "controller endpoint must be an https URL" >&2
  exit 2
fi
if [[ "$CONTROLLER_ENDPOINT" =~ :([0-9]{1,5})(/|$) ]] && ((10#${BASH_REMATCH[1]} > 65535)); then
  echo "controller endpoint port is invalid" >&2
  exit 2
fi
if [[ -n "$AGENT_ID" && ! "$AGENT_ID" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$ ]]; then
  echo "agent id is invalid" >&2
  exit 2
fi
if [[ "$ROLE" == compute && -z "$AGENT_ID" ]]; then
  echo "--agent-id is required for compute role" >&2
  exit 2
fi
if [[ "$ROLE" == compute && -z "$CONTROLLER_CA" ]]; then
  echo "--controller-ca is required for compute role" >&2
  exit 2
fi
if [[ -n "$CONTROLLER_CA" && ! -f "$CONTROLLER_CA" ]]; then
  echo "controller CA is not a regular file" >&2
  exit 2
fi
for authorized in "${AUTHORIZED_AGENTS[@]}"; do
  if [[ ! "$authorized" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,62}=[0-9a-fA-F]{64}$ ]]; then
    echo "authorized agent must be ID=64-hex fingerprint" >&2
    exit 2
  fi
done
if [[ -n "$RELEASE_ARTIFACT_SHA256" && ! "$RELEASE_ARTIFACT_SHA256" =~ ^[0-9a-f]{64}$ ]]; then
  echo "release artifact sha256 must be 64 lowercase hex characters" >&2
  exit 2
fi
if [[ -n "$NETWORK_BINARY" && "$PROFILE" != libvirt ]]; then
  echo "the network agent is only installed with the libvirt profile" >&2
  exit 2
fi
[[ -n "$PREFIX" && -n "$DATA_DIR" && -n "$CONFIG_DIR" && -n "$LOG_DIR" ]] || { echo "installation paths must not be empty" >&2; exit 2; }
validate_install_path() {
  local name="$1" path="$2"
  [[ "$path" == /* && "$path" != / ]] || {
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
      echo "refusing symlink installation path for $name: $path" >&2
      exit 2
    fi
  done < <(tr '/' '\n' <<< "${path#/}")
  if [[ -e "$path" && ! -d "$path" ]]; then
    echo "installation path for $name is not a directory: $path" >&2
    exit 2
  fi
}
validate_install_path prefix "$PREFIX"
validate_install_path data-dir "$DATA_DIR"
validate_install_path config-dir "$CONFIG_DIR"
validate_install_path log-dir "$LOG_DIR"
SYSTEM_INSTALL=0
if [[ "$PREFIX" == /usr/local && "$DATA_DIR" == /var/lib/o3k && "$CONFIG_DIR" == /etc/o3k && "$LOG_DIR" == /var/log/o3k ]]; then SYSTEM_INSTALL=1; fi
if [[ $EUID -ne 0 && ( "$PREFIX" == /usr/* || "$DATA_DIR" == /var/* || "$CONFIG_DIR" == /etc/* ) ]]; then echo "system paths require root; use sudo or explicit user paths" >&2; exit 2; fi
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT_DIR/packaging/installer-transaction.sh"
# Release-bundle detection: a release bundle carries manifest.json and
# SHA256SUMS at its root (packaging/make-release.sh). Inside a release bundle
# the installer must NEVER compile on the target host: a missing required
# prebuilt binary fails closed (contracts/installer-v1.yaml
# no_target_compilation). Repo-tree/dev installs keep the cargo fallback.
RELEASE_BUNDLE=0
if [[ -f "$ROOT_DIR/manifest.json" && -f "$ROOT_DIR/SHA256SUMS" ]]; then
  RELEASE_BUNDLE=1
fi
if [[ "$EA_INSTALL" == 1 ]]; then
  [[ -n "$RELEASE_ARTIFACT_SHA256" && "$RELEASE_ARTIFACT_SHA256" =~ ^[0-9a-fA-F]{64}$ ]] || {
    echo "Early Access requires an authenticated release artifact digest" >&2
    exit 1
  }
  [[ "$RELEASE_BUNDLE" == 1 && "$PROFILE" == libvirt && "$NONINTERACTIVE" == 1 \
    && "$SYSTEM_INSTALL" == 1 && $EUID -eq 0 ]] || {
    echo "Early Access installation requires an authenticated system libvirt bundle and noninteractive root install" >&2
    exit 2
  }
  python3 - "$ROOT_DIR/manifest.json" <<'PY'
import json, sys
def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate manifest key")
        result[key] = value
    return result
try:
    with open(sys.argv[1], encoding="utf-8") as stream:
        value = json.load(stream, object_pairs_hook=unique_object)
except (OSError, ValueError) as error:
    raise SystemExit(f"O3K installer: EA release manifest is malformed: {error}")
if (value.get("profile_id"), value.get("installation_security_profile"),
    value.get("installation_authority")) != (
        "o3k-early-access-v1", "early-access-v1", "installation-local"):
    raise SystemExit("O3K installer: requested Early Access profile does not match the release manifest")
if any(key in value for key in ("installation_policy_authority", "installation_policy_v2_authority",
                                  "installation_policy_format", "installation_policy_path")):
    raise SystemExit("O3K installer: EA release contains conflicting C1 authority")
PY
  EA_INSTALL_STATE=fresh
  INSTALLED_RELEASE="$PREFIX/share/o3k/release-manifest.json"
  INSTALLED_LEDGER="$PREFIX/share/o3k/.o3k-installed"
  INSTALL_TRANSACTION="$PREFIX/share/o3k/.o3k-install-transaction"
  INSTALL_MANIFEST="$PREFIX/share/o3k/.o3k-installed"
  CONFIG_FILE_LEDGER="$CONFIG_DIR/.o3k-config-files"
  if ! o3k_transaction_reject_publication_temps \
    "$INSTALL_TRANSACTION" "$INSTALL_MANIFEST" "$CONFIG_FILE_LEDGER"; then
    echo "unpublished Early Access state requires deterministic clean rebuild; refusing fresh admission" >&2
    exit 2
  fi
  if [[ -e "$INSTALLED_RELEASE" || -e "$INSTALLED_LEDGER" ]]; then
    if [[ -e "$INSTALL_TRANSACTION" ]]; then
      o3k_transaction_resume_admission "$INSTALLED_RELEASE" "$INSTALLED_LEDGER" || {
        echo "interrupted Early Access publication does not match this exact transaction and artifact" >&2
        exit 1
      }
      if [[ -e "$INSTALLED_LEDGER" ]]; then
        o3k_install_manifest_syntax_validate "$INSTALLED_LEDGER" "$PREFIX" || {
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
      o3k_install_manifest_syntax_validate "$INSTALLED_LEDGER" "$PREFIX" || {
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
    if [[ -e "$INSTALL_TRANSACTION" ]]; then
      o3k_transaction_validate || { echo "completed manifest has an invalid interrupted-install transaction" >&2; exit 1; }
      EA_INSTALL_STATE=interrupted
    else
      "$PREFIX/bin/o3k" installation-local-verify --data-root "$DATA_DIR" \
        || { echo "existing Early Access installation identity is invalid" >&2; exit 1; }
      EA_INSTALL_STATE=completed
    fi
  fi
  fi
  if [[ "$EA_INSTALL_STATE" == fresh && -e "$INSTALL_TRANSACTION" ]]; then
    o3k_transaction_validate || {
      echo "interrupted installation belongs to a different artifact or authority" >&2
      exit 1
    }
    EA_INSTALL_STATE=interrupted
  fi
  if [[ "$EA_INSTALL_STATE" == fresh ]]; then
    for path in "$PREFIX/share/o3k/release-manifest.json" "$PREFIX/share/o3k/.o3k-installed" \
      "$CONFIG_DIR/installation-policy.json" "$CONFIG_DIR/recovery-trust.json" \
      "$CONFIG_DIR/installation-identity.json" "$CONFIG_DIR/installation-local.key" \
      "$CONFIG_DIR/storage/ownership.key" "$CONFIG_DIR/storage/o3k-storage.env" \
      "$CONFIG_DIR/o3kd.env" "$CONFIG_DIR/doctor-profile.json" \
      "$CONFIG_DIR/admin-openrc" "$CONFIG_DIR/clouds.yaml" \
      "$CONFIG_DIR/.o3k-config-files" \
      "$CONFIG_DIR/storage/o3k-storage.env" "$CONFIG_DIR/storage/controller-client.pem" \
      "$CONFIG_DIR/storage/controller-client-key.pem" \
      "$CONFIG_DIR/o3k-compute.env" "$CONFIG_DIR/o3k-network.env" \
      "$PREFIX/bin/o3k-compute" "$PREFIX/bin/o3k-network" \
      "$PREFIX/bin/o3k-storage-bin" \
      /etc/systemd/system/o3kd.service /etc/systemd/system/o3k-compute.service \
      /etc/systemd/system/o3k-network.service /etc/systemd/system/o3k-storage.service \
      /etc/systemd/system/o3k-storage.service.d/lvm-devices.conf \
      /usr/local/libexec/o3k-sync-storage-epoch /etc/sudoers.d/o3k-sync-storage-epoch \
      /var/lib/o3k-recovery /var/lib/o3k-recovery-state; do
      if [[ -e "$path" || -L "$path" ]]; then
        echo "Early Access requires a fresh target; existing installation/recovery state blocks admission: $path" >&2
        exit 1
      fi
    done
    if [[ -e "$DATA_DIR" ]] && find "$DATA_DIR" -mindepth 1 -maxdepth 1 -print -quit | grep -q .; then
      echo "Early Access requires an empty fresh state directory: $DATA_DIR" >&2
      exit 1
    fi
    o3k_check_storage_admission fresh "$CONFIG_DIR" "${O3K_LVM_VOLUME_GROUP:-}" "${O3K_LVM_THIN_POOL:-}" o3k
    # A fresh EA admission must not consume a half-published storage
    # ownership transaction.  Check both directory entries and symlinks before
    # installing any payload or touching the host; recovery is an explicit
    # clean rebuild and never deletes foreign state.
    for storage_identity_path in \
      "$CONFIG_DIR/installation-identity.json" \
      "$CONFIG_DIR/storage/ownership.key" \
      "$CONFIG_DIR/storage/o3k-storage.env"; do
      if [[ -e "$storage_identity_path" || -L "$storage_identity_path" ]]; then
        echo "pre-existing Early Access storage identity transaction blocks fresh admission: $storage_identity_path" >&2
        exit 2
      fi
    done
  else
    if [[ "$EA_INSTALL_STATE" == completed || "$EA_INSTALL_STATE" == interrupted ]]; then
      storage_admission_mode=existing
      [[ "$EA_INSTALL_STATE" == interrupted ]] && storage_admission_mode=interrupted
      o3k_check_storage_admission "$storage_admission_mode" "$CONFIG_DIR" "$O3K_LVM_VOLUME_GROUP" "$O3K_LVM_THIN_POOL" o3k || exit 2
    fi
    if [[ "$EA_INSTALL_STATE" == completed || "$EA_INSTALL_STATE" == interrupted ]]; then
    # Existing EA retries must have a complete, immutable storage scope before
    # any payload/system or LVM mutation.  Missing, replaced, malformed, or
    # ledger-divergent state is ambiguous and therefore fails closed.
    for storage_identity_path in \
      "$CONFIG_DIR/installation-identity.json" \
      "$CONFIG_DIR/storage/ownership.key" \
      "$CONFIG_DIR/storage/o3k-storage.env" \
      "$CONFIG_DIR/.o3k-config-files"; do
      [[ -f "$storage_identity_path" && ! -L "$storage_identity_path" ]] || {
        echo "existing Early Access installation has incomplete storage ownership state: $storage_identity_path" >&2
        exit 2
      }
    done
    [[ "$(stat -c '%u:%g:%a' "$CONFIG_DIR/storage/ownership.key" 2>/dev/null)" == "0:0:600" ]] || {
      echo "existing storage ownership key has unsafe owner/group/mode" >&2
      exit 2
    }
    grep -Fqx "O3K_STORAGE_VOLUME_GROUP=$O3K_LVM_VOLUME_GROUP" "$CONFIG_DIR/storage/o3k-storage.env" || {
      echo "existing storage scope VG differs from requested VG" >&2
      exit 2
    }
    grep -Fqx "O3K_STORAGE_THIN_POOL=$O3K_LVM_THIN_POOL" "$CONFIG_DIR/storage/o3k-storage.env" || {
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
    python3 - "$CONFIG_DIR/.o3k-config-files" "$CONFIG_DIR" <<'PY'
import hashlib, pathlib, sys
ledger, root = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
rows = {}
for line in ledger.read_text().splitlines():
    parts = line.split('\t')
    if len(parts) == 3 and parts[0] in ('o3k-config-file-v1', 'o3k-config-file-v2'): rows[parts[1]] = parts
for rel in ('installation-identity.json','storage/ownership.key','storage/o3k-storage.env'):
    path = root / rel
    row = rows.get(rel)
    if row is None: raise SystemExit(f'ledger mismatch: {rel}')
    marker, _, expected = row
    content = path.read_bytes()
    if marker == 'o3k-config-file-v2' and rel == 'storage/o3k-storage.env':
        import re
        content = re.sub(rb'(?m)^O3K_STORAGE_AGENT_EPOCH=[A-Za-z0-9_-]+(?:\r?\n|$)', b'O3K_STORAGE_AGENT_EPOCH=<epoch>\n', content, count=1)
    if expected != hashlib.sha256(content).hexdigest():
        raise SystemExit(f'ledger mismatch: {rel}')
PY
    else
      # A validated in-flight transaction may not have published storage
      # state yet. Any state that is present must be complete and explicitly
      # listed by the transaction marker; ambiguous partial state is blocked.
      for state_path in "$CONFIG_DIR/installation-identity.json" "$CONFIG_DIR/installation-local.key" \
        "$CONFIG_DIR/storage/ownership.key" "$CONFIG_DIR/storage/o3k-storage.env" "$CONFIG_DIR/.o3k-config-files"; do
        if [[ -e "$state_path" || -L "$state_path" ]]; then
          [[ -f "$state_path" && ! -L "$state_path" ]] || { echo "unsafe interrupted state: $state_path" >&2; exit 2; }
          grep -Fqx "path=$state_path" "$INSTALL_TRANSACTION" || { echo "unowned interrupted state: $state_path" >&2; exit 2; }
        fi
      done
      { [[ -f "$CONFIG_DIR/installation-identity.json" && -f "$CONFIG_DIR/installation-local.key" ]] ||
        [[ ! -e "$CONFIG_DIR/installation-identity.json" && ! -e "$CONFIG_DIR/installation-local.key" ]]; } || {
        echo "partial interrupted installation identity" >&2; exit 2;
      }
      if [[ -e "$CONFIG_DIR/storage/o3k-storage.env" ]]; then
        [[ -e "$CONFIG_DIR/storage/ownership.key" ]] || { echo "storage env without ownership key" >&2; exit 2; }
        [[ "$(stat -c '%u:%g:%a' "$CONFIG_DIR/storage/ownership.key")" == "0:0:600" ]] || exit 2
        grep -Fqx "O3K_STORAGE_VOLUME_GROUP=$O3K_LVM_VOLUME_GROUP" "$CONFIG_DIR/storage/o3k-storage.env" || exit 2
        grep -Fqx "O3K_STORAGE_THIN_POOL=$O3K_LVM_THIN_POOL" "$CONFIG_DIR/storage/o3k-storage.env" || exit 2
        grep -Fqx 'O3K_STORAGE_NAMESPACE=o3k' "$CONFIG_DIR/storage/o3k-storage.env" || exit 2
        grep -Fqx "O3K_STORAGE_OWNERSHIP_KEY_FILE=$CONFIG_DIR/storage/ownership.key" "$CONFIG_DIR/storage/o3k-storage.env" || exit 2
        grep -Fqx "O3K_STORAGE_INSTALLATION_ID_FILE=$CONFIG_DIR/installation-identity.json" "$CONFIG_DIR/storage/o3k-storage.env" || exit 2
      fi
      if [[ -e "$CONFIG_DIR/.o3k-config-files" ]]; then
        python3 - "$CONFIG_DIR/.o3k-config-files" "$CONFIG_DIR" <<'PY'
import hashlib, pathlib, sys
ledger, root = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
rows = {}
for line in ledger.read_text().splitlines():
    parts = line.split('\t')
    if len(parts) != 3 or parts[0] not in ('o3k-config-file-v1', 'o3k-config-file-v2'):
        raise SystemExit('malformed configuration ownership ledger')
    if parts[0] == 'o3k-config-file-v2' and parts[1] not in ('storage/o3k-storage.env', 'o3kd.env', 'o3k-compute.env'):
        raise SystemExit('v2 ledger entry is not an epoch configuration')
    rows[parts[1]] = parts
for rel in ('installation-identity.json','storage/ownership.key','storage/o3k-storage.env'):
    path = root / rel
    row = rows.get(rel)
    if path.exists() and row is None:
        raise SystemExit(f'ledger mismatch: {rel}')
    if path.exists() and row is not None:
        marker, _, expected = row
        content = path.read_bytes()
        if marker == 'o3k-config-file-v2' and rel == 'storage/o3k-storage.env':
            import re
            content = re.sub(rb'(?m)^O3K_STORAGE_AGENT_EPOCH=[A-Za-z0-9_-]+(?:\r?\n|$)', b'O3K_STORAGE_AGENT_EPOCH=<epoch>\n', content, count=1)
        if expected != hashlib.sha256(content).hexdigest():
            raise SystemExit(f'ledger mismatch: {rel}')
PY
      fi
    fi
  fi
fi
bundle_missing_binary() {
  echo "release bundle is missing required prebuilt binary: $1" >&2
  echo "refusing to compile O3K on the installation target (contracts/installer-v1.yaml no_target_compilation)" >&2
  exit 1
}
# Ceremony preflight (issue #1225): on a C1-bearing bundle, an install that is
# not --c1-prepare-only must name the offline-signed inputs BEFORE any host
# mutation. The post-install C1 block below keeps the authoritative check;
# without this early gate an aborted first attempt would leave payload files
# installed but the ownership ledger unwritten, so the documented recovery
# (re-running with --c1-prepare-only) would then fail on "foreign" files.
if [[ "$C1_PREPARE_ONLY" != 1 && -f "$ROOT_DIR/manifest.json" ]]; then
  command -v python3 >/dev/null 2>&1     || { echo "python3 is required to inspect the release manifest" >&2; exit 1; }
  if python3 - "$ROOT_DIR/manifest.json" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as stream: value = json.load(stream)
sys.exit(0 if "installation_policy_authority" in value else 1)
PY
  then
  [[ -n "$C1_POLICY_INPUT" && -n "$C1_STATE_INPUT" && -n "$C1_TRUST_INPUT" ]] || {
    cat >&2 <<'JOURNEY'
C1 release requires offline-signed policy/state/trust inputs.
Three-step journey:
  1. Prepare:  sudo packaging/install.sh --c1-prepare-only [--c1-backend sqlite|postgresql]
               creates the recovery parent and per-installation directories
               and prints the unsigned provisioning descriptor for the
               offline signer.
  2. Sign:     take the descriptor to the disconnected offline signer and
               produce the signed policy/state/trust documents bound to it.
  3. Install:  sudo packaging/install.sh --c1-policy POLICY --c1-state STATE --c1-trust TRUST
               (pre-C1 installations additionally pass --c1-migrate, which
               runs the legacy-evidence absence check before NEVER_RECOVERED)
JOURNEY
    exit 2; }
  fi
fi
if [[ "$PROFILE" == libvirt ]]; then "$ROOT_DIR/packaging/preflight.sh" --profile libvirt --data-dir "$DATA_DIR"; fi
if [[ -z "$BINARY" ]]; then
  if [[ -x "$ROOT_DIR/bin/o3kd" ]]; then
    BINARY="$ROOT_DIR/bin/o3kd"
  else
    if [[ "$RELEASE_BUNDLE" == 1 ]]; then
      bundle_missing_binary "$ROOT_DIR/bin/o3kd (o3kd)"
    fi
    cargo build --release --manifest-path "$ROOT_DIR/Cargo.toml" --bin o3kd
    BINARY="$ROOT_DIR/target/release/o3kd"
  fi
fi
[[ -x "$BINARY" ]] || { echo "binary is not executable: $BINARY" >&2; exit 1; }
ENROLLMENT_ISSUER_BINARY=""
if [[ "$EA_INSTALL" == 1 ]]; then
  if [[ -x "$ROOT_DIR/bin/o3k-enrollment-issuer" ]]; then
    ENROLLMENT_ISSUER_BINARY="$ROOT_DIR/bin/o3k-enrollment-issuer"
  elif [[ "$RELEASE_BUNDLE" == 1 ]]; then
    bundle_missing_binary "$ROOT_DIR/bin/o3k-enrollment-issuer (o3k-enrollment-issuer)"
  else
    cargo build --release --manifest-path "$ROOT_DIR/Cargo.toml" --bin o3k-enrollment-issuer
    ENROLLMENT_ISSUER_BINARY="$ROOT_DIR/target/release/o3k-enrollment-issuer"
  fi
  [[ -x "$ENROLLMENT_ISSUER_BINARY" ]] || { echo "enrollment issuer binary is not executable" >&2; exit 1; }
fi
if [[ "$PROFILE" == libvirt && -z "$COMPUTE_BINARY" ]]; then
  if [[ -x "$ROOT_DIR/bin/o3k-compute" ]]; then
    COMPUTE_BINARY="$ROOT_DIR/bin/o3k-compute"
  else
    # The cargo bin target is `o3k-compute-bin` (bins/o3k-compute package);
    # its `libvirt` feature gates the libvirt backend
    # (bins/o3k-compute/Cargo.toml).
    if [[ "$RELEASE_BUNDLE" == 1 ]]; then
      bundle_missing_binary "$ROOT_DIR/bin/o3k-compute (o3k-compute)"
    fi
    cargo build --release --manifest-path "$ROOT_DIR/Cargo.toml" --features libvirt --bin o3k-compute-bin
    COMPUTE_BINARY="$ROOT_DIR/target/release/o3k-compute-bin"
  fi
fi
if [[ "$PROFILE" == libvirt ]]; then [[ -x "$COMPUTE_BINARY" ]] || { echo "compute binary is not executable: $COMPUTE_BINARY" >&2; exit 1; }; fi
# o3k doctor is profile-independent: installed in every profile (issue #617).
# The release bundle carries bin/o3k next to bin/o3kd; repo-tree/dev installs
# build it from the workspace unless the caller supplies --o3k-binary (used by
# tests to avoid in-script release builds). In a release bundle a missing
# bin/o3k fails closed instead of compiling.
if [[ -z "$O3K_BINARY" ]]; then
  if [[ -f "$ROOT_DIR/bin/o3k" && -x "$ROOT_DIR/bin/o3k" ]]; then
    O3K_BINARY="$ROOT_DIR/bin/o3k"
  else
    if [[ "$RELEASE_BUNDLE" == 1 ]]; then
      bundle_missing_binary "$ROOT_DIR/bin/o3k (o3k)"
    fi
    cargo build --release --manifest-path "$ROOT_DIR/Cargo.toml" --bin o3k
    O3K_BINARY="$ROOT_DIR/target/release/o3k"
  fi
fi
[[ -x "$O3K_BINARY" ]] || { echo "o3k binary is not executable: $O3K_BINARY" >&2; exit 1; }
# Optional o3k-network execution agent (o3k-small-edge-v1 network boundary):
# shipped in libvirt-profile release bundles from PP.1 onward. It is installed
# together with its systemd unit but never enabled here — small-edge
# orchestration enrolls it through the canonical init/join path. Optional
# everywhere and never compiled on the target host.
if [[ "$PROFILE" == libvirt && -z "$NETWORK_BINARY" && -x "$ROOT_DIR/bin/o3k-network" ]]; then
  NETWORK_BINARY="$ROOT_DIR/bin/o3k-network"
fi
if [[ -n "$NETWORK_BINARY" ]]; then
  [[ -x "$NETWORK_BINARY" ]] || { echo "network binary is not executable: $NETWORK_BINARY" >&2; exit 1; }
fi
# Native storage is an EA-only root execution boundary. It is deliberately
# opt-in: the operator selects one dedicated blank whole disk. The authenticated
# installer initializes the PV, VG, and thin pool under a durable, exact-bound
# transaction, then applies the provider namespace scope tags required by the
# executor. Arbitrary pre-existing VG adoption remains unsupported; C1 and
# non-EA installs never inspect or mutate this path.
STORAGE_ENABLED=0
if [[ "$EA_INSTALL" == 1 && "$PROFILE" == libvirt && -n "${O3K_LVM_VOLUME_GROUP:-}" && -n "${O3K_LVM_THIN_POOL:-}" ]]; then
  STORAGE_ENABLED=1
  [[ "$O3K_LVM_VOLUME_GROUP" =~ ^[A-Za-z0-9_.+~-]+$ && "$O3K_LVM_THIN_POOL" =~ ^[A-Za-z0-9_.+~-]+$ ]] || {
    echo "O3K_LVM_VOLUME_GROUP/O3K_LVM_THIN_POOL must name a dedicated VG and thin pool using supported characters" >&2
    exit 2
  }
  if [[ -z "$STORAGE_BINARY" ]]; then
    if [[ -x "$ROOT_DIR/bin/o3k-storage" ]]; then STORAGE_BINARY="$ROOT_DIR/bin/o3k-storage";
    elif [[ "$RELEASE_BUNDLE" == 1 ]]; then bundle_missing_binary "$ROOT_DIR/bin/o3k-storage (o3k-storage)";
    else cargo build --release --manifest-path "$ROOT_DIR/Cargo.toml" --bin o3k-storage-bin; STORAGE_BINARY="$ROOT_DIR/target/release/o3k-storage-bin"; fi
  fi
  [[ -x "$STORAGE_BINARY" ]] || { echo "storage binary is not executable: $STORAGE_BINARY" >&2; exit 1; }
  if [[ -n "${O3K_STORAGE_DEVICE:-}" && "$EA_INSTALL_STATE" == fresh ]]; then
    o3k_check_raw_storage_device "$O3K_STORAGE_DEVICE" || {
      echo "raw storage device admission failed; refusing foreign or ambiguous device" >&2
      exit 2
    }
  fi
fi
if [[ "$STORAGE_ENABLED" == 1 ]]; then
  storage_admission_mode=fresh
  case "$EA_INSTALL_STATE" in
    completed) storage_admission_mode=existing ;;
    interrupted) storage_admission_mode=interrupted ;;
  esac
  if [[ -z "${O3K_STORAGE_DEVICE:-}" ]]; then
    o3k_check_lvm_pre_admission "$storage_admission_mode" "$CONFIG_DIR" \
      "$O3K_LVM_VOLUME_GROUP" "$O3K_LVM_THIN_POOL" o3k || {
        echo "storage ownership admission failed before installer publication" >&2
        exit 2
      }
  fi
fi
TLS_DIR="$CONFIG_DIR/tls"
if [[ "$PROFILE" == libvirt ]]; then
  [[ -d "$TLS_DIR" && ! -L "$TLS_DIR" ]] || { echo "libvirt TLS directory is missing or unsafe: $TLS_DIR" >&2; exit 2; }
  for file in ca.pem server.pem server-key.pem agent.pem agent-key.pem agent-id agent-fingerprint; do
    [[ -f "$TLS_DIR/$file" && ! -L "$TLS_DIR/$file" && -s "$TLS_DIR/$file" ]] || {
      echo "libvirt TLS bootstrap is incomplete: $TLS_DIR/$file" >&2
      exit 2
    }
  done
  FINGERPRINT="$(<"$TLS_DIR/agent-fingerprint")"
  [[ "$FINGERPRINT" =~ ^[0-9a-fA-F]{64}$ ]] || { echo "agent fingerprint is invalid" >&2; exit 2; }
fi
if [[ $EUID -eq 0 ]]; then
  getent group o3k >/dev/null || groupadd --system o3k
  if id o3k >/dev/null 2>&1; then
    control_record="$(getent passwd o3k || true)"
    [[ "$control_record" == *":/var/lib/o3k:/usr/sbin/nologin" ]] || {
      echo "refusing to reuse an unrelated o3k account" >&2
      exit 2
    }
    if [[ "$PROFILE" == libvirt ]]; then
      while read -r group; do
        [[ -z "$group" || "$group" == o3k ]] || {
          echo "refusing to reuse o3k account with unexpected group: $group" >&2
          exit 2
        }
      done < <(id -nG o3k | tr ' ' '\n')
    fi
  else
    useradd --system --gid o3k --home-dir /var/lib/o3k --shell /usr/sbin/nologin o3k
  fi
  if [[ "$PROFILE" == libvirt ]]; then
    if id -nG o3k | tr ' ' '\n' | grep -Eq '^(libvirt|kvm)$'; then
      echo "refusing to reuse o3k account with host-execution groups" >&2
      exit 2
    fi
    getent group o3k-compute >/dev/null || groupadd --system o3k-compute
    if id o3k-compute >/dev/null 2>&1; then
      compute_record="$(getent passwd o3k-compute || true)"
      [[ "$compute_record" == *":/var/lib/o3k/compute:/usr/sbin/nologin" ]] || {
        echo "refusing to reuse an unrelated o3k-compute account" >&2
        exit 2
      }
      while read -r group; do
        case "$group" in
          ""|o3k-compute|libvirt|kvm) ;;
          *)
            echo "refusing to reuse o3k-compute account with unexpected group: $group" >&2
            exit 2
            ;;
        esac
      done < <(id -nG o3k-compute | tr ' ' '\n')
    else
      useradd --system --gid o3k-compute --home-dir /var/lib/o3k/compute --shell /usr/sbin/nologin o3k-compute
    fi
  fi
  if [[ -n "$NETWORK_BINARY" ]]; then
    getent group o3k-network >/dev/null || groupadd --system o3k-network
    if id o3k-network >/dev/null 2>&1; then
      network_record="$(getent passwd o3k-network || true)"
      [[ "$network_record" == *":/var/lib/o3k/network:/usr/sbin/nologin" ]] || {
        echo "refusing to reuse an unrelated o3k-network account" >&2
        exit 2
      }
      while read -r group; do
        case "$group" in
          ""|o3k-network) ;;
          *)
            echo "refusing to reuse o3k-network account with unexpected group: $group" >&2
            exit 2
            ;;
        esac
      done < <(id -nG o3k-network | tr ' ' '\n')
    else
      useradd --system --gid o3k-network --home-dir /var/lib/o3k/network --shell /usr/sbin/nologin o3k-network
    fi
  fi
  RUN_USER=o3k
else RUN_USER="$(id -un)"; fi

# The packaged service group that owns the installed backup trust document.
# The installer creates the local system group above, so the local account
# database is authoritative; if it cannot be resolved, only gid 0 is an
# accepted fallback (matching the Rust loader's installed posture).
resolve_o3k_gid() {
  local gid=""
  if command -v getent >/dev/null 2>&1; then
    gid="$(getent group o3k 2>/dev/null | cut -d: -f3 || true)"
  fi
  if [[ ! "$gid" =~ ^[0-9]+$ ]]; then
    gid="$(id -g o3k 2>/dev/null || true)"
  fi
  if [[ "$gid" =~ ^[0-9]+$ ]]; then
    printf '%s' "$gid"
  else
    printf '0'
  fi
}

# Fail-closed validation of an operator-provided trust document. The installer
# never creates or populates this file and carries no key material: it only
# rejects a posture that the loader would refuse or that a service user could
# have written.
#
# Installed system layout: root:o3k 0640 (service-user group read) or
# root:o3k 0600 (root caller). TestLab/custom layout: the invoking user's
# 0600/0640 document, matching the documented non-installed override.
validate_backup_trust_posture() {
  local trust_path="$CONFIG_DIR/backup-trust.json"
  if [[ ! -e "$trust_path" && ! -L "$trust_path" ]]; then
    return 0
  fi
  if [[ -L "$trust_path" || ! -f "$trust_path" ]]; then
    echo "refusing backup trust document that is not a regular file: $trust_path" >&2
    exit 2
  fi
  local uid gid mode
  read -r uid gid mode < <(stat -c '%u %g %a' -- "$trust_path" 2>/dev/null || true)
  [[ "$uid" =~ ^[0-9]+$ && "$gid" =~ ^[0-9]+$ && "$mode" =~ ^[0-7]+$ ]] || {
    echo "backup trust document ownership is unreadable: $trust_path" >&2
    exit 2
  }
  local expected_uid expected_gid
  if [[ $EUID -eq 0 && "$SYSTEM_INSTALL" -eq 1 ]]; then
    expected_uid=0
    expected_gid="$(resolve_o3k_gid)"
  else
    expected_uid="$EUID"
    expected_gid="$(id -g)"
  fi
  if [[ "$uid" -ne "$expected_uid" || "$gid" -ne "$expected_gid" ]]; then
    echo "refusing backup trust document ownership ${uid}:${gid}; expected ${expected_uid}:${expected_gid} (root:o3k for the installed layout): $trust_path" >&2
    exit 2
  fi
  case "$mode" in
    600|640) ;;
    *)
      echo "refusing backup trust document mode 0${mode}; installed posture is 0640 or 0600 with no group/other write or execute: $trust_path" >&2
      exit 2
      ;;
  esac
}

# The installed configuration directory is traversed by the control-plane and
# compute service identities. The documented non-writable mode is root:root
# 0755 (root-owned, no group/other write); a group/world-writable directory
# would let a service user replace the trust document.
validate_config_directory_posture() {
  [[ -e "$CONFIG_DIR" || -L "$CONFIG_DIR" ]] || return 0
  if [[ -L "$CONFIG_DIR" || ! -d "$CONFIG_DIR" ]]; then
    echo "refusing non-directory configuration path: $CONFIG_DIR" >&2
    exit 2
  fi
  local uid gid mode
  read -r uid gid mode < <(stat -c '%u %g %a' -- "$CONFIG_DIR" 2>/dev/null || true)
  [[ "$uid" =~ ^[0-9]+$ && "$mode" =~ ^[0-7]+$ ]] || {
    echo "configuration directory ownership is unreadable: $CONFIG_DIR" >&2
    exit 2
  }
  if [[ "$uid" -ne "$EUID" ]]; then
    echo "refusing configuration directory owned by uid ${uid}; expected uid ${EUID}: $CONFIG_DIR" >&2
    exit 2
  fi
  local permissions=$((8#$mode))
  if (( (permissions & 8#022) != 0 )); then
    echo "refusing group/world-writable configuration directory: $CONFIG_DIR" >&2
    exit 2
  fi
}

validate_backup_trust_posture
validate_config_directory_posture

mark_owned_dir() {
  local path="$1" marker="$1/.o3k-owned"
  if [[ -e "$path" ]]; then
    [[ -d "$path" && ! -L "$path" ]] || { echo "refusing non-directory install path: $path" >&2; exit 2; }
    if [[ -e "$marker" ]]; then
      [[ -f "$marker" && ! -L "$marker" ]] || { echo "refusing invalid ownership marker: $marker" >&2; exit 2; }
      grep -Fqx "o3k-owned-v1 path=$path" "$marker" || { echo "refusing unrecognized ownership marker: $marker" >&2; exit 2; }
    elif [[ -n "$(find "$path" -mindepth 1 -maxdepth 1 -print -quit)" ]]; then
      echo "refusing to claim populated unowned directory: $path" >&2
      exit 2
    else
      printf 'o3k-owned-v1 path=%s\n' "$path" >"$marker"
    fi
  else
    install -d -m 0755 "$path"
    printf 'o3k-owned-v1 path=%s\n' "$path" >"$marker"
  fi
  chmod 0644 "$marker"
}

for path in "$PREFIX/bin" "$PREFIX/share" "$PREFIX/share/o3k"; do
  if [[ -L "$path" ]]; then
    echo "refusing symlink installation path: $path" >&2
    exit 2
  fi
  if [[ -e "$path" && ! -d "$path" ]]; then
    echo "installation child path is not a directory: $path" >&2
    exit 2
  fi
done
install -d -m 0755 "$PREFIX/bin" "$PREFIX/share/o3k"
INSTALL_MANIFEST="$PREFIX/share/o3k/.o3k-installed"
INSTALL_TRANSACTION="${INSTALL_TRANSACTION:-$PREFIX/share/o3k/.o3k-install-transaction}"
o3k_transaction_begin || { echo "invalid interrupted-install transaction marker blocks Early Access admission" >&2; exit 2; }
if [[ -L "$INSTALL_MANIFEST" || ( -e "$INSTALL_MANIFEST" && ! -f "$INSTALL_MANIFEST" ) ]]; then
  echo "refusing invalid installation ownership manifest: $INSTALL_MANIFEST" >&2
  exit 2
fi
manifest_owns() {
  [[ -f "$INSTALL_MANIFEST" ]] && grep -Fqx "$1" "$INSTALL_MANIFEST"
}
transaction_owns() {
  o3k_transaction_owns "$1"
}
if [[ -f "$INSTALL_MANIFEST" ]] && ! grep -Fqx "o3k-installed-v1 prefix=$PREFIX" "$INSTALL_MANIFEST"; then
  echo "refusing unrecognized installation ownership manifest: $INSTALL_MANIFEST" >&2
  exit 2
fi
install_owned_file() {
  local source="$1" destination="$2" relative="$3" mode="$4"
  if [[ -L "$destination" ]]; then
    echo "refusing symlink installation target: $destination" >&2
    exit 2
  fi
  if [[ -e "$destination" ]] && ! manifest_owns "$relative" && ! transaction_owns "$relative"; then
    echo "refusing to overwrite foreign installation file: $destination" >&2
    exit 2
  fi
  install -m "$mode" "$source" "$destination"
}
install_owned_system_file() {
  local source="$1" destination="$2" mode="$3"
  if [[ -e "$destination" || -L "$destination" ]]; then
    [[ -f "$destination" && ! -L "$destination" && -r "$destination" ]] || {
      echo "refusing to overwrite foreign system file: $destination" >&2
      exit 2
    }
    cmp -s "$source" "$destination" || {
      echo "refusing to overwrite foreign system file: $destination" >&2
      exit 2
    }
  fi
  install -m "$mode" "$source" "$destination"
}
COMPUTE_DATA_DIR="$DATA_DIR/compute"
for path in "$DATA_DIR" "$CONFIG_DIR" "$LOG_DIR"; do mark_owned_dir "$path"; done
if [[ "$PROFILE" == libvirt ]]; then mark_owned_dir "$COMPUTE_DATA_DIR"; fi
INSTALLED_FILES=(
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
  share/o3k/release-manifest.json
  share/o3k/SHA256SUMS
  share/o3k/backup-trust.example.json
)
if [[ "$EA_INSTALL" == 1 ]]; then
  INSTALLED_FILES+=(
    bin/o3k-enrollment-issuer
    share/o3k/o3k-enrollment-issuer@.service
    share/o3k/o3k-enrollment-issuer.socket
  )
fi
if [[ "$PROFILE" == libvirt ]]; then
  INSTALLED_FILES+=(
    bin/o3k-compute share/o3k/o3k-compute.service share/o3k/50-o3k-libvirt.rules
    bin/o3k-network share/o3k/o3k-network.service
  )
fi
if [[ "$STORAGE_ENABLED" == 1 ]]; then
  INSTALLED_FILES+=(bin/o3k-storage-bin share/o3k/o3k-storage.service)
fi
O3K_TRANSACTION_ALLOWED_PATHS=("${INSTALLED_FILES[@]}")
if [[ "$EA_INSTALL" == 1 ]]; then
  O3K_TRANSACTION_ALLOWED_PATHS+=(
    "$CONFIG_DIR/o3kd.env" "$CONFIG_DIR/doctor-profile.json"
    "$CONFIG_DIR/admin-openrc" "$CONFIG_DIR/clouds.yaml"
    "$CONFIG_DIR/.o3k-config-files" "$CONFIG_DIR/installation-identity.json"
    "$CONFIG_DIR/installation-local.key" "$CONFIG_DIR/storage/ownership.key"
    "$CONFIG_DIR/storage/o3k-storage.env" "$CONFIG_DIR/storage/controller-client.pem"
    "$CONFIG_DIR/storage/controller-client-key.pem"
    "/etc/systemd/system/o3k-storage.service.d/lvm-devices.conf"
    "/usr/local/libexec/o3k-sync-storage-epoch" "/etc/sudoers.d/o3k-sync-storage-epoch"
  )
fi
o3k_transaction_record_paths
o3k_install_fault() {
  [[ "$EA_INSTALL" == 1 && "${O3K_INSTALL_FAULT_INJECTION:-0}" == 1 && "${O3K_INSTALL_FAULT_PHASE:-}" == "$1" ]] && {
    echo "deterministic installer fault at $1" >&2; exit 97;
  } || true
}
# Interrupted EA transactions must authenticate the already-published
# installation identity before this invocation writes any payload.  The
# existing installed binary is the only authority permitted for this check;
# a partial identity or an invalid binding fails closed before mutation.
if [[ "$EA_INSTALL" == 1 && "$EA_INSTALL_STATE" == interrupted ]]; then
  identity_path="$CONFIG_DIR/installation-identity.json"
  identity_key_path="$CONFIG_DIR/installation-local.key"
  [[ -f "$PREFIX/bin/o3k" && ! -L "$PREFIX/bin/o3k" ]] || {
    echo "interrupted Early Access transaction lacks installed verifier; clean rebuild is required" >&2
    exit 2
  }
  [[ -f "$identity_path" && ! -L "$identity_path" && -f "$identity_key_path" && ! -L "$identity_key_path" ]] || {
    echo "partial Early Access installation identity blocks payload publication" >&2
    exit 2
  }
  "$PREFIX/bin/o3k" installation-local-verify --data-root "$DATA_DIR" || {
    echo "interrupted Early Access installation-local identity verification failed before payload publication" >&2
    exit 1
  }
fi
install_owned_file "$BINARY" "$PREFIX/bin/o3kd" bin/o3kd 0755
install_owned_file "$O3K_BINARY" "$PREFIX/bin/o3k" bin/o3k 0755
if [[ "$EA_INSTALL" == 1 ]]; then
  install_owned_file "$ENROLLMENT_ISSUER_BINARY" "$PREFIX/bin/o3k-enrollment-issuer" bin/o3k-enrollment-issuer 0755
  install_owned_file "$ROOT_DIR/packaging/o3k-enrollment-issuer@.service" \
    "$PREFIX/share/o3k/o3k-enrollment-issuer@.service" \
    share/o3k/o3k-enrollment-issuer@.service 0644
  install_owned_file "$ROOT_DIR/packaging/o3k-enrollment-issuer.socket" \
    "$PREFIX/share/o3k/o3k-enrollment-issuer.socket" \
    share/o3k/o3k-enrollment-issuer.socket 0644
fi
install_owned_file "$ROOT_DIR/packaging/o3kd.service" "$PREFIX/share/o3k/o3kd.service" share/o3k/o3kd.service 0644
for file in reset.sh uninstall.sh diagnose.sh preflight.sh bootstrap-certs.sh bootstrap-testlab.sh; do
  install_owned_file "$ROOT_DIR/packaging/$file" "$PREFIX/share/o3k/$file" "share/o3k/$file" 0755
done
install_owned_file "$ROOT_DIR/scripts/generate-passwords.sh" \
  "$PREFIX/share/o3k/generate-passwords.sh" share/o3k/generate-passwords.sh 0755
# Persists the release-tarball digest that the outer installer verified
# (get-o3k.sh checks it against the authenticated release digest manifest).
# A bundle manifest that already declares a different digest fails closed.
augment_release_manifest() {
  local source="$1" destination="$2" digest="$3"
  python3 - "$source" "$destination" "$digest" <<'PY'
import json
import sys

source, destination, digest = sys.argv[1:4]
try:
    with open(source, encoding="utf-8") as stream:
        value = json.load(stream)
except (OSError, ValueError) as error:
    raise SystemExit(f"O3K installer: release manifest is unreadable: {error}")
if not isinstance(value, dict):
    raise SystemExit("O3K installer: release manifest is not a JSON object")
existing = value.get("release_artifact_sha256")
if existing is not None:
    if not isinstance(existing, str) or existing != digest:
        raise SystemExit(
            "O3K installer: release manifest release_artifact_sha256 does not match the verified release artifact"
        )
else:
    value["release_artifact_sha256"] = digest
with open(destination, "w", encoding="utf-8") as stream:
    json.dump(value, stream, separators=(",", ":"), sort_keys=True)
    stream.write("\n")
PY
}
# Core payload publication is complete before provenance publication.
o3k_install_fault payload-core-complete
# Release-bundle provenance files (issue #617): manifest.json and SHA256SUMS
# sit at the release bundle root (packaging/make-release.sh writes them next
# to bin/) and let `o3k doctor` verify the installed release. Repo-tree/dev
# installs have no release bundle, so the two files are installed and tracked
# in the ownership manifest only when the bundle sources exist.
if [[ -f "$ROOT_DIR/manifest.json" ]]; then
  MANIFEST_SOURCE="$ROOT_DIR/manifest.json"
  if [[ -n "$RELEASE_ARTIFACT_SHA256" ]]; then
    # Keep the temporary manifest inside the root-owned installation prefix
    # (never TMPDIR): the input is a verified release artifact and the
    # augmented copy is installed with root ownership.
    AUGMENTED_MANIFEST="$(mktemp "$PREFIX/share/o3k/.o3k-release-manifest.XXXXXX")"
    augment_release_manifest "$MANIFEST_SOURCE" "$AUGMENTED_MANIFEST" "$RELEASE_ARTIFACT_SHA256" \
      || { echo "cannot persist the verified release artifact digest" >&2; exit 1; }
    MANIFEST_SOURCE="$AUGMENTED_MANIFEST"
  fi
  install_owned_file "$MANIFEST_SOURCE" "$PREFIX/share/o3k/release-manifest.json" \
    share/o3k/release-manifest.json 0644
  o3k_install_fault manifest
  :
fi
if [[ -f "$ROOT_DIR/SHA256SUMS" ]]; then
  install_owned_file "$ROOT_DIR/SHA256SUMS" "$PREFIX/share/o3k/SHA256SUMS" \
    share/o3k/SHA256SUMS 0644
  :
fi
# C1 requires externally supplied signed documents; never synthesize state.
if [[ -f "$PREFIX/share/o3k/release-manifest.json" ]] && python3 - "$PREFIX/share/o3k/release-manifest.json" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as stream: value = json.load(stream)
sys.exit(0 if "installation_policy_authority" in value else 1)
PY
then
  [[ "$PREFIX" == /usr/local ]] || { echo "C1 release requires /usr/local" >&2; exit 1; }
  # Post-install C1 steps always use the INSTALLED binary, never a source-tree
  # or build-directory path: provisioning decisions must come from the release
  # artifact that systemd will start.
  INSTALLED_O3K="$PREFIX/bin/o3k"
  [[ -x "$INSTALLED_O3K" ]] || { echo "installed o3k binary is not executable: $INSTALLED_O3K" >&2; exit 1; }
  if [[ "$C1_PREPARE_ONLY" != 1 ]]; then
    [[ -n "$C1_POLICY_INPUT" && -n "$C1_STATE_INPUT" && -n "$C1_TRUST_INPUT" ]] || {
      cat >&2 <<'JOURNEY'
C1 release requires offline-signed policy/state/trust inputs.
Three-step journey:
  1. Prepare:  sudo packaging/install.sh --c1-prepare-only [--c1-backend sqlite|postgresql]
               creates the recovery parent and per-installation directories
               and prints the unsigned provisioning descriptor for the
               offline signer.
  2. Sign:     take the descriptor to the disconnected offline signer and
               produce the signed policy/state/trust documents bound to it.
  3. Install:  sudo packaging/install.sh --c1-policy POLICY --c1-state STATE --c1-trust TRUST
               (pre-C1 installations additionally pass --c1-migrate, which
               runs the legacy-evidence absence check before NEVER_RECOVERED)
JOURNEY
      exit 2; }
    for input in "$C1_POLICY_INPUT" "$C1_STATE_INPUT" "$C1_TRUST_INPUT"; do [[ -f "$input" && ! -L "$input" ]] || { echo "invalid C1 input: $input" >&2; exit 1; }; done
    install -d -o root -g root -m 0755 /var/lib/o3k-recovery-state /var/lib/o3k-recovery
    install -o root -g o3k -m 0640 "$C1_POLICY_INPUT" /etc/o3k/installation-policy.json
    install -o root -g o3k -m 0640 "$C1_TRUST_INPUT" /etc/o3k/recovery-trust.json
    C1_MODE_FLAG=()
    if [[ "$C1_MIGRATE" == 1 ]]; then C1_MODE_FLAG=(--mode legacy-migration); fi
    "$INSTALLED_O3K" installation-provision --policy "$C1_POLICY_INPUT" --state "$C1_STATE_INPUT" --trust "$C1_TRUST_INPUT" "${C1_MODE_FLAG[@]}"
  fi
fi

# Backup trust template (no key material). Operators copy it to the root-owned
# /etc/o3k/backup-trust.json and replace every placeholder; the loader validates
# the file posture and rejects incomplete or malformed values. The installer
# never creates or populates /etc/o3k/backup-trust.json. If an operator-provided
# document already exists, the installer fails closed unless it is a regular
# file owned by root:o3k (or the invoking user for a custom TestLab config
# directory) with mode 0640 or 0600. The packaged mode is root:o3k 0640,
# because the service user runs as `o3k` and needs the group read bit; a
# root-owned 0600 document is rejected for a non-root caller with
# trust-config-unreadable-by-service-user. The example is capture-only: it names
# the X25519 public key and no private key file. The recovery private key stays
# on the operator/recovery host as 0600 (0400 accepted); `o3k backup verify`
# requires it there. The installer never creates any permissive /etc/o3k
# directory; an existing one must be owned by the installing user (root for a
# system install) and not group/other writable.
install_owned_file "$ROOT_DIR/packaging/backup-trust.example.json" \
  "$PREFIX/share/o3k/backup-trust.example.json" share/o3k/backup-trust.example.json 0644
if [[ "$PROFILE" == libvirt ]]; then
  install_owned_file "$COMPUTE_BINARY" "$PREFIX/bin/o3k-compute" bin/o3k-compute 0755
  install_owned_file "$ROOT_DIR/packaging/o3k-compute.service" "$PREFIX/share/o3k/o3k-compute.service" share/o3k/o3k-compute.service 0644
  install_owned_file "$ROOT_DIR/packaging/50-o3k-libvirt.rules" "$PREFIX/share/o3k/50-o3k-libvirt.rules" share/o3k/50-o3k-libvirt.rules 0644
fi
if [[ "$PROFILE" == libvirt && -n "$NETWORK_BINARY" ]]; then
  install_owned_file "$NETWORK_BINARY" "$PREFIX/bin/o3k-network" bin/o3k-network 0755
  install_owned_file "$ROOT_DIR/packaging/o3k-network.service" "$PREFIX/share/o3k/o3k-network.service" share/o3k/o3k-network.service 0644
  if [[ $EUID -eq 0 ]]; then
    install -d -o o3k-network -g o3k-network -m 0700 "$DATA_DIR/network"
  fi
fi
if [[ "$PROFILE" == libvirt ]]; then
  o3k_install_fault compute-network-payload-complete
fi
if [[ "$EA_INSTALL" == 1 && "$EA_INSTALL_STATE" == fresh ]]; then
  "$PREFIX/bin/o3k" installation-local-provision --data-root "$DATA_DIR" \
    || { echo "Early Access installation-local trust provisioning failed before storage scope admission" >&2; exit 1; }
  o3k_install_fault identity
elif [[ "$EA_INSTALL" == 1 && "$EA_INSTALL_STATE" == completed ]]; then
  "$PREFIX/bin/o3k" installation-local-verify --data-root "$DATA_DIR" \
    || { echo "existing Early Access installation-local trust verification failed before storage scope admission" >&2; exit 1; }
elif [[ "$EA_INSTALL" == 1 && "$EA_INSTALL_STATE" == interrupted ]]; then
  identity_path="$CONFIG_DIR/installation-identity.json"
  identity_key_path="$CONFIG_DIR/installation-local.key"
  if [[ -e "$identity_path" || -e "$identity_key_path" ]]; then
    [[ -f "$identity_path" && ! -L "$identity_path" && -f "$identity_key_path" && ! -L "$identity_key_path" ]] || {
      echo "partial Early Access installation identity blocks storage admission" >&2; exit 2;
    }
    "$PREFIX/bin/o3k" installation-local-verify --data-root "$DATA_DIR" \
      || { echo "interrupted Early Access installation identity verification failed before storage scope admission" >&2; exit 1; }
  else
    # Storage admission deliberately runs before this point and requires the
    # authenticated identity/key.  A transaction interrupted before identity
    # publication is therefore not resumable: restart must use the documented
    # deterministic clean-rebuild procedure, never provision a new identity
    # into an ambiguous existing storage scope.
    echo "interrupted Early Access transaction lacks published authenticated identity; clean rebuild is required" >&2
    exit 2
  fi
fi
if [[ "$STORAGE_ENABLED" == 1 && -n "${O3K_STORAGE_DEVICE:-}" ]]; then
  storage_transaction="$CONFIG_DIR/storage/o3k-storage-transaction"
  installation_id="$(python3 - "$CONFIG_DIR/installation-identity.json" <<'PY'
import json, sys
with open(sys.argv[1], encoding='utf-8') as stream:
    value = json.load(stream)
payload = value.get('payload', {})
print(payload.get('installation_id', ''))
PY
)"
  [[ "$installation_id" =~ ^[A-Za-z0-9._:-]+$ ]] || { echo "invalid installation identity for storage transaction" >&2; exit 2; }
  raw_device="$(readlink -f -- "$O3K_STORAGE_DEVICE")"
  raw_device_properties="$(udevadm info --query=property --name "$raw_device" 2>/dev/null)" || { echo "cannot inspect stable storage-device identity" >&2; exit 2; }
  raw_device_identity="$(awk -F= '/^(ID_SERIAL|ID_WWN)=[^[:space:]]+$/ {print; exit}' <<<"$raw_device_properties")"
  [[ "$raw_device_identity" =~ ^(ID_SERIAL|ID_WWN)=[^[:space:]]+$ ]] || { echo "raw storage device lacks stable identity" >&2; exit 2; }
  [[ -n "$raw_device_identity" ]] || { echo "raw storage device lacks stable identity" >&2; exit 2; }
  if [[ "$EA_INSTALL_STATE" == fresh ]]; then
    [[ ! -e "$storage_transaction" ]] || { echo "fresh storage transaction already exists" >&2; exit 2; }
    install -d -o root -g root -m 0700 "$CONFIG_DIR/storage"
    o3k_write_storage_transaction "$storage_transaction" "$RELEASE_ARTIFACT_SHA256" "$installation_id" "$raw_device" "$O3K_LVM_VOLUME_GROUP" "$O3K_LVM_THIN_POOL" || exit 2
    o3k_update_storage_transaction "$storage_transaction" disk-selected device_identity "$raw_device_identity" || exit 2
  else
    o3k_validate_storage_transaction "$storage_transaction" "$RELEASE_ARTIFACT_SHA256" "$installation_id" "$raw_device" "$O3K_LVM_VOLUME_GROUP" "$O3K_LVM_THIN_POOL" || {
      echo "storage transaction is not an exact authenticated continuation" >&2; exit 2;
    }
    grep -Fxq "device_identity=$raw_device_identity" "$storage_transaction" || { echo "storage device identity changed" >&2; exit 2; }
  fi
  storage_fault_phase() { o3k_install_fault "$1"; }
  storage_phase="$(sed -n 's/^phase=//p' "$storage_transaction")"
  storage_fault_phase disk-selected
  if [[ "$EA_INSTALL_STATE" == interrupted && "$storage_phase" == disk-selected ]]; then
    # No PV UUID was durably bound before the interruption. Any signature or
    # PV now present is therefore unprovable state; never force-overwrite it.
    o3k_check_raw_storage_device "$raw_device" || { echo "unbound or ambiguous storage state at disk-selected; deterministic clean rebuild is required" >&2; exit 2; }
  fi
  if [[ "$storage_phase" == disk-selected ]]; then
    # Recheck at the mutation boundary. Never use --force: a changed or
    # ambiguous device must not be overwritten after initial admission.
    o3k_check_raw_storage_device "$raw_device" || { echo "raw storage device changed before PV publication" >&2; exit 2; }
    pvcreate --yes "$raw_device" >/dev/null || { echo "PV creation failed; storage mutation outcome is unknown" >&2; exit 2; }
    pv_report="$(o3k_lvm_report pvs --readonly --noheadings --options pv_uuid --devices "$raw_device")" || { echo "cannot inspect created storage PV" >&2; exit 2; }
    pv_uuid="$(o3k_lvm_optional_value "$pv_report")" || { echo "created storage PV report is ambiguous" >&2; exit 2; }
    o3k_valid_lvm_uuid "$pv_uuid" || { echo "pvcreate did not produce a native LVM UUID" >&2; exit 2; }
    o3k_update_storage_transaction "$storage_transaction" pv-created pv_uuid "$pv_uuid" || exit 2
    storage_phase=pv-created
    storage_fault_phase pv-created
  fi
  if [[ "$storage_phase" == pv-created ]]; then
    pv_uuid="$(sed -n 's/^pv_uuid=//p' "$storage_transaction")"
    pv_report="$(o3k_lvm_report pvs --readonly --noheadings --options pv_name,vg_name,pv_uuid --devices "$raw_device")" || { echo "cannot inspect transaction PV" >&2; exit 2; }
    [[ "$pv_report" != *$'\n'* ]] || { echo "transaction PV report is ambiguous" >&2; exit 2; }
    read -r pv_name pv_vg pv_observed_uuid pv_extra <<<"$pv_report"
    [[ -z "${pv_extra:-}" && "$pv_name" == "$raw_device" && -z "$pv_vg" && "$pv_observed_uuid" == "$pv_uuid" ]] || { echo "storage PV membership or UUID does not match transaction" >&2; exit 2; }
    o3k_valid_lvm_uuid "$pv_uuid" || { echo "transaction PV UUID is malformed" >&2; exit 2; }
    existing_vg_report="$(o3k_lvm_report vgs --readonly --noheadings --options vg_uuid --select "vg_name=${O3K_LVM_VOLUME_GROUP}")" || { echo "cannot inspect existing storage VG" >&2; exit 2; }
    existing_vg_uuid="$(o3k_lvm_optional_value "$existing_vg_report")" || { echo "existing storage VG report is ambiguous" >&2; exit 2; }
    if [[ -n "$existing_vg_uuid" ]]; then
      echo "existing VG is not durably bound to this transaction; deterministic rebuild is required" >&2
      exit 2
    else
      vgcreate "$O3K_LVM_VOLUME_GROUP" "$raw_device" >/dev/null || { echo "VG creation failed; storage mutation outcome is unknown" >&2; exit 2; }
    fi
    vg_report="$(o3k_lvm_report vgs --readonly --noheadings --options vg_uuid,pv_count --select "vg_name=${O3K_LVM_VOLUME_GROUP}")" || { echo "cannot inspect created storage VG" >&2; exit 2; }
    [[ "$vg_report" != *$'\n'* ]] || { echo "created storage VG report is ambiguous" >&2; exit 2; }
    read -r vg_uuid vg_pv_count vg_extra <<<"$vg_report"
    [[ -z "${vg_extra:-}" && "$vg_pv_count" == 1 ]] || { echo "created storage VG membership is ambiguous" >&2; exit 2; }
    o3k_valid_lvm_uuid "$vg_uuid" || { echo "vgcreate did not produce a native LVM UUID" >&2; exit 2; }
    vg_members_report="$(o3k_lvm_report pvs --readonly --noheadings --options pv_name --select "vg_name=${O3K_LVM_VOLUME_GROUP}")" || { echo "cannot inspect storage VG membership" >&2; exit 2; }
    vg_member="$(o3k_lvm_single_device_path "$vg_members_report")" || { echo "storage VG membership report is ambiguous" >&2; exit 2; }
    [[ "$vg_member" == "$raw_device" ]] || { echo "storage VG does not contain exactly the selected PV" >&2; exit 2; }
    o3k_update_storage_transaction "$storage_transaction" vg-created vg_uuid "$vg_uuid" || exit 2
    storage_phase=vg-created
    storage_fault_phase vg-created
  fi
  if [[ "$storage_phase" == vg-created ]]; then
    vg_uuid="$(sed -n 's/^vg_uuid=//p' "$storage_transaction")"
    vg_report="$(o3k_lvm_report vgs --readonly --noheadings --options vg_uuid,pv_count --select "vg_name=${O3K_LVM_VOLUME_GROUP}")" || { echo "cannot inspect transaction VG" >&2; exit 2; }
    [[ "$vg_report" != *$'\n'* ]] || { echo "transaction VG report is ambiguous" >&2; exit 2; }
    read -r observed_vg_uuid vg_pv_count vg_extra <<<"$vg_report"
    [[ -z "${vg_extra:-}" && "$observed_vg_uuid" == "$vg_uuid" && "$vg_pv_count" == 1 ]] || { echo "storage VG identity or membership does not match transaction" >&2; exit 2; }
    o3k_valid_lvm_uuid "$vg_uuid" || { echo "transaction VG UUID is malformed" >&2; exit 2; }
    vg_members_report="$(o3k_lvm_report pvs --readonly --noheadings --options pv_name --select "vg_name=${O3K_LVM_VOLUME_GROUP}")" || { echo "cannot inspect transaction VG membership" >&2; exit 2; }
    vg_member="$(o3k_lvm_single_device_path "$vg_members_report")" || { echo "transaction VG membership report is ambiguous" >&2; exit 2; }
    [[ "$vg_member" == "$raw_device" ]] || { echo "transaction VG contains unexpected PV membership" >&2; exit 2; }
    existing_pool_report="$(o3k_lvm_report lvs --readonly --noheadings --options lv_uuid --select "vg_name=${O3K_LVM_VOLUME_GROUP} && lv_name=${O3K_LVM_THIN_POOL}")" || { echo "cannot inspect existing thin pool" >&2; exit 2; }
    existing_pool_uuid="$(o3k_lvm_optional_value "$existing_pool_report")" || { echo "existing thin-pool report is ambiguous" >&2; exit 2; }
    if [[ -n "$existing_pool_uuid" ]]; then
      echo "existing thin pool found while transaction is vg-created; refusing ambiguous resume" >&2
      exit 2
    fi
    lvcreate --type thin-pool --zero y --yes -l 90%FREE -n "$O3K_LVM_THIN_POOL" "$O3K_LVM_VOLUME_GROUP" >/dev/null || { echo "thin-pool creation failed; storage mutation outcome is unknown" >&2; exit 2; }
    pool_report="$(o3k_lvm_report lvs --readonly --noheadings --options lv_name,vg_name,lv_uuid,lv_attr --select "vg_name=${O3K_LVM_VOLUME_GROUP}")" || { echo "cannot inspect created thin pool" >&2; exit 2; }
    [[ "$pool_report" != *$'\n'* ]] || { echo "created thin-pool report is ambiguous" >&2; exit 2; }
    read -r observed_pool_name observed_pool_vg pool_uuid pool_attr pool_extra <<<"$pool_report"
    [[ -z "${pool_extra:-}" && "$observed_pool_name" == "$O3K_LVM_THIN_POOL" && "$observed_pool_vg" == "$O3K_LVM_VOLUME_GROUP" && "${pool_attr:0:1}" == t ]] || { echo "created logical volume is not the expected sole thin pool" >&2; exit 2; }
    o3k_valid_lvm_uuid "$pool_uuid" || { echo "lvcreate did not produce a native LVM UUID" >&2; exit 2; }
    o3k_update_storage_transaction "$storage_transaction" pool-created pool_uuid "$pool_uuid" || exit 2
    storage_phase=pool-created
    storage_fault_phase pool-created
  fi
  if [[ "$storage_phase" == pool-created || "$storage_phase" == owned ]]; then
    pv_uuid="$(sed -n 's/^pv_uuid=//p' "$storage_transaction")"
    vg_uuid="$(sed -n 's/^vg_uuid=//p' "$storage_transaction")"
    pool_uuid="$(sed -n 's/^pool_uuid=//p' "$storage_transaction")"
    pv_report="$(o3k_lvm_report pvs --readonly --noheadings --options pv_name,vg_name,pv_uuid --devices "$raw_device")" || { echo "cannot inspect transaction PV" >&2; exit 2; }
    [[ "$pv_report" != *$'\n'* ]] || { echo "transaction PV report is ambiguous" >&2; exit 2; }
    read -r pv_name pv_vg observed_pv_uuid pv_extra <<<"$pv_report"
    [[ -z "${pv_extra:-}" && "$pv_name" == "$raw_device" && "$pv_vg" == "$O3K_LVM_VOLUME_GROUP" && "$observed_pv_uuid" == "$pv_uuid" ]] || { echo "storage PV identity or VG membership does not match transaction" >&2; exit 2; }
    o3k_valid_lvm_uuid "$pv_uuid" || { echo "transaction PV UUID is malformed" >&2; exit 2; }
    vg_report="$(o3k_lvm_report vgs --readonly --noheadings --options vg_uuid,pv_count --select "vg_name=${O3K_LVM_VOLUME_GROUP}")" || { echo "cannot inspect transaction VG" >&2; exit 2; }
    [[ "$vg_report" != *$'\n'* ]] || { echo "transaction VG report is ambiguous" >&2; exit 2; }
    read -r observed_vg_uuid vg_pv_count vg_extra <<<"$vg_report"
    [[ -z "${vg_extra:-}" && "$observed_vg_uuid" == "$vg_uuid" && "$vg_pv_count" == 1 ]] || { echo "storage VG identity or membership does not match transaction" >&2; exit 2; }
    o3k_valid_lvm_uuid "$vg_uuid" || { echo "transaction VG UUID is malformed" >&2; exit 2; }
    vg_members_report="$(o3k_lvm_report pvs --readonly --noheadings --options pv_name --select "vg_name=${O3K_LVM_VOLUME_GROUP}")" || { echo "cannot inspect transaction VG membership" >&2; exit 2; }
    vg_member="$(o3k_lvm_single_device_path "$vg_members_report")" || { echo "transaction VG membership report is ambiguous" >&2; exit 2; }
    [[ "$vg_member" == "$raw_device" ]] || { echo "transaction VG contains unexpected PV membership" >&2; exit 2; }
    pool_report="$(o3k_lvm_report lvs --readonly --noheadings --options lv_name,vg_name,lv_uuid,lv_attr --select "vg_name=${O3K_LVM_VOLUME_GROUP}")" || { echo "cannot inspect transaction thin pool" >&2; exit 2; }
    [[ "$pool_report" != *$'\n'* ]] || { echo "transaction thin-pool report is ambiguous" >&2; exit 2; }
    read -r observed_pool_name observed_pool_vg observed_pool_uuid pool_attr pool_extra <<<"$pool_report"
    [[ -z "${pool_extra:-}" && "$observed_pool_name" == "$O3K_LVM_THIN_POOL" && "$observed_pool_vg" == "$O3K_LVM_VOLUME_GROUP" && "$observed_pool_uuid" == "$pool_uuid" && "${pool_attr:0:1}" == t ]] || { echo "storage thin-pool identity, type, or membership does not match transaction" >&2; exit 2; }
    o3k_valid_lvm_uuid "$pool_uuid" || { echo "transaction thin-pool UUID is malformed" >&2; exit 2; }
  fi
fi
if [[ "$STORAGE_ENABLED" == 1 ]]; then
  # This is needed both when the storage environment is first published and
  # when an interrupted installer resumes after that publication.
  storage_agent_id="$(cat "$TLS_DIR/agent-id")"
  [[ -n "$storage_agent_id" ]] || { echo "storage TLS agent identity is empty" >&2; exit 2; }
  # Provider namespace shared by the executor environment and the LVM scope
  # tags below; both must derive from one value so the executor's
  # ForeignResource validation accepts what the installer claims.
  storage_namespace="o3k"
  install_owned_file "$STORAGE_BINARY" "$PREFIX/bin/o3k-storage-bin" bin/o3k-storage-bin 0755
  install_owned_file "$ROOT_DIR/packaging/o3k-storage.service" "$PREFIX/share/o3k/o3k-storage.service" share/o3k/o3k-storage.service 0644
  o3k_install_fault storage-binaries-complete
  if [[ $EUID -eq 0 ]]; then
    install -d -o root -g root -m 0755 /usr/local/libexec
    install_owned_system_file "$ROOT_DIR/packaging/o3k-sync-storage-epoch" /usr/local/libexec/o3k-sync-storage-epoch 0755
    install_owned_system_file "$ROOT_DIR/packaging/o3k-sync-storage-epoch.sudoers" /etc/sudoers.d/o3k-sync-storage-epoch 0440
    visudo -cf /etc/sudoers.d/o3k-sync-storage-epoch >/dev/null
    test "$(stat -c '%u:%a' /usr/local/libexec/o3k-sync-storage-epoch)" = "0:755"
    test "$(stat -c '%u:%a' /etc/sudoers.d/o3k-sync-storage-epoch)" = "0:440"
    o3k_install_fault storage-helper-config-complete
  fi
  if [[ $EUID -eq 0 ]]; then
    install -d -o root -g root -m 0700 /var/lib/o3k/storage
    install -d -o root -g o3k -m 0750 "$CONFIG_DIR/storage"
    # The bootstrap agent key is compute-owned (root:o3k-compute) and must not
    # be made readable by o3kd.  The storage client uses the same authenticated
    # identity authority, but gets a narrowly scoped copy for group o3k.
    install -o o3k -g o3k -m 0640 "$TLS_DIR/agent.pem" "$CONFIG_DIR/storage/controller-client.pem"
    install -o o3k -g o3k -m 0640 "$TLS_DIR/agent-key.pem" "$CONFIG_DIR/storage/controller-client-key.pem"
    if [[ -e "$CONFIG_DIR/storage/ownership.key" && ( ! -f "$CONFIG_DIR/storage/ownership.key" || -L "$CONFIG_DIR/storage/ownership.key" ) ]]; then
      echo "refusing unsafe storage ownership key" >&2
      exit 2
    fi
    if [[ ! -e "$CONFIG_DIR/storage/ownership.key" ]]; then
      umask 077
      openssl rand -hex 32 >"$CONFIG_DIR/storage/ownership.key"
      chown root:root "$CONFIG_DIR/storage/ownership.key"
      chmod 0600 "$CONFIG_DIR/storage/ownership.key"
    fi
    if [[ "$EA_INSTALL_STATE" == completed ]]; then
      [[ -f "$CONFIG_DIR/storage/ownership.key" && ! -L "$CONFIG_DIR/storage/ownership.key" && -f "$CONFIG_DIR/storage/o3k-storage.env" && ! -L "$CONFIG_DIR/storage/o3k-storage.env" ]] || {
        echo "existing Early Access installation is missing durable storage ownership state" >&2
        exit 2
      }
      [[ "$(stat -c '%u:%g:%a' "$CONFIG_DIR/storage/ownership.key")" == "0:0:600" ]] || {
        echo "existing storage ownership key has unsafe owner/group/mode" >&2
        exit 2
      }
      python3 - "$CONFIG_DIR/.o3k-config-files" "$CONFIG_DIR" <<'PY'
import hashlib, pathlib, re, sys
ledger, root = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
if not ledger.is_file(): raise SystemExit('missing configuration ledger')
rows = {}
for line in ledger.read_text().splitlines():
    parts = line.split('\t')
    if len(parts) != 3 or parts[0] not in ('o3k-config-file-v1', 'o3k-config-file-v2'):
        raise SystemExit('malformed configuration ledger')
    marker, relative, digest = parts
    if relative in rows or not re.fullmatch(r'[0-9a-f]{64}', digest):
        raise SystemExit('malformed configuration ledger')
    if marker == 'o3k-config-file-v2' and relative not in ('storage/o3k-storage.env', 'o3kd.env', 'o3k-compute.env'):
        raise SystemExit('v2 ledger entry is not an epoch configuration')
    rows[relative] = (marker, digest)
for rel in ('installation-identity.json','storage/ownership.key','storage/o3k-storage.env'):
    path = root / rel
    if rel not in rows: raise SystemExit(f'ledger mismatch: {rel}')
    marker, expected = rows[rel]
    content = path.read_bytes()
    if marker == 'o3k-config-file-v2':
        key = (b'O3K_COMPUTE_AGENT_EPOCH=' if rel == 'o3k-compute.env'
               else b'O3K_STORAGE_AGENT_EPOCH=')
        lines = []
        matches = 0
        for line in content.splitlines(keepends=True):
            if line.rstrip(b'\r\n').startswith(key):
                value = line.rstrip(b'\r\n')[len(key):].decode('ascii', 'strict')
                if not re.fullmatch(r'[A-Za-z0-9_-]+', value):
                    raise SystemExit(f'invalid storage epoch: {rel}')
                matches += 1
                line = key + b'<epoch>\n'
            lines.append(line)
        if matches != 1:
            raise SystemExit(f'invalid storage epoch configuration: {rel}')
        content = b''.join(lines)
    digest = hashlib.sha256(content).hexdigest()
    if expected != digest: raise SystemExit(f'ledger mismatch: {rel}')
PY
    fi
    if [[ -f "$CONFIG_DIR/storage/o3k-storage.env" ]] && ! grep -Fqx "O3K_STORAGE_INSTALLATION_ID_FILE=$CONFIG_DIR/installation-identity.json" "$CONFIG_DIR/storage/o3k-storage.env"; then
      echo "existing storage environment lacks the current installation identity binding" >&2
      exit 2
    fi
    # Keep the executor's device access limited to the operator-selected VG;
    # the service's closed device policy otherwise denies all block devices.
    # systemd DeviceAllow does not support path globs, so authorize only the
    # exact PV nodes resolved below. LVM metadata operations use these nodes
    # and /dev/mapper/control; guest/VM attachment never grants the executor
    # broad access to unrelated dm devices.
    # DevicePolicy=closed also hides the physical PV(s) that LVM must open
    # while creating/removing thin LVs. Resolve them from the operator-selected
    # VG rather than allowing all block devices. A VG with no discoverable PV
    # is unsafe to install because the executor would not have a complete,
    # bounded device policy.
    storage_pv_paths="$(pvs --noheadings --options pv_name --select "vg_name=${O3K_LVM_VOLUME_GROUP}" 2>/dev/null | awk 'NF {print $1}')" || {
      echo "storage installer: unable to resolve physical volumes for VG $O3K_LVM_VOLUME_GROUP" >&2
      exit 1
    }
    [[ -n "$storage_pv_paths" ]] || {
      echo "storage installer: configured VG $O3K_LVM_VOLUME_GROUP has no physical volume" >&2
      exit 1
    }
    while IFS= read -r storage_pv_path; do
      [[ "$storage_pv_path" == /dev/* && -b "$storage_pv_path" ]] || {
        echo "storage installer: configured VG resolved an invalid physical volume" >&2
        exit 1
      }
    done <<<"$storage_pv_paths"
    # Thin-pool activation also opens its exact dm mapper nodes. dmsetup does
    # not accept VG/LV syntax on stock Ubuntu 24.04/Debian 12, so ask LVM for
    # the pool's own dm device path (lv_dm_path — never hand-construct a
    # /dev/mapper name: LVM escapes hyphens by doubling them) and resolve the
    # escaped mapper name from that device node. Authorize only this pool plus
    # its data/metadata devices. Tenant thin LVs are created after
    # installation; systemd does not support wildcards in /dev path DeviceAllow
    # entries, so authorize the device-mapper kernel class for those future
    # nodes. The executor still validates every provider reference against
    # this dedicated VG/thin-pool and rejects foreign state.
    storage_pool_path="$(lvs --noheadings --options lv_dm_path --select "vg_name='${O3K_LVM_VOLUME_GROUP}' && lv_name='${O3K_LVM_THIN_POOL}'" 2>/dev/null | awk 'NF {print $1}')" || {
      echo "storage installer: unable to resolve thin-pool device path" >&2
      exit 1
    }
    [[ -n "$storage_pool_path" && -b "$storage_pool_path" ]] || {
      echo "storage installer: configured thin pool is not active" >&2
      exit 1
    }
    storage_pool_mapper="$(dmsetup info --noheadings --columns --options name "$storage_pool_path" 2>/dev/null | awk 'NF {print $1}')" || {
      echo "storage installer: unable to resolve thin-pool mapper device" >&2
      exit 1
    }
    [[ -n "$storage_pool_mapper" ]] || {
      echo "storage installer: configured thin pool is not active" >&2
      exit 1
    }
    # A fresh EA install may claim an untagged, operator-created dedicated VG,
    # but it must never adopt a VG that already contains unrelated operator
    # volumes.  Tags are applied below, so this inventory check is the last
    # fail-closed boundary before any ownership metadata mutation.
    storage_lv_inventory="$(lvs --noheadings --options lv_name,lv_attr --select "vg_name='${O3K_LVM_VOLUME_GROUP}'" 2>/dev/null | awk 'NF {print $1 ":" $2}')" || {
      echo "storage installer: unable to inspect configured VG logical volumes" >&2
      exit 1
    }
    [[ -n "$storage_lv_inventory" ]] || {
      echo "storage installer: configured VG has no logical volume" >&2
      exit 2
    }
    while IFS=: read -r storage_lv_name storage_lv_attr; do
      [[ "$storage_lv_name" == "$O3K_LVM_THIN_POOL" && "$storage_lv_attr" == t* ]] || {
        echo "storage installer: configured VG contains foreign or non-thin-pool logical volume" >&2
        exit 2
      }
    done <<<"$storage_lv_inventory"
    # Claim the operator-selected scope for O3K before the executor starts:
    # the provider's verify_scope rejects any VG/thin pool without these
    # namespace scope tags (ForeignResource) and never tags scope objects
    # itself. The digest matches scope_marker(): HMAC-SHA256 over the
    # installation identity, provider namespace, and scope kind. vgchange/lvchange --addtag is idempotent for an
    # already-present tag; tags are only ever added — never removed — and no
    # other VG/LV is touched.
    # A retry must use the exact durable storage scope selected by the
    # original installation. Refuse to tag a newly selected foreign VG/pool.
    if [[ -f "$CONFIG_DIR/storage/o3k-storage.env" && ! -L "$CONFIG_DIR/storage/o3k-storage.env" ]]; then
      for pair in \
        "O3K_STORAGE_VOLUME_GROUP=$O3K_LVM_VOLUME_GROUP" \
        "O3K_STORAGE_THIN_POOL=$O3K_LVM_THIN_POOL" \
        "O3K_STORAGE_NAMESPACE=$storage_namespace" \
        "O3K_STORAGE_OWNERSHIP_KEY_FILE=$CONFIG_DIR/storage/ownership.key" \
        "O3K_STORAGE_INSTALLATION_ID_FILE=$CONFIG_DIR/installation-identity.json"; do
        key="${pair%%=*}"; expected="${pair#*=}"
        actual="$(awk -F= -v key="$key" '$1 == key {sub(/^[^=]*=/, ""); print; exit}' "$CONFIG_DIR/storage/o3k-storage.env")"
        [[ "$actual" == "$expected" ]] || {
          echo "storage installer: existing storage scope conflicts with selected configuration: $key" >&2
          exit 2
        }
      done
    fi
    storage_scope_hex="$(o3k_storage_scope_digest "$CONFIG_DIR/installation-identity.json" "$CONFIG_DIR/storage/ownership.key" "$storage_namespace" storage)" || {
      echo "storage installer: unable to compute the provider storage scope digest" >&2
      exit 1
    }
    pool_scope_hex="$(o3k_storage_scope_digest "$CONFIG_DIR/installation-identity.json" "$CONFIG_DIR/storage/ownership.key" "$storage_namespace" pool)" || {
      echo "storage installer: unable to compute the provider pool scope digest" >&2
      exit 1
    }
    [[ "$storage_scope_hex" =~ ^[0-9a-f]{64}$ && "$pool_scope_hex" =~ ^[0-9a-f]{64}$ ]] || {
      echo "storage installer: unable to compute valid provider scope digests" >&2
      exit 1
    }
    existing_vg_tags="$(vgs --noheadings --options tags --select "vg_name=${O3K_LVM_VOLUME_GROUP}" 2>/dev/null | tr ',' '\n' | awk 'NF {print $1}')"
    while IFS= read -r existing_tag; do
      [[ -z "$existing_tag" || "$existing_tag" == "o3k_storage_${storage_scope_hex}" ]] || {
        echo "storage installer: selected VG has a conflicting O3K ownership tag" >&2; exit 2;
      }
    done <<<"$existing_vg_tags"
    existing_pool_tags="$(lvs --noheadings --options tags --select "vg_name=${O3K_LVM_VOLUME_GROUP} && lv_name=${O3K_LVM_THIN_POOL}" 2>/dev/null | tr ',' '\n' | awk 'NF {print $1}')"
    while IFS= read -r existing_tag; do
      [[ -z "$existing_tag" || "$existing_tag" == "o3k_pool_${pool_scope_hex}" ]] || {
        echo "storage installer: selected thin pool has a conflicting O3K ownership tag" >&2; exit 2;
      }
    done <<<"$existing_pool_tags"
    # Publish installation-local storage configuration only after the full
    # LVM inventory and ownership-marker admission checks have passed. A
    # rejected foreign-state retry must not leave new O3K configuration.
    if [[ ! -f "$CONFIG_DIR/storage/o3k-storage.env" ]]; then
      umask 077
      printf 'O3K_STORAGE_LISTEN=127.0.0.1:9444\nO3K_STORAGE_JOURNAL=/var/lib/o3k/storage/journal.json\nO3K_STORAGE_AGENT_ID=%s\nO3K_STORAGE_AGENT_EPOCH=1\nO3K_STORAGE_VOLUME_GROUP=%s\nO3K_STORAGE_THIN_POOL=%s\nO3K_STORAGE_NAMESPACE=%s\nO3K_STORAGE_OWNERSHIP_KEY_FILE=%s/storage/ownership.key\nO3K_STORAGE_INSTALLATION_ID_FILE=%s/installation-identity.json\nO3K_STORAGE_TLS_CERT=%s/server.pem\nO3K_STORAGE_TLS_KEY=%s/server-key.pem\nO3K_STORAGE_TLS_CLIENT_CA=%s/ca.pem\nO3K_STORAGE_CONTROLLER_IDENTITY=urn:o3k:compute:agent:%s\n' "$storage_agent_id" "$O3K_LVM_VOLUME_GROUP" "$O3K_LVM_THIN_POOL" "$storage_namespace" "$CONFIG_DIR" "$CONFIG_DIR" "$TLS_DIR" "$TLS_DIR" "$TLS_DIR" "$storage_agent_id" >"$CONFIG_DIR/storage/o3k-storage.env"
      chmod 0600 "$CONFIG_DIR/storage/o3k-storage.env"
    fi
    # Publish the device-policy drop-in only after all foreign-state and
    # ownership admission checks have passed. A rejected invocation must not
    # leave a durable installer-owned systemd file behind.
    install -d -o root -g root -m 0755 /etc/systemd/system/o3k-storage.service.d
    cat > /etc/systemd/system/o3k-storage.service.d/lvm-devices.conf <<EOF
[Service]
EOF
    while IFS= read -r storage_pv_path; do
      printf 'DeviceAllow=%s rw\n' "$storage_pv_path" >> /etc/systemd/system/o3k-storage.service.d/lvm-devices.conf
    done <<<"$storage_pv_paths"
    vgchange --addtag "o3k_storage_${storage_scope_hex}" "$O3K_LVM_VOLUME_GROUP" >/dev/null || {
      echo "storage installer: unable to apply the O3K storage scope tag to VG $O3K_LVM_VOLUME_GROUP" >&2
      exit 1
    }
    lvchange --addtag "o3k_pool_${pool_scope_hex}" "$O3K_LVM_VOLUME_GROUP/$O3K_LVM_THIN_POOL" >/dev/null || {
      echo "storage installer: unable to apply the O3K pool scope tag to $O3K_LVM_VOLUME_GROUP/$O3K_LVM_THIN_POOL" >&2
      exit 1
    }
    o3k_install_fault storage-ownership-config-complete
    o3k_install_fault ownership-tags-before-transaction-record
    if [[ -n "${O3K_STORAGE_DEVICE:-}" && -f "$CONFIG_DIR/storage/o3k-storage-transaction" ]]; then
      o3k_update_storage_transaction "$CONFIG_DIR/storage/o3k-storage-transaction" owned || exit 2
      storage_fault_phase owned
    fi
    # LVM exposes the active pool and its data/metadata LVs as mapper nodes.
    # The thin-pool target name is not itself a device-mapper node; asking for
    # a synthetic "-tpool" path rejects valid active pools on Ubuntu 24.04.
    for storage_mapper in "$storage_pool_mapper" "${storage_pool_mapper}_tdata" "${storage_pool_mapper}_tmeta"; do
      [[ -b "/dev/mapper/$storage_mapper" ]] || {
        echo "storage installer: thin-pool mapper device is unavailable" >&2
        exit 1
      }
      printf 'DeviceAllow=/dev/mapper/%s rw\n' "$storage_mapper" >> /etc/systemd/system/o3k-storage.service.d/lvm-devices.conf
    done
    printf 'DeviceAllow=block-device-mapper rw\n' >> /etc/systemd/system/o3k-storage.service.d/lvm-devices.conf
    chmod 0644 /etc/systemd/system/o3k-storage.service.d/lvm-devices.conf
    systemctl daemon-reload
  fi
fi
MANIFEST_TEMP="$INSTALL_MANIFEST.tmp-$$"
{
  printf 'o3k-installed-v1 prefix=%s\n' "$PREFIX"
  printf '%s\n' "${INSTALLED_FILES[@]}"
} >"$MANIFEST_TEMP"
mv -f -- "$MANIFEST_TEMP" "$INSTALL_MANIFEST"
chmod 0644 "$INSTALL_MANIFEST"
ENV_FILE="$CONFIG_DIR/o3kd.env"
source "$ROOT_DIR/packaging/config-env.sh"
# Verify the previous content ledger before generating passwords or migrating
# any settings. This permits an intentional versioned value update while
# still rejecting operator edits before they can be overwritten.
o3k_verify_config_ledger "$CONFIG_DIR"
O3K_PASSWORD_FILE="$ENV_FILE" \
  O3K_KOLLA_PASSWORD_FILE="${O3K_KOLLA_PASSWORD_FILE:-/etc/kolla/passwords.yml}" \
  bash "$ROOT_DIR/scripts/generate-passwords.sh" --output "$ENV_FILE"
if ! grep -q '^O3K_DATA_DIR=' "$ENV_FILE"; then
  umask 077
  printf 'O3K_DATA_DIR=%q\n' "$DATA_DIR" >>"$ENV_FILE"
  chmod 0600 "$ENV_FILE"
fi
if [[ "$EA_INSTALL" == 1 ]]; then
  command -v pg_lsclusters >/dev/null 2>&1 \
    || { echo "pg_lsclusters is required for Early Access PostgreSQL admission" >&2; exit 1; }
  if ! command -v psql >/dev/null 2>&1 || ! command -v pg_isready >/dev/null 2>&1; then
    echo "PostgreSQL 16 client tools are required for Early Access" >&2
    exit 1
  fi
  clusters="$(pg_lsclusters --no-header 2>/dev/null)" \
    || { echo "cannot inspect PostgreSQL cluster inventory" >&2; exit 1; }
  cluster_count=0
  while read -r version name _port status owner _data_dir _log_file _extra; do
    [[ -n "${version:-}" ]] || continue
    cluster_count=$((cluster_count + 1))
    [[ "$version" == 16 && "$name" == main && "$status" == online \
      && "$owner" == postgres && -z "${extra:-}" ]] || {
      echo "Early Access requires exactly the installer-managed PostgreSQL 16 main cluster" >&2
      exit 1
    }
  done <<<"$clusters"
  [[ "$cluster_count" == 1 ]] || {
    echo "Early Access requires exactly one PostgreSQL cluster; found $cluster_count" >&2
    exit 1
  }
  role_exists="$(runuser -u postgres -- psql -X -d postgres -Atqc \
    "SELECT 1 FROM pg_roles WHERE rolname = 'o3k'")" \
    || { echo "cannot inspect PostgreSQL roles" >&2; exit 1; }
  database_owner="$(runuser -u postgres -- psql -X -d postgres -Atqc \
    "SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = 'o3k'")" \
    || { echo "cannot inspect PostgreSQL databases" >&2; exit 1; }
  if [[ -z "$role_exists" && -z "$database_owner" ]]; then
    runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -d postgres \
      -c 'CREATE ROLE o3k LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION' \
      -c 'CREATE DATABASE o3k OWNER o3k' >/dev/null \
      || { echo "could not create the Early Access PostgreSQL role and database" >&2; exit 1; }
  elif [[ "$role_exists" == 1 && "$database_owner" == o3k ]]; then
    role_flags="$(runuser -u postgres -- psql -X -d postgres -Atqc \
      "SELECT rolsuper::int || ':' || rolcreatedb::int || ':' || rolcreaterole::int FROM pg_roles WHERE rolname = 'o3k'")" \
      || { echo "cannot inspect the O3K PostgreSQL role" >&2; exit 1; }
    [[ "$role_flags" == 0:0:0 ]] || {
      echo "existing O3K PostgreSQL role exceeds the least-privilege contract" >&2
      exit 1
    }
  else
    echo "partial or foreign PostgreSQL O3K role/database state blocks installation" >&2
    exit 1
  fi
  runuser -u o3k -- pg_isready -h /var/run/postgresql -U o3k -d o3k >/dev/null \
    || { echo "the O3K PostgreSQL database is not ready for the service identity" >&2; exit 1; }
  if grep -q '^O3K_DATABASE_BACKEND=' "$ENV_FILE"; then
    grep -qx 'O3K_DATABASE_BACKEND=postgres' "$ENV_FILE" \
      || { echo "existing database backend conflicts with the Early Access profile" >&2; exit 1; }
  else
    printf 'O3K_DATABASE_BACKEND=postgres\n' >>"$ENV_FILE"
  fi
  if grep -q '^O3K_DATABASE_URL=' "$ENV_FILE"; then
    grep -Fqx 'O3K_DATABASE_URL=postgresql://o3k@%2Fvar%2Frun%2Fpostgresql/o3k' "$ENV_FILE" \
      || { echo "existing database URL conflicts with the Early Access profile" >&2; exit 1; }
  else
    printf 'O3K_DATABASE_URL=postgresql://o3k@%%2Fvar%%2Frun%%2Fpostgresql/o3k\n' >>"$ENV_FILE"
  fi
  chmod 0600 "$ENV_FILE"
  identity_path="$CONFIG_DIR/installation-identity.json"
  identity_key_path="$CONFIG_DIR/installation-local.key"
  identity_present=0
  if [[ -e "$identity_path" || -e "$identity_key_path" ]]; then
    [[ -f "$identity_path" && ! -L "$identity_path" && -f "$identity_key_path" && ! -L "$identity_key_path" ]] || {
      echo "Early Access installation identity is partial or unsafe" >&2
      exit 1
    }
    identity_present=1
  fi
  if [[ "$EA_INSTALL_STATE" == completed || "$identity_present" == 1 ]]; then
    "$PREFIX/bin/o3k" installation-local-verify --data-root "$DATA_DIR" \
      || { echo "existing Early Access installation-local trust verification failed" >&2; exit 1; }
  else
    "$PREFIX/bin/o3k" installation-local-provision --data-root "$DATA_DIR" \
      || { echo "Early Access installation-local trust provisioning failed" >&2; exit 1; }
  fi
fi
if [[ "$PROFILE" == libvirt ]]; then
  for file in ca.pem server.pem server-key.pem agent.pem agent-key.pem agent-id agent-fingerprint; do
    [[ -s "$TLS_DIR/$file" ]] || { echo "libvirt TLS bootstrap is incomplete: $TLS_DIR/$file" >&2; exit 2; }
  done
  if [[ $EUID -eq 0 ]]; then
    # bootstrap-certs.sh creates the config dir as root:root 0750. The
    # directory and public certificates are non-secret and readable by both
    # identities; private keys remain
    # separately scoped: o3kd receives only the server key, while
    # o3k-compute receives only the agent key. The shared CA and public
    # certificates are readable by both identities; env files stay root-owned
    # 0600 and are read by systemd as root.
    chgrp root "$CONFIG_DIR"
    chmod 0755 "$CONFIG_DIR"
    chgrp root "$TLS_DIR"
    chmod 0755 "$TLS_DIR"
    for file in ca.pem server.pem server-key.pem; do
      if [[ "$file" == server-key.pem ]]; then
        chgrp o3k "$TLS_DIR/$file"
        chmod 0640 "$TLS_DIR/$file"
      else
        chgrp root "$TLS_DIR/$file"
        chmod 0644 "$TLS_DIR/$file"
      fi
    done
    for file in agent.pem agent-key.pem agent-id agent-fingerprint; do
      if [[ "$file" == agent-key.pem ]]; then
        chgrp o3k-compute "$TLS_DIR/$file"
        chmod 0640 "$TLS_DIR/$file"
      else
        chgrp root "$TLS_DIR/$file"
        chmod 0644 "$TLS_DIR/$file"
      fi
    done
  fi
  if [[ ! -e "$CONFIG_DIR/o3k-compute.env" ]]; then
    umask 077
    printf 'O3K_COMPUTE_DATA_DIR=%q\nO3K_COMPUTE_PROFILE=libvirt\nO3K_COMPUTE_TLS_DIR=%q\nO3K_INSTALL_ROLE=%q\nO3K_CONTROLLER_ENDPOINT=%q\n' "$COMPUTE_DATA_DIR" "$TLS_DIR" "$ROLE" "$CONTROLLER_ENDPOINT" >"$CONFIG_DIR/o3k-compute.env"
    chmod 0600 "$CONFIG_DIR/o3k-compute.env"
  else
    existing_role="$(sed -n 's/^O3K_INSTALL_ROLE=//p' "$CONFIG_DIR/o3k-compute.env" | head -n1 | tr -d "'\"")"
    existing_endpoint="$(sed -n 's/^O3K_CONTROLLER_ENDPOINT=//p' "$CONFIG_DIR/o3k-compute.env" | head -n1 | tr -d "'\"")"
    if [[ -n "$existing_role" && "$existing_role" != "$ROLE" ]]; then
      echo "installer role does not match the existing installation" >&2
      exit 2
    fi
    if [[ -n "$existing_endpoint" && "$existing_endpoint" != "$CONTROLLER_ENDPOINT" ]]; then
      echo "controller endpoint does not match the existing installation" >&2
      exit 2
    fi
  fi
  if [[ -n "$AGENT_ID" && "$(<"$TLS_DIR/agent-id")" != "$AGENT_ID" ]]; then
    echo "requested agent id does not match authenticated TLS identity" >&2
    exit 2
  fi
  # ADR-0146 (docs/adr/ADR-0146-agent-inventory-publication.md): the compute
  # agent publishes Placement disk capacity from the operator's bounded
  # O3K_COMPUTE_MAX_DISK_GB declaration and is intentionally unschedulable
  # (DISK_GB total=0) while it is unset. The packaged install declares 30 GB
  # per host: the bounded o3k-demo-v1 cloud must host the installer's TestLab
  # VM (10 GB flavor) plus at least two user-created VMs — a 10 GB default
  # left the second create unschedulable (Scheduler(NoValidHost), found in the
  # PP.4 campaign). Operators tune per host via docs/CONFIGURATION.md; an
  # operator-pre-set value is preserved.
  if ! grep -q '^O3K_COMPUTE_MAX_DISK_GB=' "$CONFIG_DIR/o3k-compute.env"; then
    umask 077
    printf 'O3K_COMPUTE_MAX_DISK_GB=30\n' >>"$CONFIG_DIR/o3k-compute.env"
    chmod 0600 "$CONFIG_DIR/o3k-compute.env"
  fi
  if [[ $EUID -eq 0 ]]; then
    # Defect 6 (issue #90, clean Debian 12): libvirtd defaults to
    # auth_unix_rw = "polkit" and org.libvirt.unix.manage requires
    # auth_admin_keep, which the session-less o3k service account cannot
    # satisfy (no polkit agent available); the agent then publishes zeroed
    # capabilities and every create 409s. Install a policykit-1 JS rule
    # granting ONLY user o3k the manage action (Debian 12 and Ubuntu 24.04
    # both load /etc/polkit-1/rules.d/*.rules); on hosts with an active
    # auth_unix_rw = "none" (Ubuntu 24.04) polkit is never consulted and the
    # rule is inert. polkitd reloads rules on change; the guarded reload
    # makes it deterministic.
    install -d -m 0755 /etc/polkit-1/rules.d
    install_owned_system_file "$ROOT_DIR/packaging/50-o3k-libvirt.rules" \
      /etc/polkit-1/rules.d/50-o3k-libvirt.rules 0644
    systemctl reload polkitd 2>/dev/null || systemctl reload polkit 2>/dev/null || true
  fi
  # ADR-0086 (docs/adr/ADR-0086-libvirt-profile-fail-closed.md) deliberately
  # blocks the direct libvirt provider at daemon startup
  # (ConfigError::DirectLibvirtProviderUnavailable); the packaged real-libvirt
  # profile therefore runs the agent provider, driven by the local
  # o3k-compute.service over the mTLS control plane bootstrapped above.
  # Listen on 127.0.0.1:18080 like the disposable-testlab path
  # (O3K_LISTEN_ADDR) instead of the default 127.0.0.1:8080; the unit does not
  # hardcode a listen address so this env governs.
  COMPUTE_CLIENT_CA="$TLS_DIR/ca.pem"
  if [[ "$ROLE" == compute ]]; then
    COMPUTE_CLIENT_CA="$CONTROLLER_CA"
  fi
  if [[ "$ROLE" == controller && "$EA_INSTALL" == 1 ]]; then
    # Enrolled compute identities are signed by the root-owned installation
    # issuer, while the local bootstrap agent uses the bootstrap CA. Trust
    # both at the controller listener so both identities use the same
    # authenticated admission path.
    # The public CA bundle is read by the unprivileged o3kd service. Grant
    # directory traversal to its group while keeping the issuer CA subdir
    # itself private (root:root 0700).
    install -d -m 0750 -o root -g o3k "$CONFIG_DIR/ea"
    issuer_ca="$("$PREFIX/bin/o3k-enrollment-issuer" --export-ca)" || die "cannot initialize EA enrollment CA"
    trust_tmp="$(mktemp "$CONFIG_DIR/ea/.compute-client-ca.XXXXXX")"
    chmod 0600 "$trust_tmp"
    cat "$TLS_DIR/ca.pem" >"$trust_tmp"
    printf '\n' >>"$trust_tmp"
    printf '%s\n' "$issuer_ca" >>"$trust_tmp"
    chmod 0644 "$trust_tmp"
    install_owned_system_file "$trust_tmp" "$CONFIG_DIR/ea/compute-client-ca.pem" 0644
    rm -f "$trust_tmp"
    COMPUTE_CLIENT_CA="$CONFIG_DIR/ea/compute-client-ca.pem"
  fi
  agent_authorization="$(<"$TLS_DIR/agent-id")=$FINGERPRINT"
  for authorized in "${AUTHORIZED_AGENTS[@]}"; do
    agent_authorization+=",${authorized}"
  done
  for setting in \
    "O3K_PROVIDER=agent" \
    "O3K_LISTEN_ADDR=127.0.0.1:18080" \
    "O3K_COMPUTE_CONTROL_ENDPOINT=$CONTROLLER_ENDPOINT" \
    "O3K_INSTALL_ROLE=$ROLE" \
    "O3K_CONTROLLER_ENDPOINT=$CONTROLLER_ENDPOINT" \
    "O3K_COMPUTE_SERVER_CERTIFICATE=$TLS_DIR/server.pem" \
    "O3K_COMPUTE_SERVER_PRIVATE_KEY=$TLS_DIR/server-key.pem" \
    "O3K_COMPUTE_CLIENT_CA=$COMPUTE_CLIENT_CA" \
    "O3K_COMPUTE_AUTHORIZED_AGENTS=$agent_authorization"; do
    o3k_upsert_env_setting "$ENV_FILE" "$setting"
  done
  # The remote authenticated listener remains disabled until the enrollment
  # transport amendment is accepted and its orchestration is implemented.
  # Do not expose the full control-plane router on a new network port merely
  # because this controller is an Early Access installation.
  if [[ "$STORAGE_ENABLED" == 1 ]]; then
    for setting in \
      "O3K_STORAGE_ENDPOINT=https://127.0.0.1:9444" \
      "O3K_STORAGE_TLS_CA=$TLS_DIR/ca.pem" \
      "O3K_STORAGE_TLS_CERT=$CONFIG_DIR/storage/controller-client.pem" \
      "O3K_STORAGE_TLS_KEY=$CONFIG_DIR/storage/controller-client-key.pem" \
      "O3K_STORAGE_SERVER_NAME=o3k-control-plane" \
      "O3K_STORAGE_AGENT_ID=$storage_agent_id" \
      "O3K_STORAGE_AGENT_EPOCH=1"; do
      o3k_upsert_env_setting "$ENV_FILE" "$setting"
    done
  fi
  # Only authenticated EA installs have the root-owned issuer socket. C1
  # must never inherit these listener settings from a shared environment.
  if [[ "$EA_INSTALL" == 1 ]]; then
    O3K_ENROLLMENT_SIGNER="${O3K_ENROLLMENT_SIGNER:-/run/o3k/enrollment-issuer.sock}"
    [[ "$O3K_ENROLLMENT_SIGNER" == /* && "$O3K_ENROLLMENT_SIGNER" != *$'\n'* ]] || {
      echo "O3K_ENROLLMENT_SIGNER must be an absolute local issuer socket path" >&2; exit 2;
    }
    for setting in \
      "O3K_ENROLLMENT_LISTEN_ADDR=127.0.0.1:19443" \
      "O3K_ENROLLMENT_SIGNER=$O3K_ENROLLMENT_SIGNER"; do
      o3k_upsert_env_setting "$ENV_FILE" "$setting"
    done
  fi
  # The ADR-0194 remote enrollment management listener stays disabled unless
  # the operator explicitly enables the bounded profile AND supplies the
  # certificate-validated TLS material plus management-network policy. There
  # is no plaintext fallback and no default remote exposure.
  if [[ "$EA_INSTALL" == 1 && "${O3K_EA_REMOTE_ENROLLMENT:-0}" == 1 ]]; then
    : "${O3K_REMOTE_ENROLLMENT_TLS_SERVER_CERTIFICATE:?remote enrollment requires O3K_REMOTE_ENROLLMENT_TLS_SERVER_CERTIFICATE}"
    : "${O3K_REMOTE_ENROLLMENT_TLS_SERVER_PRIVATE_KEY:?remote enrollment requires O3K_REMOTE_ENROLLMENT_TLS_SERVER_PRIVATE_KEY}"
    : "${O3K_REMOTE_ENROLLMENT_TLS_CLIENT_CA:?remote enrollment requires O3K_REMOTE_ENROLLMENT_TLS_CLIENT_CA}"
    [[ "$O3K_REMOTE_ENROLLMENT_TLS_SERVER_CERTIFICATE" == /* && "$O3K_REMOTE_ENROLLMENT_TLS_SERVER_PRIVATE_KEY" == /* && "$O3K_REMOTE_ENROLLMENT_TLS_CLIENT_CA" == /* ]] || {
      echo "remote enrollment TLS paths must be absolute" >&2; exit 2;
    }
    O3K_REMOTE_ENROLLMENT_LISTEN_ADDR="${O3K_REMOTE_ENROLLMENT_LISTEN_ADDR:-0.0.0.0:9443}"
    for setting in \
      "O3K_REMOTE_ENROLLMENT_LISTEN_ADDR=$O3K_REMOTE_ENROLLMENT_LISTEN_ADDR" \
      "O3K_REMOTE_ENROLLMENT_TLS_SERVER_CERTIFICATE=$O3K_REMOTE_ENROLLMENT_TLS_SERVER_CERTIFICATE" \
      "O3K_REMOTE_ENROLLMENT_TLS_SERVER_PRIVATE_KEY=$O3K_REMOTE_ENROLLMENT_TLS_SERVER_PRIVATE_KEY" \
      "O3K_REMOTE_ENROLLMENT_TLS_CLIENT_CA=$O3K_REMOTE_ENROLLMENT_TLS_CLIENT_CA" \
      "O3K_REMOTE_ENROLLMENT_MANAGEMENT_CIDRS=${O3K_REMOTE_ENROLLMENT_MANAGEMENT_CIDRS:-}"; do
      o3k_upsert_env_setting "$ENV_FILE" "$setting"
    done
  fi
  # The compute agent reads its identity from ITS data directory
  # (bins/o3k-compute/src/main.rs: identity_file = data_dir.join("agent-id")),
  # so the identity must be installed there, owned by the compute account —
  # mirroring the disposable-testlab bootstrap. Installing it only under the
  # control data directory leaves the installed agent without an identity and
  # the mTLS registration is always rejected (PermissionDenied). The non-root
  # flow keeps the invoking user's ownership, matching RUN_USER below.
  if [[ $EUID -eq 0 ]]; then
    install -m 0640 -o o3k-compute -g o3k-compute \
      "$TLS_DIR/agent-id" "$COMPUTE_DATA_DIR/agent-id"
  else
    install -m 0640 "$TLS_DIR/agent-id" "$COMPUTE_DATA_DIR/agent-id"
  fi
fi

# Keep a root-owned content ledger for generated configuration and TLS files.
# Purge may remove a file only when its bytes still match the version recorded
# at installation time; operator edits or same-path foreign replacements are
# preserved rather than treated as O3K-owned state.
CONFIG_FILE_LEDGER="$CONFIG_DIR/.o3k-config-files"
config_file_specs=(o3kd.env doctor-profile.json admin-openrc clouds.yaml)
if [[ "$EA_INSTALL" == 1 ]]; then
  config_file_specs+=(installation-identity.json installation-local.key storage/ownership.key storage/o3k-storage.env)
fi
[[ -e "$CONFIG_DIR/o3kd.env.lock" ]] && config_file_specs+=(o3kd.env.lock)
if [[ "$PROFILE" == libvirt ]]; then
  config_file_specs+=(o3k-compute.env tls/ca.pem tls/server.pem tls/server-key.pem \
    tls/agent.pem tls/agent-key.pem tls/agent-id tls/agent-fingerprint)
fi
if [[ "$STORAGE_ENABLED" == 1 ]]; then
  config_file_specs+=(storage/o3k-storage.env storage/controller-client.pem storage/controller-client-key.pem)
fi
# EA identity admission and native storage can independently select the
# storage environment file. Keep the final ownership ledger deterministic and
# reject no valid install merely because both selections include the path.
declare -A config_file_spec_seen=()
unique_config_file_specs=()
for relative in "${config_file_specs[@]}"; do
  [[ -n "${config_file_spec_seen[$relative]:-}" ]] && continue
  config_file_spec_seen[$relative]=1
  unique_config_file_specs+=("$relative")
done
config_file_specs=("${unique_config_file_specs[@]}")
# Client credentials for the public OpenStack CLI (issue #613 §9). Both files
# are derived from the daemon environment on every run; the bootstrap password
# is preserved by generate-passwords.sh, so regeneration never invents a
# second credential source. Identity values mirror the seeded O3K universe
# (crates/o3k-identity/src/lib.rs seed_identity_defaults: user "admin",
# project "admin", domain "Default", region "RegionOne"); the listen address
# follows O3K_LISTEN_ADDR from the env file (libvirt profile:
# 127.0.0.1:18080), falling back to the config default 127.0.0.1:8080
# (crates/o3k-config/src/lib.rs DEFAULT_LISTEN_ADDR).
read_env_scalar() {
  local key="$1"
  awk -F= -v key="$key" '$1 == key {sub(/^[^=]*=/, ""); print}' "$ENV_FILE" \
    | python3 -c '
import ast, json, shlex, sys
key = sys.argv[1]
values = sys.stdin.read().splitlines()
if any(value != values[0] for value in values[1:]):
    raise SystemExit("ambiguous duplicate assignment for " + key)
value = values[0] if values else ""
# Guard: packaging/install.sh writes paths with bash %q, which emits ANSI-C
# $'"'"'...'"'"' quoting when a value contains characters outside the safe set. The
# values read here (bootstrap password, listen address) are generated by
# scripts/generate-passwords.sh with a hex/base64-only charset, so $'"'"'...'"'"'
# can never occur today; if it ever does, fail loudly instead of silently
# misparsing an escaped value into a wrong credential or address.
if value.startswith("$'"'"'"):
    raise SystemExit(
        "unsupported ANSI-C quoted value for " + key + ": not a plain scalar"
    )
quote = None
escaped = False
for index, character in enumerate(value):
    if quote == chr(34) and escaped:
        escaped = False
    elif quote == chr(34) and character == chr(92):
        escaped = True
    elif character in (chr(34), chr(39)):
        quote = None if quote == character else character if quote is None else quote
    elif quote is None and character == chr(35) and index > 0 and value[index - 1].isspace():
        value = value[:index].rstrip()
        break
if len(value) >= 2 and value[0] == value[-1] == chr(34):
    value = json.loads(value)
elif len(value) >= 2 and value[0] == value[-1] == chr(39):
    value = ast.literal_eval(value)
elif chr(92) in value:
    parts = shlex.split(value, posix=True)
    if len(parts) == 1:
        value = parts[0]
print(value, end="")
' "$key"
}
sh_quote() {
  local value="$1"
  value="${value//\'/\'\\\'\'}"
  printf "'%s'" "$value"
}
yaml_quote() {
  local value="$1"
  value="${value//\'/\'\'}"
  printf "'%s'" "$value"
}
CLIENT_PASSWORD="$(read_env_scalar O3K_BOOTSTRAP_PASSWORD)"
[[ -n "$CLIENT_PASSWORD" ]] || { echo "bootstrap password is missing from $ENV_FILE" >&2; exit 2; }
CLIENT_LISTEN_ADDR="$(read_env_scalar O3K_LISTEN_ADDR)"
[[ -n "$CLIENT_LISTEN_ADDR" ]] || CLIENT_LISTEN_ADDR=127.0.0.1:8080
ledger_records() {
  [[ -f "$CONFIG_FILE_LEDGER" ]] || return 1
  awk -F $'\t' -v key="$1" '$1 == "o3k-config-file-v1" && $2 == key { found = 1 } END { exit !found }' \
    "$CONFIG_FILE_LEDGER"
}
# `o3k doctor` runs as the service account and must not infer the database
# profile from the protected daemon environment file. Publish only the
# password-free, schema-validated profile fields it needs. Keep the directory
# traversable by the service group while all credential-bearing files retain
# their existing root-only modes.
if [[ -e "$CONFIG_DIR/doctor-profile.json" || -L "$CONFIG_DIR/doctor-profile.json" ]] \
  && ! ledger_records doctor-profile.json \
  && ! transaction_owns "$CONFIG_DIR/doctor-profile.json"; then
  echo "refusing to overwrite unrecorded doctor profile: $CONFIG_DIR/doctor-profile.json" >&2
  exit 2
fi
if [[ $EUID -eq 0 ]]; then
  install -d -o root -g o3k -m 0750 "$CONFIG_DIR"
  doctor_profile_uid=0
  doctor_profile_gid="$(getent group o3k | cut -d: -f3)"
  [[ "$doctor_profile_gid" =~ ^[0-9]+$ ]] || {
    echo "cannot resolve the installed o3k group for the doctor profile" >&2
    exit 2
  }
  doctor_profile_mode=0640
else
  # Development/user installs run the service as the invoking account and do
  # not create system identities. Keep the projection private to that account.
  install -d -m 0700 "$CONFIG_DIR"
  doctor_profile_uid=-1
  doctor_profile_gid=-1
  doctor_profile_mode=0600
fi
doctor_data_dir="$(read_env_scalar O3K_DATA_DIR)"
[[ "$doctor_data_dir" == "$DATA_DIR" ]] || {
  echo "installed O3K_DATA_DIR differs from the selected data directory" >&2
  exit 2
}
doctor_backend="$(read_env_scalar O3K_DATABASE_BACKEND)"
doctor_database_url="$(read_env_scalar O3K_DATABASE_URL)"
if [[ -z "$doctor_backend" ]]; then
  doctor_backend=sqlite
fi
# Validate before placing any value in the Python argv.  The projection is
# intentionally narrower than the general daemon configuration: accepting an
# arbitrary DSN here would both leak it through process arguments and create a
# doctor authority path the installed profile contract does not support.
case "$doctor_backend" in
  sqlite)
    [[ -z "$doctor_database_url" ]] || {
      echo "SQLite doctor profile cannot contain O3K_DATABASE_URL" >&2
      exit 2
    }
    doctor_database_url=""
    ;;
  postgres)
    [[ "$doctor_database_url" == 'postgresql://o3k@%2Fvar%2Frun%2Fpostgresql/o3k' ]] || {
      echo "unsupported Early Access doctor database URL" >&2
      exit 2
    }
    ;;
  *)
    echo "unsupported doctor database backend" >&2
    exit 2
    ;;
esac
# Validate the values consumed by the installed doctor before creating the
# temporary projection.  Invalid input must leave an existing projection
# untouched.  Numeric IPv4 and IPv6 authorities are accepted; hostnames are
# deliberately not accepted because the runtime authority is a SocketAddr.
python3 - "$CLIENT_LISTEN_ADDR" "$DATA_DIR" "$COMPUTE_DATA_DIR" <<'PY'
import ipaddress
import os
import sys

listen, data_dir, compute_dir = sys.argv[1:]
if any(not value or any(char in value for char in "\r\n\x00") for value in (listen, data_dir, compute_dir)):
    raise SystemExit("doctor projection contains an empty or control-character field")
try:
    host, port = (listen[1:].rsplit("]:", 1) if listen.startswith("[") else listen.rsplit(":", 1))
    if listen.startswith("["):
        if "%" in host:
            raise ValueError
        ipaddress.IPv6Address(host)
    else:
        ipaddress.IPv4Address(host)
    if not port.isascii() or not port.isdecimal() or not 1 <= int(port) <= 65535:
        raise ValueError
except (ValueError, IndexError):
    raise SystemExit("doctor projection listen address must be numeric IPv4/IPv6 with a valid port")
for path in (data_dir, compute_dir):
    parts = path.split("/")[1:]
    if not os.path.isabs(path) or any(part in ("", ".", "..") for part in parts):
        raise SystemExit("doctor projection directory must be an absolute path without dot components")
PY
doctor_provider=""
doctor_compute_data_dir=""
if [[ "$PROFILE" == libvirt ]]; then
  doctor_provider=agent
  doctor_compute_data_dir="$COMPUTE_DATA_DIR"
fi
doctor_profile_tmp="$(mktemp "$CONFIG_DIR/.doctor-profile.XXXXXX")"
python3 - "$doctor_profile_tmp" "$doctor_backend" "$doctor_database_url" "$DATA_DIR" \
  "$CLIENT_LISTEN_ADDR" "$doctor_provider" "$doctor_compute_data_dir" \
  "$doctor_profile_uid" "$doctor_profile_gid" "$doctor_profile_mode" <<'PY'
import json, os, sys
(path, backend, database_url, data_dir, listen_addr, provider, compute_data_dir,
 owner_uid, owner_gid, mode) = sys.argv[1:]
try:
    if backend not in ('sqlite', 'postgres'):
        raise SystemExit('unsupported doctor database backend')
    if backend == 'postgres' and database_url != 'postgresql://o3k@%2Fvar%2Frun%2Fpostgresql/o3k':
        raise SystemExit('unsupported Early Access doctor database URL')
    if backend == 'sqlite' and database_url:
        raise SystemExit('SQLite doctor profile must not contain a database URL')
    profile = {
        'format': 'o3k-doctor-profile-v1',
        'database_backend': backend,
        'data_dir': data_dir,
        'listen_addr': listen_addr,
    }
    if database_url:
        profile['database_url'] = database_url
    if provider:
        profile['provider'] = provider
    if compute_data_dir:
        profile['compute_data_dir'] = compute_data_dir
        profile['compute_health_addr'] = '127.0.0.1:9100'
    with open(path, 'w', encoding='utf-8') as stream:
        json.dump(profile, stream, sort_keys=True, separators=(',', ':'))
        stream.write('\n')
    if int(owner_uid) >= 0:
        os.chown(path, int(owner_uid), int(owner_gid))
    os.chmod(path, int(mode, 8))
    with open(path, 'rb') as stream:
        os.fsync(stream.fileno())
    directory = os.open(os.path.dirname(path), os.O_RDONLY | os.O_DIRECTORY)
    os.fsync(directory)
    os.close(directory)
    os.replace(path, os.path.join(os.path.dirname(path), 'doctor-profile.json'))
    directory = os.open(os.path.dirname(path), os.O_RDONLY | os.O_DIRECTORY)
    os.fsync(directory)
    os.close(directory)
finally:
    if os.path.exists(path):
        os.unlink(path)
PY
# A same-path operator or foreign file is preserved, not overwritten
# (ADR-0112/0139 owned-file semantics): only ledger-recorded files may be
# regenerated, and the ledger verification above already confirmed their
# content.
for client_file in admin-openrc clouds.yaml; do
  if [[ -e "$CONFIG_DIR/$client_file" || -L "$CONFIG_DIR/$client_file" ]] \
    && ! ledger_records "$client_file" \
    && ! transaction_owns "$CONFIG_DIR/$client_file"; then
    echo "refusing to overwrite unrecorded client credential file: $CONFIG_DIR/$client_file" >&2
    exit 2
  fi
done
umask 077
{
  printf 'export OS_AUTH_URL=http://%s/v3\n' "$CLIENT_LISTEN_ADDR"
  printf 'export OS_USERNAME=admin\n'
  printf 'export OS_PASSWORD=%s\n' "$(sh_quote "$CLIENT_PASSWORD")"
  printf 'export OS_PROJECT_NAME=admin\n'
  printf 'export OS_USER_DOMAIN_NAME=Default\n'
  printf 'export OS_PROJECT_DOMAIN_NAME=Default\n'
  printf 'export OS_REGION_NAME=RegionOne\n'
  printf 'export OS_INTERFACE=public\n'
  printf 'export OS_IDENTITY_API_VERSION=3\n'
  # Route the CLI through the generated clouds.yaml (auth + pinned
  # image/network endpoint overrides for the shared-port catalog): with only
  # OS_* env vars, commands that touch the image service fail version
  # discovery at the bare catalog root (recorded as the v0.4.0-rc.3 campaign
  # defect: `openstack server show` could not resolve its image/flavor
  # follow-up). This mirrors the canonical protected bootstrap, which exports
  # OS_CLOUD/OS_CLIENT_CONFIG_FILE alongside OS_*.
  printf 'export OS_CLOUD=o3k-testlab\n'
  printf 'export OS_CLIENT_CONFIG_FILE=%s\n' "$(sh_quote "$CONFIG_DIR/clouds.yaml")"
} >"$CONFIG_DIR/admin-openrc"
chmod 0600 "$CONFIG_DIR/admin-openrc"
{
  printf 'clouds:\n'
  printf '  o3k-testlab:\n'
  printf '    auth:\n'
  printf '      auth_url: http://%s/v3\n' "$CLIENT_LISTEN_ADDR"
  printf '      username: admin\n'
  printf '      password: %s\n' "$(yaml_quote "$CLIENT_PASSWORD")"
  printf '      project_name: admin\n'
  printf '      user_domain_name: Default\n'
  printf '      project_domain_name: Default\n'
  printf '    region_name: RegionOne\n'
  printf '    interface: public\n'
  printf '    identity_api_version: 3\n'
  # The native catalog advertises image/network at the shared-port root, which
  # serves the identity version document; python-openstackclient then reports
  # "does not have any supported versions" (recorded as an RC.1 fresh-host
  # defect). The protected bootstrap carries the same overrides
  # (scripts/bootstrap-disposable-testlab.sh); pin the versioned service roots
  # here so the generated client config works out of the box.
  printf '    image_api_version: "2"\n'
  printf '    image_endpoint_override: http://%s/v2\n' "$CLIENT_LISTEN_ADDR"
  printf '    network_endpoint_override: http://%s/v2.0\n' "$CLIENT_LISTEN_ADDR"
} >"$CONFIG_DIR/clouds.yaml"
chmod 0600 "$CONFIG_DIR/clouds.yaml"
echo "wrote client credentials to $CONFIG_DIR/admin-openrc and $CONFIG_DIR/clouds.yaml"

ledger_tmp="$CONFIG_FILE_LEDGER.tmp-$$"
umask 077
: >"$ledger_tmp"
for relative in "${config_file_specs[@]}"; do
  [[ -f "$CONFIG_DIR/$relative" && ! -L "$CONFIG_DIR/$relative" ]] || {
    echo "configuration file is missing or unsafe: $relative" >&2
    rm -f -- "$ledger_tmp"
    exit 2
  }
  if [[ "$relative" == "storage/o3k-storage.env" || "$relative" == "o3kd.env" || "$relative" == "o3k-compute.env" ]]; then
    epoch_key=O3K_STORAGE_AGENT_EPOCH
    [[ "$relative" == "o3k-compute.env" ]] && epoch_key=O3K_COMPUTE_AGENT_EPOCH
    digest="$(python3 - "$CONFIG_DIR/$relative" "$epoch_key" <<'PY'
from hashlib import sha256
from pathlib import Path
import sys
path, key = Path(sys.argv[1]), sys.argv[2].encode() + b"="
content = path.read_bytes()
lines = []
matches = 0
for line in content.splitlines(keepends=True):
    if line.rstrip(b"\r\n").startswith(key):
        matches += 1
        line = key + b"<epoch>\n"
    lines.append(line)
if matches == 0 and (key == b"O3K_COMPUTE_AGENT_EPOCH=" or path.name == "o3kd.env"):
    lines.append(key + b"<epoch>\n")
elif matches != 1:
    raise SystemExit(f"invalid epoch configuration: {path}")
print(sha256(b"".join(lines)).hexdigest())
PY
)"
    printf 'o3k-config-file-v2\t%s\t%s\n' "$relative" "$digest" >>"$ledger_tmp"
  else
    printf 'o3k-config-file-v1\t%s\t%s\n' "$relative" \
      "$(sha256sum "$CONFIG_DIR/$relative" | awk '{print $1}')" >>"$ledger_tmp"
  fi
done
# PRESERVE records this installer does not own. bootstrap-testlab.sh appends
# testlab-key.pem and testlab-flavor-id to the same ledger; dropping them on
# every re-run would later make purge treat those files as unverified
# operator state and refuse to remove them. Merge the unknown entries back,
# re-verifying their digests against the files exactly like the known ones —
# a mismatch fails closed instead of silently re-owning a modified file. The
# known-file operator-modified refusal above is deliberately unchanged.
declare -A ledger_spec_seen=()
for relative in "${config_file_specs[@]}"; do ledger_spec_seen["$relative"]=1; done
if [[ -f "$CONFIG_FILE_LEDGER" ]]; then
  while IFS=$'\t' read -r marker relative digest extra; do
    [[ -z "${extra:-}" && "$marker" == o3k-config-file-v1 && "$relative" != /* \
      && "$digest" =~ ^[0-9a-f]{64}$ ]] || continue
    [[ -n "${ledger_spec_seen["$relative"]:-}" ]] && continue
    [[ -f "$CONFIG_DIR/$relative" && ! -L "$CONFIG_DIR/$relative" ]] || {
      echo "refusing missing configuration file recorded in ledger: $relative" >&2
      rm -f -- "$ledger_tmp"
      exit 2
    }
    [[ "$(sha256sum "$CONFIG_DIR/$relative" | awk '{print $1}')" == "$digest" ]] || {
      echo "refusing to overwrite operator-modified configuration file: $relative" >&2
      rm -f -- "$ledger_tmp"
      exit 2
    }
    printf 'o3k-config-file-v1\t%s\t%s\n' "$relative" "$digest" >>"$ledger_tmp"
  done <"$CONFIG_FILE_LEDGER"
fi
mv -f -- "$ledger_tmp" "$CONFIG_FILE_LEDGER"
chmod 0600 "$CONFIG_FILE_LEDGER"
o3k_install_fault ownership-ledger-publication
if [[ $EUID -eq 0 && $SYSTEM_INSTALL -eq 1 ]]; then
  chown -R o3k:o3k-compute "$DATA_DIR"
  chown -R o3k:o3k "$LOG_DIR"
  find "$DATA_DIR" -mindepth 1 -maxdepth 1 -type d ! -path "$COMPUTE_DATA_DIR" -exec chmod 0700 {} +
  find "$DATA_DIR" -mindepth 1 -maxdepth 1 -type f -exec chmod 0600 {} +
  # The storage executor runs as root with CAP_SYS_ADMIN but without DAC
  # override. Keep its journal directory root-owned across reinstalls: the
  # recursive controller data chown above would otherwise make mode 0700
  # inaccessible to the executor and prevent it from creating its lock file.
  if [[ "$STORAGE_ENABLED" == 1 && -d "$DATA_DIR/storage" ]]; then
    # The lock file may already exist from the pre-chown service start or a
    # previous launch. Restore ownership for all journal state as well as the
    # directory; changing only the directory leaves a mode-0600 lock owned by
    # o3k, which the constrained root executor cannot reopen without
    # CAP_DAC_OVERRIDE.
    chown -R root:root "$DATA_DIR/storage"
    chmod 0700 "$DATA_DIR/storage"
  fi
  # The network agent state dir has its own identity: restore it after the
  # recursive control-plane chown so the (never-enabled-here) o3k-network
  # unit can write its state once small-edge orchestration enrolls it.
  if [[ "$PROFILE" == libvirt && -n "$NETWORK_BINARY" && -d "$DATA_DIR/network" ]]; then
    chown o3k-network:o3k-network "$DATA_DIR/network"
    chmod 0700 "$DATA_DIR/network"
  fi
  # Keep the QEMU access model through reinstall: the compute subtree stays
  # group-kvm (the setgid bit is restored below), so pre-existing runtime
  # files (base images, overlays, console sinks) remain QEMU-readable after a
  # reset+reinstall cycle instead of being silently chowned to the compute
  # account's group. The fake profile does not create the compute subtree.
  if [[ -d "$COMPUTE_DATA_DIR" ]]; then
    chown -R o3k-compute:kvm "$COMPUTE_DATA_DIR"
    # The agent identity file is compute-private identity material, not QEMU
    # runtime state; restore its compute-primary-group ownership.
    if [[ -f "$COMPUTE_DATA_DIR/agent-id" ]]; then
      chown o3k-compute:o3k-compute "$COMPUTE_DATA_DIR/agent-id"
    fi
  fi
  install_owned_system_file "$ROOT_DIR/packaging/o3kd.service" /etc/systemd/system/o3kd.service 0644
  if [[ "$EA_INSTALL" == 1 ]]; then
    install_owned_system_file "$PREFIX/share/o3k/o3k-enrollment-issuer@.service" \
      /etc/systemd/system/o3k-enrollment-issuer@.service 0644
    install_owned_system_file "$PREFIX/share/o3k/o3k-enrollment-issuer.socket" \
      /etc/systemd/system/o3k-enrollment-issuer.socket 0644
    install -d -m 0750 -o root -g o3k /etc/o3k/ea
  fi
  if [[ "$PROFILE" == libvirt ]]; then
    install_owned_system_file "$ROOT_DIR/packaging/o3k-compute.service" \
      /etc/systemd/system/o3k-compute.service 0644
  fi
  if [[ "$PROFILE" == libvirt && -n "$NETWORK_BINARY" ]]; then
    # Installed but deliberately NOT enabled: the network agent is enrolled
    # by small-edge orchestration through the canonical init/join path
    # (contracts/installer-v1.yaml authority boundary).
    install_owned_system_file "$ROOT_DIR/packaging/o3k-network.service" \
      /etc/systemd/system/o3k-network.service 0644
  fi
  if [[ "$STORAGE_ENABLED" == 1 ]]; then
    install_owned_system_file "$ROOT_DIR/packaging/o3k-storage.service" /etc/systemd/system/o3k-storage.service 0644
  fi
  systemctl daemon-reload
  if [[ "$EA_INSTALL" == 1 && "$C1_PREPARE_ONLY" != 1 ]]; then
    systemctl enable --now o3k-enrollment-issuer.socket
    systemctl is-active --quiet o3k-enrollment-issuer.socket || die "enrollment issuer socket failed to start"
  fi
  if [[ "$C1_PREPARE_ONLY" != 1 ]]; then
    systemctl enable --now o3kd.service
    o3k_install_fault service-activation
  fi
  if [[ "$PROFILE" == libvirt && "$C1_PREPARE_ONLY" != 1 ]]; then
    if [[ "$DEFER_COMPUTE_START" -eq 1 ]]; then
      systemctl enable o3k-compute.service
    else
      systemctl enable --now o3k-compute.service
    fi
  fi
  if [[ "$STORAGE_ENABLED" == 1 && "$C1_PREPARE_ONLY" != 1 ]]; then
    systemctl enable --now o3k-storage.service
  fi
  o3k_install_fault service-activation-decisions
fi
# The runtime access model applies to every root install and mirrors the
# disposable-testlab bootstrap: the QEMU process (primary group kvm) must
# traverse the control data directory to reach the compute overlays
# (execute only, never a directory listing; the durable files stay 0600),
# and the compute data directory must be group-kvm with the setgid bit so
# every overlay, config-drive publication, and console sink created by the
# agent inherits group kvm and stays readable by QEMU. Without this the
# installed libvirt profile fails at domain start with "Cannot access
# storage file ... Permission denied".
if [[ $EUID -eq 0 && "$PROFILE" == libvirt ]]; then
  chmod 0711 "$DATA_DIR"
  # Recursive: on a reset+reinstall the compute subtree may already hold runtime
  # files (base images, overlays) owned by the compute account's primary group;
  # without the recursive re-chown QEMU loses read access to them.
  chown -R o3k-compute:kvm "$COMPUTE_DATA_DIR"
  # The agent identity file is compute-private identity material, not QEMU
  # runtime state; restore its compute-primary-group ownership.
  if [[ -f "$COMPUTE_DATA_DIR/agent-id" ]]; then
    chown o3k-compute:o3k-compute "$COMPUTE_DATA_DIR/agent-id"
  fi
  chmod 2710 "$COMPUTE_DATA_DIR"
  # Pre-create the image-cache overlay chain with group kvm and setgid at
  # every level: the agent creates the leaf qcow2 files with its own primary
  # group when the intermediate directory lacks setgid, and the QEMU process
  # (primary group kvm) must traverse and read them. The console subtree
  # self-manages its group via the agent's explicit 2730/0660 modes.
  install -d -o o3k-compute -g kvm -m 2770 "$COMPUTE_DATA_DIR/image-cache"
  install -d -o o3k-compute -g kvm -m 2770 "$COMPUTE_DATA_DIR/image-cache/overlays"
fi
if [[ "$C1_PREPARE_ONLY" == 1 ]]; then
  if [[ ! -f "$PREFIX/share/o3k/release-manifest.json" ]]; then
    echo "--c1-prepare-only requires an installed release manifest at $PREFIX/share/o3k/release-manifest.json" >&2
    exit 2
  fi
  if ! python3 - "$PREFIX/share/o3k/release-manifest.json" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as stream: value = json.load(stream)
sys.exit(0 if "installation_policy_authority" in value else 1)
PY
  then
    echo "--c1-prepare-only requires a C1 release: installation_policy_authority is missing from the release manifest" >&2
    exit 2
  fi
  if [[ ! -x "$PREFIX/bin/o3k" ]]; then
    echo "--c1-prepare-only requires the installed o3k binary at $PREFIX/bin/o3k" >&2
    exit 2
  fi
  "$PREFIX/bin/o3k" recovery-provision-prepare --data-root "$DATA_DIR" --backend "$C1_BACKEND"
fi
echo "installed o3kd profile=$PROFILE at $PREFIX/bin/o3kd; data=$DATA_DIR; config=$ENV_FILE; user=$RUN_USER"
echo "backup data directory: a non-root $RUN_USER service user resolves $DATA_DIR automatically when it owns that directory (the packaged posture), even though $ENV_FILE is root:root 0600 and unreadable to it; set O3K_DATA_DIR to override"
if [[ -f "$PREFIX/share/o3k/backup-trust.example.json" ]]; then
  if [[ $EUID -eq 0 && "$SYSTEM_INSTALL" -eq 1 ]]; then
    TRUST_POSTURE="root:$RUN_USER 0640 (or root:$RUN_USER 0600 for a root caller)"
  else
    TRUST_POSTURE="0600 (or 0640) owned by $RUN_USER"
  fi
  echo "backup trust template: $PREFIX/share/o3k/backup-trust.example.json (install as $CONFIG_DIR/backup-trust.json with the packaged mode $TRUST_POSTURE; an existing document is validated and the install aborts unless its owner, group and mode match the installed/TestLab posture; replace placeholders; capture uses recipient.x25519_public_key only; keep the X25519 private key on the recovery/operator host as 0600 and set recipient.x25519_private_key_file there for verify; fields: format, site_id, installation_id, profile_id, artifact_signing{key_id, ed25519_public_key}, recipient{key_id, x25519_public_key[, x25519_private_key_file]}, revoked_key_ids, custody{record_id, purpose, key_fingerprint, threshold, custodians, storage_class, expires_at})"
fi
o3k_install_fault completion-marker-before
o3k_transaction_complete
o3k_install_fault completion-marker-after

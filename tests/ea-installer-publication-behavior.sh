#!/usr/bin/env bash
# Behavioral publication tests for the EA installer entry points. Each test
# extracts the actual function/block from packaging/install.sh and executes it
# in an isolated temporary tree to prove symlink/foreign-target preservation
# and interruption-safe atomic publication.
set -Eeuo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALLER="$ROOT/packaging/install.sh"
source "$ROOT/packaging/config-env.sh"
source "$ROOT/packaging/installer-transaction.sh"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/o3k-installer-publication.XXXXXX")"
trap 'rm -rf -- "$WORK"' EXIT
export WORK ROOT
BLOCKS="$WORK/blocks"
mkdir -p "$BLOCKS"
export BLOCKS

fail() {
  echo "EA installer publication behavior: $*" >&2
  exit 1
}

python3 - "$INSTALLER" "$WORK" "$BLOCKS" <<'PY'
from pathlib import Path
import sys

installer = Path(sys.argv[1]).read_text()
work = Path(sys.argv[2])
blocks = Path(sys.argv[3])

lines = installer.splitlines()
functions = [
    'install_owned_file',
    'install_owned_system_file',
    'publish_storage_client_credential',
    'o3k_install_fault',
    'augment_release_manifest',
    'read_env_scalar',
    'ledger_records',
    'sh_quote',
    'yaml_quote',
]
out = []
for name in functions:
    try:
        start = lines.index(f'{name}() {{')
    except ValueError:
        raise SystemExit(f'missing function in install.sh: {name}')
    try:
        end = lines.index('}', start)
    except ValueError:
        raise SystemExit(f'unterminated function in install.sh: {name}')
    out.extend(lines[start:end + 1])
    out.append('')
(work / 'functions.sh').write_text('\n'.join(out) + '\n')


def extract(name, start_marker, end_marker):
    start = installer.index(start_marker)
    end = installer.index(end_marker, start + len(start_marker))
    (blocks / name).write_text(installer[start:end].rstrip() + '\n')


extract(
    'release-manifest-block.sh',
    'if [[ "$RELEASE_BUNDLE" == 1 ]]; then\n  if [[ "$EA_INSTALL" == 1 ]]; then',
    '\nif [[ "$RELEASE_BUNDLE" == 1 ]]; then',
)
extract(
    'installed-manifest-block.sh',
    'o3k_require_publication_parent_chain_safe "$INSTALL_MANIFEST" || {\n'
    '  echo "refusing unsafe installation ownership manifest target parent:',
    '\nENV_FILE="$CONFIG_DIR/o3kd.env"',
)
extract(
    'config-ledger-block.sh',
    'o3k_require_publication_parent_chain_safe "$CONFIG_FILE_LEDGER" || {\n'
    '  echo "refusing unsafe configuration ledger target parent:',
    '\nif [[ $EUID -eq 0 && $SYSTEM_INSTALL -eq 1 ]]; then\n'
    '  chown -R o3k:o3k-compute "$DATA_DIR"',
)
extract(
    'compute-env-block.sh',
    '  compute_env="$CONFIG_DIR/o3k-compute.env"',
    '\n  if [[ $EUID -eq 0 ]]; then\n    # Defect 6 (issue #90, clean Debian 12): libvirtd defaults to',
)
extract(
    'client-credentials-block.sh',
    'for client_file in admin-openrc clouds.yaml; do',
    '\nif [[ -L "$CONFIG_FILE_LEDGER"',
)
extract(
    'compute-client-ca-block.sh',
    '  if [[ "$ROLE" == controller && "$EA_INSTALL" == 1 ]]; then\n    # Enrolled compute identities',
    '\n  agent_authorization=',
)
extract(
    'doctor-profile-block.sh',
    'if [[ -e "$CONFIG_DIR/doctor-profile.json" || -L "$CONFIG_DIR/doctor-profile.json" ]] \\\n'
    '  && ! ledger_records doctor-profile.json \\\n'
    '  && ! transaction_owns "$CONFIG_DIR/doctor-profile.json"; then',
    '\n# A same-path operator or foreign file is preserved',
)
PY

cat >"$WORK/base.sh" <<'EOF'
set -Eeuo pipefail
source "$WORK/functions.sh"
source "$ROOT/packaging/installer-transaction.sh"
source "$ROOT/packaging/config-env.sh"
die() { echo "$*" >&2; exit 1; }
# The behavioral harness isolates system layout details: directory installation
# and o3k group lookup must not depend on the CI host's /etc database.
install() {
  if [[ "${1:-}" == -d ]]; then
    local last="${!#}"
    mkdir -p -- "$last" || return 1
    return 0
  fi
  command install "$@"
}
getent() {
  if [[ "${1:-}" == group && "${2:-}" == o3k ]]; then
    printf 'o3k:x:0:\n'
    return 0
  fi
  command getent "$@"
}
manifest_owns() {
  [[ -n "${INSTALL_MANIFEST:-}" && -f "$INSTALL_MANIFEST" ]] && grep -Fqx "$1" "$INSTALL_MANIFEST"
}
transaction_owns() {
  [[ -n "${INSTALL_TRANSACTION:-}" && -f "$INSTALL_TRANSACTION" ]] && grep -Fqx "path=$1" "$INSTALL_TRANSACTION"
}
EOF

run_success() { # case_dir script
  local case_dir="$1" script="$2" output="$case_dir/output"
  if ! CASE="$case_dir" bash "$script" >"$output" 2>&1; then
    cat "$output" >&2 || true
    fail "expected success: $script"
  fi
}

run_failure() { # case_dir script expected_substring
  local case_dir="$1" script="$2" expected="${3:-}" output="$case_dir/output" status=0
  if CASE="$case_dir" bash "$script" >"$output" 2>&1; then
    status=0
  else
    status=$?
  fi
  if [[ "$status" == 0 ]]; then
    fail "expected rejection: $script"
  fi
  if [[ -n "$expected" ]] && ! grep -Fq -- "$expected" "$output"; then
    cat "$output" >&2 || true
    fail "rejection did not contain '$expected': $script"
  fi
}

run_status() { # case_dir script expected_status
  local case_dir="$1" script="$2" expected="$3" output="$case_dir/output" status=0
  if CASE="$case_dir" bash "$script" >"$output" 2>&1; then
    status=0
  else
    status=$?
  fi
  if [[ "$status" != "$expected" ]]; then
    cat "$output" >&2 || true
    fail "expected status $expected but got $status: $script"
  fi
}

new_case() { # name
  local case_dir="$WORK/$1"
  mkdir -p "$case_dir"
  printf '%s\n' "$case_dir"
}

assert_no_publication_temp() { # directory file_prefix
  local directory="$1" prefix="$2"
  if [[ -n "$(find "$directory" -maxdepth 1 -name "$prefix.tmp-*" -print -quit)" ]]; then
    fail "publication temporary was left behind for $prefix"
  fi
}

# ---------------------------------------------------------------------------
# Owned-file, system-file, and storage-client-credential publication helpers.
# ---------------------------------------------------------------------------
case_dir="$(new_case helper-owned-file)"
cat >"$case_dir/run.sh" <<'EOF'
source "$WORK/base.sh"
PREFIX="$CASE/prefix"
CONFIG_DIR="$CASE/config"
mkdir -p "$PREFIX/share/o3k" "$CONFIG_DIR"
INSTALL_MANIFEST="$PREFIX/share/o3k/.o3k-installed"
INSTALL_TRANSACTION="$PREFIX/share/o3k/.o3k-install-transaction"
printf 'first\n' >"$CASE/source-one"
printf 'second\n' >"$CASE/source-two"
install_owned_file "$CASE/source-one" "$PREFIX/share/o3k/file" share/o3k/file 0640
printf 'o3k-installed-v1 prefix=%s\nshare/o3k/file\n' "$PREFIX" >"$INSTALL_MANIFEST"
install_owned_file "$CASE/source-two" "$PREFIX/share/o3k/file" share/o3k/file 0600
EOF
run_success "$case_dir" "$case_dir/run.sh"
[[ "$(cat "$case_dir/prefix/share/o3k/file")" == 'second' ]]
[[ "$(stat -c '%a' "$case_dir/prefix/share/o3k/file")" == 600 ]]
assert_no_publication_temp "$case_dir/prefix/share/o3k" file

case_dir="$(new_case helper-owned-file-foreign)"
cat >"$case_dir/run.sh" <<'EOF'
source "$WORK/base.sh"
PREFIX="$CASE/prefix"
CONFIG_DIR="$CASE/config"
mkdir -p "$PREFIX/share/o3k" "$CONFIG_DIR"
INSTALL_MANIFEST="$PREFIX/share/o3k/.o3k-installed"
INSTALL_TRANSACTION="$PREFIX/share/o3k/.o3k-install-transaction"
printf 'source\n' >"$CASE/source"
printf 'foreign\n' >"$PREFIX/share/o3k/file"
install_owned_file "$CASE/source" "$PREFIX/share/o3k/file" share/o3k/file 0644
EOF
run_failure "$case_dir" "$case_dir/run.sh" 'refusing to overwrite foreign installation file'
[[ "$(cat "$case_dir/prefix/share/o3k/file")" == 'foreign' ]]
assert_no_publication_temp "$case_dir/prefix/share/o3k" file

case_dir="$(new_case helper-owned-file-symlink)"
cat >"$case_dir/run.sh" <<'EOF'
source "$WORK/base.sh"
PREFIX="$CASE/prefix"
CONFIG_DIR="$CASE/config"
mkdir -p "$PREFIX/share/o3k" "$CONFIG_DIR"
INSTALL_MANIFEST="$PREFIX/share/o3k/.o3k-installed"
INSTALL_TRANSACTION="$PREFIX/share/o3k/.o3k-install-transaction"
printf 'source\n' >"$CASE/source"
printf 'outside\n' >"$CASE/outside"
ln -s "$CASE/outside" "$PREFIX/share/o3k/file"
install_owned_file "$CASE/source" "$PREFIX/share/o3k/file" share/o3k/file 0644
EOF
run_failure "$case_dir" "$case_dir/run.sh" 'refusing symlink installation target'
[[ -L "$case_dir/prefix/share/o3k/file" ]]
[[ "$(cat "$case_dir/outside")" == 'outside' ]]
assert_no_publication_temp "$case_dir/prefix/share/o3k" file

case_dir="$(new_case helper-owned-file-symlink-parent)"
cat >"$case_dir/run.sh" <<'EOF'
source "$WORK/base.sh"
PREFIX="$CASE/prefix"
CONFIG_DIR="$CASE/config"
mkdir -p "$PREFIX/real" "$CONFIG_DIR"
INSTALL_MANIFEST="$PREFIX/share/o3k/.o3k-installed"
INSTALL_TRANSACTION="$PREFIX/share/o3k/.o3k-install-transaction"
ln -s "$PREFIX/real" "$PREFIX/link"
printf 'source\n' >"$CASE/source"
install_owned_file "$CASE/source" "$PREFIX/link/file" link/file 0644
EOF
run_failure "$case_dir" "$case_dir/run.sh" 'refusing unsafe installation target parent'
[[ ! -e "$case_dir/prefix/real/file" ]]

case_dir="$(new_case helper-system-file)"
cat >"$case_dir/run.sh" <<'EOF'
source "$WORK/base.sh"
printf 'unit\n' >"$CASE/source"
mkdir -p "$CASE/system"
install_owned_system_file "$CASE/source" "$CASE/system/unit" 0644
install_owned_system_file "$CASE/source" "$CASE/system/unit" 0644
EOF
run_success "$case_dir" "$case_dir/run.sh"
[[ "$(cat "$case_dir/system/unit")" == 'unit' ]]
[[ "$(stat -c '%a' "$case_dir/system/unit")" == 644 ]]
assert_no_publication_temp "$case_dir/system" unit

case_dir="$(new_case helper-system-file-foreign)"
cat >"$case_dir/run.sh" <<'EOF'
source "$WORK/base.sh"
printf 'unit\n' >"$CASE/source"
mkdir -p "$CASE/system"
printf 'foreign\n' >"$CASE/system/unit"
install_owned_system_file "$CASE/source" "$CASE/system/unit" 0644
EOF
run_failure "$case_dir" "$case_dir/run.sh" 'refusing to overwrite foreign system file'
[[ "$(cat "$case_dir/system/unit")" == 'foreign' ]]
assert_no_publication_temp "$case_dir/system" unit

case_dir="$(new_case helper-system-file-symlink)"
cat >"$case_dir/run.sh" <<'EOF'
source "$WORK/base.sh"
printf 'unit\n' >"$CASE/source"
mkdir -p "$CASE/system"
printf 'outside\n' >"$CASE/outside"
ln -s "$CASE/outside" "$CASE/system/unit"
install_owned_system_file "$CASE/source" "$CASE/system/unit" 0644
EOF
run_failure "$case_dir" "$case_dir/run.sh" 'refusing to overwrite foreign system file'
[[ -L "$case_dir/system/unit" ]]
[[ "$(cat "$case_dir/outside")" == 'outside' ]]
assert_no_publication_temp "$case_dir/system" unit

case_dir="$(new_case helper-credential-preserve)"
cat >"$case_dir/run.sh" <<'EOF'
source "$WORK/base.sh"
PREFIX="$CASE/prefix"
CONFIG_DIR="$CASE/config"
mkdir -p "$CONFIG_DIR/tls" "$CONFIG_DIR/storage"
INSTALL_MANIFEST="$PREFIX/share/o3k/.o3k-installed"
INSTALL_TRANSACTION="$PREFIX/share/o3k/.o3k-install-transaction"
printf 'agent-pem\n' >"$CONFIG_DIR/tls/agent.pem"
printf 'agent-key\n' >"$CONFIG_DIR/tls/agent-key.pem"
printf 'source\n' >"$CONFIG_DIR/tls/agent.pem"
printf 'foreign\n' >"$CONFIG_DIR/storage/controller-client.pem"
EA_INSTALL_STATE=interrupted
if publish_storage_client_credential "$CONFIG_DIR/tls/agent.pem" "$CONFIG_DIR/storage/controller-client.pem"; then
  exit 0
fi
exit 1
EOF
run_failure "$case_dir" "$case_dir/run.sh" 'refusing to overwrite unowned storage client credential'
[[ "$(cat "$case_dir/config/storage/controller-client.pem")" == 'foreign' ]]
assert_no_publication_temp "$case_dir/config/storage" controller-client.pem

case_dir="$(new_case helper-credential-symlink)"
cat >"$case_dir/run.sh" <<'EOF'
source "$WORK/base.sh"
PREFIX="$CASE/prefix"
CONFIG_DIR="$CASE/config"
mkdir -p "$CONFIG_DIR/tls" "$CONFIG_DIR/storage"
INSTALL_MANIFEST="$PREFIX/share/o3k/.o3k-installed"
INSTALL_TRANSACTION="$PREFIX/share/o3k/.o3k-install-transaction"
printf 'agent-pem\n' >"$CONFIG_DIR/tls/agent.pem"
printf 'outside\n' >"$CASE/outside"
ln -s "$CASE/outside" "$CONFIG_DIR/storage/controller-client.pem"
EA_INSTALL_STATE=completed
publish_storage_client_credential "$CONFIG_DIR/tls/agent.pem" "$CONFIG_DIR/storage/controller-client.pem"
EOF
run_failure "$case_dir" "$case_dir/run.sh" 'refusing symlink installation target'
[[ -L "$case_dir/config/storage/controller-client.pem" ]]
[[ "$(cat "$case_dir/outside")" == 'outside' ]]
assert_no_publication_temp "$case_dir/config/storage" controller-client.pem

case_dir="$(new_case helper-credential-rotated)"
cat >"$case_dir/run.sh" <<'EOF'
source "$WORK/base.sh"
PREFIX="$CASE/prefix"
CONFIG_DIR="$CASE/config"
mkdir -p "$CONFIG_DIR/tls" "$CONFIG_DIR/storage"
INSTALL_MANIFEST="$PREFIX/share/o3k/.o3k-installed"
INSTALL_TRANSACTION="$PREFIX/share/o3k/.o3k-install-transaction"
printf 'rotated-agent-pem\n' >"$CONFIG_DIR/tls/agent.pem"
printf 'agent-pem\n' >"$CONFIG_DIR/storage/controller-client.pem"
EA_INSTALL_STATE=completed
publish_storage_client_credential "$CONFIG_DIR/tls/agent.pem" "$CONFIG_DIR/storage/controller-client.pem"
EOF
run_failure "$case_dir" "$case_dir/run.sh" 'refusing to overwrite foreign or rotated storage client credential'
[[ "$(cat "$case_dir/config/storage/controller-client.pem")" == 'agent-pem' ]]
assert_no_publication_temp "$case_dir/config/storage" controller-client.pem

if [[ $EUID -ne 0 ]] || getent group o3k >/dev/null; then
  case_dir="$(new_case helper-credential-success)"
  cat >"$case_dir/run.sh" <<'EOF'
source "$WORK/base.sh"
PREFIX="$CASE/prefix"
CONFIG_DIR="$CASE/config"
mkdir -p "$CONFIG_DIR/tls" "$CONFIG_DIR/storage" "$PREFIX/share/o3k"
INSTALL_MANIFEST="$PREFIX/share/o3k/.o3k-installed"
INSTALL_TRANSACTION="$PREFIX/share/o3k/.o3k-install-transaction"
printf 'agent-pem\n' >"$CONFIG_DIR/tls/agent.pem"
printf 'agent-pem\n' >"$CONFIG_DIR/storage/controller-client.pem"
if [[ $EUID -eq 0 ]]; then
  chown o3k:o3k "$CONFIG_DIR/storage/controller-client.pem"
fi
printf 'path=%s\n' "$CONFIG_DIR/storage/controller-client.pem" >"$INSTALL_TRANSACTION"
EA_INSTALL_STATE=interrupted
publish_storage_client_credential "$CONFIG_DIR/tls/agent.pem" "$CONFIG_DIR/storage/controller-client.pem"
publish_storage_client_credential "$CONFIG_DIR/tls/agent.pem" "$CONFIG_DIR/storage/controller-client.pem"
EOF
  run_success "$case_dir" "$case_dir/run.sh"
  [[ "$(cat "$case_dir/config/storage/controller-client.pem")" == 'agent-pem' ]]
  [[ "$(stat -c '%a' "$case_dir/config/storage/controller-client.pem")" == 640 ]]
  if [[ $EUID -eq 0 ]]; then
    [[ "$(stat -c '%U' "$case_dir/config/storage/controller-client.pem")" == o3k ]]
  fi
  assert_no_publication_temp "$case_dir/config/storage" controller-client.pem
fi

if [[ $EUID -eq 0 ]]; then
  case_dir="$(new_case helper-credential-foreign-target)"
  cat >"$case_dir/run.sh" <<'EOF'
source "$WORK/base.sh"
PREFIX="$CASE/prefix"
CONFIG_DIR="$CASE/config"
mkdir -p "$CONFIG_DIR/tls" "$CONFIG_DIR/storage" "$PREFIX/share/o3k"
INSTALL_MANIFEST="$PREFIX/share/o3k/.o3k-installed"
INSTALL_TRANSACTION="$PREFIX/share/o3k/.o3k-install-transaction"
printf 'agent-pem\n' >"$CONFIG_DIR/tls/agent.pem"
printf 'agent-pem\n' >"$CONFIG_DIR/storage/controller-client.pem"
chown 65534:65534 "$CONFIG_DIR/storage/controller-client.pem"
printf 'path=%s\n' "$CONFIG_DIR/storage/controller-client.pem" >"$INSTALL_TRANSACTION"
EA_INSTALL_STATE=interrupted
publish_storage_client_credential "$CONFIG_DIR/tls/agent.pem" "$CONFIG_DIR/storage/controller-client.pem"
EOF
  run_failure "$case_dir" "$case_dir/run.sh" 'refusing unsafe storage client credential target'
  [[ "$(cat "$case_dir/config/storage/controller-client.pem")" == 'agent-pem' ]]
  [[ "$(stat -c '%u' "$case_dir/config/storage/controller-client.pem")" == 65534 ]]
  assert_no_publication_temp "$case_dir/config/storage" controller-client.pem
fi

# ---------------------------------------------------------------------------
# Release manifest publication entry point.
# ---------------------------------------------------------------------------
case_dir="$(new_case release-manifest-publish)"
cat >"$case_dir/run.sh" <<'EOF'
source "$WORK/base.sh"
PREFIX="$CASE/prefix"
CONFIG_DIR="$CASE/config"
ROOT_DIR="$CASE/root"
mkdir -p "$PREFIX/share/o3k" "$ROOT_DIR"
EA_INSTALL=1
EA_INSTALL_STATE=fresh
RELEASE_ARTIFACT_SHA256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
INSTALL_TRANSACTION="$PREFIX/share/o3k/.o3k-install-transaction"
INSTALL_MANIFEST="$PREFIX/share/o3k/.o3k-installed"
printf '{"profile_id":"o3k-early-access-v1"}\n' >"$ROOT_DIR/manifest.json"
RELEASE_BUNDLE=1
source "$BLOCKS/release-manifest-block.sh"
[[ -z "$AUGMENTED_MANIFEST" ]] || rm -f -- "$AUGMENTED_MANIFEST"
EOF
run_success "$case_dir" "$case_dir/run.sh"
python3 - "$case_dir/prefix/share/o3k/release-manifest.json" <<'PY'
import json, sys
value = json.load(open(sys.argv[1]))
assert value["release_artifact_sha256"] == "a" * 64
PY
assert_no_publication_temp "$case_dir/prefix/share/o3k" release-manifest.json

case_dir="$(new_case release-manifest-foreign)"
cat >"$case_dir/run.sh" <<'EOF'
source "$WORK/base.sh"
PREFIX="$CASE/prefix"
CONFIG_DIR="$CASE/config"
ROOT_DIR="$CASE/root"
mkdir -p "$PREFIX/share/o3k" "$ROOT_DIR"
EA_INSTALL=1
EA_INSTALL_STATE=fresh
RELEASE_ARTIFACT_SHA256=
INSTALL_TRANSACTION="$PREFIX/share/o3k/.o3k-install-transaction"
INSTALL_MANIFEST="$PREFIX/share/o3k/.o3k-installed"
printf '{"profile_id":"o3k-early-access-v1"}\n' >"$ROOT_DIR/manifest.json"
printf 'foreign-manifest\n' >"$PREFIX/share/o3k/release-manifest.json"
RELEASE_BUNDLE=1
source "$BLOCKS/release-manifest-block.sh"
EOF
run_failure "$case_dir" "$case_dir/run.sh" 'refusing to overwrite foreign installation file'
[[ "$(cat "$case_dir/prefix/share/o3k/release-manifest.json")" == 'foreign-manifest' ]]
assert_no_publication_temp "$case_dir/prefix/share/o3k" release-manifest.json

case_dir="$(new_case release-manifest-symlink)"
cat >"$case_dir/run.sh" <<'EOF'
source "$WORK/base.sh"
PREFIX="$CASE/prefix"
CONFIG_DIR="$CASE/config"
ROOT_DIR="$CASE/root"
mkdir -p "$PREFIX/share/o3k" "$ROOT_DIR"
EA_INSTALL=1
EA_INSTALL_STATE=fresh
RELEASE_ARTIFACT_SHA256=
INSTALL_TRANSACTION="$PREFIX/share/o3k/.o3k-install-transaction"
INSTALL_MANIFEST="$PREFIX/share/o3k/.o3k-installed"
printf '{"profile_id":"o3k-early-access-v1"}\n' >"$ROOT_DIR/manifest.json"
printf 'outside\n' >"$CASE/outside"
ln -s "$CASE/outside" "$PREFIX/share/o3k/release-manifest.json"
RELEASE_BUNDLE=1
source "$BLOCKS/release-manifest-block.sh"
EOF
run_failure "$case_dir" "$case_dir/run.sh" 'refusing symlink installation target'
[[ -L "$case_dir/prefix/share/o3k/release-manifest.json" ]]
[[ "$(cat "$case_dir/outside")" == 'outside' ]]
assert_no_publication_temp "$case_dir/prefix/share/o3k" release-manifest.json

for phase in release-manifest-publication-before release-manifest-publication-after; do
  case_dir="$(new_case "release-manifest-$phase")"
  cat >"$case_dir/run.sh" <<'EOF'
source "$WORK/base.sh"
PREFIX="$CASE/prefix"
CONFIG_DIR="$CASE/config"
ROOT_DIR="$CASE/root"
mkdir -p "$PREFIX/share/o3k" "$ROOT_DIR"
EA_INSTALL=1
EA_INSTALL_STATE=fresh
RELEASE_ARTIFACT_SHA256=
INSTALL_TRANSACTION="$PREFIX/share/o3k/.o3k-install-transaction"
INSTALL_MANIFEST="$PREFIX/share/o3k/.o3k-installed"
printf 'share/o3k/release-manifest.json\n' >"$INSTALL_MANIFEST"
printf '{"profile_id":"o3k-early-access-v1"}\n' >"$ROOT_DIR/manifest.json"
printf 'old-manifest\n' >"$PREFIX/share/o3k/release-manifest.json"
RELEASE_BUNDLE=1
source "$BLOCKS/release-manifest-block.sh"
EOF
  O3K_INSTALL_FAULT_INJECTION=1 O3K_INSTALL_FAULT_PHASE="$phase" \
    run_status "$case_dir" "$case_dir/run.sh" 97
  if [[ "$phase" == *-before ]]; then
    [[ "$(cat "$case_dir/prefix/share/o3k/release-manifest.json")" == 'old-manifest' ]]
    compgen -G "$case_dir/prefix/share/o3k/release-manifest.json.tmp-*" >/dev/null \
      || fail "release manifest interruption before publication left no staged temporary"
    if o3k_transaction_reject_publication_temps \
      "$case_dir/prefix/share/o3k/release-manifest.json" 2>/dev/null; then
      fail "orphan release manifest publication temporary was not rejected"
    fi
  else
    python3 - "$case_dir/prefix/share/o3k/release-manifest.json" <<'PY'
import json, sys
assert json.load(open(sys.argv[1]))["profile_id"] == "o3k-early-access-v1"
PY
    assert_no_publication_temp "$case_dir/prefix/share/o3k" release-manifest.json
  fi
done

# ---------------------------------------------------------------------------
# Installed-file ownership manifest publication entry point.
# ---------------------------------------------------------------------------
case_dir="$(new_case installed-manifest-publish)"
cat >"$case_dir/run.sh" <<'EOF'
source "$WORK/base.sh"
EA_INSTALL=1
PREFIX="$CASE/prefix"
mkdir -p "$PREFIX/share/o3k"
INSTALL_MANIFEST="$PREFIX/share/o3k/.o3k-installed"
INSTALLED_FILES=(bin/o3kd share/o3k/o3kd.service)
source "$BLOCKS/installed-manifest-block.sh"
EOF
run_success "$case_dir" "$case_dir/run.sh"
[[ "$(head -n1 "$case_dir/prefix/share/o3k/.o3k-installed")" == "o3k-installed-v1 prefix=$case_dir/prefix" ]]
[[ "$(stat -c '%a' "$case_dir/prefix/share/o3k/.o3k-installed")" == 644 ]]
assert_no_publication_temp "$case_dir/prefix/share/o3k" .o3k-installed

case_dir="$(new_case installed-manifest-symlink)"
cat >"$case_dir/run.sh" <<'EOF'
source "$WORK/base.sh"
EA_INSTALL=1
PREFIX="$CASE/prefix"
mkdir -p "$PREFIX/share/o3k"
INSTALL_MANIFEST="$PREFIX/share/o3k/.o3k-installed"
INSTALLED_FILES=(bin/o3kd)
printf 'outside\n' >"$CASE/outside"
ln -s "$CASE/outside" "$INSTALL_MANIFEST"
source "$BLOCKS/installed-manifest-block.sh"
EOF
run_failure "$case_dir" "$case_dir/run.sh" 'refusing unsafe installation ownership manifest target'
[[ -L "$case_dir/prefix/share/o3k/.o3k-installed" ]]
[[ "$(cat "$case_dir/outside")" == 'outside' ]]
assert_no_publication_temp "$case_dir/prefix/share/o3k" .o3k-installed

for phase in ownership-manifest-publication-before ownership-manifest-publication-after; do
  case_dir="$(new_case "installed-manifest-$phase")"
  cat >"$case_dir/run.sh" <<'EOF'
source "$WORK/base.sh"
EA_INSTALL=1
PREFIX="$CASE/prefix"
mkdir -p "$PREFIX/share/o3k"
INSTALL_MANIFEST="$PREFIX/share/o3k/.o3k-installed"
INSTALLED_FILES=(bin/o3kd)
printf 'old-manifest\n' >"$INSTALL_MANIFEST"
source "$BLOCKS/installed-manifest-block.sh"
EOF
  O3K_INSTALL_FAULT_INJECTION=1 O3K_INSTALL_FAULT_PHASE="$phase" \
    run_status "$case_dir" "$case_dir/run.sh" 97
  if [[ "$phase" == *-before ]]; then
    [[ "$(cat "$case_dir/prefix/share/o3k/.o3k-installed")" == 'old-manifest' ]]
    compgen -G "$case_dir/prefix/share/o3k/.o3k-installed.tmp-*" >/dev/null \
      || fail "installed manifest interruption before publication left no staged temporary"
  else
    grep -Fqx 'bin/o3kd' "$case_dir/prefix/share/o3k/.o3k-installed"
    assert_no_publication_temp "$case_dir/prefix/share/o3k" .o3k-installed
  fi
done

# ---------------------------------------------------------------------------
# Configuration ownership ledger publication entry point.
# ---------------------------------------------------------------------------
ledger_case_script() { # case_dir
  cat >"$1/run.sh" <<'EOF'
source "$WORK/base.sh"
EA_INSTALL=1
PREFIX="$CASE/prefix"
CONFIG_DIR="$CASE/config"
CONFIG_FILE_LEDGER="$CONFIG_DIR/.o3k-config-files"
mkdir -p "$CONFIG_DIR"
config_file_specs=(o3kd.env)
[[ ! -e "$CONFIG_DIR/o3kd.env" ]] || chmod 0600 "$CONFIG_DIR/o3kd.env"
source "$BLOCKS/config-ledger-block.sh"
EOF
  mkdir -p "$1/config"
}

case_dir="$(new_case config-ledger-publish)"
ledger_case_script "$case_dir"
printf 'O3K_DATA_DIR=/var/lib/o3k\n' >"$case_dir/config/o3kd.env"
run_success "$case_dir" "$case_dir/run.sh"
[[ "$(stat -c '%a' "$case_dir/config/.o3k-config-files")" == 600 ]]
grep -Fq $'o3k-config-file-v2\to3kd.env\t' "$case_dir/config/.o3k-config-files"
o3k_verify_config_ledger "$case_dir/config"
assert_no_publication_temp "$case_dir/config" .o3k-config-files

case_dir="$(new_case config-ledger-symlink)"
ledger_case_script "$case_dir"
printf 'O3K_DATA_DIR=/var/lib/o3k\n' >"$case_dir/config/o3kd.env"
printf 'outside\n' >"$case_dir/outside"
ln -s "$case_dir/outside" "$case_dir/config/.o3k-config-files"
run_failure "$case_dir" "$case_dir/run.sh" 'refusing unsafe configuration ledger target'
[[ -L "$case_dir/config/.o3k-config-files" ]]
[[ "$(cat "$case_dir/outside")" == 'outside' ]]
assert_no_publication_temp "$case_dir/config" .o3k-config-files

case_dir="$(new_case config-ledger-missing-target)"
ledger_case_script "$case_dir"
run_failure "$case_dir" "$case_dir/run.sh" 'configuration file is missing or unsafe: o3kd.env'
[[ ! -e "$case_dir/config/.o3k-config-files" ]]
assert_no_publication_temp "$case_dir/config" .o3k-config-files

case_dir="$(new_case config-ledger-operator-edit)"
ledger_case_script "$case_dir"
printf 'O3K_DATA_DIR=/var/lib/o3k\n' >"$case_dir/config/o3kd.env"
printf 'operator\n' >"$case_dir/config/extra.conf"
printf 'o3k-config-file-v1\textra.conf\t%s\n' "$(printf '%064d' 0)" \
  >"$case_dir/config/.o3k-config-files"
cp "$case_dir/config/.o3k-config-files" "$case_dir/old-ledger"
run_failure "$case_dir" "$case_dir/run.sh" 'refusing to overwrite operator-modified configuration file: extra.conf'
cmp -s "$case_dir/old-ledger" "$case_dir/config/.o3k-config-files"
[[ "$(cat "$case_dir/config/extra.conf")" == 'operator' ]]
assert_no_publication_temp "$case_dir/config" .o3k-config-files

case_dir="$(new_case config-ledger-preserve-unknown)"
ledger_case_script "$case_dir"
printf 'O3K_DATA_DIR=/var/lib/o3k\n' >"$case_dir/config/o3kd.env"
printf 'preserved\n' >"$case_dir/config/extra.conf"
printf 'o3k-config-file-v1\textra.conf\t%s\n' \
  "$(sha256sum "$case_dir/config/extra.conf" | awk '{print $1}')" \
  >"$case_dir/config/.o3k-config-files"
run_success "$case_dir" "$case_dir/run.sh"
grep -Fq $'o3k-config-file-v1\textra.conf\t' "$case_dir/config/.o3k-config-files"
grep -Fq $'o3k-config-file-v2\to3kd.env\t' "$case_dir/config/.o3k-config-files"
o3k_verify_config_ledger "$case_dir/config"
assert_no_publication_temp "$case_dir/config" .o3k-config-files

for phase in config-ledger-publication-before config-ledger-publication-after; do
  case_dir="$(new_case "config-ledger-$phase")"
  ledger_case_script "$case_dir"
  printf 'O3K_DATA_DIR=/var/lib/o3k\n' >"$case_dir/config/o3kd.env"
  printf 'old-ledger\n' >"$case_dir/config/.o3k-config-files"
  O3K_INSTALL_FAULT_INJECTION=1 O3K_INSTALL_FAULT_PHASE="$phase" \
    run_status "$case_dir" "$case_dir/run.sh" 97
  if [[ "$phase" == *-before ]]; then
    [[ "$(cat "$case_dir/config/.o3k-config-files")" == 'old-ledger' ]]
    compgen -G "$case_dir/config/.o3k-config-files.tmp-*" >/dev/null \
      || fail "config ledger interruption before publication left no staged temporary"
  else
    grep -Fq $'o3k-config-file-v2\to3kd.env\t' "$case_dir/config/.o3k-config-files"
    assert_no_publication_temp "$case_dir/config" .o3k-config-files
  fi
done

# ---------------------------------------------------------------------------
# Compute environment publication entry point.
# ---------------------------------------------------------------------------
compute_case_script() { # case_dir
  cat >"$1/run.sh" <<'EOF'
source "$WORK/base.sh"
CONFIG_DIR="$CASE/config"
DATA_DIR="$CASE/data"
TLS_DIR="$CONFIG_DIR/tls"
COMPUTE_DATA_DIR="$DATA_DIR/compute"
ROLE=controller
AGENT_ID=
CONTROLLER_ENDPOINT=https://127.0.0.1:50051
PROFILE=libvirt
mkdir -p "$CONFIG_DIR" "$DATA_DIR"
source "$BLOCKS/compute-env-block.sh"
EOF
  mkdir -p "$1/config"
}

case_dir="$(new_case compute-env-publish)"
compute_case_script "$case_dir"
run_success "$case_dir" "$case_dir/run.sh"
[[ "$(stat -c '%a' "$case_dir/config/o3k-compute.env")" == 600 ]]
grep -Fqx 'O3K_COMPUTE_PROFILE=libvirt' "$case_dir/config/o3k-compute.env"
grep -Fqx 'O3K_COMPUTE_MAX_DISK_GB=30' "$case_dir/config/o3k-compute.env"
assert_no_publication_temp "$case_dir/config" o3k-compute.env

case_dir="$(new_case compute-env-symlink)"
compute_case_script "$case_dir"
printf 'outside\n' >"$case_dir/outside"
ln -s "$case_dir/outside" "$case_dir/config/o3k-compute.env"
run_failure "$case_dir" "$case_dir/run.sh" 'refusing non-regular or symlink compute environment'
[[ -L "$case_dir/config/o3k-compute.env" ]]
[[ "$(cat "$case_dir/outside")" == 'outside' ]]
assert_no_publication_temp "$case_dir/config" o3k-compute.env

case_dir="$(new_case compute-env-foreign-role)"
compute_case_script "$case_dir"
printf 'O3K_INSTALL_ROLE=compute\nO3K_CONTROLLER_ENDPOINT=https://127.0.0.1:50051\n' \
  >"$case_dir/config/o3k-compute.env"
cp "$case_dir/config/o3k-compute.env" "$case_dir/old-env"
run_failure "$case_dir" "$case_dir/run.sh" 'installer role does not match the existing installation'
cmp -s "$case_dir/old-env" "$case_dir/config/o3k-compute.env"
assert_no_publication_temp "$case_dir/config" o3k-compute.env

case_dir="$(new_case compute-env-update-preserves)"
compute_case_script "$case_dir"
printf 'O3K_INSTALL_ROLE=controller\nO3K_CONTROLLER_ENDPOINT=https://127.0.0.1:50051\nCUSTOM_SETTING=keep\n' \
  >"$case_dir/config/o3k-compute.env"
run_success "$case_dir" "$case_dir/run.sh"
grep -Fqx 'CUSTOM_SETTING=keep' "$case_dir/config/o3k-compute.env"
grep -Fqx 'O3K_COMPUTE_MAX_DISK_GB=30' "$case_dir/config/o3k-compute.env"
assert_no_publication_temp "$case_dir/config" o3k-compute.env

# ---------------------------------------------------------------------------
# admin-openrc and clouds.yaml publication entry point.
# ---------------------------------------------------------------------------
client_case_script() { # case_dir
  cat >"$1/run.sh" <<'EOF'
source "$WORK/base.sh"
CONFIG_DIR="$CASE/config"
CONFIG_FILE_LEDGER="$CONFIG_DIR/.o3k-config-files"
CLIENT_PASSWORD='s3cr3t-password'
CLIENT_LISTEN_ADDR=127.0.0.1:18080
mkdir -p "$CONFIG_DIR"
source "$BLOCKS/client-credentials-block.sh"
EOF
  mkdir -p "$1/config"
}

case_dir="$(new_case client-credentials-publish)"
client_case_script "$case_dir"
run_success "$case_dir" "$case_dir/run.sh"
[[ "$(stat -c '%a' "$case_dir/config/admin-openrc")" == 600 ]]
[[ "$(stat -c '%a' "$case_dir/config/clouds.yaml")" == 600 ]]
grep -Fqx 'export OS_USERNAME=admin' "$case_dir/config/admin-openrc"
grep -Fqx "      password: 's3cr3t-password'" "$case_dir/config/clouds.yaml"
assert_no_publication_temp "$case_dir/config" admin-openrc
assert_no_publication_temp "$case_dir/config" clouds.yaml

case_dir="$(new_case client-credentials-symlink)"
client_case_script "$case_dir"
printf 'outside\n' >"$case_dir/outside"
ln -s "$case_dir/outside" "$case_dir/config/admin-openrc"
run_failure "$case_dir" "$case_dir/run.sh" 'refusing to overwrite unrecorded client credential file'
[[ -L "$case_dir/config/admin-openrc" ]]
[[ "$(cat "$case_dir/outside")" == 'outside' ]]
[[ ! -e "$case_dir/config/clouds.yaml" ]]

case_dir="$(new_case client-credentials-foreign)"
client_case_script "$case_dir"
printf 'foreign-clouds\n' >"$case_dir/config/clouds.yaml"
run_failure "$case_dir" "$case_dir/run.sh" 'refusing to overwrite unrecorded client credential file'
[[ "$(cat "$case_dir/config/clouds.yaml")" == 'foreign-clouds' ]]
[[ ! -e "$case_dir/config/admin-openrc" ]]

case_dir="$(new_case client-credentials-recorded-update)"
client_case_script "$case_dir"
printf 'old-openrc\n' >"$case_dir/config/admin-openrc"
printf 'old-clouds\n' >"$case_dir/config/clouds.yaml"
printf 'o3k-config-file-v1\tadmin-openrc\t%s\no3k-config-file-v1\tclouds.yaml\t%s\n' \
  "$(sha256sum "$case_dir/config/admin-openrc" | awk '{print $1}')" \
  "$(sha256sum "$case_dir/config/clouds.yaml" | awk '{print $1}')" \
  >"$case_dir/config/.o3k-config-files"
run_success "$case_dir" "$case_dir/run.sh"
grep -Fqx '      auth_url: http://127.0.0.1:18080/v3' "$case_dir/config/clouds.yaml"
grep -Fqx 'export OS_AUTH_URL=http://127.0.0.1:18080/v3' "$case_dir/config/admin-openrc"
assert_no_publication_temp "$case_dir/config" admin-openrc
assert_no_publication_temp "$case_dir/config" clouds.yaml

# ---------------------------------------------------------------------------
# Compute-client CA bundle publication entry point.
# ---------------------------------------------------------------------------
ca_case_script() { # case_dir
  cat >"$1/run.sh" <<'EOF'
source "$WORK/base.sh"
PREFIX="$CASE/prefix"
CONFIG_DIR="$CASE/config"
TLS_DIR="$CONFIG_DIR/tls"
ROLE=controller
EA_INSTALL=1
CONFIG_FILE_LEDGER="$CONFIG_DIR/.o3k-config-files"
mkdir -p "$TLS_DIR" "$PREFIX/bin" "$CONFIG_DIR/ea"
printf 'local-ca\n' >"$TLS_DIR/ca.pem"
cat >"$PREFIX/bin/o3k-enrollment-issuer" <<'ISSUER'
#!/usr/bin/env bash
printf 'issuer-ca\n'
ISSUER
chmod 0755 "$PREFIX/bin/o3k-enrollment-issuer"
source "$BLOCKS/compute-client-ca-block.sh"
EOF
  mkdir -p "$1/config/ea"
}

case_dir="$(new_case compute-client-ca-publish)"
ca_case_script "$case_dir"
run_success "$case_dir" "$case_dir/run.sh"
[[ "$(cat "$case_dir/config/ea/compute-client-ca.pem")" == $'local-ca\n\nissuer-ca' ]]
[[ "$(stat -c '%a' "$case_dir/config/ea/compute-client-ca.pem")" == 644 ]]
assert_no_publication_temp "$case_dir/config/ea" compute-client-ca.pem
cp "$case_dir/config/ea/compute-client-ca.pem" "$case_dir/expected-ca"
run_success "$case_dir" "$case_dir/run.sh"
cmp -s "$case_dir/expected-ca" "$case_dir/config/ea/compute-client-ca.pem"
assert_no_publication_temp "$case_dir/config/ea" compute-client-ca.pem

case_dir="$(new_case compute-client-ca-foreign)"
ca_case_script "$case_dir"
printf 'foreign-ca\n' >"$case_dir/config/ea/compute-client-ca.pem"
cp "$case_dir/config/ea/compute-client-ca.pem" "$case_dir/old-ca"
run_failure "$case_dir" "$case_dir/run.sh" 'refusing to overwrite foreign system file or unable to atomically publish compute client CA bundle'
cmp -s "$case_dir/old-ca" "$case_dir/config/ea/compute-client-ca.pem"
assert_no_publication_temp "$case_dir/config/ea" compute-client-ca.pem

case_dir="$(new_case compute-client-ca-symlink)"
ca_case_script "$case_dir"
printf 'outside\n' >"$case_dir/outside"
ln -s "$case_dir/outside" "$case_dir/config/ea/compute-client-ca.pem"
run_failure "$case_dir" "$case_dir/run.sh" 'refusing to overwrite foreign system file or unable to atomically publish compute client CA bundle'
[[ -L "$case_dir/config/ea/compute-client-ca.pem" ]]
[[ "$(cat "$case_dir/outside")" == 'outside' ]]
assert_no_publication_temp "$case_dir/config/ea" compute-client-ca.pem

# ---------------------------------------------------------------------------
# Doctor profile publication entry point.
# ---------------------------------------------------------------------------
doctor_case_script() { # case_dir
  cat >"$1/run.sh" <<'EOF'
source "$WORK/base.sh"
PREFIX="$CASE/prefix"
CONFIG_DIR="$CASE/config"
DATA_DIR="$CASE/data"
COMPUTE_DATA_DIR="$DATA_DIR/compute"
ENV_FILE="$CONFIG_DIR/o3kd.env"
CONFIG_FILE_LEDGER="$CONFIG_DIR/.o3k-config-files"
INSTALL_TRANSACTION="$PREFIX/share/o3k/.o3k-install-transaction"
EA_INSTALL=1
PROFILE=fake
CLIENT_LISTEN_ADDR="$(cat "$CASE/listen-addr" 2>/dev/null || printf '127.0.0.1:8080')"
mkdir -p "$CONFIG_DIR" "$DATA_DIR" "$PREFIX/share/o3k"
cat >"$ENV_FILE" <<ENV
O3K_DATA_DIR=$DATA_DIR
O3K_DATABASE_BACKEND=sqlite
ENV
source "$BLOCKS/doctor-profile-block.sh"
EOF
  mkdir -p "$1/config"
}

case_dir="$(new_case doctor-profile-publish)"
doctor_case_script "$case_dir"
run_success "$case_dir" "$case_dir/run.sh"
python3 - "$case_dir/config/doctor-profile.json" <<'PY'
import json, os, sys
value = json.load(open(sys.argv[1]))
assert value == {
    "format": "o3k-doctor-profile-v1",
    "database_backend": "sqlite",
    "data_dir": os.path.dirname(os.path.dirname(sys.argv[1])) + "/data",
    "listen_addr": "127.0.0.1:8080",
}
PY
if [[ $EUID -eq 0 ]]; then
  [[ "$(stat -c '%a' "$case_dir/config/doctor-profile.json")" == 640 ]]
else
  [[ "$(stat -c '%a' "$case_dir/config/doctor-profile.json")" == 600 ]]
fi
assert_no_publication_temp "$case_dir/config" doctor-profile.json

case_dir="$(new_case doctor-profile-foreign)"
doctor_case_script "$case_dir"
printf 'foreign-doctor\n' >"$case_dir/config/doctor-profile.json"
cp "$case_dir/config/doctor-profile.json" "$case_dir/old-profile"
run_failure "$case_dir" "$case_dir/run.sh" 'refusing to overwrite unrecorded doctor profile'
cmp -s "$case_dir/old-profile" "$case_dir/config/doctor-profile.json"
assert_no_publication_temp "$case_dir/config" doctor-profile.json

case_dir="$(new_case doctor-profile-symlink)"
doctor_case_script "$case_dir"
printf 'outside\n' >"$case_dir/outside"
ln -s "$case_dir/outside" "$case_dir/config/doctor-profile.json"
run_failure "$case_dir" "$case_dir/run.sh" 'refusing to overwrite unrecorded doctor profile'
[[ -L "$case_dir/config/doctor-profile.json" ]]
[[ "$(cat "$case_dir/outside")" == 'outside' ]]
assert_no_publication_temp "$case_dir/config" doctor-profile.json

case_dir="$(new_case doctor-profile-recorded-update)"
doctor_case_script "$case_dir"
printf 'old-profile\n' >"$case_dir/config/doctor-profile.json"
printf 'o3k-config-file-v1\tdoctor-profile.json\t%s\n' \
  "$(sha256sum "$case_dir/config/doctor-profile.json" | awk '{print $1}')" \
  >"$case_dir/config/.o3k-config-files"
printf '127.0.0.1:9090\n' >"$case_dir/listen-addr"
run_success "$case_dir" "$case_dir/run.sh"
python3 - "$case_dir/config/doctor-profile.json" <<'PY'
import json, sys
value = json.load(open(sys.argv[1]))
assert value["listen_addr"] == "127.0.0.1:9090"
assert value["format"] == "o3k-doctor-profile-v1"
PY
assert_no_publication_temp "$case_dir/config" doctor-profile.json

case_dir="$(new_case doctor-profile-invalid-input-preserved)"
doctor_case_script "$case_dir"
printf 'old-profile\n' >"$case_dir/config/doctor-profile.json"
printf 'o3k-config-file-v1\tdoctor-profile.json\t%s\n' \
  "$(sha256sum "$case_dir/config/doctor-profile.json" | awk '{print $1}')" \
  >"$case_dir/config/.o3k-config-files"
cp "$case_dir/config/doctor-profile.json" "$case_dir/old-profile"
printf 'not-an-address\n' >"$case_dir/listen-addr"
run_failure "$case_dir" "$case_dir/run.sh" 'doctor projection listen address must be numeric IPv4/IPv6 with a valid port'
cmp -s "$case_dir/old-profile" "$case_dir/config/doctor-profile.json"
assert_no_publication_temp "$case_dir/config" doctor-profile.json

# ---------------------------------------------------------------------------
# Publication posture hardening: symlinked/writable parents, writable/foreign
# targets, and targets changed after staging.
# ---------------------------------------------------------------------------
case_dir="$(new_case helper-owned-file-world-writable-target)"
cat >"$case_dir/run.sh" <<'EOF'
source "$WORK/base.sh"
PREFIX="$CASE/prefix"
CONFIG_DIR="$CASE/config"
mkdir -p "$PREFIX/share/o3k" "$CONFIG_DIR"
INSTALL_MANIFEST="$PREFIX/share/o3k/.o3k-installed"
INSTALL_TRANSACTION="$PREFIX/share/o3k/.o3k-install-transaction"
printf 'share/o3k/file\n' >"$INSTALL_MANIFEST"
printf 'source\n' >"$CASE/source"
printf 'old\n' >"$PREFIX/share/o3k/file"
chmod 0666 "$PREFIX/share/o3k/file"
install_owned_file "$CASE/source" "$PREFIX/share/o3k/file" share/o3k/file 0644
EOF
run_failure "$case_dir" "$case_dir/run.sh" 'refusing unsafe installation target'
[[ "$(cat "$case_dir/prefix/share/o3k/file")" == 'old' ]]
[[ "$(stat -c '%a' "$case_dir/prefix/share/o3k/file")" == 666 ]]
assert_no_publication_temp "$case_dir/prefix/share/o3k" file

case_dir="$(new_case helper-owned-file-hardlink-target)"
cat >"$case_dir/run.sh" <<'EOF'
source "$WORK/base.sh"
PREFIX="$CASE/prefix"
CONFIG_DIR="$CASE/config"
mkdir -p "$PREFIX/share/o3k" "$CONFIG_DIR"
INSTALL_MANIFEST="$PREFIX/share/o3k/.o3k-installed"
INSTALL_TRANSACTION="$PREFIX/share/o3k/.o3k-install-transaction"
printf 'share/o3k/file\n' >"$INSTALL_MANIFEST"
printf 'source\n' >"$CASE/source"
printf 'old\n' >"$PREFIX/share/o3k/file"
ln "$PREFIX/share/o3k/file" "$PREFIX/share/o3k/file-alias"
install_owned_file "$CASE/source" "$PREFIX/share/o3k/file" share/o3k/file 0644
EOF
run_failure "$case_dir" "$case_dir/run.sh" 'refusing unsafe installation target'
[[ "$(cat "$case_dir/prefix/share/o3k/file")" == 'old' ]]
[[ "$(cat "$case_dir/prefix/share/o3k/file-alias")" == 'old' ]]
[[ "$(stat -c '%h' "$case_dir/prefix/share/o3k/file")" == 2 ]]
assert_no_publication_temp "$case_dir/prefix/share/o3k" file

case_dir="$(new_case helper-owned-file-post-staging-change)"
cat >"$case_dir/run.sh" <<'EOF'
source "$WORK/base.sh"
PREFIX="$CASE/prefix"
CONFIG_DIR="$CASE/config"
mkdir -p "$PREFIX/share/o3k" "$CONFIG_DIR"
INSTALL_MANIFEST="$PREFIX/share/o3k/.o3k-installed"
INSTALL_TRANSACTION="$PREFIX/share/o3k/.o3k-install-transaction"
printf 'source\n' >"$CASE/source"
install() {
  if [[ "${1:-}" == "-d" ]]; then
    local last="${!#}"
    mkdir -p -- "$last"
    return 0
  fi
  command install "$@"
  printf 'intruder\n' >"$PREFIX/share/o3k/file"
}
install_owned_file "$CASE/source" "$PREFIX/share/o3k/file" share/o3k/file 0644
EOF
run_failure "$case_dir" "$case_dir/run.sh" 'refusing unsafe installation target'
[[ "$(cat "$case_dir/prefix/share/o3k/file")" == 'intruder' ]]
assert_no_publication_temp "$case_dir/prefix/share/o3k" file

case_dir="$(new_case helper-system-file-symlink-parent)"
cat >"$case_dir/run.sh" <<'EOF'
source "$WORK/base.sh"
printf 'unit\n' >"$CASE/source"
mkdir -p "$CASE/real-system"
ln -s "$CASE/real-system" "$CASE/system"
install_owned_system_file "$CASE/source" "$CASE/system/unit" 0644
EOF
run_failure "$case_dir" "$case_dir/run.sh" 'refusing unsafe system file parent'
[[ ! -e "$case_dir/real-system/unit" ]]

case_dir="$(new_case helper-system-file-world-writable-target)"
cat >"$case_dir/run.sh" <<'EOF'
source "$WORK/base.sh"
printf 'unit\n' >"$CASE/source"
mkdir -p "$CASE/system"
printf 'unit\n' >"$CASE/system/unit"
chmod 0666 "$CASE/system/unit"
install_owned_system_file "$CASE/source" "$CASE/system/unit" 0644
EOF
run_failure "$case_dir" "$case_dir/run.sh" 'refusing to overwrite foreign system file'
[[ "$(stat -c '%a' "$case_dir/system/unit")" == 666 ]]
assert_no_publication_temp "$case_dir/system" unit

case_dir="$(new_case helper-credential-world-writable-target)"
cat >"$case_dir/run.sh" <<'EOF'
source "$WORK/base.sh"
PREFIX="$CASE/prefix"
CONFIG_DIR="$CASE/config"
mkdir -p "$CONFIG_DIR/tls" "$CONFIG_DIR/storage" "$PREFIX/share/o3k"
INSTALL_MANIFEST="$PREFIX/share/o3k/.o3k-installed"
INSTALL_TRANSACTION="$PREFIX/share/o3k/.o3k-install-transaction"
printf 'agent-pem\n' >"$CONFIG_DIR/tls/agent.pem"
printf 'agent-pem\n' >"$CONFIG_DIR/storage/controller-client.pem"
chmod 0666 "$CONFIG_DIR/storage/controller-client.pem"
printf 'path=%s\n' "$CONFIG_DIR/storage/controller-client.pem" >"$INSTALL_TRANSACTION"
EA_INSTALL_STATE=interrupted
publish_storage_client_credential "$CONFIG_DIR/tls/agent.pem" "$CONFIG_DIR/storage/controller-client.pem"
EOF
run_failure "$case_dir" "$case_dir/run.sh" 'refusing unsafe storage client credential target'
[[ "$(stat -c '%a' "$case_dir/config/storage/controller-client.pem")" == 666 ]]
assert_no_publication_temp "$case_dir/config/storage" controller-client.pem

case_dir="$(new_case release-manifest-symlink-parent)"
cat >"$case_dir/run.sh" <<'EOF'
source "$WORK/base.sh"
PREFIX="$CASE/prefix"
CONFIG_DIR="$CASE/config"
ROOT_DIR="$CASE/root"
mkdir -p "$PREFIX/real-share/o3k" "$ROOT_DIR"
ln -s "$PREFIX/real-share" "$PREFIX/share"
EA_INSTALL=1
EA_INSTALL_STATE=fresh
RELEASE_ARTIFACT_SHA256=
INSTALL_TRANSACTION="$PREFIX/real-share/o3k/.o3k-install-transaction"
INSTALL_MANIFEST="$PREFIX/real-share/o3k/.o3k-installed"
printf '{"profile_id":"o3k-early-access-v1"}\n' >"$ROOT_DIR/manifest.json"
RELEASE_BUNDLE=1
source "$BLOCKS/release-manifest-block.sh"
EOF
run_failure "$case_dir" "$case_dir/run.sh" 'refusing unsafe installation target parent'
[[ ! -e "$case_dir/prefix/real-share/o3k/release-manifest.json" ]]

case_dir="$(new_case release-manifest-world-writable-target)"
cat >"$case_dir/run.sh" <<'EOF'
source "$WORK/base.sh"
PREFIX="$CASE/prefix"
CONFIG_DIR="$CASE/config"
ROOT_DIR="$CASE/root"
mkdir -p "$PREFIX/share/o3k" "$ROOT_DIR"
EA_INSTALL=1
EA_INSTALL_STATE=fresh
RELEASE_ARTIFACT_SHA256=
INSTALL_TRANSACTION="$PREFIX/share/o3k/.o3k-install-transaction"
INSTALL_MANIFEST="$PREFIX/share/o3k/.o3k-installed"
printf 'share/o3k/release-manifest.json\n' >"$INSTALL_MANIFEST"
printf '{"profile_id":"o3k-early-access-v1"}\n' >"$ROOT_DIR/manifest.json"
printf 'old-manifest\n' >"$PREFIX/share/o3k/release-manifest.json"
chmod 0666 "$PREFIX/share/o3k/release-manifest.json"
RELEASE_BUNDLE=1
source "$BLOCKS/release-manifest-block.sh"
EOF
run_failure "$case_dir" "$case_dir/run.sh" 'refusing unsafe release manifest target'
[[ "$(cat "$case_dir/prefix/share/o3k/release-manifest.json")" == 'old-manifest' ]]
[[ "$(stat -c '%a' "$case_dir/prefix/share/o3k/release-manifest.json")" == 666 ]]
assert_no_publication_temp "$case_dir/prefix/share/o3k" release-manifest.json

case_dir="$(new_case release-manifest-post-staging-change)"
cat >"$case_dir/run.sh" <<'EOF'
source "$WORK/base.sh"
PREFIX="$CASE/prefix"
CONFIG_DIR="$CASE/config"
ROOT_DIR="$CASE/root"
mkdir -p "$PREFIX/share/o3k" "$ROOT_DIR"
EA_INSTALL=1
EA_INSTALL_STATE=fresh
RELEASE_ARTIFACT_SHA256=
INSTALL_TRANSACTION="$PREFIX/share/o3k/.o3k-install-transaction"
INSTALL_MANIFEST="$PREFIX/share/o3k/.o3k-installed"
printf '{"profile_id":"o3k-early-access-v1"}\n' >"$ROOT_DIR/manifest.json"
o3k_install_fault() {
  if [[ "${1:-}" == release-manifest-publication-before ]]; then
    printf 'intruder\n' >"$PREFIX/share/o3k/release-manifest.json"
  fi
}
RELEASE_BUNDLE=1
source "$BLOCKS/release-manifest-block.sh"
EOF
run_failure "$case_dir" "$case_dir/run.sh" 'refusing unsafe release manifest target'
[[ "$(cat "$case_dir/prefix/share/o3k/release-manifest.json")" == 'intruder' ]]
assert_no_publication_temp "$case_dir/prefix/share/o3k" release-manifest.json

case_dir="$(new_case installed-manifest-symlink-parent)"
cat >"$case_dir/run.sh" <<'EOF'
source "$WORK/base.sh"
EA_INSTALL=1
PREFIX="$CASE/prefix"
mkdir -p "$PREFIX/real-share/o3k"
ln -s "$PREFIX/real-share" "$PREFIX/share"
INSTALL_MANIFEST="$PREFIX/share/o3k/.o3k-installed"
INSTALLED_FILES=(bin/o3kd)
source "$BLOCKS/installed-manifest-block.sh"
EOF
run_failure "$case_dir" "$case_dir/run.sh" 'refusing unsafe installation ownership manifest target parent'
[[ ! -e "$case_dir/prefix/real-share/o3k/.o3k-installed" ]]

case_dir="$(new_case installed-manifest-world-writable-target)"
cat >"$case_dir/run.sh" <<'EOF'
source "$WORK/base.sh"
EA_INSTALL=1
PREFIX="$CASE/prefix"
mkdir -p "$PREFIX/share/o3k"
INSTALL_MANIFEST="$PREFIX/share/o3k/.o3k-installed"
INSTALLED_FILES=(bin/o3kd)
printf 'old-manifest\n' >"$INSTALL_MANIFEST"
chmod 0666 "$INSTALL_MANIFEST"
source "$BLOCKS/installed-manifest-block.sh"
EOF
run_failure "$case_dir" "$case_dir/run.sh" 'refusing unsafe installation ownership manifest target'
[[ "$(cat "$case_dir/prefix/share/o3k/.o3k-installed")" == 'old-manifest' ]]
[[ "$(stat -c '%a' "$case_dir/prefix/share/o3k/.o3k-installed")" == 666 ]]

case_dir="$(new_case installed-manifest-post-staging-change)"
cat >"$case_dir/run.sh" <<'EOF'
source "$WORK/base.sh"
EA_INSTALL=1
PREFIX="$CASE/prefix"
mkdir -p "$PREFIX/share/o3k"
INSTALL_MANIFEST="$PREFIX/share/o3k/.o3k-installed"
INSTALLED_FILES=(bin/o3kd)
chmod() {
  command chmod "$@"
  if [[ "${1:-}" == 0644 && "${2:-}" == *.o3k-installed.tmp-* ]]; then
    printf 'intruder\n' >"$INSTALL_MANIFEST"
  fi
}
source "$BLOCKS/installed-manifest-block.sh"
EOF
run_failure "$case_dir" "$case_dir/run.sh" 'refusing unsafe installation ownership manifest target'
[[ "$(cat "$case_dir/prefix/share/o3k/.o3k-installed")" == 'intruder' ]]
assert_no_publication_temp "$case_dir/prefix/share/o3k" .o3k-installed

case_dir="$(new_case config-ledger-symlink-parent)"
ledger_case_script "$case_dir"
rm -rf -- "$case_dir/config"
mkdir -p "$case_dir/real-config"
ln -s "$case_dir/real-config" "$case_dir/config"
printf 'O3K_DATA_DIR=/var/lib/o3k\n' >"$case_dir/real-config/o3kd.env"
run_failure "$case_dir" "$case_dir/run.sh" 'refusing unsafe configuration ledger target parent'
[[ ! -e "$case_dir/real-config/.o3k-config-files" ]]

case_dir="$(new_case config-ledger-world-writable-target)"
ledger_case_script "$case_dir"
printf 'O3K_DATA_DIR=/var/lib/o3k\n' >"$case_dir/config/o3kd.env"
printf 'old-ledger\n' >"$case_dir/config/.o3k-config-files"
chmod 0666 "$case_dir/config/.o3k-config-files"
run_failure "$case_dir" "$case_dir/run.sh" 'refusing unsafe configuration ledger target'
[[ "$(cat "$case_dir/config/.o3k-config-files")" == 'old-ledger' ]]
[[ "$(stat -c '%a' "$case_dir/config/.o3k-config-files")" == 666 ]]

case_dir="$(new_case config-ledger-post-staging-change)"
ledger_case_script "$case_dir"
printf 'O3K_DATA_DIR=/var/lib/o3k\n' >"$case_dir/config/o3kd.env"
cat >"$case_dir/run.sh" <<'EOF'
source "$WORK/base.sh"
EA_INSTALL=1
PREFIX="$CASE/prefix"
CONFIG_DIR="$CASE/config"
CONFIG_FILE_LEDGER="$CONFIG_DIR/.o3k-config-files"
mkdir -p "$CONFIG_DIR"
config_file_specs=(o3kd.env)
chmod() {
  command chmod "$@"
  if [[ "${1:-}" == 0600 && "${2:-}" == *.o3k-config-files.tmp-* ]]; then
    printf 'intruder\n' >"$CONFIG_FILE_LEDGER"
  fi
}
source "$BLOCKS/config-ledger-block.sh"
EOF
run_failure "$case_dir" "$case_dir/run.sh" 'refusing unsafe configuration ledger target'
[[ "$(cat "$case_dir/config/.o3k-config-files")" == 'intruder' ]]
assert_no_publication_temp "$case_dir/config" .o3k-config-files

case_dir="$(new_case compute-env-symlink-parent)"
compute_case_script "$case_dir"
rm -rf -- "$case_dir/config"
mkdir -p "$case_dir/real-config"
ln -s "$case_dir/real-config" "$case_dir/config"
run_failure "$case_dir" "$case_dir/run.sh" 'refusing unsafe compute environment target parent'
[[ ! -e "$case_dir/real-config/o3k-compute.env" ]]

case_dir="$(new_case compute-env-world-writable-target)"
compute_case_script "$case_dir"
printf 'old-env\n' >"$case_dir/config/o3k-compute.env"
chmod 0666 "$case_dir/config/o3k-compute.env"
run_failure "$case_dir" "$case_dir/run.sh" 'refusing unsafe compute environment target'
[[ "$(cat "$case_dir/config/o3k-compute.env")" == 'old-env' ]]
[[ "$(stat -c '%a' "$case_dir/config/o3k-compute.env")" == 666 ]]

case_dir="$(new_case client-credentials-symlink-parent)"
client_case_script "$case_dir"
rm -rf -- "$case_dir/config"
mkdir -p "$case_dir/real-config"
ln -s "$case_dir/real-config" "$case_dir/config"
run_failure "$case_dir" "$case_dir/run.sh" 'unable to atomically publish client credentials'
[[ ! -e "$case_dir/real-config/admin-openrc" && ! -e "$case_dir/real-config/clouds.yaml" ]]

case_dir="$(new_case client-credentials-world-writable-target)"
client_case_script "$case_dir"
printf 'old-openrc\n' >"$case_dir/config/admin-openrc"
chmod 0666 "$case_dir/config/admin-openrc"
printf 'o3k-config-file-v1\tadmin-openrc\t%s\n' \
  "$(sha256sum "$case_dir/config/admin-openrc" | awk '{print $1}')" \
  >"$case_dir/config/.o3k-config-files"
run_failure "$case_dir" "$case_dir/run.sh" 'unable to atomically publish client credentials'
[[ "$(cat "$case_dir/config/admin-openrc")" == 'old-openrc' ]]
[[ "$(stat -c '%a' "$case_dir/config/admin-openrc")" == 666 ]]

case_dir="$(new_case compute-client-ca-symlink-parent)"
ca_case_script "$case_dir"
rm -rf -- "$case_dir/config/ea"
mkdir -p "$case_dir/real-ea"
ln -s "$case_dir/real-ea" "$case_dir/config/ea"
run_failure "$case_dir" "$case_dir/run.sh" 'refusing unsafe compute client CA target parent'
[[ ! -e "$case_dir/real-ea/compute-client-ca.pem" ]]

case_dir="$(new_case compute-client-ca-world-writable-target)"
ca_case_script "$case_dir"
printf 'old-ca\n' >"$case_dir/config/ea/compute-client-ca.pem"
chmod 0666 "$case_dir/config/ea/compute-client-ca.pem"
run_failure "$case_dir" "$case_dir/run.sh" 'refusing to overwrite foreign system file or unable to atomically publish compute client CA bundle'
[[ "$(cat "$case_dir/config/ea/compute-client-ca.pem")" == 'old-ca' ]]
[[ "$(stat -c '%a' "$case_dir/config/ea/compute-client-ca.pem")" == 666 ]]

case_dir="$(new_case doctor-profile-symlink-parent)"
doctor_case_script "$case_dir"
rm -rf -- "$case_dir/config"
mkdir -p "$case_dir/real-config"
ln -s "$case_dir/real-config" "$case_dir/config"
run_failure "$case_dir" "$case_dir/run.sh" 'refusing unsafe doctor profile target parent'
[[ ! -e "$case_dir/real-config/doctor-profile.json" ]]

case_dir="$(new_case doctor-profile-world-writable-target)"
doctor_case_script "$case_dir"
printf 'old-profile\n' >"$case_dir/config/doctor-profile.json"
printf 'o3k-config-file-v1\tdoctor-profile.json\t%s\n' \
  "$(sha256sum "$case_dir/config/doctor-profile.json" | awk '{print $1}')" \
  >"$case_dir/config/.o3k-config-files"
chmod 0666 "$case_dir/config/doctor-profile.json"
run_failure "$case_dir" "$case_dir/run.sh" 'refusing unsafe doctor profile target'
[[ "$(cat "$case_dir/config/doctor-profile.json")" == 'old-profile' ]]
[[ "$(stat -c '%a' "$case_dir/config/doctor-profile.json")" == 666 ]]

case_dir="$(new_case doctor-profile-post-staging-change)"
doctor_case_script "$case_dir"
cat >"$case_dir/run.sh" <<'EOF'
source "$WORK/base.sh"
PREFIX="$CASE/prefix"
CONFIG_DIR="$CASE/config"
DATA_DIR="$CASE/data"
COMPUTE_DATA_DIR="$DATA_DIR/compute"
ENV_FILE="$CONFIG_DIR/o3kd.env"
CONFIG_FILE_LEDGER="$CONFIG_DIR/.o3k-config-files"
INSTALL_TRANSACTION="$PREFIX/share/o3k/.o3k-install-transaction"
EA_INSTALL=1
PROFILE=fake
CLIENT_LISTEN_ADDR=127.0.0.1:8080
mkdir -p "$CONFIG_DIR" "$DATA_DIR" "$PREFIX/share/o3k"
cat >"$ENV_FILE" <<ENV
O3K_DATA_DIR=$DATA_DIR
O3K_DATABASE_BACKEND=sqlite
ENV
python3() {
  if [[ "${1:-}" == "-" && "${2:-}" == *doctor-profile.json.tmp-* ]]; then
    printf 'intruder\n' >"$CONFIG_DIR/doctor-profile.json"
  fi
  command python3 "$@"
}
source "$BLOCKS/doctor-profile-block.sh"
EOF
run_failure "$case_dir" "$case_dir/run.sh" 'doctor profile target changed during staging'
[[ "$(cat "$case_dir/config/doctor-profile.json")" == 'intruder' ]]
assert_no_publication_temp "$case_dir/config" doctor-profile.json

case_dir="$(new_case helper-owned-file-symlink-parent)"
cat >"$case_dir/run.sh" <<'EOF'
source "$WORK/base.sh"
PREFIX="$CASE/prefix"
CONFIG_DIR="$CASE/config"
mkdir -p "$PREFIX/real-share/o3k" "$CONFIG_DIR"
ln -s "$PREFIX/real-share" "$PREFIX/share"
INSTALL_MANIFEST="$PREFIX/real-share/o3k/.o3k-installed"
INSTALL_TRANSACTION="$PREFIX/real-share/o3k/.o3k-install-transaction"
printf 'share/o3k/file\n' >"$INSTALL_MANIFEST"
printf 'source\n' >"$CASE/source"
install_owned_file "$CASE/source" "$PREFIX/share/o3k/file" share/o3k/file 0644
EOF
run_failure "$case_dir" "$case_dir/run.sh" 'refusing unsafe installation target parent'
[[ ! -e "$case_dir/prefix/real-share/o3k/file" ]]

if [[ $EUID -eq 0 ]]; then
  case_dir="$(new_case helper-owned-file-foreign-target)"
  cat >"$case_dir/run.sh" <<'EOF'
source "$WORK/base.sh"
PREFIX="$CASE/prefix"
CONFIG_DIR="$CASE/config"
mkdir -p "$PREFIX/share/o3k" "$CONFIG_DIR"
INSTALL_MANIFEST="$PREFIX/share/o3k/.o3k-installed"
INSTALL_TRANSACTION="$PREFIX/share/o3k/.o3k-install-transaction"
printf 'share/o3k/file\n' >"$INSTALL_MANIFEST"
printf 'source\n' >"$CASE/source"
printf 'old\n' >"$PREFIX/share/o3k/file"
chown 65534:65534 "$PREFIX/share/o3k/file"
install_owned_file "$CASE/source" "$PREFIX/share/o3k/file" share/o3k/file 0644
EOF
  run_failure "$case_dir" "$case_dir/run.sh" 'refusing unsafe installation target'
  [[ "$(cat "$case_dir/prefix/share/o3k/file")" == 'old' ]]
  [[ "$(stat -c '%u' "$case_dir/prefix/share/o3k/file")" == 65534 ]]
  assert_no_publication_temp "$case_dir/prefix/share/o3k" file
fi

echo 'EA installer publication behavior: PASS'

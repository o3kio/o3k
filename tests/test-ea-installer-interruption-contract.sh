#!/usr/bin/env bash
set -Eeuo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
script="$root/tests/ea-installer-interruption-prereq.sh"
installer="$root/packaging/install.sh"
transaction_helper="$root/packaging/installer-transaction.sh"
storage_admission="$root/packaging/ea-storage-admission.sh"
guest_helper="$root/tests/ea-qualification/dev-package-guest-install.sh"
# The guest prerequisite admission and fault phases are structural contract
# checks for the host-owned campaign; the admission/security boundaries below
# are exercised behaviorally against the real helper implementation.
grep -Fq 'verify-release-bundle.sh' "$script"
grep -Fq 'authorized_disposable=true' "$script"
grep -Fq 'canonical_device=' "$script"
grep -Fq 'stable_id=' "$script"
grep -Fq 'export O3K_STORAGE_DEVICE=' "$guest_helper"
! grep -Fq 'pvcreate ' "$guest_helper"
! grep -Fq 'vgcreate ' "$guest_helper"
! grep -Fq 'lvcreate ' "$guest_helper"
grep -Fq 'o3k_storage_transaction_execute "$CONFIG_DIR" "$O3K_STORAGE_DEVICE"' "$installer"
grep -Fq 'o3k_storage_transaction_own "$storage_tx_dir"' "$installer"
grep -Fq 'o3k_storage_scope_projection_publish "$CONFIG_DIR" "$storage_transaction" "$storage_namespace"' "$installer"
grep -Fq 'o3k_check_lvm_pre_admission "$storage_admission_mode"' "$installer"
grep -Fq 'o3k_check_raw_storage_device "$O3K_STORAGE_DEVICE"' "$installer"
grep -Fq 'storage transaction failed closed; deterministic clean rebuild is required' "$installer"
grep -Fq 'existing_vg_uuid=' "$storage_admission"
grep -Fq 'existing_pool_uuid=' "$storage_admission"
grep -Fq 'o3k_validate_storage_transaction' "$storage_admission"
grep -Fq 'o3k_storage_attempts_validate' "$storage_admission"
grep -Fq 'o3k_check_raw_storage_device "$raw_device"' "$storage_admission"
grep -Fq 'if [[ "$storage_phase" == disk-selected ]]; then' "$storage_admission"
grep -Fq 'O3K_INSTALL_FAULT_INJECTION' "$installer"
grep -Fq 'storage_fault_phase() { o3k_install_fault "$1"; }' "$installer"
grep -Fq 'if [[ "$PROFILE" == libvirt ]]; then' "$installer"
grep -Fq 'o3k_install_fault ownership-tags-before-transaction-record' "$installer"
grep -Fq 'o3k_install_fault ownership-ledger-publication' "$installer"
grep -Fq 'completion-marker-before' "$installer"
grep -Fq 'completion-marker-after' "$installer"
python3 - "$installer" "$transaction_helper" <<'PY'
from pathlib import Path
import sys
installer = Path(sys.argv[1]).read_text()
helper = Path(sys.argv[2]).read_text()
# The read-only admission helper must run before the first host mutation:
# account creation, directory ownership marking, marker rewrite, and payload
# publication. This is a structural check in addition to the behavioral
# no-mutation tests below.
admission_call = installer.index('  o3k_ea_install_admission_state\n')
groupadd = installer.index('groupadd --system o3k')
mark_owned = installer.index('for path in "$DATA_DIR" "$CONFIG_DIR" "$LOG_DIR"; do mark_owned_dir')
begin = installer.index('o3k_transaction_begin ||')
payload = installer.index('install_owned_file "$BINARY" "$PREFIX/bin/o3kd"')
assert admission_call < groupadd < begin < mark_owned < payload
# The fault seams keep their documented relative order.
seams = ['payload', 'identity', 'storage', 'manifest', 'ownership', 'activation', 'completion']
positions = [installer.index(f'o3k_test_fault_boundary {boundary}') for boundary in seams]
assert all(i < j for i, j in zip(positions, positions[1:])), positions
# Publication targets rejected before admission include controller client
# credentials and the compute-client CA bundle.
for target in (
    '"$prefix/share/o3k/.o3k-install-transaction"',
    '"$prefix/share/o3k/.o3k-installed"',
    '"$prefix/share/o3k/release-manifest.json"',
    '"$config_dir/.o3k-config-files"',
    '"$config_dir/installation-identity.json"',
    '"$config_dir/installation-local.key"',
    '"$config_dir/storage/ownership.key"',
    '"$config_dir/storage/o3k-storage.env"',
    '"$config_dir/storage/o3k-storage-scope-v1.json"',
    '"$config_dir/storage/controller-client.pem"',
    '"$config_dir/storage/controller-client-key.pem"',
    '"$config_dir/storage/.transaction"',
    '"$config_dir/storage/.transaction/o3k-storage-transaction"',
    '"$config_dir/o3kd.env"',
    '"$config_dir/o3k-compute.env"',
    '"$config_dir/o3k-network.env"',
    '"$config_dir/doctor-profile.json"',
    '"$config_dir/ea/compute-client-ca.pem"',
    '"$lvm_dropin"',
):
    assert target in helper, target
# Interrupted admission verifies storage client credentials before the storage
# admission boundary can be reached.
admission_helper_start = helper.index('o3k_ea_install_admission_state() {')
existing_branch = helper.index('if [[ "$EA_INSTALL_STATE" == completed || "$EA_INSTALL_STATE" == interrupted ]]; then', admission_helper_start)
credential_check = helper.index('o3k_ea_validate_storage_client_credentials "$EA_INSTALL_STATE"', existing_branch)
storage_check = helper.index('o3k_check_storage_admission "$storage_admission_mode"', existing_branch)
assert credential_check < storage_check
# The interrupted identity verifier runs inside read-only admission, before
# install.sh's first mutation (marker rewrite/directory creation).
identity_check = helper.index('installation-local-verify --data-root "$DATA_DIR"', admission_helper_start)
assert identity_check < helper.index('\n}\n', admission_helper_start)
assert 'o3k_publish_verified_rename "$trust_tmp" "$trust_target"' in installer
assert 'mv -f -- "$trust_tmp" "$trust_target"' not in installer
# Storage controller client credentials publish through an atomic sibling
# temporary and never through direct install-copy overwrites.
assert 'publish_storage_client_credential "$TLS_DIR/agent.pem" "$CONFIG_DIR/storage/controller-client.pem"' in installer
assert 'publish_storage_client_credential "$TLS_DIR/agent-key.pem" "$CONFIG_DIR/storage/controller-client-key.pem"' in installer
assert 'install -o o3k -g o3k -m 0640 "$TLS_DIR/agent.pem" "$CONFIG_DIR/storage/controller-client.pem"' not in installer
assert 'install -o o3k -g o3k -m 0640 "$TLS_DIR/agent-key.pem" "$CONFIG_DIR/storage/controller-client-key.pem"' not in installer
assert 'mktemp "$destination.tmp-XXXXXX"' in installer
assert 'mv -fT -- "$temporary" "$destination"' in installer
PY
grep -Fq 'source "$(dirname "$0")/ea-storage-admission.sh"' "$installer"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/o3k-interruption-admission.XXXXXX")"
trap 'rm -rf -- "$WORK"' EXIT
source "$transaction_helper"

EA_INSTALL=1
PROFILE=libvirt
O3K_TRANSACTION_TESTING=1
RELEASE_ARTIFACT_SHA256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
storage_calls="$WORK/storage-calls"
verifier_calls="$WORK/verifier-calls"
: >"$storage_calls"
: >"$verifier_calls"
o3k_check_storage_admission() {
  printf 'storage-admission %s\n' "$1" >>"$storage_calls"
  return 0
}

fail() {
  echo "EA interruption admission regression: $*" >&2
  exit 1
}

snapshot_tree() {
  local directory="$1"
  (
    cd -- "$directory"
    find . -mindepth 1 -printf '%p|%y|%m|%u:%g|%i|%T@|%s|%l\n' | LC_ALL=C sort
    find . -type f -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum
  )
}

run_admission() {
  local error_file="$1" status=0
  if ( o3k_ea_install_admission_state ) 2>"$error_file"; then
    status=0
  else
    status=$?
  fi
  printf '%s\n' "$status"
}

assert_admission_rejected() { # label case_dir
  local label="$1" case_dir="$2" before after status error_file
  error_file="$WORK/admission-error"
  before="$(snapshot_tree "$case_dir")"
  status="$(run_admission "$error_file")"
  if [[ "$status" == 0 ]]; then
    cat "$error_file" >&2 || true
    fail "$label was accepted unexpectedly"
  fi
  after="$(snapshot_tree "$case_dir")"
  if [[ "$before" != "$after" ]]; then
    diff -u <(printf '%s\n' "$before") <(printf '%s\n' "$after") >&2 || true
    fail "$label mutated state before rejecting"
  fi
}

assert_admission_accepted_read_only() { # label case_dir
  local label="$1" case_dir="$2" before after status error_file
  error_file="$WORK/admission-error"
  before="$(snapshot_tree "$case_dir")"
  status="$(run_admission "$error_file")"
  if [[ "$status" != 0 ]]; then
    cat "$error_file" >&2 || true
    fail "$label failed unexpectedly (status=$status)"
  fi
  after="$(snapshot_tree "$case_dir")"
  if [[ "$before" != "$after" ]]; then
    diff -u <(printf '%s\n' "$before") <(printf '%s\n' "$after") >&2 || true
    fail "$label mutated state in read-only admission"
  fi
}

setup_case() { # case_dir storage_enabled
  local case_dir="$1" storage_enabled="${2:-0}"
  mkdir -p "$case_dir/prefix/share/o3k" "$case_dir/config" "$case_dir/data"
  PREFIX="$case_dir/prefix"
  CONFIG_DIR="$case_dir/config"
  DATA_DIR="$case_dir/data"
  EA_INSTALL=1
  PROFILE=libvirt
  STORAGE_ENABLED="$storage_enabled"
  O3K_TRANSACTION_TESTING=1
  unset O3K_LVM_VOLUME_GROUP O3K_LVM_THIN_POOL || true
  INSTALL_TRANSACTION="$PREFIX/share/o3k/.o3k-install-transaction"
  INSTALLED_RELEASE="$PREFIX/share/o3k/release-manifest.json"
  INSTALLED_LEDGER="$PREFIX/share/o3k/.o3k-installed"
  INSTALL_MANIFEST="$INSTALLED_LEDGER"
  CONFIG_FILE_LEDGER="$CONFIG_DIR/.o3k-config-files"
  o3k_install_derive_file_sets
  : >"$storage_calls"
}

write_valid_release_manifest() {
  cat >"$INSTALLED_RELEASE" <<JSON
{"profile_id":"o3k-early-access-v1","installation_security_profile":"early-access-v1","installation_authority":"installation-local","release_artifact_sha256":"$RELEASE_ARTIFACT_SHA256"}
JSON
  chmod 0644 "$INSTALLED_RELEASE"
}

write_marker_with_paths() {
  o3k_install_derive_file_sets
  o3k_transaction_begin
  o3k_transaction_record_paths
}

write_manifest_variant() { # variant
  local variant="$1"
  local -a rows=("${INSTALLED_FILES[@]}")
  local -a out=( "o3k-installed-v1 prefix=$PREFIX" )
  local index
  case "$variant" in
    extra)
      rows+=("bin/foreign-extra-row")
      ;;
    missing)
      rows=("${rows[@]:0:${#rows[@]}-1}")
      ;;
    reordered)
      local first="${rows[0]}"
      rows[0]="${rows[1]}"
      rows[1]="$first"
      ;;
    foreign)
      mkdir -p "$PREFIX/bin"
      printf 'foreign-row\n' >"$PREFIX/bin/foreign-row"
      chmod 0755 "$PREFIX/bin/foreign-row"
      rows[1]="bin/foreign-row"
      ;;
    valid) ;;
    *) fail "unknown manifest variant: $variant" ;;
  esac
  for index in "${!rows[@]}"; do
    out+=("${rows[$index]}")
  done
  printf '%s\n' "${out[@]}" >"$INSTALLED_LEDGER"
  chmod 0644 "$INSTALLED_LEDGER"
}

# Finding 1: dangling symlinks are present state. Fresh admission must reject
# each critical installation path without replacing or removing the link.
for relative in \
  prefix/share/o3k/.o3k-install-transaction \
  prefix/share/o3k/release-manifest.json \
  prefix/share/o3k/.o3k-installed \
  config/storage/controller-client.pem \
  config/storage/controller-client-key.pem; do
  case_dir="$WORK/dangling-$(printf '%s' "$relative" | tr '/' '_')"
  setup_case "$case_dir" 0
  case_target="$case_dir/$relative"
  mkdir -p "$(dirname -- "$case_target")"
  ln -s "$case_dir/missing-target" "$case_target"
  assert_admission_rejected "fresh dangling symlink at $relative" "$case_dir"
  [[ -L "$case_target" && ! -e "$case_target" ]] \
    || fail "dangling symlink was replaced: $case_target"
done

# Finding 7 + dangling markers: a dangling transaction marker is rejected by
# begin/resume admission and never overwritten.
case_dir="$WORK/dangling-marker"
setup_case "$case_dir" 0
ln -s "$case_dir/missing-target" "$INSTALL_TRANSACTION"
if ( o3k_transaction_begin ) 2>/dev/null; then
  fail "begin accepted a dangling transaction symlink"
fi
[[ -L "$INSTALL_TRANSACTION" && ! -e "$INSTALL_TRANSACTION" ]] \
  || fail "begin replaced a dangling transaction symlink"
rm -- "$INSTALL_TRANSACTION"
write_marker_with_paths
ln -s "$case_dir/missing-target" "$INSTALLED_RELEASE"
if o3k_transaction_resume_admission "$INSTALLED_RELEASE" "$INSTALLED_LEDGER" 2>/dev/null; then
  fail "resume admission accepted a dangling release manifest symlink"
fi
[[ -L "$INSTALLED_RELEASE" && ! -e "$INSTALLED_RELEASE" ]] \
  || fail "resume admission replaced a dangling release manifest symlink"

# Finding 2: completed and interrupted-with-ledger admission validate the
# entire installed-file manifest against the exact profile/artifact file set
# before any mutation or replacement.
for variant in extra missing reordered foreign; do
  case_dir="$WORK/manifest-completed-$variant"
  setup_case "$case_dir" 0
  write_valid_release_manifest
  mkdir -p "$PREFIX/bin"
  printf '#!/bin/sh\nexit 99\n' >"$PREFIX/bin/o3k"
  chmod 0755 "$PREFIX/bin/o3k"
  printf 'sentinel!\n' >"$PREFIX/bin/o3kd"
  chmod 0755 "$PREFIX/bin/o3kd"
  write_manifest_variant "$variant"
  assert_admission_rejected "completed $variant manifest" "$case_dir"
  [[ "$(cat "$PREFIX/bin/o3kd")" == 'sentinel!' ]] \
    || fail "rejected completed manifest replaced payload for $variant"
  [[ ! -e "$INSTALL_TRANSACTION" ]] \
    || fail "rejected completed manifest created a transaction marker for $variant"

  case_dir="$WORK/manifest-interrupted-$variant"
  setup_case "$case_dir" 0
  write_marker_with_paths
  write_valid_release_manifest
  mkdir -p "$PREFIX/bin"
  printf 'sentinel!\n' >"$PREFIX/bin/o3kd"
  chmod 0755 "$PREFIX/bin/o3kd"
  write_manifest_variant "$variant"
  assert_admission_rejected "interrupted $variant manifest" "$case_dir"
  [[ "$(cat "$PREFIX/bin/o3kd")" == 'sentinel!' ]] \
    || fail "rejected interrupted manifest replaced payload for $variant"
done

# Finding 3: interrupted admission rejection before identity/verifier
# publication is strictly read-only: no directories, files, mode/ownership
# changes, or marker rewrites occur.
case_dir="$WORK/interrupted-missing-verifier"
setup_case "$case_dir" 0
write_marker_with_paths
assert_admission_rejected "interrupted missing verifier" "$case_dir"
[[ ! -e "$PREFIX/bin/o3k" ]] || fail "admission created a verifier"
grep -Fq "transaction lacks installed verifier" "$WORK/admission-error" \
  || fail "missing verifier rejection was not reached"

case_dir="$WORK/interrupted-partial-identity"
setup_case "$case_dir" 0
write_marker_with_paths
printf 'identity\n' >"$CONFIG_DIR/installation-identity.json"
assert_admission_rejected "interrupted partial identity" "$case_dir"
grep -Fq "partial interrupted installation identity" "$WORK/admission-error" \
  || fail "partial identity rejection was not reached"

case_dir="$WORK/interrupted-invalid-verifier"
setup_case "$case_dir" 0
write_marker_with_paths
printf 'identity\n' >"$CONFIG_DIR/installation-identity.json"
printf 'private-key\n' >"$CONFIG_DIR/installation-local.key"
mkdir -p "$PREFIX/bin"
printf '#!/bin/sh\nexit 1\n' >"$PREFIX/bin/o3k"
chmod 0755 "$PREFIX/bin/o3k"
assert_admission_rejected "interrupted invalid verifier" "$case_dir"
grep -Fq "identity verification failed before payload publication" "$WORK/admission-error" \
  || fail "invalid verifier rejection was not reached"

case_dir="$WORK/interrupted-valid-read-only"
setup_case "$case_dir" 0
write_marker_with_paths
printf 'identity\n' >"$CONFIG_DIR/installation-identity.json"
printf 'private-key\n' >"$CONFIG_DIR/installation-local.key"
mkdir -p "$PREFIX/bin"
printf '#!/bin/sh\nexit 0\n' >"$PREFIX/bin/o3k"
chmod 0755 "$PREFIX/bin/o3k"
assert_admission_accepted_read_only "interrupted valid read-only admission" "$case_dir"

# Finding 4: storage controller credentials are regular-file/symlink checked
# and transaction-owned before storage admission in interrupted state, and
# ledger-bound in completed state, before the storage admission boundary.
write_config_ledger_for_credentials() {
  local pem_digest key_digest
  pem_digest="$(sha256sum "$CONFIG_DIR/storage/controller-client.pem" | awk '{print $1}')"
  key_digest="$(sha256sum "$CONFIG_DIR/storage/controller-client-key.pem" | awk '{print $1}')"
  {
    printf 'o3k-config-file-v1\tstorage/controller-client.pem\t%s\n' "$pem_digest"
    printf 'o3k-config-file-v1\tstorage/controller-client-key.pem\t%s\n' "$key_digest"
  } >"$CONFIG_FILE_LEDGER"
  chmod 0600 "$CONFIG_FILE_LEDGER"
}

setup_completed_credentials_state() {
  local case_dir="$1" row
  setup_case "$case_dir" 1
  write_valid_release_manifest
  mkdir -p "$CONFIG_DIR/storage" "$CONFIG_DIR/tls"
  printf 'agent-pem\n' >"$CONFIG_DIR/tls/agent.pem"
  printf 'agent-key\n' >"$CONFIG_DIR/tls/agent-key.pem"
  for row in "${INSTALLED_FILES[@]}"; do
    mkdir -p "$(dirname -- "$PREFIX/$row")"
    case "$row" in
      share/o3k/release-manifest.json) : ;;
      bin/*) printf '#!/bin/sh\nexit 99\n' >"$PREFIX/$row" ;;
      share/o3k/*.sh) printf '#!/bin/sh\nexit 0\n' >"$PREFIX/$row" ;;
      *) printf 'installed\n' >"$PREFIX/$row" ;;
    esac
  done
  # The verifier is an installed file as well as the completed-install trust
  # check entry point; make it succeed without mutating state.
  printf '#!/bin/sh\nexit 0\n' >"$PREFIX/bin/o3k"
  for row in "${INSTALLED_FILES[@]}"; do
    case "$row" in
      bin/*|share/o3k/*.sh) chmod 0755 "$PREFIX/$row" ;;
      *) chmod 0644 "$PREFIX/$row" ;;
    esac
  done
  write_valid_release_manifest
  write_manifest_variant valid
  printf 'client-pem\n' >"$CONFIG_DIR/storage/controller-client.pem"
  printf 'client-key\n' >"$CONFIG_DIR/storage/controller-client-key.pem"
  chmod 0640 "$CONFIG_DIR/storage/controller-client.pem" "$CONFIG_DIR/storage/controller-client-key.pem"
  write_config_ledger_for_credentials
}

setup_interrupted_credentials_state() {
  local case_dir="$1"
  setup_case "$case_dir" 1
  write_marker_with_paths
  mkdir -p "$CONFIG_DIR/storage" "$CONFIG_DIR/tls"
  printf 'agent-pem\n' >"$CONFIG_DIR/tls/agent.pem"
  printf 'agent-key\n' >"$CONFIG_DIR/tls/agent-key.pem"
}

for credential in controller-client.pem controller-client-key.pem; do
  case_dir="$WORK/interrupted-credential-symlink-$credential"
  setup_interrupted_credentials_state "$case_dir"
  credential_path="$CONFIG_DIR/storage/$credential"
  ln -s "$case_dir/missing-target" "$credential_path"
  assert_admission_rejected "interrupted $credential symlink" "$case_dir"
  grep -Fq 'storage client credential' "$WORK/admission-error" \
    || fail "interrupted $credential symlink failed for the wrong reason"
  [[ -L "$credential_path" && ! -e "$credential_path" ]] \
    || fail "interrupted $credential symlink was replaced"
  [[ ! -s "$storage_calls" ]] \
    || fail "storage admission ran before rejecting interrupted $credential symlink"

  case_dir="$WORK/interrupted-credential-foreign-$credential"
  setup_interrupted_credentials_state "$case_dir"
  credential_path="$CONFIG_DIR/storage/$credential"
  printf 'foreign-credential\n' >"$credential_path"
  assert_admission_rejected "interrupted foreign $credential" "$case_dir"
  grep -Fq 'storage client credential' "$WORK/admission-error" \
    || fail "interrupted foreign $credential failed for the wrong reason"
  [[ "$(cat "$credential_path")" == 'foreign-credential' ]] \
    || fail "interrupted foreign $credential was replaced"
  [[ ! -s "$storage_calls" ]] \
    || fail "storage admission ran before rejecting interrupted foreign $credential"

  case_dir="$WORK/completed-credential-symlink-$credential"
  setup_completed_credentials_state "$case_dir"
  credential_path="$CONFIG_DIR/storage/$credential"
  rm -- "$credential_path"
  ln -s "$case_dir/missing-target" "$credential_path"
  assert_admission_rejected "completed $credential symlink" "$case_dir"
  grep -Fq 'storage client credential' "$WORK/admission-error" \
    || fail "completed $credential symlink failed for the wrong reason"
  [[ -L "$credential_path" && ! -e "$credential_path" ]] \
    || fail "completed $credential symlink was replaced"
  [[ ! -s "$storage_calls" ]] \
    || fail "storage admission ran before rejecting completed $credential symlink"

  case_dir="$WORK/completed-credential-foreign-$credential"
  setup_completed_credentials_state "$case_dir"
  credential_path="$CONFIG_DIR/storage/$credential"
  printf 'foreign-credential\n' >"$credential_path"
  assert_admission_rejected "completed foreign $credential" "$case_dir"
  grep -Fq 'storage client credential' "$WORK/admission-error" \
    || fail "completed foreign $credential failed for the wrong reason"
  [[ "$(cat "$credential_path")" == 'foreign-credential' ]] \
    || fail "completed foreign $credential was replaced"
  [[ ! -s "$storage_calls" ]] \
    || fail "storage admission ran before rejecting completed foreign $credential"
done

# Direct validator tests for interrupted and completed credential ownership.
case_dir="$WORK/credential-validator"
setup_case "$case_dir" 1
write_marker_with_paths
mkdir -p "$CONFIG_DIR/storage" "$CONFIG_DIR/tls"
printf 'agent-pem\n' >"$CONFIG_DIR/tls/agent.pem"
printf 'agent-key\n' >"$CONFIG_DIR/tls/agent-key.pem"
printf 'agent-pem\n' >"$CONFIG_DIR/storage/controller-client.pem"
printf 'agent-key\n' >"$CONFIG_DIR/storage/controller-client-key.pem"
o3k_ea_validate_storage_client_credentials interrupted
rm -- "$CONFIG_DIR/storage/controller-client.pem"
ln -s "$CONFIG_DIR/tls/agent.pem" "$CONFIG_DIR/storage/controller-client.pem"
if o3k_ea_validate_storage_client_credentials interrupted 2>/dev/null; then
  fail "interrupted validator accepted a symlinked controller client certificate"
fi
rm -- "$CONFIG_DIR/storage/controller-client.pem"
printf 'agent-pem\n' >"$CONFIG_DIR/storage/controller-client.pem"
printf 'foreign\n' >"$CONFIG_DIR/storage/controller-client-key.pem"
if o3k_ea_validate_storage_client_credentials interrupted 2>/dev/null; then
  fail "interrupted validator accepted a foreign controller client key"
fi
printf 'agent-key\n' >"$CONFIG_DIR/storage/controller-client-key.pem"
rm -- "$INSTALL_TRANSACTION"
o3k_transaction_begin
if o3k_ea_validate_storage_client_credentials interrupted 2>/dev/null; then
  fail "interrupted validator accepted transaction-unowned credentials"
fi
write_config_ledger_for_credentials
o3k_ea_validate_storage_client_credentials completed
printf 'foreign\n' >"$CONFIG_DIR/storage/controller-client-key.pem"
if o3k_ea_validate_storage_client_credentials completed 2>/dev/null; then
  fail "completed validator accepted ledger-divergent controller client key"
fi
printf 'client-key\n' >"$CONFIG_DIR/storage/controller-client-key.pem"
write_config_ledger_for_credentials
rm -- "$CONFIG_DIR/storage/controller-client.pem"
ln -s "$CONFIG_DIR/tls/agent.pem" "$CONFIG_DIR/storage/controller-client.pem"
if o3k_ea_validate_storage_client_credentials completed 2>/dev/null; then
  fail "completed validator accepted a symlinked controller client certificate"
fi

# Finding 5: the compute-client CA publication helper is atomic and rejects
# symlink targets and foreign content without changing either side.
printf 'ca-bundle\n' >"$WORK/ca-temp"
o3k_publish_verified_rename "$WORK/ca-temp" "$WORK/ca-target"
[[ ! -e "$WORK/ca-temp" && "$(cat "$WORK/ca-target")" == 'ca-bundle' ]]
printf 'ca-bundle\n' >"$WORK/ca-temp"
ln -s "$WORK/ca-target" "$WORK/ca-link"
if o3k_publish_verified_rename "$WORK/ca-temp" "$WORK/ca-link" 2>/dev/null; then
  fail "compute-client CA publication followed a symlink target"
fi
printf 'foreign-ca\n' >"$WORK/ca-target"
if o3k_publish_verified_rename "$WORK/ca-temp" "$WORK/ca-target" 2>/dev/null; then
  fail "compute-client CA publication overwrote foreign content"
fi
[[ "$(cat "$WORK/ca-target")" == 'foreign-ca' && -f "$WORK/ca-temp" ]]

echo 'EA installer interruption admission contract: PASS'

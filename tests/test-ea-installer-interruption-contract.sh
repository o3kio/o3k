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
# Storage-only payload, system helper, credential, config, ledger, systemd,
# and service-activation outputs stay inside STORAGE_ENABLED guards so an
# explicit no-storage EA selection publishes none of them.
storage_payload_start = installer.index(
    'if [[ "$STORAGE_ENABLED" == 1 ]]; then\n  # This is needed both when the storage environment'
)
storage_payload_end = installer.index('\n# The EXIT/INT/TERM/HUP cleanup trap', storage_payload_start)
storage_payload = installer[storage_payload_start:storage_payload_end]
for snippet in (
    'install_owned_file "$STORAGE_BINARY" "$PREFIX/bin/o3k-storage-bin"',
    'install_owned_file "$ROOT_DIR/packaging/o3k-storage.service"',
    'install_owned_system_file "$ROOT_DIR/packaging/o3k-sync-storage-epoch"',
    'publish_storage_client_credential "$TLS_DIR/agent.pem"',
    'storage/o3k-storage.env',
    'lvm-devices.conf',
):
    assert snippet in storage_payload, snippet
assert 'if [[ "$STORAGE_ENABLED" == 1 ]]; then\n  config_file_specs+=(storage/ownership.key' in installer
assert 'if [[ "$STORAGE_ENABLED" == 1 ]]; then\n    for setting in \\\n      "O3K_STORAGE_ENDPOINT=' in installer
assert 'if [[ "$STORAGE_ENABLED" == 1 ]]; then\n    install_owned_system_file "$ROOT_DIR/packaging/o3k-storage.service"' in installer
assert 'if [[ "$STORAGE_ENABLED" == 1 && "$C1_PREPARE_ONLY" != 1 ]]; then\n    systemctl enable --now o3k-storage.service' in installer
PY
grep -Fq 'source "$(dirname "$0")/ea-storage-admission.sh"' "$installer"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/o3k-interruption-admission.XXXXXX")"
trap 'rm -rf -- "$WORK"' EXIT
source "$transaction_helper"
source "$storage_admission"

EA_INSTALL=1
PROFILE=libvirt
export O3K_TRANSACTION_TESTING=1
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
  mkdir -p "$case_dir/prefix/share/o3k" "$case_dir/config" "$case_dir/data" "$case_dir/log"
  PREFIX="$case_dir/prefix"
  CONFIG_DIR="$case_dir/config"
  DATA_DIR="$case_dir/data"
  LOG_DIR="$case_dir/log"
  EA_INSTALL=1
  # EA admission is bundle-backed; keep the derived ownership set aligned
  # with the installer's complete-bundle provenance contract.
  RELEASE_BUNDLE=1
  PROFILE=libvirt
  STORAGE_ENABLED="$storage_enabled"
  export O3K_TRANSACTION_TESTING=1
  O3K_INSTALLER_TEST_SYSTEM_PREFIX="$case_dir/system"
  unset O3K_LVM_VOLUME_GROUP O3K_LVM_THIN_POOL
  if [[ "$storage_enabled" == 1 ]]; then
    O3K_LVM_VOLUME_GROUP=vg-a
    O3K_LVM_THIN_POOL=pool-a
  fi
  INSTALL_TRANSACTION="$PREFIX/share/o3k/.o3k-install-transaction"
  INSTALLED_RELEASE="$PREFIX/share/o3k/release-manifest.json"
  INSTALLED_LEDGER="$PREFIX/share/o3k/.o3k-installed"
  INSTALL_MANIFEST="$INSTALLED_LEDGER"
  CONFIG_FILE_LEDGER="$CONFIG_DIR/.o3k-config-files"
  o3k_install_derive_file_sets
  : >"$storage_calls"
}

write_bootstrap_tls_files() { # config_dir
  local config_dir="$1" file
  mkdir -p "$config_dir/tls"
  chmod 0750 "$config_dir/tls"
  for file in ca.pem server.pem server-key.pem agent.pem agent-key.pem agent-id agent-fingerprint; do
    printf 'bootstrap-%s\n' "$file" >"$config_dir/tls/$file"
    chmod 0644 "$config_dir/tls/$file"
  done
}

write_bootstrap_config_root() { # config_dir
  local config_dir="$1"
  mkdir -p "$config_dir"
  chmod 0750 "$config_dir"
  printf 'o3k-owned-v1 path=%s\n' "$config_dir" >"$config_dir/.o3k-owned"
  chmod 0640 "$config_dir/.o3k-owned"
  write_bootstrap_tls_files "$config_dir"
}

write_optional_bootstrap_agent() { # config_dir agent_id
  local config_dir="$1" agent_id="$2" file
  mkdir -p "$config_dir/tls/agents/$agent_id"
  chmod 0700 "$config_dir/tls/agents"
  for file in agent.pem agent-key.pem agent-id agent-fingerprint; do
    printf 'bootstrap-agent-%s\n' "$file" >"$config_dir/tls/agents/$agent_id/$file"
  done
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

# Finding 1 (fresh bootstrap admission): a fresh Early Access configuration
# root must be the exact bootstrap output: ownership marker plus complete TLS
# identity tree (and optional per-agent bootstrap directories). Accepted fresh
# states are read-only and never invoke storage admission for no-storage.
for storage_mode in 0 1; do
  case_dir="$WORK/fresh-accepted-storage-$storage_mode"
  setup_case "$case_dir" "$storage_mode"
  write_bootstrap_config_root "$CONFIG_DIR"
  write_optional_bootstrap_agent "$CONFIG_DIR" compute-02
  assert_admission_accepted_read_only "fresh bootstrap root storage=$storage_mode" "$case_dir"
  if [[ "$storage_mode" == 0 ]]; then
    [[ ! -s "$storage_calls" ]] \
      || fail "no-storage fresh admission invoked storage admission"
  else
    grep -qx 'storage-admission fresh' "$storage_calls" \
      || fail "storage-enabled fresh admission did not reach storage admission"
  fi
  [[ ! -e "$INSTALL_TRANSACTION" ]] \
    || fail "accepted read-only admission created a transaction marker"
done

bootstrap_reject_case() { # label mutate-function
  local label="$1" mutation="$2"
  local case_dir="$WORK/bootstrap-$(printf '%s' "$label" | tr ' /' '__')"
  setup_case "$case_dir" 0
  write_bootstrap_config_root "$CONFIG_DIR"
  "mutate_$mutation" "$case_dir"
  assert_admission_rejected "fresh bootstrap $label" "$case_dir"
}

mutate_missing_marker() { rm -- "$CONFIG_DIR/.o3k-owned"; }
bootstrap_reject_case missing-marker missing_marker
grep -Fq 'requires a bootstrap ownership marker' "$WORK/admission-error" \
  || fail "missing bootstrap marker failed for the wrong reason"

mutate_wrong_marker() { printf 'foreign-marker\n' >"$CONFIG_DIR/.o3k-owned"; }
bootstrap_reject_case wrong-marker wrong_marker
grep -Fq 'refuses unrecognized bootstrap ownership marker' "$WORK/admission-error" \
  || fail "wrong bootstrap marker failed for the wrong reason"

mutate_marker_symlink() {
  printf 'outside\n' >"$CONFIG_DIR/outside-marker"
  rm -- "$CONFIG_DIR/.o3k-owned"
  ln -s outside-marker "$CONFIG_DIR/.o3k-owned"
}
bootstrap_reject_case marker-symlink marker_symlink
[[ -L "$CONFIG_DIR/.o3k-owned" && "$(cat "$CONFIG_DIR/outside-marker")" == 'outside' ]] \
  || fail "bootstrap marker symlink was replaced"

mutate_unknown_entry() { printf 'foreign\n' >"$CONFIG_DIR/foreign.txt"; }
bootstrap_reject_case unknown-config-entry unknown_entry
grep -Fq 'unexpected pre-existing configuration entry' "$WORK/admission-error" \
  || fail "unknown bootstrap config entry failed for the wrong reason"

mutate_incomplete_tls() { rm -- "$CONFIG_DIR/tls/agent-id"; }
bootstrap_reject_case incomplete-tls incomplete_tls
grep -Fq 'bootstrap TLS input is missing or unsafe' "$WORK/admission-error" \
  || fail "incomplete bootstrap TLS failed for the wrong reason"

mutate_empty_tls() { : >"$CONFIG_DIR/tls/server-key.pem"; }
bootstrap_reject_case empty-tls empty_tls
grep -Fq 'bootstrap TLS input is missing or unsafe' "$WORK/admission-error" \
  || fail "empty bootstrap TLS failed for the wrong reason"

mutate_tls_symlink() {
  printf 'outside\n' >"$CONFIG_DIR/outside-ca"
  rm -- "$CONFIG_DIR/tls/ca.pem"
  ln -s ../outside-ca "$CONFIG_DIR/tls/ca.pem"
}
bootstrap_reject_case tls-symlink tls_symlink
[[ -L "$CONFIG_DIR/tls/ca.pem" && "$(cat "$CONFIG_DIR/outside-ca")" == 'outside' ]] \
  || fail "bootstrap TLS symlink was replaced"

mutate_tls_extra() { printf 'extra\n' >"$CONFIG_DIR/tls/extra.pem"; }
bootstrap_reject_case tls-extra-entry tls_extra
grep -Fq 'unexpected entry under bootstrap TLS directory' "$WORK/admission-error" \
  || fail "extra bootstrap TLS entry failed for the wrong reason"

mutate_tls_dir_symlink() {
  mv "$CONFIG_DIR/tls" "$CONFIG_DIR/real-tls"
  ln -s real-tls "$CONFIG_DIR/tls"
}
bootstrap_reject_case tls-dir-symlink tls_dir_symlink
[[ -L "$CONFIG_DIR/tls" ]] || fail "bootstrap TLS directory symlink was replaced"

mutate_agent_missing_file() {
  write_optional_bootstrap_agent "$CONFIG_DIR" compute-02
  rm -- "$CONFIG_DIR/tls/agents/compute-02/agent-fingerprint"
}
bootstrap_reject_case agent-missing-file agent_missing_file
grep -Fq 'bootstrap agent TLS input is missing or unsafe' "$WORK/admission-error" \
  || fail "incomplete bootstrap agent failed for the wrong reason"

mutate_agent_invalid_id() {
  mkdir -p "$CONFIG_DIR/tls/agents/bad id"
  local file
  for file in agent.pem agent-key.pem agent-id agent-fingerprint; do
    printf 'bad\n' >"$CONFIG_DIR/tls/agents/bad id/$file"
  done
}
bootstrap_reject_case agent-invalid-id agent_invalid_id
grep -Fq 'unexpected bootstrap agent identity directory' "$WORK/admission-error" \
  || fail "invalid bootstrap agent identity dir failed for the wrong reason"

mutate_agent_extra_entry() {
  write_optional_bootstrap_agent "$CONFIG_DIR" compute-02
  printf 'extra\n' >"$CONFIG_DIR/tls/agents/compute-02/foreign"
}
bootstrap_reject_case agent-extra-entry agent_extra_entry
grep -Fq 'unexpected entry under bootstrap agent directory' "$WORK/admission-error" \
  || fail "extra bootstrap agent entry failed for the wrong reason"

case_dir="$WORK/bootstrap-config-root-symlink"
setup_case "$case_dir" 0
mkdir -p "$case_dir/bootstrap-real"
write_bootstrap_config_root "$case_dir/bootstrap-real"
rm -rf -- "$CONFIG_DIR"
ln -s bootstrap-real "$CONFIG_DIR"
assert_admission_rejected "fresh config-root symlink" "$case_dir"
[[ -L "$CONFIG_DIR" ]] || fail "fresh config-root symlink was replaced"
grep -Fq 'requires a bootstrap-owned configuration root' "$WORK/admission-error" \
  || fail "fresh config-root symlink failed for the wrong reason"

# LOG_DIR and DATA_DIR must be safe and empty before any host mutation.
case_dir="$WORK/fresh-log-nonempty"
setup_case "$case_dir" 0
write_bootstrap_config_root "$CONFIG_DIR"
printf 'foreign-log\n' >"$LOG_DIR/foreign.log"
assert_admission_rejected "fresh nonempty log dir" "$case_dir"
grep -Fq 'requires an empty fresh log directory' "$WORK/admission-error" \
  || fail "nonempty log dir failed for the wrong reason"

case_dir="$WORK/fresh-log-symlink"
setup_case "$case_dir" 0
write_bootstrap_config_root "$CONFIG_DIR"
rm -rf -- "$LOG_DIR"
mkdir -p "$case_dir/real-log"
ln -s real-log "$LOG_DIR"
assert_admission_rejected "fresh symlink log dir" "$case_dir"
grep -Fq 'requires a safe fresh log directory' "$WORK/admission-error" \
  || fail "symlink log dir failed for the wrong reason"

case_dir="$WORK/fresh-data-nonempty"
setup_case "$case_dir" 0
write_bootstrap_config_root "$CONFIG_DIR"
printf 'foreign-data\n' >"$DATA_DIR/foreign.state"
assert_admission_rejected "fresh nonempty data dir" "$case_dir"
grep -Fq 'requires an empty fresh state directory' "$WORK/admission-error" \
  || fail "nonempty data dir failed for the wrong reason"

case_dir="$WORK/fresh-data-symlink"
setup_case "$case_dir" 0
write_bootstrap_config_root "$CONFIG_DIR"
rm -rf -- "$DATA_DIR"
mkdir -p "$case_dir/real-data"
ln -s real-data "$DATA_DIR"
assert_admission_rejected "fresh symlink data dir" "$case_dir"
grep -Fq 'requires a safe fresh state directory' "$WORK/admission-error" \
  || fail "symlink data dir failed for the wrong reason"

# Finding 1: dangling symlinks are present state. Fresh admission must reject
# each critical installation path without replacing or removing the link.
for relative in \
  prefix/share/o3k/.o3k-install-transaction \
  prefix/share/o3k/release-manifest.json \
  prefix/share/o3k/.o3k-installed; do
  case_dir="$WORK/dangling-$(printf '%s' "$relative" | tr '/' '_')"
  setup_case "$case_dir" 0
  write_bootstrap_config_root "$CONFIG_DIR"
  case_target="$case_dir/$relative"
  mkdir -p "$(dirname -- "$case_target")"
  ln -s "$case_dir/missing-target" "$case_target"
  assert_admission_rejected "fresh dangling symlink at $relative" "$case_dir"
  [[ -L "$case_target" && ! -e "$case_target" ]] \
    || fail "dangling symlink was replaced: $case_target"
done

for relative in \
  prefix/bin/o3k \
  prefix/share/o3k/o3kd.service \
  prefix/bin/o3k-network; do
  case_dir="$WORK/fresh-target-$(printf '%s' "$relative" | tr '/' '_')"
  setup_case "$case_dir" 0
  write_bootstrap_config_root "$CONFIG_DIR"
  case_target="$case_dir/$relative"
  mkdir -p "$(dirname -- "$case_target")"
  printf 'foreign\n' >"$case_target"
  assert_admission_rejected "fresh existing target $relative" "$case_dir"
  grep -Fq 'requires a fresh target' "$WORK/admission-error" \
    || fail "existing fresh target failed for the wrong reason: $relative"
  [[ "$(cat "$case_target")" == 'foreign' ]] \
    || fail "fresh target content was replaced: $case_target"
done

case_dir="$WORK/fresh-storage-target"
setup_case "$case_dir" 1
write_bootstrap_config_root "$CONFIG_DIR"
case_target="$PREFIX/bin/o3k-storage-bin"
mkdir -p "$(dirname -- "$case_target")"
ln -s "$case_dir/missing-target" "$case_target"
assert_admission_rejected "fresh storage binary target" "$case_dir"
grep -Fq 'requires a fresh target' "$WORK/admission-error" \
  || fail "fresh storage target failed for the wrong reason"
[[ -L "$case_target" && ! -e "$case_target" ]] \
  || fail "fresh storage target symlink was replaced"

case_dir="$WORK/fresh-config-storage-target"
setup_case "$case_dir" 1
write_bootstrap_config_root "$CONFIG_DIR"
mkdir -p "$CONFIG_DIR/storage"
ln -s "$case_dir/missing-target" "$CONFIG_DIR/storage/controller-client.pem"
assert_admission_rejected "fresh config storage target" "$case_dir"
grep -Fq 'unexpected pre-existing configuration entry' "$WORK/admission-error" \
  || fail "fresh config storage target failed for the wrong reason"
[[ -L "$CONFIG_DIR/storage/controller-client.pem" ]] \
  || fail "fresh config storage symlink was replaced"

# Parent safety rejects symlinked parents and non-directory components, and
# absence checks treat dangling symlinks as present state.
mkdir -p "$WORK/safety/real-dir"
ln -s real-dir "$WORK/safety/link-dir"
if o3k_fresh_target_parent_safe "$WORK/safety/link-dir/file" 2>/dev/null; then
  fail "fresh parent safety accepted a symlinked parent"
fi
if o3k_require_fresh_absent_target "$WORK/safety/real-dir" 2>/dev/null; then
  fail "fresh absence check accepted an existing directory target"
fi
ln -s missing "$WORK/safety/dangling"
if o3k_require_fresh_absent_target "$WORK/safety/dangling" 2>/dev/null; then
  fail "fresh absence check accepted a dangling symlink target"
fi

# No-storage file sets and transaction authority omit every storage-only path.
setup_case "$WORK/derive-no-storage" 0
o3k_install_derive_file_sets
for storage_path in bin/o3k-storage-bin share/o3k/o3k-storage.service; do
  [[ " ${INSTALLED_FILES[*]} " != *" $storage_path "* ]] \
    || fail "no-storage file set included $storage_path"
done
for storage_path in "$CONFIG_DIR/storage/ownership.key" \
  "$CONFIG_DIR/storage/o3k-storage.env" \
  "$CONFIG_DIR/storage/o3k-storage-scope-v1.json" \
  "$CONFIG_DIR/storage/controller-client.pem" \
  "$CONFIG_DIR/storage/controller-client-key.pem"; do
  [[ " ${O3K_TRANSACTION_ALLOWED_PATHS[*]} " != *" $storage_path "* ]] \
    || fail "no-storage transaction allowlist included $storage_path"
done
setup_case "$WORK/derive-storage" 1
o3k_install_derive_file_sets
for storage_path in bin/o3k-storage-bin share/o3k/o3k-storage.service; do
  [[ " ${INSTALLED_FILES[*]} " == *" $storage_path "* ]] \
    || fail "storage-enabled file set omitted $storage_path"
done
for storage_path in "$CONFIG_DIR/storage/ownership.key" \
  "$CONFIG_DIR/storage/o3k-storage.env" \
  "$CONFIG_DIR/storage/o3k-storage-scope-v1.json" \
  "$CONFIG_DIR/storage/controller-client.pem" \
  "$CONFIG_DIR/storage/controller-client-key.pem"; do
  [[ " ${O3K_TRANSACTION_ALLOWED_PATHS[*]} " == *" $storage_path "* ]] \
    || fail "storage-enabled transaction allowlist omitted $storage_path"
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
  printf 'agent-pem\n' >"$CONFIG_DIR/storage/controller-client.pem"
  printf 'agent-key\n' >"$CONFIG_DIR/storage/controller-client-key.pem"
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

# Rotation of the bootstrap TLS identity is not an ordinary retry: the
# completed validator must reject a changed TLS source read-only even when the
# published credential bytes still match their ledger row.
printf 'rotated-agent-pem\n' >"$CONFIG_DIR/tls/agent.pem"
if o3k_ea_validate_storage_client_credentials completed 2>"$WORK/rotation-error"; then
  fail "completed validator accepted a rotated agent certificate"
fi
grep -Fq 'rotation requires an explicit rotation procedure' "$WORK/rotation-error" \
  || fail "rotated agent certificate failed for the wrong reason"
[[ "$(cat "$CONFIG_DIR/storage/controller-client.pem")" == 'agent-pem' ]] \
  || fail "rotated agent certificate validation mutated the published credential"
printf 'agent-pem\n' >"$CONFIG_DIR/tls/agent.pem"
printf 'rotated-agent-key\n' >"$CONFIG_DIR/tls/agent-key.pem"
if o3k_ea_validate_storage_client_credentials completed 2>"$WORK/rotation-error"; then
  fail "completed validator accepted a rotated agent private key"
fi
grep -Fq 'rotation requires an explicit rotation procedure' "$WORK/rotation-error" \
  || fail "rotated agent key failed for the wrong reason"
printf 'agent-key\n' >"$CONFIG_DIR/tls/agent-key.pem"

# Ledger digest divergence still fails closed when the source bytes match.
printf 'o3k-config-file-v1\tstorage/controller-client.pem\t%s\no3k-config-file-v1\tstorage/controller-client-key.pem\t%s\n' \
  "$(printf '%064d' 0)" "$(printf '%064d' 0)" >"$CONFIG_FILE_LEDGER"
if o3k_ea_validate_storage_client_credentials completed 2>"$WORK/ledger-error"; then
  fail "completed validator accepted ledger-divergent controller client key"
fi
grep -Fq 'match configuration ownership ledger' "$WORK/ledger-error" \
  || fail "ledger-divergent credential failed for the wrong reason"
printf 'foreign\n' >"$CONFIG_DIR/storage/controller-client-key.pem"
write_config_ledger_for_credentials
if o3k_ea_validate_storage_client_credentials completed 2>"$WORK/rotation-error"; then
  fail "completed validator accepted a foreign controller client key"
fi
grep -Fq 'rotation requires an explicit rotation procedure' "$WORK/rotation-error" \
  || fail "foreign controller client key failed for the wrong reason"
printf 'agent-key\n' >"$CONFIG_DIR/storage/controller-client-key.pem"
write_config_ledger_for_credentials
rm -- "$CONFIG_DIR/storage/controller-client.pem"
ln -s "$CONFIG_DIR/tls/agent.pem" "$CONFIG_DIR/storage/controller-client.pem"
if o3k_ea_validate_storage_client_credentials completed 2>/dev/null; then
  fail "completed validator accepted a symlinked controller client certificate"
fi

# Admission must reject a rotated TLS source before storage admission reads any
# state, and must not overwrite the published credential.
for rotated in agent.pem agent-key.pem; do
  case_dir="$WORK/completed-rotation-$rotated"
  setup_completed_credentials_state "$case_dir"
  printf 'rotated\n' >>"$CONFIG_DIR/tls/$rotated"
  assert_admission_rejected "completed rotated TLS source $rotated" "$case_dir"
  grep -Fq 'rotation requires an explicit rotation procedure' "$WORK/admission-error" \
    || fail "completed rotated $rotated failed for the wrong reason"
  [[ ! -s "$storage_calls" ]] \
    || fail "storage admission ran before rejecting rotated $rotated"
done

# Completed Early Access convergence is read-only and validates the common
# ownership ledger, identity, TLS tree, and configuration set for both
# no-storage and storage-enabled installs. Storage-only state is never required
# or consulted for a no-storage completed install.
write_completed_installed_files() {
  local row
  for row in "${INSTALLED_FILES[@]}"; do
    mkdir -p "$(dirname -- "$PREFIX/$row")"
    case "$row" in
      share/o3k/release-manifest.json) ;;
      bin/*) printf '#!/bin/sh\nexit 0\n' >"$PREFIX/$row" ;;
      share/o3k/*.sh) printf '#!/bin/sh\nexit 0\n' >"$PREFIX/$row" ;;
      *) printf 'installed\n' >"$PREFIX/$row" ;;
    esac
  done
  write_valid_release_manifest
  for row in "${INSTALLED_FILES[@]}"; do
    case "$row" in
      bin/*|share/o3k/*.sh) chmod 0755 "$PREFIX/$row" ;;
      *) chmod 0644 "$PREFIX/$row" ;;
    esac
  done
  write_manifest_variant valid
}

write_completed_ledger() {
  local relative digest
  : >"$CONFIG_FILE_LEDGER"
  for relative in "$@"; do
    digest="$(sha256sum "$CONFIG_DIR/$relative" | awk '{print $1}')"
    printf 'o3k-config-file-v1\t%s\t%s\n' "$relative" "$digest" >>"$CONFIG_FILE_LEDGER"
  done
  chmod 0600 "$CONFIG_FILE_LEDGER"
}

setup_completed_state() { # case_dir storage_enabled
  local case_dir="$1" storage_enabled="$2" relative
  setup_case "$case_dir" "$storage_enabled"
  write_completed_installed_files
  local -a config_relatives=(
    installation-identity.json installation-local.key o3kd.env
    doctor-profile.json admin-openrc clouds.yaml o3k-compute.env
    tls/ca.pem tls/server.pem tls/server-key.pem tls/agent.pem
    tls/agent-key.pem tls/agent-id tls/agent-fingerprint
  )
  for relative in "${config_relatives[@]}"; do
    mkdir -p "$(dirname -- "$CONFIG_DIR/$relative")"
    printf 'completed-%s\n' "$relative" >"$CONFIG_DIR/$relative"
  done
  if [[ "$storage_enabled" == 1 ]]; then
    mkdir -p "$CONFIG_DIR/storage"
    printf '%064d' 0 | tr '0' a >"$CONFIG_DIR/storage/ownership.key"
    chmod 0600 "$CONFIG_DIR/storage/ownership.key"
    cat >"$CONFIG_DIR/storage/o3k-storage.env" <<EOF
O3K_STORAGE_VOLUME_GROUP=vg-a
O3K_STORAGE_THIN_POOL=pool-a
O3K_STORAGE_NAMESPACE=o3k
O3K_STORAGE_OWNERSHIP_KEY_FILE=$CONFIG_DIR/storage/ownership.key
O3K_STORAGE_INSTALLATION_ID_FILE=$CONFIG_DIR/installation-identity.json
EOF
    printf '{"format":"o3k-storage-scope-v1"}\n' \
      >"$CONFIG_DIR/storage/o3k-storage-scope-v1.json"
    cp "$CONFIG_DIR/tls/agent.pem" "$CONFIG_DIR/storage/controller-client.pem"
    cp "$CONFIG_DIR/tls/agent-key.pem" "$CONFIG_DIR/storage/controller-client-key.pem"
    chmod 0640 "$CONFIG_DIR/storage/controller-client.pem" \
      "$CONFIG_DIR/storage/controller-client-key.pem"
    config_relatives+=(
      storage/ownership.key storage/o3k-storage.env
      storage/o3k-storage-scope-v1.json
      storage/controller-client.pem storage/controller-client-key.pem
    )
  fi
  write_completed_ledger "${config_relatives[@]}"
  : >"$storage_calls"
}

rewrite_completed_ledger_digest() { # relative digest
  local relative="$1" digest="$2" temporary="$WORK/ledger-rewrite"
  awk -F '\t' -v relative="$relative" -v digest="$digest" '
    BEGIN { OFS = "\t" }
    $2 == relative { $3 = digest }
    { print }
  ' "$CONFIG_FILE_LEDGER" >"$temporary"
  mv -fT -- "$temporary" "$CONFIG_FILE_LEDGER"
  chmod 0600 "$CONFIG_FILE_LEDGER"
}

completed_no_storage_case="$WORK/completed-no-storage"
setup_completed_state "$completed_no_storage_case" 0
assert_admission_accepted_read_only "completed no-storage installation" \
  "$completed_no_storage_case"
[[ ! -s "$storage_calls" ]] \
  || fail "completed no-storage admission invoked storage admission"
[[ ! -e "$CONFIG_DIR/storage" ]] \
  || fail "completed no-storage fixture unexpectedly has storage state"
[[ ! -e "$PREFIX/bin/o3k-storage-bin" ]] \
  || fail "completed no-storage fixture unexpectedly has storage payload"
if grep -Fq $'\tstorage/' "$CONFIG_FILE_LEDGER"; then
  fail "completed no-storage fixture unexpectedly has storage ledger rows"
fi

# Common-state corruption in a completed no-storage install is rejected without
# mutation and without ever reaching storage admission.
corrupt_completed_no_storage() { # label mutation
  local label="$1" mutation="$2"
  local case_dir="$WORK/completed-no-storage-$label"
  setup_completed_state "$case_dir" 0
  "$mutation"
  assert_admission_rejected "completed no-storage $label" "$case_dir"
  [[ ! -s "$storage_calls" ]] \
    || fail "completed no-storage $label invoked storage admission"
}

mutate_ledger_operator_edit() { printf '# operator edit\n' >>"$CONFIG_DIR/clouds.yaml"; }
corrupt_completed_no_storage ledger-operator-edit mutate_ledger_operator_edit
grep -Fq 'operator-modified configuration file' "$WORK/admission-error" \
  || fail "completed no-storage operator edit failed for the wrong reason"

mutate_ledger_missing_row() {
  sed -i '/^o3k-config-file-v1\tclouds.yaml\t/d' "$CONFIG_FILE_LEDGER"
}
corrupt_completed_no_storage ledger-missing-row mutate_ledger_missing_row
grep -Fq 'missing: clouds.yaml' "$WORK/admission-error" \
  || fail "completed no-storage missing row failed for the wrong reason"

mutate_ledger_storage_only_row() {
  printf 'o3k-config-file-v1\tstorage/ownership.key\t%s\n' "$(printf '%064d' 0)" \
    >>"$CONFIG_FILE_LEDGER"
}
corrupt_completed_no_storage ledger-storage-only-row mutate_ledger_storage_only_row
grep -Fq 'missing configuration file recorded in ledger' "$WORK/admission-error" \
  || fail "completed no-storage absent storage row failed for the wrong reason"

mutate_tls_empty() {
  : >"$CONFIG_DIR/tls/server-key.pem"
  rewrite_completed_ledger_digest tls/server-key.pem \
    "$(sha256sum "$CONFIG_DIR/tls/server-key.pem" | awk '{print $1}')"
}
corrupt_completed_no_storage empty-tls mutate_tls_empty
grep -Fq 'incomplete bootstrap TLS configuration' "$WORK/admission-error" \
  || fail "completed no-storage empty TLS failed for the wrong reason"

mutate_tls_symlink() {
  mv "$CONFIG_DIR/tls/ca.pem" "$CONFIG_DIR/tls/ca-real.pem"
  ln -s ca-real.pem "$CONFIG_DIR/tls/ca.pem"
}
corrupt_completed_no_storage symlink-tls mutate_tls_symlink
[[ -L "$CONFIG_DIR/tls/ca.pem" ]] \
  || fail "completed no-storage TLS symlink was replaced"

# Storage-enabled completed convergence validates the same common state plus
# exact storage credentials/scope and reaches storage admission read-only.
completed_storage_case="$WORK/completed-storage"
setup_completed_state "$completed_storage_case" 1
assert_admission_accepted_read_only "completed storage-enabled installation" \
  "$completed_storage_case"
grep -qx 'storage-admission existing' "$storage_calls" \
  || fail "completed storage-enabled admission did not reach storage admission"
[[ ! -e "$INSTALL_TRANSACTION" ]] \
  || fail "completed storage admission created a transaction marker"

case_dir="$WORK/completed-storage-common-edit"
setup_completed_state "$case_dir" 1
printf '# operator edit\n' >>"$CONFIG_DIR/clouds.yaml"
assert_admission_rejected "completed storage common edit" "$case_dir"
[[ ! -s "$storage_calls" ]] \
  || fail "completed storage common edit ran storage admission before rejecting"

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

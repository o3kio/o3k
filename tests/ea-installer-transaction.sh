#!/usr/bin/env bash
set -Eeuo pipefail
umask 022

# Isolated failure-injection contract for the EA ownership transaction. This
# models the installer publication boundary without touching /etc, /usr/local,
# systemd, LVM, or a real installation.
ROOT="$(mktemp -d)"
trap 'rm -rf -- "$ROOT"' EXIT
PREFIX="$ROOT/prefix"
mkdir -p "$PREFIX/share/o3k"
MARKER="$PREFIX/share/o3k/.o3k-install-transaction"
MANIFEST="$PREFIX/share/o3k/.o3k-installed"
FOREIGN="$PREFIX/bin/foreign"
mkdir -p "$PREFIX/bin"
printf 'foreign-bytes\n' >"$FOREIGN"

EA_INSTALL=1
O3K_TRANSACTION_TESTING=1
RELEASE_ARTIFACT_SHA256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
INSTALL_TRANSACTION="$MARKER"
O3K_TRANSACTION_ALLOWED_PATHS=(bin/o3kd)
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/packaging/installer-transaction.sh"

begin() {
  RELEASE_ARTIFACT_SHA256="$1"
  o3k_transaction_begin
  o3k_transaction_record_paths
}

resume() {
  RELEASE_ARTIFACT_SHA256="$1"
  o3k_transaction_validate && o3k_transaction_owns bin/o3kd
}

# A crash before any atomic publication rename leaves a sibling temporary
# file. Each such state must block retry instead of being treated as fresh.
if ! declare -F o3k_transaction_reject_publication_temps >/dev/null; then
  echo 'missing publication-temp fail-closed guard' >&2
  exit 1
fi

# The real-installer seam is inert by default and cannot be armed without the
# explicit isolated transaction test guard.
unset O3K_INSTALLER_TEST_MODE O3K_INSTALLER_FAULT_BOUNDARY O3K_INSTALLER_FAULT_EVIDENCE_DIR
o3k_test_fault_boundary payload
set +e
(O3K_INSTALLER_TEST_MODE=1 O3K_TRANSACTION_TESTING=0 O3K_INSTALLER_FAULT_BOUNDARY=payload \
  O3K_INSTALLER_FAULT_EVIDENCE_DIR="$ROOT/evidence" o3k_test_fault_boundary payload)
status=$?
set -e
[[ "$status" == 2 ]] || { echo "unguarded seam status=$status" >&2; exit 1; }
CONFIG_DIR="$ROOT/config"
CONFIG_LEDGER="$CONFIG_DIR/.o3k-config-files"
OWNERSHIP_KEY="$CONFIG_DIR/storage/ownership.key"
STORAGE_ENV="$CONFIG_DIR/storage/o3k-storage.env"
PROJECTION="$CONFIG_DIR/storage/o3k-storage-scope-v1.json"
TX_DIR="$CONFIG_DIR/storage/.transaction"
TX_FILE="$TX_DIR/o3k-storage-transaction"
IDENTITY="$CONFIG_DIR/installation-identity.json"
IDENTITY_KEY="$CONFIG_DIR/installation-local.key"
O3KD_ENV="$CONFIG_DIR/o3kd.env"
COMPUTE_ENV="$CONFIG_DIR/o3k-compute.env"
NETWORK_ENV="$CONFIG_DIR/o3k-network.env"
DOCTOR_PROFILE="$CONFIG_DIR/doctor-profile.json"
COMPUTE_CA="$CONFIG_DIR/ea/compute-client-ca.pem"
LVM_DIR="$ROOT/o3k-storage.service.d"
LVM_DROPIN="$LVM_DIR/lvm-devices.conf"
RELEASE_MANIFEST="$PREFIX/share/o3k/release-manifest.json"
mkdir -p "$ROOT/config/storage/.transaction" "$CONFIG_DIR/ea" "$LVM_DIR" \
  "$PREFIX/share/o3k"
# Every guarded fault boundary exits 97 and records its boundary identity only
# when both explicit test guards are armed.
for boundary in payload identity storage manifest ownership activation completion; do
  evidence="$ROOT/evidence-$boundary"
  set +e
  (O3K_INSTALLER_TEST_MODE=1 O3K_TRANSACTION_TESTING=1 \
    O3K_INSTALLER_FAULT_BOUNDARY="$boundary" O3K_INSTALLER_FAULT_EVIDENCE_DIR="$evidence" \
    o3k_test_fault_boundary "$boundary")
  status=$?
  set -e
  [[ "$status" == 97 ]] || { echo "unexpected seam status=$status for $boundary" >&2; exit 1; }
  grep -Fqx "boundary=$boundary" "$evidence/interrupted"
done
reject_installer_temps() {
  o3k_transaction_reject_installer_publication_temps "$PREFIX" "$CONFIG_DIR" "$LVM_DROPIN"
}
assert_clean_installer_temps() {
  if ! reject_installer_temps 2>/dev/null; then
    echo 'clean installation state was rejected by the publication-temp guard' >&2
    exit 1
  fi
}
assert_temp_rejected() { # label path
  local label="$1" temporary="$2" output
  mkdir -p -- "$(dirname -- "$temporary")"
  printf 'foreign-temp-bytes\n' >"$temporary"
  if output="$(reject_installer_temps 2>&1)"; then
    echo "$label was treated as fresh state: $temporary" >&2
    exit 1
  fi
  grep -Fq "$temporary" <<<"$output" || {
    echo "$label rejection did not identify the temporary: $temporary" >&2
    exit 1
  }
  [[ "$(cat "$temporary")" == 'foreign-temp-bytes' ]]
  [[ "$(cat "$FOREIGN")" == 'foreign-bytes' ]]
  rm -- "$temporary"
}
assert_temp_accepted() { # label path
  local label="$1" temporary="$2"
  mkdir -p -- "$(dirname -- "$temporary")"
  printf 'unrelated-operator-file\n' >"$temporary"
  if ! reject_installer_temps 2>/dev/null; then
    echo "$label falsely blocked admission: $temporary" >&2
    exit 1
  fi
  rm -- "$temporary"
}

assert_clean_installer_temps
# Every guarded publication target shares the canonical <final>.tmp-* naming
# used by the actual helper writers (transaction PID temps, atomic-rename
# nonce temps, Rust UUID temps, and mktemp random temp names).
PUBLICATION_TEMPS=(
  "$MARKER.tmp-$$"
  "$MANIFEST.tmp-$$"
  "$RELEASE_MANIFEST.tmp-$$"
  "$PREFIX/share/o3k/release-manifest.json.tmp-Ab12Cd"
  "$CONFIG_LEDGER.tmp-$$"
  "$IDENTITY.tmp-11111111-1111-4111-8111-111111111111"
  "$IDENTITY_KEY.tmp-22222222-2222-4222-8222-222222222222"
  "$OWNERSHIP_KEY.tmp-0123456789abcdef01234567"
  "$STORAGE_ENV.tmp-0123456789abcdef01234567"
  "$PROJECTION.tmp-0123456789abcdef01234567"
  "$TX_DIR.tmp-0123456789abcdef01234567"
  "$TX_FILE.tmp-0123456789abcdef01234567"
  "$TX_DIR/attempt-0123456789abcdef.intent.tmp-0123456789abcdef01234567"
  "$TX_DIR/attempt-0123456789abcdef.record.tmp-0123456789abcdef01234567"
  "$O3KD_ENV.tmp-$$"
  "$O3KD_ENV.tmp-a1b2c3d4"
  "$COMPUTE_ENV.tmp-Ab12Cd"
  "$NETWORK_ENV.tmp-Ab12Cd"
  "$DOCTOR_PROFILE.tmp-Ab12Cd"
  "$COMPUTE_CA.tmp-Ab12Cd"
  "$LVM_DROPIN.tmp-0123456789abcdef01234567"
)
for temporary in "${PUBLICATION_TEMPS[@]}"; do
  assert_temp_rejected 'orphan canonical publication temp' "$temporary"
done

# Existing installer artifacts from before naming convergence used helper-specific
# temporary names. Exact O3K helper forms remain rejected at their real locations.
LEGACY_PUBLICATION_TEMPS=(
  "$CONFIG_DIR/storage/.o3k-tmp-0123456789abcdef01234567"
  "$CONFIG_DIR/storage/o3k-storage.env.tmp.12345"
  "$CONFIG_DIR/.o3kd.env.abcdefgh"
  "$CONFIG_DIR/o3kd.env.tmp.12345"
  "$CONFIG_DIR/storage/.o3k-scope-tmp-0123456789abcdef01234567"
  "$CONFIG_DIR/storage/.o3k-replace-0123456789abcdef01234567"
  "$LVM_DIR/.o3k-replace-0123456789abcdef01234567"
  "$TX_DIR/.o3k-tmp-0123456789abcdef01234567"
  "$TX_DIR/.o3k-replace-0123456789abcdef01234567"
  "$CONFIG_DIR/.installation-identity.json.11111111-1111-4111-8111-111111111111.tmp"
  "$CONFIG_DIR/.installation-local.key.22222222-2222-4222-8222-222222222222.tmp"
  "$CONFIG_DIR/.doctor-profile.Ab12Cd"
  "$CONFIG_DIR/ea/.compute-client-ca.Ab12Cd"
  "$CONFIG_DIR/storage/.epoch.Ab12Cd"
  "$CONFIG_DIR/.epoch.Ab12Cd"
  "$PREFIX/share/o3k/.o3k-release-manifest.Ab12Cd"
)
for temporary in "${LEGACY_PUBLICATION_TEMPS[@]}"; do
  assert_temp_rejected 'legacy helper publication temp' "$temporary"
done
# Target-local legacy write_exclusive_atomic temps for both ownership key and
# storage environment are rejected even when the guard is given one target.
for target in "$OWNERSHIP_KEY" "$STORAGE_ENV"; do
  temporary="$CONFIG_DIR/storage/.o3k-tmp-0123456789abcdef01234567"
  printf 'foreign-temp-bytes\n' >"$temporary"
  if o3k_transaction_reject_publication_temps "$target" 2>/dev/null; then
    echo "legacy helper temp was accepted for $target" >&2
    exit 1
  fi
  rm -- "$temporary"
done

# Malformed legacy names and similarly named files for unrelated targets are
# not O3K helper temporaries and must not block admission.
NON_PUBLICATION_TEMPS=(
  "$CONFIG_DIR/storage/.o3k-tmp-nothex"
  "$CONFIG_DIR/storage/.o3k-tmp-0123456789abcdef0123456"
  "$CONFIG_DIR/storage/.o3k-tmp-0123456789ABCDEF01234567"
  "$CONFIG_DIR/storage/.o3k-replace-short"
  "$CONFIG_DIR/storage/other.key.tmp-0123456789abcdef01234567"
  "$CONFIG_DIR/.installation-identity.json.not-a-uuid.tmp"
  "$CONFIG_DIR/.installation-identity.json.11111111-1111-1111-8111-111111111111.tmp"
  "$CONFIG_DIR/.doctor-profile.short"
  "$CONFIG_DIR/.doctor-profile.Ab12CdX"
  "$CONFIG_DIR/ea/.compute-client-ca.Ab12C"
  "$CONFIG_DIR/.o3kd.env.short"
  "$CONFIG_DIR/o3kd.env.tmp.notdigits"
  "$CONFIG_DIR/.epoch.Ab12C"
  "$PREFIX/share/o3k/.o3k-release-manifest.short"
  "$CONFIG_DIR/unrelated.txt.tmp-anything"
)
for temporary in "${NON_PUBLICATION_TEMPS[@]}"; do
  assert_temp_accepted 'malformed or unrelated publication-like temp' "$temporary"
done
assert_clean_installer_temps

# Symlinked publication temporaries fail closed without touching the link or
# its foreign target.
ln -s "$FOREIGN" "$OWNERSHIP_KEY.tmp-0123456789abcdef01234567"
if ! reject_installer_temps 2>/dev/null; then
  :
else
  echo 'symlinked publication temp was treated as fresh state' >&2
  exit 1
fi
[[ -L "$OWNERSHIP_KEY.tmp-0123456789abcdef01234567" ]]
[[ "$(cat "$FOREIGN")" == 'foreign-bytes' ]]
rm -- "$OWNERSHIP_KEY.tmp-0123456789abcdef01234567"

# Fresh, interrupted-resume, and completed-existing admission layouts must all
# block the same orphan helper temporaries before any installer mutation.
ADMISSION_STATES="$ROOT/admission-states"
assert_state_temps_rejected() { # state prefix config lvm
  local state="$1" state_prefix="$2" state_config="$3" state_lvm="$4"
  local state_dropin="$state_lvm/lvm-devices.conf"
  local state_release="$state_prefix/share/o3k/release-manifest.json"
  local state_marker="$state_prefix/share/o3k/.o3k-install-transaction"
  local state_ledger="$state_prefix/share/o3k/.o3k-installed"
  local sentinel="$state_config/storage/o3k-storage-scope-v1.json"
  local temp output before
  local -a state_temps=(
    "$state_config/storage/.o3k-tmp-0123456789abcdef01234567"
    "$state_config/storage/ownership.key.tmp-0123456789abcdef01234567"
    "$state_config/storage/o3k-storage.env.tmp-0123456789abcdef01234567"
    "$state_config/storage/o3k-storage-scope-v1.json.tmp-0123456789abcdef01234567"
    "$state_lvm/.o3k-replace-0123456789abcdef01234567"
    "$state_lvm/lvm-devices.conf.tmp-0123456789abcdef01234567"
    "$state_config/installation-identity.json.tmp-11111111-1111-4111-8111-111111111111"
    "$state_config/installation-local.key.tmp-22222222-2222-4222-8222-222222222222"
    "$state_prefix/share/o3k/.o3k-release-manifest.Ab12Cd"
  )
  before="$(sha256sum "$sentinel" "$state_marker" "$state_release" "$state_ledger" 2>/dev/null || true)"
  for temp in "${state_temps[@]}"; do
    printf 'orphan-publication-temp\n' >"$temp"
    if output="$(o3k_transaction_reject_installer_publication_temps \
      "$state_prefix" "$state_config" "$state_dropin" 2>&1)"; then
      echo "$state admission treated orphan temp as fresh: $temp" >&2
      exit 1
    fi
    grep -Fq "$temp" <<<"$output" || {
      echo "$state admission did not report orphan temp: $temp" >&2
      exit 1
    }
    [[ -f "$temp" ]]
    rm -- "$temp"
  done
  [[ "$(sha256sum "$sentinel" "$state_marker" "$state_release" "$state_ledger" 2>/dev/null || true)" == "$before" ]]
}
for state in fresh interrupted completed; do
  state_root="$ADMISSION_STATES/$state"
  state_prefix="$state_root/prefix"
  state_config="$state_root/config"
  state_lvm="$state_root/systemd"
  mkdir -p "$state_prefix/share/o3k" "$state_config/storage/.transaction" \
    "$state_config/ea" "$state_lvm"
  printf '{"state":"%s"}\n' "$state" >"$state_config/storage/o3k-storage-scope-v1.json"
  if [[ "$state" != fresh ]]; then
    printf '{"profile_id":"o3k-early-access-v1","installation_security_profile":"early-access-v1","installation_authority":"installation-local","release_artifact_sha256":"%s"}\n' \
      "$RELEASE_ARTIFACT_SHA256" >"$state_prefix/share/o3k/release-manifest.json"
  fi
  if [[ "$state" == interrupted ]]; then
    printf 'o3k-install-transaction-v1 prefix=%s\nartifact_sha256=%s\n' \
      "$state_prefix" "$RELEASE_ARTIFACT_SHA256" \
      >"$state_prefix/share/o3k/.o3k-install-transaction"
  fi
  if [[ "$state" == completed ]]; then
    printf 'o3k-installed-v1 prefix=%s\nbin/o3k\n' "$state_prefix" \
      >"$state_prefix/share/o3k/.o3k-installed"
  fi
  ( assert_state_temps_rejected "$state" "$state_prefix" "$state_config" "$state_lvm" )
done
rm -rf -- "$ADMISSION_STATES"

# Failure before manifest publication leaves a resumable marker and no final
# ownership record; a staged-but-unrenamed sibling temporary blocks retry.
begin "$RELEASE_ARTIFACT_SHA256"
install -m 0755 /bin/true "$PREFIX/bin/o3kd"
resume "$RELEASE_ARTIFACT_SHA256"
[[ ! -e "$MANIFEST" ]]
printf 'o3k-installed-v1 prefix=%s\nbin/o3kd\n' "$PREFIX" >"$MANIFEST.tmp-before-publication"
chmod 0644 "$MANIFEST.tmp-before-publication"
if o3k_transaction_reject_publication_temps "$MANIFEST" 2>/dev/null; then
  echo 'ownership-record temporary before publication was treated as fresh' >&2
  exit 1
fi
[[ ! -e "$MANIFEST" ]]
rm -- "$MANIFEST.tmp-before-publication"

# The payload boundary publishes release-manifest.json before the installed
# ownership ledger. An exact transaction must be resumable in that state.
cat >"$RELEASE_MANIFEST.tmp-before-publication" <<JSON
{"profile_id":"o3k-early-access-v1","installation_security_profile":"early-access-v1","installation_authority":"installation-local","release_artifact_sha256":"$RELEASE_ARTIFACT_SHA256"}
JSON
chmod 0644 "$RELEASE_MANIFEST.tmp-before-publication"
if o3k_transaction_reject_publication_temps "$RELEASE_MANIFEST" 2>/dev/null; then
  echo 'release-manifest temporary before publication was treated as fresh' >&2
  exit 1
fi
mv -f -- "$RELEASE_MANIFEST.tmp-before-publication" "$RELEASE_MANIFEST"
cat >"$RELEASE_MANIFEST" <<JSON
{"profile_id":"o3k-early-access-v1","installation_security_profile":"early-access-v1","installation_authority":"installation-local","release_artifact_sha256":"$RELEASE_ARTIFACT_SHA256"}
JSON
if ! declare -F o3k_transaction_resume_admission >/dev/null; then
  echo 'missing exact-transaction admission for the published-release boundary' >&2
  exit 1
fi
o3k_transaction_resume_admission "$RELEASE_MANIFEST" "$MANIFEST"
[[ ! -e "$MANIFEST" ]]
sed -i 's/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/' "$RELEASE_MANIFEST"
if o3k_transaction_resume_admission "$RELEASE_MANIFEST" "$MANIFEST" 2>/dev/null; then
  echo 'published release from a different artifact resumed unexpectedly' >&2
  exit 1
fi
cat >"$RELEASE_MANIFEST" <<JSON
{"profile_id":"o3k-early-access-v1","installation_security_profile":"early-access-v1","installation_authority":"installation-local","release_artifact_sha256":"$RELEASE_ARTIFACT_SHA256"}
JSON
ln -s "$FOREIGN" "$MANIFEST"
if o3k_transaction_resume_admission "$RELEASE_MANIFEST" "$MANIFEST" 2>/dev/null; then
  echo 'symlinked ownership ledger was accepted during interrupted retry' >&2
  exit 1
fi
rm -- "$MANIFEST"

# A different authenticated artifact cannot resume the partial transaction.
if resume bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb 2>/dev/null; then
  echo 'mismatched artifact resumed unexpectedly' >&2
  exit 1
fi
RELEASE_ARTIFACT_SHA256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa

# A transaction is also bound to its installation prefix and EA authority
# profile.  A marker copied from another target or profile must not authorize
# this retry, even when its artifact digest happens to match.
sed -i "s#o3k-install-transaction-v1 prefix=$PREFIX#o3k-install-transaction-v1 prefix=$PREFIX/foreign#" "$MARKER"
if o3k_transaction_validate 2>/dev/null; then
  echo 'marker from a different installation prefix resumed unexpectedly' >&2
  exit 1
fi
sed -i "s#o3k-install-transaction-v1 prefix=$PREFIX/foreign#o3k-install-transaction-v1 prefix=$PREFIX#" "$MARKER"
sed -i 's#profile=o3k-early-access-v1 authority=installation-local#profile=o3k-foreign authority=installation-local#' "$MARKER"
if o3k_transaction_validate 2>/dev/null; then
  echo 'marker from a different deployment profile resumed unexpectedly' >&2
  exit 1
fi
sed -i 's#profile=o3k-foreign authority=installation-local#profile=o3k-early-access-v1 authority=installation-local#' "$MARKER"

# Manifest publication uses the same temporary-sibling + atomic-rename
# sequence as the installer. A crash after the rename but before transaction
# completion leaves a valid resumable marker.
MANIFEST_TEMP="$MANIFEST.tmp-after-publication"
printf 'o3k-installed-v1 prefix=%s\nbin/o3kd\n' "$PREFIX" >"$MANIFEST_TEMP"
mv -f -- "$MANIFEST_TEMP" "$MANIFEST"
printf 'payload\n' >"$PREFIX/bin/o3kd"
chmod 755 "$PREFIX/bin/o3kd"
resume "$RELEASE_ARTIFACT_SHA256"
[[ -e "$MARKER" ]]
o3k_install_manifest_syntax_validate "$MANIFEST" "$PREFIX"
o3k_install_manifest_validate "$MANIFEST" "$PREFIX" bin/o3kd
printf 'o3k-installed-v1 prefix=%s\nbin/o3kd\nbin/o3kd\n' "$PREFIX" >"$MANIFEST"
! o3k_install_manifest_syntax_validate "$MANIFEST" "$PREFIX"
printf 'o3k-installed-v1 prefix=%s\nbin/o3kd\nbin/foreign\n' "$PREFIX" >"$MANIFEST"
! o3k_install_manifest_validate "$MANIFEST" "$PREFIX" bin/o3kd
printf 'o3k-installed-v1 prefix=%s\nbin/foreign\n' "$PREFIX" >"$MANIFEST"
! o3k_install_manifest_validate "$MANIFEST" "$PREFIX" bin/o3kd
printf 'o3k-installed-v1 prefix=%s\nbin/../foreign\n' "$PREFIX" >"$MANIFEST"
! o3k_install_manifest_validate "$MANIFEST" "$PREFIX" bin/o3kd
printf 'o3k-installed-v1 prefix=%s\nbin/o3kd\n' "$PREFIX/foreign" >"$MANIFEST"
! o3k_install_manifest_validate "$MANIFEST" "$PREFIX" bin/o3kd
printf 'o3k-installed-v1 prefix=%s\nbin/o3kd\n' "$PREFIX" >"$MANIFEST"
chmod 0600 "$MANIFEST"
! o3k_install_manifest_syntax_validate "$MANIFEST" "$PREFIX"
chmod 0644 "$MANIFEST"
o3k_install_manifest_syntax_validate "$MANIFEST" "$PREFIX"
[[ "$(cat "$FOREIGN")" == 'foreign-bytes' ]]
o3k_transaction_complete
[[ ! -e "$MARKER" ]]
[[ -f "$MANIFEST" ]]

# Post-manifest interruption remains resumable until final setup completes.
begin "$RELEASE_ARTIFACT_SHA256"
printf 'o3k-installed-v1 prefix=%s\nbin/o3kd\n' "$PREFIX" >"$MANIFEST"
resume "$RELEASE_ARTIFACT_SHA256"
! o3k_transaction_owns late-path
printf 'unexpected=record\n' >>"$MARKER"
! o3k_transaction_validate
rm -f -- "$MARKER" "$MANIFEST"

# Symlink and duplicate/malformed records fail closed and cannot authorize a
# late path.
ln -s "$FOREIGN" "$MARKER"
! o3k_transaction_begin
rm -f -- "$MARKER"
RELEASE_ARTIFACT_SHA256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
begin "$RELEASE_ARTIFACT_SHA256"
printf 'path=bin/o3kd\n' >>"$MARKER"
! o3k_transaction_validate

# Every structural record is singleton; duplicate authority lines cannot
# widen the transaction's admission or ownership boundary.
rm -f -- "$MARKER"
begin "$RELEASE_ARTIFACT_SHA256"
printf 'phase=payload\n' >>"$MARKER"
! o3k_transaction_validate

# EA installation-local ownership state is recorded before publication, so a
# crash after writing the key can resume the exact transaction. Unrelated
# storage state remains unauthorized.
rm -f -- "$MARKER"
O3K_TRANSACTION_ALLOWED_PATHS=("$ROOT/config/storage/ownership.key" "$ROOT/config/storage/o3k-storage.env")
o3k_transaction_begin
o3k_transaction_record_paths
mkdir -p "$ROOT/config/storage"
printf 'installation-local-key\n' >"$ROOT/config/storage/ownership.key"
o3k_transaction_validate
o3k_transaction_owns "$ROOT/config/storage/ownership.key"
! o3k_transaction_owns "$ROOT/config/storage/operator.key"

# The production boundary between begin and record_paths performs no payload
# writes. An empty marker is therefore resumable as metadata, but cannot
# authorize an existing payload until the allowlist is atomically recorded.
rm -f -- "$MARKER"
rm -f -- "$PREFIX/bin/o3kd"
O3K_TRANSACTION_ALLOWED_PATHS=(bin/o3kd)
o3k_transaction_begin
o3k_transaction_validate
[[ ! -e "$PREFIX/bin/o3kd" ]]
[[ "$(cat "$FOREIGN")" == 'foreign-bytes' ]]
o3k_transaction_record_paths
resume "$RELEASE_ARTIFACT_SHA256"

# A resumed transaction retains the exact operator-selected native storage
# scope. Re-running the same artifact with a different VG or pool must not
# retag a different foreign storage target.
rm -f -- "$MARKER"
O3K_LVM_VOLUME_GROUP=ea-owned-vg
O3K_LVM_THIN_POOL=ea-owned-pool
o3k_transaction_begin
o3k_transaction_record_paths
o3k_transaction_validate
O3K_LVM_VOLUME_GROUP=operator-vg
! o3k_transaction_validate
O3K_LVM_VOLUME_GROUP=ea-owned-vg
O3K_LVM_THIN_POOL=other-pool
! o3k_transaction_validate
O3K_LVM_THIN_POOL=ea-owned-pool
o3k_transaction_validate
rm -f -- "$MARKER"


# Dangling symlinks are present installation state and must never be replaced
# as though the path were fresh. The marker itself, release manifest, and
# installed ledger are all checked without following links.
rm -f -- "$MARKER" "$RELEASE_MANIFEST" "$MANIFEST"
O3K_TRANSACTION_ALLOWED_PATHS=(bin/o3kd share/o3k/release-manifest.json "$CONFIG_DIR/storage/ownership.key")
unset O3K_LVM_VOLUME_GROUP O3K_LVM_THIN_POOL || true
o3k_transaction_begin
o3k_transaction_record_paths
o3k_transaction_validate
cat >"$RELEASE_MANIFEST" <<JSON
{"profile_id":"o3k-early-access-v1","installation_security_profile":"early-access-v1","installation_authority":"installation-local","release_artifact_sha256":"$RELEASE_ARTIFACT_SHA256"}
JSON
o3k_transaction_resume_admission "$RELEASE_MANIFEST" "$MANIFEST"
mv -- "$MARKER" "$ROOT/valid-transaction-marker"
ln -s "$ROOT/does-not-exist" "$MARKER"
! o3k_transaction_resume_admission "$RELEASE_MANIFEST" "$MANIFEST"
[[ -L "$MARKER" && ! -e "$MARKER" ]]
! o3k_transaction_begin
[[ -L "$MARKER" && ! -e "$MARKER" ]]
rm -- "$MARKER"
mv -- "$ROOT/valid-transaction-marker" "$MARKER"
ln -s "$ROOT/does-not-exist" "$RELEASE_MANIFEST.foreign"
mv -fT -- "$RELEASE_MANIFEST.foreign" "$RELEASE_MANIFEST"
! o3k_transaction_resume_admission "$RELEASE_MANIFEST" "$MANIFEST"
[[ -L "$RELEASE_MANIFEST" && ! -e "$RELEASE_MANIFEST" ]]
rm -- "$RELEASE_MANIFEST"
cat >"$RELEASE_MANIFEST" <<JSON
{"profile_id":"o3k-early-access-v1","installation_security_profile":"early-access-v1","installation_authority":"installation-local","release_artifact_sha256":"$RELEASE_ARTIFACT_SHA256"}
JSON
ln -s "$ROOT/does-not-exist" "$MANIFEST"
! o3k_transaction_resume_admission "$RELEASE_MANIFEST" "$MANIFEST"
[[ -L "$MANIFEST" && ! -e "$MANIFEST" ]]
rm -- "$MANIFEST"
rm -f -- "$MARKER" "$RELEASE_MANIFEST"

# A metadata-only marker is valid resumable metadata and begin must return it
# unchanged; after record_paths the complete allowed path list must match the
# canonical order exactly. Foreign, duplicate, missing, reordered, unknown,
# and malformed records all fail closed.
o3k_transaction_begin
cp -- "$MARKER" "$ROOT/metadata-marker"
marker_hash_before="$(sha256sum "$MARKER")"
marker_inode_before="$(stat -c '%i:%Y' "$MARKER")"
o3k_transaction_begin
[[ "$(sha256sum "$MARKER")" == "$marker_hash_before" ]]
[[ "$(stat -c '%i:%Y' "$MARKER")" == "$marker_inode_before" ]]
o3k_transaction_validate
printf 'path=bin/o3kd\n' >>"$MARKER"
! o3k_transaction_validate
cp -- "$ROOT/metadata-marker" "$MARKER"
o3k_transaction_record_paths
o3k_transaction_validate
cp -- "$MARKER" "$ROOT/canonical-marker"
assert_marker_corrupt() { # label
  local label="$1"
  if o3k_transaction_validate 2>/dev/null; then
    echo "corrupt transaction marker accepted: $label" >&2
    exit 1
  fi
  cp -- "$ROOT/canonical-marker" "$MARKER"
}
python3 - "$MARKER" "$CONFIG_DIR/storage/ownership.key" <<'PY'
from pathlib import Path
import sys
p = Path(sys.argv[1]); key = Path(sys.argv[2])
t = p.read_text()
p.write_text(t.replace(f"path={key}", f"path={key}.foreign", 1))
PY
assert_marker_corrupt 'foreign path'
python3 - "$MARKER" "$CONFIG_DIR/storage/ownership.key" <<'PY'
from pathlib import Path
import sys
p = Path(sys.argv[1]); key = Path(sys.argv[2])
t = p.read_text()
p.write_text(t.replace(f"path={key}", 'path=share/o3k/release-manifest.json', 1))
PY
assert_marker_corrupt 'duplicate path'
python3 - "$MARKER" <<'PY'
from pathlib import Path
import sys
p = Path(sys.argv[1])
lines = p.read_text().splitlines()
path_indexes = [i for i, line in enumerate(lines) if line.startswith('path=')]
lines[path_indexes[-1]], lines[path_indexes[-2]] = lines[path_indexes[-2]], lines[path_indexes[-1]]
p.write_text('\n'.join(lines) + '\n')
PY
assert_marker_corrupt 'reordered paths'
sed -i '/^path=share\/o3k\/release-manifest.json$/d' "$MARKER"
assert_marker_corrupt 'partial paths'
printf 'path=bin/o3kd\n' >>"$MARKER"
assert_marker_corrupt 'extra path'
printf 'unexpected=record\n' >>"$MARKER"
assert_marker_corrupt 'unknown record'
printf 'path=\n' >>"$MARKER"
assert_marker_corrupt 'empty path'
sed -i '/^phase=payload$/d' "$MARKER"
assert_marker_corrupt 'missing required metadata'
printf 'phase=payload\n' >>"$MARKER"
assert_marker_corrupt 'duplicate metadata'
python3 - "$MARKER" <<'PY'
from pathlib import Path
import sys
p = Path(sys.argv[1])
lines = p.read_text().splitlines()
lines[0], lines[1] = lines[1], lines[0]
p.write_text('\n'.join(lines) + '\n')
PY
assert_marker_corrupt 'reordered metadata'
printf '\n' >>"$MARKER"
assert_marker_corrupt 'extra blank line'
cp -- "$ROOT/canonical-marker" "$MARKER"

# Installed-file manifest validation enforces the exact ordered file set and
# the real installed modes: executables under bin/ and packaged shell helpers
# under share/o3k/ are 0755, while data/units are 0644.
mkdir -p "$PREFIX/share/o3k"
printf '#!/bin/sh\nexit 0\n' >"$PREFIX/bin/o3kd"
printf '#!/bin/sh\nexit 0\n' >"$PREFIX/share/o3k/reset.sh"
chmod 0755 "$PREFIX/bin/o3kd" "$PREFIX/share/o3k/reset.sh"
printf 'o3k-installed-v1 prefix=%s\nbin/o3kd\nshare/o3k/reset.sh\n' "$PREFIX" >"$MANIFEST"
chmod 0644 "$MANIFEST"
o3k_install_manifest_validate "$MANIFEST" "$PREFIX" bin/o3kd share/o3k/reset.sh
chmod 0644 "$PREFIX/share/o3k/reset.sh"
! o3k_install_manifest_validate "$MANIFEST" "$PREFIX" bin/o3kd share/o3k/reset.sh
chmod 0755 "$PREFIX/share/o3k/reset.sh"
printf 'o3k-installed-v1 prefix=%s\nshare/o3k/reset.sh\nbin/o3kd\n' "$PREFIX" >"$MANIFEST"
! o3k_install_manifest_validate "$MANIFEST" "$PREFIX" bin/o3kd share/o3k/reset.sh
printf 'o3k-installed-v1 prefix=%s\nbin/o3kd\nshare/o3k/reset.sh\nshare/o3k/foreign\n' "$PREFIX" >"$MANIFEST"
! o3k_install_manifest_validate "$MANIFEST" "$PREFIX" bin/o3kd share/o3k/reset.sh

# Verified atomic publication rejects symlink targets (including dangling
# links) and foreign content without touching either side.
publish_dir="$ROOT/publish"
mkdir -p "$publish_dir"
printf 'trusted-bundle\n' >"$publish_dir/temp"
o3k_publish_verified_rename "$publish_dir/temp" "$publish_dir/final"
[[ ! -e "$publish_dir/temp" && "$(cat "$publish_dir/final")" == 'trusted-bundle' ]]
printf 'trusted-bundle\n' >"$publish_dir/temp"
o3k_publish_verified_rename "$publish_dir/temp" "$publish_dir/final"
[[ ! -e "$publish_dir/temp" && "$(cat "$publish_dir/final")" == 'trusted-bundle' ]]
printf 'foreign-content\n' >"$publish_dir/final"
printf 'trusted-bundle\n' >"$publish_dir/temp"
final_inode="$(stat -c '%i' "$publish_dir/final")"
! o3k_publish_verified_rename "$publish_dir/temp" "$publish_dir/final"
[[ -f "$publish_dir/temp" && "$(cat "$publish_dir/final")" == 'foreign-content' ]]
[[ "$(stat -c '%i' "$publish_dir/final")" == "$final_inode" ]]
printf 'trusted-bundle\n' >"$publish_dir/link-target"
ln -s "$publish_dir/link-target" "$publish_dir/symlink-final"
printf 'trusted-bundle\n' >"$publish_dir/temp"
! o3k_publish_verified_rename "$publish_dir/temp" "$publish_dir/symlink-final"
[[ -L "$publish_dir/symlink-final" && -f "$publish_dir/temp" ]]
ln -s "$publish_dir/missing-target" "$publish_dir/dangling-final"
printf 'trusted-bundle\n' >"$publish_dir/temp"
! o3k_publish_verified_rename "$publish_dir/temp" "$publish_dir/dangling-final"
[[ -L "$publish_dir/dangling-final" && ! -e "$publish_dir/dangling-final" && -f "$publish_dir/temp" ]]
ln -s "$publish_dir/link-target" "$publish_dir/symlink-temp"
! o3k_publish_verified_rename "$publish_dir/symlink-temp" "$publish_dir/new-final"
[[ -L "$publish_dir/symlink-temp" && ! -e "$publish_dir/new-final" ]]

# Verified rename and fresh-parent admission reject symlinked, writable, and
# foreign-owned parents, as well as writable or foreign-owned targets, without
# replacing or crossing the unsafe boundary.
ln -s "$publish_dir" "$ROOT/publish-link"
printf 'trusted-bundle\n' >"$publish_dir/linked-temp"
! o3k_publish_verified_rename "$ROOT/publish-link/linked-temp" "$ROOT/publish-link/linked-final"
[[ ! -e "$publish_dir/linked-final" && -f "$publish_dir/linked-temp" ]]
rm -f -- "$publish_dir/linked-temp"

writable_parent="$ROOT/writable-publish-parent"
mkdir -p "$writable_parent"
chmod 0777 "$writable_parent"
printf 'trusted-bundle\n' >"$writable_parent/temp"
! o3k_publish_verified_rename "$writable_parent/temp" "$writable_parent/final"
[[ ! -e "$writable_parent/final" && -f "$writable_parent/temp" ]]
chmod 0755 "$writable_parent"

printf 'trusted-bundle\n' >"$publish_dir/world-writable"
chmod 0666 "$publish_dir/world-writable"
world_inode="$(stat -c '%i' "$publish_dir/world-writable")"
printf 'trusted-bundle\n' >"$publish_dir/temp"
! o3k_publish_verified_rename "$publish_dir/temp" "$publish_dir/world-writable"
[[ "$(stat -c '%i:%a' "$publish_dir/world-writable")" == "$world_inode:666" && -f "$publish_dir/temp" ]]

printf 'trusted-bundle\n' >"$publish_dir/world-writable-temp"
chmod 0666 "$publish_dir/world-writable-temp"
! o3k_publish_verified_rename "$publish_dir/world-writable-temp" "$publish_dir/new-writable-temp-final"
[[ ! -e "$publish_dir/new-writable-temp-final" && -f "$publish_dir/world-writable-temp" ]]

printf 'trusted-bundle\n' >"$publish_dir/hardlink-final"
ln "$publish_dir/hardlink-final" "$publish_dir/hardlink-alias"
printf 'trusted-bundle\n' >"$publish_dir/hardlink-temp"
if hardlink_target_error="$(
  o3k_publish_verified_rename "$publish_dir/hardlink-temp" \
    "$publish_dir/hardlink-final" 2>&1
)"; then
  echo 'verified rename accepted a multiply-linked target' >&2
  exit 1
fi
grep -Fq "refusing publication target with multiple links: $publish_dir/hardlink-final" \
  <<<"$hardlink_target_error"
[[ "$(cat "$publish_dir/hardlink-final")" == 'trusted-bundle' ]]
[[ "$(cat "$publish_dir/hardlink-alias")" == 'trusted-bundle' ]]
[[ "$(stat -c '%h' "$publish_dir/hardlink-final")" == 2 && -f "$publish_dir/hardlink-temp" ]]

printf 'trusted-bundle\n' >"$publish_dir/hardlink-staged-temp"
ln "$publish_dir/hardlink-staged-temp" "$publish_dir/hardlink-staged-alias"
if hardlink_temp_error="$(
  o3k_publish_verified_rename "$publish_dir/hardlink-staged-temp" \
    "$publish_dir/hardlink-new-final" 2>&1
)"; then
  echo 'verified rename accepted a multiply-linked staged temporary' >&2
  exit 1
fi
grep -Fq "refusing publication target with multiple links: $publish_dir/hardlink-staged-temp" \
  <<<"$hardlink_temp_error"
[[ ! -e "$publish_dir/hardlink-new-final" ]]
[[ "$(cat "$publish_dir/hardlink-staged-temp")" == 'trusted-bundle' ]]
[[ "$(cat "$publish_dir/hardlink-staged-alias")" == 'trusted-bundle' ]]
[[ "$(stat -c '%h' "$publish_dir/hardlink-staged-temp")" == 2 ]]

if [[ $EUID -eq 0 ]]; then
  printf 'trusted-bundle\n' >"$publish_dir/foreign-final"
  chown 65534:65534 "$publish_dir/foreign-final"
  printf 'trusted-bundle\n' >"$publish_dir/temp"
  ! o3k_publish_verified_rename "$publish_dir/temp" "$publish_dir/foreign-final"
  [[ "$(stat -c '%u' "$publish_dir/foreign-final")" == 65534 && -f "$publish_dir/temp" ]]
  mkdir "$ROOT/foreign-publish-parent"
  chown 65534:65534 "$ROOT/foreign-publish-parent"
  printf 'trusted-bundle\n' >"$ROOT/foreign-publish-parent/temp"
  ! o3k_publish_verified_rename "$ROOT/foreign-publish-parent/temp" "$ROOT/foreign-publish-parent/final"
  [[ ! -e "$ROOT/foreign-publish-parent/final" && -f "$ROOT/foreign-publish-parent/temp" ]]
fi

# Fresh-target parent safety enforces the same parent-chain posture while still
# permitting not-yet-created descendants under a safe existing ancestor.
fresh_root="$ROOT/fresh-parent-safety"
mkdir -p "$fresh_root/real" "$fresh_root/writable"
chmod 0777 "$fresh_root/writable"
ln -s "$fresh_root/real" "$fresh_root/link"
! o3k_fresh_target_parent_safe "$fresh_root/link/child/file"
! o3k_fresh_target_parent_safe "$fresh_root/writable/child/file"
o3k_fresh_target_parent_safe "$fresh_root/real/new-child/file"
if [[ $EUID -eq 0 ]]; then
  mkdir "$fresh_root/foreign"
  chown 65534:65534 "$fresh_root/foreign"
  ! o3k_fresh_target_parent_safe "$fresh_root/foreign/child/file"
fi

# Release-provenance ownership derivation for non-bundle reruns. A prior
# ledger that records provenance is an ownership claim: the rerun must either
# prove the exact same layout and safe files or fail closed. It must never
# silently rewrite the ledger without provenance and strand installed files.
provenance_root="$ROOT/provenance-derivation"
mkdir -p "$provenance_root"
provenance_case_setup() { # case_dir
  local case_dir="$1"
  mkdir -p "$case_dir/prefix/share/o3k" "$case_dir/config"
  PREFIX="$case_dir/prefix"
  CONFIG_DIR="$case_dir/config"
  EA_INSTALL=0
  RELEASE_BUNDLE=1
  PROFILE=fake
  STORAGE_ENABLED=0
  o3k_install_derive_file_sets
  PROVENANCE_LAYOUT=("${INSTALLED_FILES[@]}")
}
write_provenance_ledger() { # ledger rows...
  local ledger="$1"
  shift
  {
    printf 'o3k-installed-v1 prefix=%s\n' "$PREFIX"
    printf '%s\n' "$@"
  } >"$ledger"
  chmod 0644 "$ledger"
}
write_provenance_files() {
  mkdir -p "$PREFIX/share/o3k"
  printf '{"profile_id":"o3k-early-access-v1"}\n' >"$PREFIX/share/o3k/release-manifest.json"
  printf '0123456789abcdef  manifest.json\n' >"$PREFIX/share/o3k/SHA256SUMS"
  chmod 0644 "$PREFIX/share/o3k/release-manifest.json" "$PREFIX/share/o3k/SHA256SUMS"
}
assert_provenance_derive_rejected() { # label
  local label="$1" error_file="$provenance_root/error"
  if ( RELEASE_BUNDLE=0; o3k_install_derive_file_sets ) 2>"$error_file"; then
    echo "$label unexpectedly derived a provenance-owning file set" >&2
    exit 1
  fi
  grep -Fq 'refusing to relinquish release provenance ownership' "$error_file" || {
    echo "$label failed for the wrong reason: $(cat "$error_file")" >&2
    exit 1
  }
}

# Exact same-layout safe non-bundle reruns preserve ownership, repeatedly.
case_dir="$provenance_root/exact-rerun"
provenance_case_setup "$case_dir"
ledger="$PREFIX/share/o3k/.o3k-installed"
write_provenance_ledger "$ledger" "${PROVENANCE_LAYOUT[@]}"
write_provenance_files
for rerun in first second third; do
  RELEASE_BUNDLE=0
  o3k_install_derive_file_sets
  [[ " ${INSTALLED_FILES[*]} " == *' share/o3k/release-manifest.json '* \
    && " ${INSTALLED_FILES[*]} " == *' share/o3k/SHA256SUMS '* ]] || {
    echo "exact non-bundle $rerun rerun dropped provenance ownership" >&2
    exit 1
  }
  write_provenance_ledger "$ledger" "${INSTALLED_FILES[@]}"
done

# A prior claim with a missing or unsafe provenance target fails closed.
for defect in missing symlink hardlink group-writable world-writable; do
  case_dir="$provenance_root/provenance-$defect"
  provenance_case_setup "$case_dir"
  ledger="$PREFIX/share/o3k/.o3k-installed"
  write_provenance_ledger "$ledger" "${PROVENANCE_LAYOUT[@]}"
  write_provenance_files
  case "$defect" in
    missing)
      rm -- "$PREFIX/share/o3k/SHA256SUMS"
      ;;
    symlink)
      printf 'outside\n' >"$case_dir/outside"
      rm -- "$PREFIX/share/o3k/SHA256SUMS"
      ln -s "$case_dir/outside" "$PREFIX/share/o3k/SHA256SUMS"
      ;;
    hardlink)
      ln -- "$PREFIX/share/o3k/SHA256SUMS" "$case_dir/sums-alias"
      ;;
    group-writable)
      chmod 0664 "$PREFIX/share/o3k/SHA256SUMS"
      ;;
    world-writable)
      chmod 0666 "$PREFIX/share/o3k/SHA256SUMS"
      ;;
  esac
  assert_provenance_derive_rejected "prior-owned $defect provenance"
  # The failed derivation must not rewrite the ledger or the surviving file.
  grep -Fqx 'share/o3k/release-manifest.json' "$ledger" || {
    echo "$defect provenance failure rewrote the ledger" >&2
    exit 1
  }
  [[ -f "$PREFIX/share/o3k/release-manifest.json" && ! -L "$PREFIX/share/o3k/release-manifest.json" ]] || {
    echo "$defect provenance failure removed the surviving file" >&2
    exit 1
  }
done

if [[ $EUID -eq 0 ]]; then
  case_dir="$provenance_root/provenance-foreign-owner"
  provenance_case_setup "$case_dir"
  ledger="$PREFIX/share/o3k/.o3k-installed"
  write_provenance_ledger "$ledger" "${PROVENANCE_LAYOUT[@]}"
  write_provenance_files
  chown 65534:65534 "$PREFIX/share/o3k/SHA256SUMS"
  assert_provenance_derive_rejected 'prior-owned foreign-owner provenance'
fi

# Edited, reordered, truncated, and extra-row ledgers still contain a
# provenance claim and therefore fail closed instead of being normalized.
for variant in tampered reordered truncated extra-row tampered-provenance-rows tampered-header; do
  case_dir="$provenance_root/ledger-$variant"
  provenance_case_setup "$case_dir"
  ledger="$PREFIX/share/o3k/.o3k-installed"
  case "$variant" in
    tampered)
      write_provenance_ledger "$ledger" "${PROVENANCE_LAYOUT[@]}"
      sed -i 's#^share/o3k/o3kd.service$#share/o3k/o3kd.service.tampered#' "$ledger"
      ;;
    reordered)
      write_provenance_ledger "$ledger" \
        "${PROVENANCE_LAYOUT[1]}" "${PROVENANCE_LAYOUT[0]}" \
        "${PROVENANCE_LAYOUT[@]:2}"
      ;;
    truncated)
      write_provenance_ledger "$ledger" "${PROVENANCE_LAYOUT[@]}"
      head -n -1 "$ledger" >"$ledger.tmp"
      mv -fT -- "$ledger.tmp" "$ledger"
      chmod 0644 "$ledger"
      ;;
    extra-row)
      write_provenance_ledger "$ledger" "${PROVENANCE_LAYOUT[@]}" 'bin/foreign-extra'
      ;;
    tampered-provenance-rows)
      write_provenance_ledger "$ledger" "${PROVENANCE_LAYOUT[@]}"
      sed -i \
        -e 's#^share/o3k/release-manifest.json$#share/o3k/release-manifest.json.tampered#' \
        -e 's#^share/o3k/SHA256SUMS$#share/o3k/SHA256SUMS.tampered#' "$ledger"
      ;;
    tampered-header)
      write_provenance_ledger "$ledger" "${PROVENANCE_LAYOUT[@]}"
      sed -i '1s#^o3k-installed-v1 prefix=#o3k-installed-v1 prefix=/wrong/#' "$ledger"
      ;;
  esac
  write_provenance_files
  ledger_before="$(cat "$ledger")"
  assert_provenance_derive_rejected "$variant prior ledger"
  [[ "$(cat "$ledger")" == "$ledger_before" ]] || {
    echo "$variant ledger was rewritten after rejection" >&2
    exit 1
  }
done

# A profile/layout change cannot silently drop prior provenance ownership.
case_dir="$provenance_root/profile-change"
provenance_case_setup "$case_dir"
ledger="$PREFIX/share/o3k/.o3k-installed"
write_provenance_ledger "$ledger" "${PROVENANCE_LAYOUT[@]}"
write_provenance_files
PROFILE=libvirt
assert_provenance_derive_rejected 'non-bundle profile/layout change'
PROFILE=fake

# An unsafe ledger cannot be inspected for a provenance claim; fail closed
# instead of reading attacker-controlled ownership state.
case_dir="$provenance_root/unsafe-ledger"
provenance_case_setup "$case_dir"
ledger="$PREFIX/share/o3k/.o3k-installed"
write_provenance_ledger "$ledger" "${PROVENANCE_LAYOUT[@]}"
write_provenance_files
chmod 0666 "$ledger"
if ( RELEASE_BUNDLE=0; o3k_install_derive_file_sets ) 2>"$provenance_root/unsafe-ledger.err"; then
  echo 'unsafe prior ledger was accepted for provenance derivation' >&2
  exit 1
fi
grep -Fq 'refusing to inspect existing installation ownership ledger' \
  "$provenance_root/unsafe-ledger.err" || {
  echo "unsafe ledger failed for the wrong reason: $(cat "$provenance_root/unsafe-ledger.err")" >&2
  exit 1
}
chmod 0644 "$ledger"

# Fresh/operator provenance is not claimed when the prior ledger has no
# provenance rows, even if both files are safe and a later rerun sees them.
case_dir="$provenance_root/operator-files"
provenance_case_setup "$case_dir"
ledger="$PREFIX/share/o3k/.o3k-installed"
write_provenance_files
for rerun in first second; do
  RELEASE_BUNDLE=0
  o3k_install_derive_file_sets
  [[ " ${INSTALLED_FILES[*]} " != *' share/o3k/release-manifest.json '* \
    && " ${INSTALLED_FILES[*]} " != *' share/o3k/SHA256SUMS '* ]] || {
    echo "operator provenance was claimed on $rerun non-bundle rerun" >&2
    exit 1
  }
  write_provenance_ledger "$ledger" "${INSTALLED_FILES[@]}"
done
[[ "$(cat "$PREFIX/share/o3k/release-manifest.json")" == '{"profile_id":"o3k-early-access-v1"}' \
  && "$(cat "$PREFIX/share/o3k/SHA256SUMS")" == '0123456789abcdef  manifest.json' ]] || {
  echo 'operator provenance files were modified' >&2
  exit 1
}

# Legacy migration boundary: pre-fix repo-tree ledgers listed provenance even
# when the files were never published. Such a ledger with absent files now
# fails closed. If an operator created both safe files before the first fixed
# rerun, the exact legacy ledger is indistinguishable from a legacy bundle
# install and remains prior ownership (documented residual behavior); fresh or
# operator provenance without a ledger claim is never adopted.
case_dir="$provenance_root/legacy-ledger"
provenance_case_setup "$case_dir"
ledger="$PREFIX/share/o3k/.o3k-installed"
write_provenance_ledger "$ledger" "${PROVENANCE_LAYOUT[@]}"
assert_provenance_derive_rejected 'legacy ledger with unpublished provenance'
write_provenance_files
RELEASE_BUNDLE=0
o3k_install_derive_file_sets
[[ " ${INSTALLED_FILES[*]} " == *' share/o3k/release-manifest.json '* \
  && " ${INSTALLED_FILES[*]} " == *' share/o3k/SHA256SUMS '* ]] || {
  echo 'exact legacy ledger with both safe files lost prior ownership' >&2
  exit 1
}

echo 'EA installer transaction fault-injection: PASS'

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
set +e
(O3K_INSTALLER_TEST_MODE=1 O3K_TRANSACTION_TESTING=1 \
  O3K_INSTALLER_FAULT_BOUNDARY=payload O3K_INSTALLER_FAULT_EVIDENCE_DIR="$ROOT/evidence" \
  o3k_test_fault_boundary payload)
status=$?
set -e
[[ "$status" == 97 ]] || { echo "unexpected seam status=$status" >&2; exit 1; }
[[ -s "$ROOT/evidence/interrupted" ]]
CONFIG_LEDGER="$ROOT/config/.o3k-config-files"
OWNERSHIP_KEY="$ROOT/config/storage/ownership.key"
STORAGE_ENV="$ROOT/config/storage/o3k-storage.env"
mkdir -p "$(dirname "$CONFIG_LEDGER")" "$(dirname "$OWNERSHIP_KEY")"
PUBLICATIONS=("$MARKER" "$MANIFEST" "$CONFIG_LEDGER" "$OWNERSHIP_KEY" "$STORAGE_ENV")
for publication in "${PUBLICATIONS[@]}"; do
  temporary="$publication.tmp-fault-injection"
  printf 'foreign-temp-bytes\n' >"$temporary"
  if o3k_transaction_reject_publication_temps "${PUBLICATIONS[@]}"; then
    echo "orphan publication temp was treated as fresh state: $temporary" >&2
    exit 1
  fi
  [[ "$(cat "$temporary")" == 'foreign-temp-bytes' ]]
  [[ "$(cat "$FOREIGN")" == 'foreign-bytes' ]]
  rm -- "$temporary"
done

# Failure before manifest publication leaves a resumable marker.
begin "$RELEASE_ARTIFACT_SHA256"
install -m 0755 /bin/true "$PREFIX/bin/o3kd"
resume "$RELEASE_ARTIFACT_SHA256"
[[ ! -e "$MANIFEST" ]]

# The payload boundary publishes release-manifest.json before the installed
# ownership ledger. An exact transaction must be resumable in that state.
RELEASE_MANIFEST="$PREFIX/share/o3k/release-manifest.json"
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

echo 'EA installer transaction fault-injection: PASS'

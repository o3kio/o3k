#!/usr/bin/env bash
# Purge safety for installer-managed EA storage records and the root-only
# transaction directory. No storage or service state is touched on the host.
set -Eeuo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf -- "$WORK"' EXIT

make_install() {
  local name="$1"
  local base="$WORK/$name"
  mkdir -p "$base/prefix/share/o3k" "$base/config/storage/.transaction" \
    "$base/data" "$base/log"
  printf '#!/bin/sh\nexit 0\n' >"$base/prefix/share/o3k/reset.sh"
  cat >"$base/prefix/share/o3k/.o3k-installed" <<MANIFEST
o3k-installed-v1 prefix=$base/prefix
share/o3k/reset.sh
MANIFEST
  printf 'o3k-owned-v1 path=%s\n' "$base/config" >"$base/config/.o3k-owned"
  printf 'o3k-owned-v1 path=%s\n' "$base/data" >"$base/data/.o3k-owned"
  printf 'o3k-owned-v1 path=%s\n' "$base/log" >"$base/log/.o3k-owned"
  printf 'directory\n' >"$base/config/storage/.transaction/placeholder"
  rm -f "$base/config/storage/.transaction/placeholder"
}

record_file() { # base relative marker
  local base="$1" relative="$2" marker="$3" digest
  digest="$(python3 - "$base/config/$relative" "$marker" "$relative" <<'PY'
from hashlib import sha256
from pathlib import Path
import re, sys
path, marker, relative = sys.argv[1:4]
content = Path(path).read_bytes()
if marker == 'o3k-config-file-v2':
    key = b'O3K_STORAGE_AGENT_EPOCH='
    content, matches = re.subn(rb'(?m)^' + key + rb'[A-Za-z0-9_-]+(?:\r?\n|$)', key + b'<epoch>\n', content, count=1)
    if matches != 1:
        raise SystemExit('missing epoch line')
print(sha256(content).hexdigest())
PY
)"
  printf '%s\t%s\t%s\n' "$marker" "$relative" "$digest" >>"$base/config/.o3k-config-files"
}

prepare_config() {
  local base="$1"
  python3 "$ROOT/tests/ea_fixture.py" write-identity \
    "$base/config" 11111111-1111-4111-8111-111111111111 \
    33333333-3333-4333-8333-333333333333 "$(printf '%064d' 1)"
  printf '%064d' 2 | tr '0' '2' >"$base/config/storage/ownership.key"
  chmod 0600 "$base/config/storage/ownership.key"
  printf 'O3K_STORAGE_VOLUME_GROUP=vg\nO3K_STORAGE_THIN_POOL=pool\nO3K_STORAGE_NAMESPACE=o3k\nO3K_STORAGE_AGENT_EPOCH=42\n' >"$base/config/storage/o3k-storage.env"
  printf '{"schema":"o3k-storage-scope-v1"}\n' >"$base/config/storage/o3k-storage-scope-v1.json"
  printf 'cert\n' >"$base/config/storage/controller-client.pem"
  record_file "$base" installation-identity.json o3k-config-file-v1
  record_file "$base" installation-local.key o3k-config-file-v1
  record_file "$base" storage/ownership.key o3k-config-file-v1
  record_file "$base" storage/o3k-storage.env o3k-config-file-v2
  record_file "$base" storage/o3k-storage-scope-v1.json o3k-config-file-v1
  record_file "$base" storage/controller-client.pem o3k-config-file-v1
  cat >"$base/config/storage/.transaction/o3k-storage-transaction" <<'TX'
o3k-storage-transaction-v2
artifact_sha256=0000000000000000000000000000000000000000000000000000000000000001
installation_id=11111111-1111-4111-8111-111111111111
site_id=33333333-3333-4333-8333-333333333333
transaction_id=0000000000000000000000000000000000000000000000000000000000000002
device=/dev/vdb
device_dev_t=8:16
device_sysfs_path=/sys/devices/pci0000:00/block/vdb
device_identity=ID_SERIAL=purge-test
vg=vg
pool=pool
phase=owned
pv_uuid=pv0001-aaaa-bbbb-cccc-dddd-eeee-ff0001
vg_uuid=vg0001-aaaa-bbbb-cccc-dddd-eeee-ff0002
pool_uuid=lp0001-aaaa-bbbb-cccc-dddd-eeee-ff0003
attempt_id=0123456789abcdef
attempt_seq=1
TX
  printf '' >"$base/config/storage/.transaction/o3k-storage-transaction.lock"
  chmod 0600 "$base/config/storage/.transaction/o3k-storage-transaction.lock"
  cat >"$base/config/storage/.transaction/attempt-0123456789abcdef.intent" <<INTENT
o3k-storage-intent-v1
transaction_id=0000000000000000000000000000000000000000000000000000000000000002
attempt_id=0123456789abcdef
seq=1
operation=create-pool
target=vg/pool
phase=pool-created
INTENT
  cat >"$base/config/storage/.transaction/attempt-0123456789abcdef.record" <<'RECORD'
o3k-storage-attempt-v1
transaction_id=0000000000000000000000000000000000000000000000000000000000000002
attempt_id=0123456789abcdef
seq=1
phase=pool-created
pool_uuid=lp0001-aaaa-bbbb-cccc-dddd-eeee-ff0003
RECORD
  printf '{"result":"completed"}\n' >"$base/config/storage/.transaction/rebuild-audit-$(printf '%064d' 3)-1-2-3.json"
  printf '{"result":"started"}\n' >"$base/config/storage/.transaction/.o3k-rebuild-audit-tmp-0123456789abcdef01234567"
}

# Positive: purge removes only exact ledger-owned EA records and known
# transaction records, including rebuild audits and ignored interrupted-write
# temp records, then the empty root.
positive="$WORK/positive"
make_install positive
prepare_config "$positive"
bash "$ROOT/packaging/uninstall.sh" --purge --yes \
  --prefix "$positive/prefix" --data-dir "$positive/data" \
  --config-dir "$positive/config" --log-dir "$positive/log" >/dev/null
[[ ! -e "$positive/config" && ! -e "$positive/data" && ! -e "$positive/log" ]]

# A symlinked storage directory must not redirect deletion of matching files
# in an unrelated target directory.
symlink_storage="$WORK/symlink-storage"
make_install symlink-storage
printf 'foreign-key\n' >"$symlink_storage/foreign.key"
printf 'foreign-scope\n' >"$symlink_storage/foreign-scope.json"
mkdir -p "$WORK/storage-target"
mv "$symlink_storage/foreign.key" "$WORK/storage-target/ownership.key"
mv "$symlink_storage/foreign-scope.json" "$WORK/storage-target/o3k-storage-scope-v1.json"
rm -rf -- "$symlink_storage/config/storage"
ln -s "$WORK/storage-target" "$symlink_storage/config/storage"
digest_key="$(sha256sum "$WORK/storage-target/ownership.key" | awk '{print $1}')"
digest_scope="$(sha256sum "$WORK/storage-target/o3k-storage-scope-v1.json" | awk '{print $1}')"
printf 'o3k-config-file-v1\tstorage/ownership.key\t%s\no3k-config-file-v1\tstorage/o3k-storage-scope-v1.json\t%s\n' \
  "$digest_key" "$digest_scope" >"$symlink_storage/config/.o3k-config-files"
if bash "$ROOT/packaging/uninstall.sh" --purge --yes \
    --prefix "$symlink_storage/prefix" --data-dir "$symlink_storage/data" \
    --config-dir "$symlink_storage/config" --log-dir "$symlink_storage/log" >/dev/null 2>&1; then
  echo 'purge accepted a symlinked storage directory' >&2
  exit 1
fi
[[ -L "$symlink_storage/config/storage" ]]
[[ -f "$WORK/storage-target/ownership.key" && -f "$WORK/storage-target/o3k-storage-scope-v1.json" ]]

# A symlinked .transaction directory is preserved and never traversed.
symlink_tx="$WORK/symlink-tx"
make_install symlink-tx
rmdir "$symlink_tx/config/storage/.transaction"
mkdir -p "$WORK/tx-target"
printf 'keep\n' >"$WORK/tx-target/o3k-storage-transaction"
ln -s "$WORK/tx-target" "$symlink_tx/config/storage/.transaction"
if bash "$ROOT/packaging/uninstall.sh" --purge --yes \
    --prefix "$symlink_tx/prefix" --data-dir "$symlink_tx/data" \
    --config-dir "$symlink_tx/config" --log-dir "$symlink_tx/log" >/dev/null 2>&1; then
  echo 'purge accepted a symlinked transaction directory' >&2
  exit 1
fi
[[ -L "$symlink_tx/config/storage/.transaction" ]]
grep -Fqx keep "$WORK/tx-target/o3k-storage-transaction"

# A symlinked or unknown transaction entry preserves the directory and fails.
unsafe_tx="$WORK/unsafe-tx"
make_install unsafe-tx
ln -s /tmp "$unsafe_tx/config/storage/.transaction/o3k-storage-transaction.lock"
if bash "$ROOT/packaging/uninstall.sh" --purge --yes \
    --prefix "$unsafe_tx/prefix" --data-dir "$unsafe_tx/data" \
    --config-dir "$unsafe_tx/config" --log-dir "$unsafe_tx/log" >/dev/null 2>&1; then
  echo 'purge accepted a symlinked transaction record' >&2
  exit 1
fi
[[ -L "$unsafe_tx/config/storage/.transaction/o3k-storage-transaction.lock" ]]
[[ -d "$unsafe_tx/config/storage/.transaction" ]]

# Malformed rebuild-audit temp names (wrong length, non-hex, uppercase hex) and
# a symlink with an otherwise exact temp name must fail closed: preserve the
# entry and storage transaction directory and exit non-zero.
for bad_temp in \
  .o3k-rebuild-audit-tmp-0123456789abcdef0123456 \
  .o3k-rebuild-audit-tmp-0123456789abcdef0123456z \
  .o3k-rebuild-audit-tmp-0123456789ABCDEF01234567; do
  malformed_name="malformed-temp-$RANDOM"
  malformed_tx="$WORK/$malformed_name"
  make_install "$malformed_name"
  printf 'partial\n' >"$malformed_tx/config/storage/.transaction/$bad_temp"
  if bash "$ROOT/packaging/uninstall.sh" --purge --yes \
      --prefix "$malformed_tx/prefix" --data-dir "$malformed_tx/data" \
      --config-dir "$malformed_tx/config" --log-dir "$malformed_tx/log" >/dev/null 2>&1; then
    echo "purge accepted malformed audit temp entry: $bad_temp" >&2
    exit 1
  fi
  [[ -f "$malformed_tx/config/storage/.transaction/$bad_temp" ]]
  [[ -d "$malformed_tx/config/storage/.transaction" ]]
done

symlink_temp="$WORK/symlink-temp"
make_install symlink-temp
printf 'foreign\n' >"$WORK/symlink-temp-target"
ln -s "$WORK/symlink-temp-target" \
  "$symlink_temp/config/storage/.transaction/.o3k-rebuild-audit-tmp-0123456789abcdef01234567"
if bash "$ROOT/packaging/uninstall.sh" --purge --yes \
    --prefix "$symlink_temp/prefix" --data-dir "$symlink_temp/data" \
    --config-dir "$symlink_temp/config" --log-dir "$symlink_temp/log" >/dev/null 2>&1; then
  echo 'purge accepted a symlinked audit temp entry' >&2
  exit 1
fi
[[ -L "$symlink_temp/config/storage/.transaction/.o3k-rebuild-audit-tmp-0123456789abcdef01234567" ]]
grep -Fqx foreign "$WORK/symlink-temp-target"

unknown_tx="$WORK/unknown-tx"
make_install unknown-tx
printf 'keep\n' >"$unknown_tx/config/storage/.transaction/unknown-entry"
if bash "$ROOT/packaging/uninstall.sh" --purge --yes \
    --prefix "$unknown_tx/prefix" --data-dir "$unknown_tx/data" \
    --config-dir "$unknown_tx/config" --log-dir "$unknown_tx/log" >/dev/null 2>&1; then
  echo 'purge accepted an unknown transaction entry' >&2
  exit 1
fi
[[ -f "$unknown_tx/config/storage/.transaction/unknown-entry" ]]
[[ -d "$unknown_tx/config/storage/.transaction" ]]

run_purge_case() { # base log
  bash "$ROOT/packaging/uninstall.sh" --purge --yes \
    --prefix "$1/prefix" --data-dir "$1/data" \
    --config-dir "$1/config" --log-dir "$1/log" >"$2" 2>&1
}

# A .o3k-owned marker copied from another directory names the wrong path and
# must fail the exact path= check before any state root is removed.
copied_marker="$WORK/copied-marker"
make_install copied-marker
printf 'o3k-owned-v1 path=%s\n' "$WORK/copied-marker-source/data" >"$copied_marker/data/.o3k-owned"
marker_before="$(cat "$copied_marker/data/.o3k-owned")"
if run_purge_case "$copied_marker" "$WORK/copied-marker.out"; then
  echo 'purge accepted a copied .o3k-owned marker' >&2
  exit 1
fi
grep -Fq "refusing purge of unowned path: $copied_marker/data" "$WORK/copied-marker.out"
[[ "$(cat "$copied_marker/data/.o3k-owned")" == "$marker_before" && -d "$copied_marker/data" ]]

# A corrupt .o3k-owned marker is equally non-authoritative and preserved.
corrupt_marker="$WORK/corrupt-marker"
make_install corrupt-marker
printf 'o3k-owned-v1 path=\ncorrupt\n' >"$corrupt_marker/data/.o3k-owned"
if run_purge_case "$corrupt_marker" "$WORK/corrupt-marker.out"; then
  echo 'purge accepted a corrupt .o3k-owned marker' >&2
  exit 1
fi
grep -Fq "refusing purge of unowned path: $corrupt_marker/data" "$WORK/corrupt-marker.out"
grep -Fqx 'corrupt' "$corrupt_marker/data/.o3k-owned"

# Foreign PostgreSQL or LVM state placed under a data root has no independent
# installer ledger: purge must refuse and stop before touching config identity.
foreign_data="$WORK/foreign-data"
make_install foreign-data
prepare_config "$foreign_data"
mkdir -p "$foreign_data/data/postgresql/16/main" "$foreign_data/data/lvm-foreign"
printf 'pg-foreign-sentinel\n' >"$foreign_data/data/postgresql/16/main/PG_VERSION"
printf 'lvm-foreign-sentinel\n' >"$foreign_data/data/lvm-foreign/pv-foreign"
identity_before="$(sha256sum "$foreign_data/config/installation-identity.json")"
if run_purge_case "$foreign_data" "$WORK/foreign-data.out"; then
  echo 'purge accepted foreign PostgreSQL/LVM data state' >&2
  exit 1
fi
grep -Fq "refusing purge of non-empty state root with unclassified entries: $foreign_data/data" "$WORK/foreign-data.out"
grep -Fqx 'pg-foreign-sentinel' "$foreign_data/data/postgresql/16/main/PG_VERSION"
grep -Fqx 'lvm-foreign-sentinel' "$foreign_data/data/lvm-foreign/pv-foreign"
[[ "$(sha256sum "$foreign_data/config/installation-identity.json")" == "$identity_before" ]]

# A copied or tampered installation identity whose bytes no longer match the
# digest ledger is preserved and forces a non-zero purge result.
foreign_identity="$WORK/foreign-identity"
make_install foreign-identity
prepare_config "$foreign_identity"
printf '{"schema":"foreign-copied-installation"}\n' >"$foreign_identity/config/installation-identity.json"
identity_copy_before="$(sha256sum "$foreign_identity/config/installation-identity.json")"
if run_purge_case "$foreign_identity" "$WORK/foreign-identity.out"; then
  echo 'purge accepted a tampered installation identity' >&2
  exit 1
fi
grep -Fq "preserving unverified config file: $foreign_identity/config/installation-identity.json" "$WORK/foreign-identity.out"
grep -Fq 'refusing purge while unverified configuration remains' "$WORK/foreign-identity.out"
[[ "$(sha256sum "$foreign_identity/config/installation-identity.json")" == "$identity_copy_before" ]]
[[ -f "$foreign_identity/config/.o3k-owned" && -f "$foreign_identity/config/.o3k-config-files" ]]

echo 'EA storage purge safety: PASS'

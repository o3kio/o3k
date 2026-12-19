#!/usr/bin/env bash
# Executable contract for the EA storage admission fence.  This deliberately
# uses disposable files and LVM command stubs: no host LVM metadata is touched.
set -Eeuo pipefail
if [[ "$(id -u)" != 0 ]]; then
  exec sudo -n env O3K_TRANSACTION_TESTING=1 bash "$0" "$@"
fi
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export O3K_TRANSACTION_TESTING=1
WORK="$(mktemp -d -p /run o3k-storage-fence.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT
CONFIG_DIR="$WORK/etc/o3k"
VG_STATE="$WORK/vg.state"
export WORK
printf 'foreign-vg:untagged\nforeign-pool:untagged\n' >"$VG_STATE"
mkdir -p "$CONFIG_DIR/storage" "$WORK/bin"
chmod 0755 "$WORK/etc" "$CONFIG_DIR" "$CONFIG_DIR/storage"
source "$ROOT/packaging/ea-storage-admission.sh"
printf '0\n' >"$WORK/invocations"
for command in vgchange lvchange; do
  cat >"$WORK/bin/$command" <<'EOF'
#!/usr/bin/env bash
printf '%s %s\n' "$(basename "$0")" "$*" >>"$WORK/invocations"
printf 'unexpected LVM mutation\n' >&2
exit 99
EOF
  chmod +x "$WORK/bin/$command"
done

# This mirrors the installer’s pre-LVM admission boundary and intentionally
# invokes the real installer source for the ordering assertion below.
guard() {
  o3k_check_storage_admission existing "$CONFIG_DIR" owned-vg owned-pool o3k
}
mutate() { PATH="$WORK/bin:$PATH" vgchange --addtag forged owned-vg; PATH="$WORK/bin:$PATH" lvchange --addtag forged owned-vg/owned-pool; }
assert_blocked() {
  local name="$1"; shift
  if "$@"; then mutate; fi
  [[ ! -s "$WORK/invocations" ]] || { echo "$name invoked LVM" >&2; exit 1; }
  cmp -s "$VG_STATE" <(printf 'foreign-vg:untagged\nforeign-pool:untagged\n') || { echo "$name changed state" >&2; exit 1; }
}

# Missing identity/key/env/ledger fail before the stubbed mutation boundary.
for case_name in identity key env ledger; do
  rm -f "$CONFIG_DIR/installation-identity.json" "$CONFIG_DIR/installation-local.key" \
    "$CONFIG_DIR/storage/ownership.key" "$CONFIG_DIR/storage/o3k-storage.env" \
    "$CONFIG_DIR/.o3k-config-files"
  touch "$CONFIG_DIR/installation-identity.json" "$CONFIG_DIR/installation-local.key" \
    "$CONFIG_DIR/storage/ownership.key" "$CONFIG_DIR/storage/o3k-storage.env" \
    "$CONFIG_DIR/.o3k-config-files"
  [[ "$case_name" == identity ]] && rm -f "$CONFIG_DIR/installation-identity.json"
  [[ "$case_name" == key ]] && rm -f "$CONFIG_DIR/storage/ownership.key"
  [[ "$case_name" == env ]] && rm -f "$CONFIG_DIR/storage/o3k-storage.env"
  [[ "$case_name" == ledger ]] && rm -f "$CONFIG_DIR/.o3k-config-files"
  : >"$WORK/invocations"
  assert_blocked "missing-$case_name" guard
done

# Build a complete disposable scope, then exercise replaced/malformed identity
# and alternate VG/pool bindings. Identity and trust anchor are signed and
# verified; the key posture is root:root 0600 with no trailing newline.
ARTIFACT="$(printf '%064d' 1)"
TXID="$(printf '%064d' 2)"
INSTALL_ID=11111111-1111-4111-8111-111111111111
FOREIGN_INSTALL_ID=22222222-2222-4222-8222-222222222222
SITE_ID=33333333-3333-4333-8333-333333333333
PV_UUID='pv0001-aaaa-bbbb-cccc-dddd-eeee-ff0001'
VG_UUID='vg0001-aaaa-bbbb-cccc-dddd-eeee-ff0002'
POOL_UUID='lp0001-aaaa-bbbb-cccc-dddd-eeee-ff0003'
write_identity() {
  python3 "$ROOT/tests/ea_fixture.py" write-identity \
    "$CONFIG_DIR" "${1:-$INSTALL_ID}" "$SITE_ID" "$ARTIFACT"
}
write_key() {
  printf '%064d' 0 | tr '0' "$1" >"$CONFIG_DIR/storage/ownership.key"
  chmod 0600 "$CONFIG_DIR/storage/ownership.key"
}
mkdir -p "$CONFIG_DIR/storage/.transaction"
chmod 0700 "$CONFIG_DIR/storage/.transaction"
write_identity "$INSTALL_ID"
write_key a
cat >"$CONFIG_DIR/storage/o3k-storage.env" <<EOF
O3K_STORAGE_VOLUME_GROUP=owned-vg
O3K_STORAGE_THIN_POOL=owned-pool
O3K_STORAGE_NAMESPACE=o3k
O3K_STORAGE_OWNERSHIP_KEY_FILE=$CONFIG_DIR/storage/ownership.key
O3K_STORAGE_INSTALLATION_ID_FILE=$CONFIG_DIR/installation-identity.json
EOF
txdir="$CONFIG_DIR/storage/.transaction"
tx="$txdir/o3k-storage-transaction"
DEVICE=/dev/vdb
DEV_T=8:16
SYSFS=/sys/devices/pci0000:00/block/vdb
DEVICE_IDENTITY='ID_SERIAL=test-disk'
o3k_write_storage_transaction "$tx" "$ARTIFACT" "$INSTALL_ID" "$TXID" \
  "$DEVICE" "$DEVICE_IDENTITY" owned-vg owned-pool "$SITE_ID" "$DEV_T" "$SYSFS"
for spec in \
  "pvcreate $DEVICE pv-created pv_uuid $PV_UUID" \
  "vgcreate owned-vg vg-created vg_uuid $VG_UUID" \
  "lvcreate owned-vg/owned-pool pool-created pool_uuid $POOL_UUID"; do
  read -r operation target next_phase result_key result_value <<<"$spec"
  a="$(o3k_storage_attempt_begin "$txdir" "$TXID" "$operation" "$target" "$next_phase")"
  o3k_storage_attempt_record "$txdir" "$a" "$TXID" "$next_phase" "$result_key" "$result_value"
  o3k_update_storage_transaction "$tx" "$next_phase" "$a" "$result_key" "$result_value"
done
a="$(o3k_storage_attempt_begin "$txdir" "$TXID" scope-handoff owned-vg/owned-pool owned)"
o3k_storage_attempt_record "$txdir" "$a" "$TXID" owned observed "sole-pv=$DEVICE sole-thin-pool=owned-vg/owned-pool"
o3k_update_storage_transaction "$tx" owned "$a"
o3k_storage_scope_projection_publish "$CONFIG_DIR" "$tx" o3k
write_ledger() {
python3 - "$CONFIG_DIR" "${1:-v1}" <<'PY'
import hashlib, pathlib, sys
r = pathlib.Path(sys.argv[1])
storage_version = sys.argv[2]
rows = []
for rel in ('installation-identity.json', 'storage/ownership.key', 'storage/o3k-storage.env', 'storage/o3k-storage-scope-v1.json'):
    content = (r / rel).read_bytes()
    marker = 'o3k-config-file-v1'
    if rel == 'storage/o3k-storage.env' and storage_version == 'v2':
        marker = 'o3k-config-file-v2'
        content = b''.join(
            b'O3K_STORAGE_AGENT_EPOCH=<epoch>\n' if line.startswith(b'O3K_STORAGE_AGENT_EPOCH=') else line
            for line in content.splitlines(keepends=True)
        )
    rows.append('%s\t%s\t%s' % (marker, rel, hashlib.sha256(content).hexdigest()))
(r / '.o3k-config-files').write_text('\n'.join(rows) + '\n')
PY
}
write_ledger
guard
[[ ! -s "$WORK/invocations" ]] || { echo 'valid admission invoked LVM' >&2; exit 1; }
# The storage epoch sync helper may change only the epoch after the installer
# publishes this ledger. V2 admission must canonicalize that value while
# still rejecting changes to the selected storage scope.
printf 'O3K_STORAGE_AGENT_EPOCH=epoch-a\n' >>"$CONFIG_DIR/storage/o3k-storage.env"
write_ledger v2
guard
sed -i 's/O3K_STORAGE_AGENT_EPOCH=epoch-a/O3K_STORAGE_AGENT_EPOCH=epoch-b/' "$CONFIG_DIR/storage/o3k-storage.env"
guard
sed -i 's/owned-vg/foreign-vg/' "$CONFIG_DIR/storage/o3k-storage.env"
: >"$WORK/invocations"
assert_blocked modified-storage-scope guard
sed -i 's/foreign-vg/owned-vg/' "$CONFIG_DIR/storage/o3k-storage.env"
write_ledger v2
[[ "$(o3k_storage_scope_digest "$CONFIG_DIR/installation-identity.json" "$CONFIG_DIR/storage/ownership.key" o3k storage)" == 9a8144580fb0fa3ef4b40dbe8e0692aff35f6b58877ac4e7428a869257ae39fc ]] || {
  echo 'storage scope digest does not match the executor contract' >&2; exit 1;
}
[[ "$(o3k_storage_scope_digest "$CONFIG_DIR/installation-identity.json" "$CONFIG_DIR/storage/ownership.key" o3k pool)" == d71cde49a835ff32d9d7714ff2447ddf6ce56e6e1187f9d5d2e940716817f36c ]] || {
  echo 'thin-pool scope digest does not match the executor contract' >&2; exit 1;
}
[[ "$(o3k_storage_scope_digest "$CONFIG_DIR/installation-identity.json" "$CONFIG_DIR/storage/ownership.key" o3k storage)" != "$(o3k_storage_scope_digest "$CONFIG_DIR/installation-identity.json" "$CONFIG_DIR/storage/ownership.key" o3k pool)" ]] || {
  echo 'VG and thin-pool scope digests unexpectedly match' >&2; exit 1;
}
for case_name in replaced-identity malformed-identity replaced-key stale-ledger alternate-vg alternate-pool; do
  case "$case_name" in
    replaced-identity) write_identity "$FOREIGN_INSTALL_ID" ;;
    malformed-identity) printf '{not-json}\n' >"$CONFIG_DIR/installation-identity.json" ;;
    replaced-key) write_key b ;;
    stale-ledger) printf 'o3k-config-file-v1\tstorage/ownership.key\tdeadbeef\n' >"$CONFIG_DIR/.o3k-config-files" ;;
    alternate-vg) sed -i 's/owned-vg/foreign-vg/' "$CONFIG_DIR/storage/o3k-storage.env" ;;
    alternate-pool) sed -i 's/owned-pool/foreign-pool/' "$CONFIG_DIR/storage/o3k-storage.env" ;;
  esac
  : >"$WORK/invocations"
  assert_blocked "$case_name" guard
  write_identity "$INSTALL_ID"
  write_key a
  sed -i 's/foreign-vg/owned-vg/; s/foreign-pool/owned-pool/' "$CONFIG_DIR/storage/o3k-storage.env"
  write_ledger
done

# Configuration handoff authority: duplicate bindings, malformed or duplicated
# ledger rows, misplaced v2 epoch markers, and a completed install whose
# projection is absent from the ledger must all fail closed.
cp "$CONFIG_DIR/storage/o3k-storage.env" "$WORK/storage.env.saved"
cp "$CONFIG_DIR/.o3k-config-files" "$WORK/ledger.saved"
for case_name in duplicate-env malformed-ledger duplicate-ledger v2-projection missing-projection-row; do
  cp "$WORK/storage.env.saved" "$CONFIG_DIR/storage/o3k-storage.env"
  cp "$WORK/ledger.saved" "$CONFIG_DIR/.o3k-config-files"
  case "$case_name" in
    duplicate-env)
      printf 'O3K_STORAGE_NAMESPACE=o3k\n' >>"$CONFIG_DIR/storage/o3k-storage.env" ;;
    malformed-ledger)
      printf 'not-a-ledger-row\n' >>"$CONFIG_DIR/.o3k-config-files" ;;
    duplicate-ledger)
      printf 'o3k-config-file-v1\tstorage/ownership.key\tdeadbeef\n' >>"$CONFIG_DIR/.o3k-config-files" ;;
    v2-projection)
      sed -i 's/^o3k-config-file-v1\tstorage\/o3k-storage-scope-v1.json\t/o3k-config-file-v2\tstorage\/o3k-storage-scope-v1.json\t/' "$CONFIG_DIR/.o3k-config-files" ;;
    missing-projection-row)
      sed -i '/storage\/o3k-storage-scope-v1.json/{/storage\/o3k-storage-scope-v1.json/d;}' "$CONFIG_DIR/.o3k-config-files" ;;
  esac
  : >"$WORK/invocations"
  assert_blocked "$case_name" guard
done
cp "$CONFIG_DIR/installation-local.key" "$WORK/installation-local.key.saved"
restore_storage_fixture() {
  cp "$WORK/storage.env.saved" "$CONFIG_DIR/storage/o3k-storage.env"
  cp "$WORK/ledger.saved" "$CONFIG_DIR/.o3k-config-files"
  cp "$WORK/installation-local.key.saved" "$CONFIG_DIR/installation-local.key"
}
restore_storage_fixture
guard

# Complete strict-ledger matrix through the real storage admission boundary.
# Every malformed, non-contained, stale, symlinked, or absent-target ledger must
# fail closed before the stubbed LVM mutation boundary.
:
for case_name in malformed-row unknown-marker extra-column malformed-digest \
  absolute-path traversal-path dot-path backslash-path absent-target \
  operator-edit missing-required-row symlink-target symlink-parent \
  symlink-ledger symlink-root nonregular-ledger; do
  restore_storage_fixture
  case "$case_name" in
    malformed-row)
      printf 'not-a-ledger-row\n' >>"$CONFIG_DIR/.o3k-config-files" ;;
    unknown-marker)
      printf 'o3k-config-file-v3\tstorage/ownership.key\t%s\n' "$(printf '%064d' 0)" \
        >>"$CONFIG_DIR/.o3k-config-files" ;;
    extra-column)
      printf 'o3k-config-file-v1\tstorage/ownership.key\t%s\textra\n' "$(printf '%064d' 0)" \
        >>"$CONFIG_DIR/.o3k-config-files" ;;
    malformed-digest)
      printf 'o3k-config-file-v1\tstorage/ownership.key\tABCDEF\n' \
        >>"$CONFIG_DIR/.o3k-config-files" ;;
    absolute-path)
      printf 'o3k-config-file-v1\t/etc/passwd\t%s\n' "$(printf '%064d' 0)" \
        >>"$CONFIG_DIR/.o3k-config-files" ;;
    traversal-path)
      printf 'o3k-config-file-v1\t../outside\t%s\n' "$(printf '%064d' 0)" \
        >>"$CONFIG_DIR/.o3k-config-files" ;;
    dot-path)
      printf 'o3k-config-file-v1\t./o3kd.env\t%s\n' "$(printf '%064d' 0)" \
        >>"$CONFIG_DIR/.o3k-config-files" ;;
    backslash-path)
      printf 'o3k-config-file-v1\tstorage\\o3k-storage.env\t%s\n' "$(printf '%064d' 0)" \
        >>"$CONFIG_DIR/.o3k-config-files" ;;
    absent-target)
      printf 'o3k-config-file-v1\tstorage/absent.env\t%s\n' "$(printf '%064d' 0)" \
        >>"$CONFIG_DIR/.o3k-config-files" ;;
    operator-edit)
      printf '# operator edit\n' >>"$CONFIG_DIR/storage/o3k-storage.env" ;;
    missing-required-row)
      sed -i '/^o3k-config-file-v1\tinstallation-identity.json\t/d' "$CONFIG_DIR/.o3k-config-files" ;;
    symlink-target)
      mv "$CONFIG_DIR/storage/o3k-storage.env" "$WORK/storage.env.target"
      ln -s "$WORK/storage.env.target" "$CONFIG_DIR/storage/o3k-storage.env" ;;
    symlink-parent)
      mv "$CONFIG_DIR/storage" "$WORK/storage-dir.target"
      ln -s "$WORK/storage-dir.target" "$CONFIG_DIR/storage" ;;
    symlink-ledger)
      mv "$CONFIG_DIR/.o3k-config-files" "$WORK/ledger.target"
      ln -s "$WORK/ledger.target" "$CONFIG_DIR/.o3k-config-files" ;;
    symlink-root)
      rm -f "$WORK/etc/o3k-link"
      ln -s "$CONFIG_DIR" "$WORK/etc/o3k-link" ;;
    nonregular-ledger)
      rm -f "$CONFIG_DIR/.o3k-config-files"
      mkdir "$CONFIG_DIR/.o3k-config-files" ;;
  esac
  : >"$WORK/invocations"
  if [[ "$case_name" == symlink-root ]]; then
    assert_blocked "$case_name" \
      o3k_check_storage_admission existing "$WORK/etc/o3k-link" owned-vg owned-pool o3k
  else
    assert_blocked "$case_name" guard
  fi
  case "$case_name" in
    symlink-target)
      rm -f "$CONFIG_DIR/storage/o3k-storage.env"
      mv "$WORK/storage.env.target" "$CONFIG_DIR/storage/o3k-storage.env" ;;
    symlink-parent)
      rm -f "$CONFIG_DIR/storage"
      mv "$WORK/storage-dir.target" "$CONFIG_DIR/storage" ;;
    symlink-ledger)
      rm -f "$CONFIG_DIR/.o3k-config-files"
      mv "$WORK/ledger.target" "$CONFIG_DIR/.o3k-config-files" ;;
    nonregular-ledger)
      rmdir "$CONFIG_DIR/.o3k-config-files" ;;
  esac
done
restore_storage_fixture

# Interrupted admission allows state that has not been published yet, but any
# state that is present must be complete, transaction-valid, and strictly
# ledger-bound. Missing or partial projected state must not be adopted.
guard_interrupted() {
  o3k_check_storage_admission interrupted "$CONFIG_DIR" owned-vg owned-pool o3k
}
guard_interrupted
[[ ! -s "$WORK/invocations" ]] || { echo 'valid interrupted admission invoked LVM' >&2; exit 1; }

restore_storage_fixture
rm -- "$CONFIG_DIR/.o3k-config-files"
: >"$WORK/invocations"
guard_interrupted
[[ ! -s "$WORK/invocations" ]] || { echo 'interrupted admission without ledger invoked LVM' >&2; exit 1; }

restore_storage_fixture
printf 'not-a-ledger-row\n' >>"$CONFIG_DIR/.o3k-config-files"
: >"$WORK/invocations"
assert_blocked interrupted-malformed-ledger guard_interrupted

restore_storage_fixture
sed -i '/^o3k-config-file-v1\tstorage\/ownership.key\t/d' "$CONFIG_DIR/.o3k-config-files"
: >"$WORK/invocations"
assert_blocked interrupted-missing-required-row guard_interrupted

restore_storage_fixture
rm -- "$CONFIG_DIR/installation-local.key"
: >"$WORK/invocations"
assert_blocked interrupted-partial-identity guard_interrupted

restore_storage_fixture
mv "$CONFIG_DIR/.o3k-config-files" "$WORK/ledger.target"
ln -s "$WORK/ledger.target" "$CONFIG_DIR/.o3k-config-files"
: >"$WORK/invocations"
assert_blocked interrupted-symlink-ledger guard_interrupted
rm -- "$CONFIG_DIR/.o3k-config-files"
mv "$WORK/ledger.target" "$CONFIG_DIR/.o3k-config-files"
restore_storage_fixture
guard

python3 - "$ROOT/packaging/install.sh" "$ROOT/packaging/ea-storage-admission.sh" \
  "$ROOT/packaging/installer-transaction.sh" <<'PY'
from pathlib import Path
import sys
s = Path(sys.argv[1]).read_text()
helper = Path(sys.argv[2]).read_text()
transaction = Path(sys.argv[3]).read_text()
assert 'pre-existing Early Access storage identity transaction blocks fresh admission' in transaction
assert '[[ -e "$storage_identity_path" || -L "$storage_identity_path" ]]' in transaction
admission_call = s.index('  o3k_ea_install_admission_state\n')
apply_tags = s.index('o3k_storage_transaction_apply_scope_tags "$CONFIG_DIR" "$storage_namespace"')
assert admission_call < apply_tags
assert 'o3k_storage_transaction_apply_scope_tags "$CONFIG_DIR" "$storage_namespace"' in s
assert 'vgchange --addtag' not in s
assert 'lvchange --addtag' not in s
assert 'o3k_storage_transaction_own "$storage_tx_dir"' in s
assert 'vgchange --addtag "$storage_scope_tag"' in helper
assert 'lvchange --addtag "$pool_scope_tag"' in helper
PY
echo 'EA storage admission fence: PASS (zero stubbed LVM mutations; foreign state unchanged)'

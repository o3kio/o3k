#!/usr/bin/env bash
# Executable contract for the EA storage admission fence.  This deliberately
# uses disposable files and LVM command stubs: no host LVM metadata is touched.
set -Eeuo pipefail
if [[ "$(id -u)" != 0 ]]; then
  exec sudo -n bash "$0" "$@"
fi
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
CONFIG_DIR="$WORK/etc/o3k"
VG_STATE="$WORK/vg.state"
export WORK
printf 'foreign-vg:untagged\nforeign-pool:untagged\n' >"$VG_STATE"
mkdir -p "$CONFIG_DIR/storage" "$WORK/bin"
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
  rm -f "$CONFIG_DIR/installation-identity.json" "$CONFIG_DIR/storage/ownership.key" \
    "$CONFIG_DIR/storage/o3k-storage.env" "$CONFIG_DIR/.o3k-config-files"
  touch "$CONFIG_DIR/installation-identity.json" "$CONFIG_DIR/storage/ownership.key" \
    "$CONFIG_DIR/storage/o3k-storage.env" "$CONFIG_DIR/.o3k-config-files"
  [[ "$case_name" == identity ]] && rm -f "$CONFIG_DIR/installation-identity.json"
  [[ "$case_name" == key ]] && rm -f "$CONFIG_DIR/storage/ownership.key"
  [[ "$case_name" == env ]] && rm -f "$CONFIG_DIR/storage/o3k-storage.env"
  [[ "$case_name" == ledger ]] && rm -f "$CONFIG_DIR/.o3k-config-files"
  : >"$WORK/invocations"
  assert_blocked "missing-$case_name" guard
done

# Build a complete disposable scope, then exercise replaced/malformed identity
# and alternate VG/pool bindings. The key posture is root:root 0600.
printf '{"payload":{"installation_id":"install-1"},"verification_key":"00","signature":"00"}\n' >"$CONFIG_DIR/installation-identity.json"
printf '%064d\n' 0 | tr '0' 'a' >"$CONFIG_DIR/storage/ownership.key"
chmod 0600 "$CONFIG_DIR/storage/ownership.key"
cat >"$CONFIG_DIR/storage/o3k-storage.env" <<EOF
O3K_STORAGE_VOLUME_GROUP=owned-vg
O3K_STORAGE_THIN_POOL=owned-pool
O3K_STORAGE_NAMESPACE=o3k
O3K_STORAGE_OWNERSHIP_KEY_FILE=$CONFIG_DIR/storage/ownership.key
O3K_STORAGE_INSTALLATION_ID_FILE=$CONFIG_DIR/installation-identity.json
EOF
printf 'ledger\n' >"$CONFIG_DIR/.o3k-config-files"
write_ledger() {
python3 - "$CONFIG_DIR" "${1:-v1}" <<'PY'
import hashlib, pathlib, sys
r = pathlib.Path(sys.argv[1])
storage_version = sys.argv[2]
rows = []
for rel in ('installation-identity.json', 'storage/ownership.key', 'storage/o3k-storage.env'):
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
[[ "$(o3k_storage_scope_digest "$CONFIG_DIR/installation-identity.json" "$CONFIG_DIR/storage/ownership.key" o3k storage)" == 7fee3726251273b2ed428e09c7f7c28658fa557aa75b21f10eaf3cfbfb5ca302 ]] || {
  echo 'storage scope digest does not match the executor contract' >&2; exit 1;
}
[[ "$(o3k_storage_scope_digest "$CONFIG_DIR/installation-identity.json" "$CONFIG_DIR/storage/ownership.key" o3k pool)" == 65c895adb05d902d5b78b075540467c60ebe5113218c3358ff07f40b560b96ce ]] || {
  echo 'thin-pool scope digest does not match the executor contract' >&2; exit 1;
}
[[ "$(o3k_storage_scope_digest "$CONFIG_DIR/installation-identity.json" "$CONFIG_DIR/storage/ownership.key" o3k storage)" != "$(o3k_storage_scope_digest "$CONFIG_DIR/installation-identity.json" "$CONFIG_DIR/storage/ownership.key" o3k pool)" ]] || {
  echo 'VG and thin-pool scope digests unexpectedly match' >&2; exit 1;
}
for case_name in replaced-identity malformed-identity replaced-key stale-ledger alternate-vg alternate-pool; do
  case "$case_name" in
    replaced-identity) printf '{"payload":{"installation_id":"other"},"verification_key":"00","signature":"00"}\n' >"$CONFIG_DIR/installation-identity.json" ;;
    malformed-identity) printf '{not-json}\n' >"$CONFIG_DIR/installation-identity.json" ;;
    replaced-key) printf '%064d\n' 1 | tr '0' 'b' >"$CONFIG_DIR/storage/ownership.key" ;;
    stale-ledger) printf 'o3k-config-file-v1\tstorage/ownership.key\tdeadbeef\n' >"$CONFIG_DIR/.o3k-config-files" ;;
    alternate-vg) sed -i 's/owned-vg/foreign-vg/' "$CONFIG_DIR/storage/o3k-storage.env" ;;
    alternate-pool) sed -i 's/owned-pool/foreign-pool/' "$CONFIG_DIR/storage/o3k-storage.env" ;;
  esac
  : >"$WORK/invocations"
  assert_blocked "$case_name" guard
  printf '{"payload":{"installation_id":"install-1"},"verification_key":"00","signature":"00"}\n' >"$CONFIG_DIR/installation-identity.json"
  printf '%064d\n' 0 | tr '0' 'a' >"$CONFIG_DIR/storage/ownership.key"
  chmod 0600 "$CONFIG_DIR/storage/ownership.key"
  sed -i 's/foreign-vg/owned-vg/; s/foreign-pool/owned-pool/' "$CONFIG_DIR/storage/o3k-storage.env"
  write_ledger
done

python3 - "$ROOT/packaging/install.sh" <<'PY'
from pathlib import Path
import sys
s = Path(sys.argv[1]).read_text()
assert s.index('pre-existing Early Access storage identity transaction blocks fresh admission') < s.index('vgchange --addtag')
assert '[[ -e "$storage_identity_path" || -L "$storage_identity_path" ]]' in s
assert '"o3k_storage_${storage_scope_hex}"' in s
assert '"o3k_pool_${pool_scope_hex}"' in s
assert 'lvchange --addtag "o3k_pool_${pool_scope_hex}"' in s
PY
echo 'EA storage admission fence: PASS (zero stubbed LVM mutations; foreign state unchanged)'

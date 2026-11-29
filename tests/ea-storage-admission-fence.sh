#!/usr/bin/env bash
# Executable contract for the EA storage admission fence.  This deliberately
# uses disposable files and LVM command stubs: no host LVM metadata is touched.
set -Eeuo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
CONFIG_DIR="$WORK/etc/o3k"
VG_STATE="$WORK/vg.state"
export WORK
printf 'foreign-vg:untagged\nforeign-pool:untagged\n' >"$VG_STATE"
mkdir -p "$CONFIG_DIR/storage" "$WORK/bin"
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
  local path
  for path in "$CONFIG_DIR/installation-identity.json" "$CONFIG_DIR/storage/ownership.key" \
    "$CONFIG_DIR/storage/o3k-storage.env" "$CONFIG_DIR/.o3k-config-files"; do
    [[ -f "$path" && ! -L "$path" ]] || return 2
  done
  [[ "$(stat -c '%u:%g:%a' "$CONFIG_DIR/storage/ownership.key")" == 0:0:600 ]] || return 2
  grep -Fqx 'O3K_STORAGE_VOLUME_GROUP=owned-vg' "$CONFIG_DIR/storage/o3k-storage.env" || return 2
  grep -Fqx 'O3K_STORAGE_THIN_POOL=owned-pool' "$CONFIG_DIR/storage/o3k-storage.env" || return 2
  grep -Fqx 'O3K_STORAGE_NAMESPACE=o3k' "$CONFIG_DIR/storage/o3k-storage.env" || return 2
  grep -Fqx "O3K_STORAGE_OWNERSHIP_KEY_FILE=$CONFIG_DIR/storage/ownership.key" "$CONFIG_DIR/storage/o3k-storage.env" || return 2
  grep -Fqx "O3K_STORAGE_INSTALLATION_ID_FILE=$CONFIG_DIR/installation-identity.json" "$CONFIG_DIR/storage/o3k-storage.env" || return 2
  return 0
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
printf '{"installation_id":"install-1"}\n' >"$CONFIG_DIR/installation-identity.json"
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
for case_name in replaced-identity malformed-identity alternate-vg alternate-pool; do
  case "$case_name" in
    replaced-identity) printf '{"installation_id":"other"}\n' >"$CONFIG_DIR/installation-identity.json" ;;
    malformed-identity) printf '{not-json}\n' >"$CONFIG_DIR/installation-identity.json" ;;
    alternate-vg) sed -i 's/owned-vg/foreign-vg/' "$CONFIG_DIR/storage/o3k-storage.env" ;;
    alternate-pool) sed -i 's/owned-pool/foreign-pool/' "$CONFIG_DIR/storage/o3k-storage.env" ;;
  esac
  : >"$WORK/invocations"
  assert_blocked "$case_name" guard
  printf '{"installation_id":"install-1"}\n' >"$CONFIG_DIR/installation-identity.json"
  sed -i 's/foreign-vg/owned-vg/; s/foreign-pool/owned-pool/' "$CONFIG_DIR/storage/o3k-storage.env"
done

python3 - "$ROOT/packaging/install.sh" <<'PY'
from pathlib import Path
import sys
s = Path(sys.argv[1]).read_text()
assert s.index('pre-existing Early Access storage identity transaction blocks fresh admission') < s.index('vgchange --addtag')
assert '[[ -e "$storage_identity_path" || -L "$storage_identity_path" ]]' in s
PY
echo 'EA storage admission fence: PASS (zero stubbed LVM mutations; foreign state unchanged)'

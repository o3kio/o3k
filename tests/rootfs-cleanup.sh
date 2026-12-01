#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT_DIR/scripts/lib/rootfs-cleanup.sh"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/o3k-rootfs-cleanup.XXXXXX")"
trap 'rm -rf -- "$WORK"' EXIT
BIN="$WORK/bin"
mkdir -p "$BIN"
cat >"$BIN/umount" <<'EOF'
#!/usr/bin/env bash
set -Eeuo pipefail
[[ "${O3K_TEST_UMOUNT_FAIL:-0}" != 1 ]] || exit 32
mountinfo="$O3K_TEST_MOUNTINFO"
target="${2:?target missing}"
python3 - "$mountinfo" "$target" <<'PY'
from pathlib import Path
import sys

path, target = Path(sys.argv[1]), sys.argv[2]
path.write_text("".join(
    line for line in path.read_text().splitlines(keepends=True)
    if line.split()[4] != target
))
PY
EOF
cat >"$BIN/rm" <<'EOF'
#!/usr/bin/env bash
set -Eeuo pipefail
touch "$O3K_TEST_RM_CALLED"
exec /bin/rm "$@"
EOF
chmod +x "$BIN/umount" "$BIN/rm"

make_root() {
  local name=$1
  local root="$WORK/o3k-debian12-rootfs.$name"
  mkdir -p "$root/dev" "$root/sys" "$root/proc"
  : >"$root/.o3k-debian12-build-root"
  printf '%s\n' "$root"
}
mount_row() {
  local id=$1 target=$2
  printf '%s 1 0:1 / %s rw - tmpfs tmpfs rw\n' "$id" "$target"
}

# Expected build binds are all detached before rm is called.
root="$(make_root clean)"
mountinfo="$WORK/clean.mountinfo"
{
  mount_row 1 "$root/dev"
  mount_row 2 "$root/sys"
  mount_row 3 "$root/proc"
} >"$mountinfo"
export O3K_TEST_MOUNTINFO="$mountinfo" O3K_TEST_RM_CALLED="$WORK/rm-called"
PATH="$BIN:$PATH" o3k_cleanup_build_rootfs "$root" "$mountinfo" "$WORK"
[[ ! -e "$root" && -e "$O3K_TEST_RM_CALLED" ]]

# An unknown nested mount remains after the known bind is detached. Root stays.
root="$(make_root nested)"
mountinfo="$WORK/nested.mountinfo"
{
  mount_row 4 "$root/dev"
  mount_row 5 "$root/dev/pts"
} >"$mountinfo"
rm -f "$O3K_TEST_RM_CALLED"
if PATH="$BIN:$PATH" o3k_cleanup_build_rootfs "$root" "$mountinfo" "$WORK"; then
  echo "cleanup accepted a remaining nested mount" >&2
  exit 1
fi
[[ -d "$root" && ! -e "$O3K_TEST_RM_CALLED" ]]

# An unmount failure preserves the root without attempting recursive removal.
root="$(make_root unmount-fails)"
mountinfo="$WORK/unmount-fails.mountinfo"
mount_row 6 "$root/dev" >"$mountinfo"
rm -f "$O3K_TEST_RM_CALLED"
if O3K_TEST_UMOUNT_FAIL=1 PATH="$BIN:$PATH" \
  o3k_cleanup_build_rootfs "$root" "$mountinfo" "$WORK"; then
  echo "cleanup accepted a failed unmount" >&2
  exit 1
fi
[[ -d "$root" && ! -e "$O3K_TEST_RM_CALLED" ]]

# If mount state cannot be inspected, cleanup must not delete anything.
root="$(make_root unreadable-mountinfo)"
rm -f "$O3K_TEST_RM_CALLED"
if o3k_cleanup_build_rootfs "$root" "$WORK/missing.mountinfo" "$WORK"; then
  echo "cleanup accepted unavailable mount state" >&2
  exit 1
fi
[[ -d "$root" && ! -e "$O3K_TEST_RM_CALLED" ]]

# Matching shape alone cannot authorize deletion outside the expected parent.
outside_root="$(make_root out-of-scope)"
if o3k_cleanup_build_rootfs "$outside_root" "$WORK/empty.mountinfo" /tmp; then
  echo "cleanup accepted a root outside its configured temporary parent" >&2
  exit 1
fi
[[ -d "$outside_root" && ! -e "$O3K_TEST_RM_CALLED" ]]

echo "rootfs cleanup safety tests passed"

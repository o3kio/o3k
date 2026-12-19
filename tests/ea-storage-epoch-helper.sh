#!/usr/bin/env bash
set -Eeuo pipefail
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
if [ "$(id -u)" -ne 0 ]; then echo 'SKIP: helper behavior test requires root'; exit 0; fi
mkdir "$root/storage"
printf 'O3K_STORAGE_AGENT_EPOCH=old\n' > "$root/storage/o3k-storage.env"
printf 'O3K_STORAGE_AGENT_EPOCH=old\n' > "$root/o3kd.env"
printf 'O3K_COMPUTE_PROFILE=libvirt\n' > "$root/o3k-compute.env"
for path in storage/o3k-storage.env o3kd.env o3k-compute.env; do
  digest=$(python3 - "$root/$path" <<'PY'
from hashlib import sha256
from pathlib import Path
import sys
p = Path(sys.argv[1])
key = b"O3K_COMPUTE_AGENT_EPOCH=" if p.name == "o3k-compute.env" else b"O3K_STORAGE_AGENT_EPOCH="
lines = [key + b"<epoch>\n" if x.startswith(key) else x for x in p.read_bytes().splitlines(keepends=True)]
print(sha256(b"".join(lines)).hexdigest())
PY
)
  printf 'o3k-config-file-v2\t%s\t%s\n' "$path" "$digest"
done > "$root/.o3k-config-files"
chmod 600 "$root/storage/o3k-storage.env" "$root/o3kd.env"
O3K_EPOCH_HELPER_TEST=1 O3K_EPOCH_HELPER_ROOT="$root" bash packaging/o3k-sync-storage-epoch new-epoch
grep -qx 'O3K_STORAGE_AGENT_EPOCH=new-epoch' "$root/storage/o3k-storage.env"
grep -qx 'O3K_STORAGE_AGENT_EPOCH=new-epoch' "$root/o3kd.env"
grep -qx 'O3K_COMPUTE_AGENT_EPOCH=new-epoch' "$root/o3k-compute.env"
while IFS=$'\t' read -r marker path digest; do
  [ "$marker" = o3k-config-file-v2 ]
done < "$root/.o3k-config-files"
! O3K_EPOCH_HELPER_TEST=1 O3K_EPOCH_HELPER_ROOT="$root" bash packaging/o3k-sync-storage-epoch 'bad;epoch'
bin="$root/bin"; mkdir "$bin"; calls="$root/mv.calls"; : > "$calls"
cat > "$bin/mv" <<EOF
#!/bin/sh
n=\$(wc -l < "$calls")
echo x >> "$calls"
[ "\$n" -eq 0 ] && exec /bin/mv "\$@"
exit 1
EOF
cat > "$bin/systemctl" <<'EOF'
#!/bin/sh
echo restart >> "$O3K_HELPER_SYSTEMCTL_LOG"
EOF
chmod +x "$bin/mv" "$bin/systemctl"
printf 'O3K_STORAGE_AGENT_EPOCH=old\n' > "$root/storage/o3k-storage.env"
printf 'O3K_STORAGE_AGENT_EPOCH=old\n' > "$root/o3kd.env"
printf 'O3K_COMPUTE_PROFILE=libvirt\n' > "$root/o3k-compute.env"
: > "$root/.o3k-config-files"
for path in storage/o3k-storage.env o3kd.env o3k-compute.env; do
  digest=$(sha256sum "$root/$path" | awk '{print $1}')
  printf 'o3k-config-file-v1\t%s\t%s\n' "$path" "$digest"
done > "$root/.o3k-config-files"
: > "$calls"
O3K_HELPER_SYSTEMCTL_LOG="$root/systemctl.log" PATH="$bin:/usr/bin:/bin" O3K_EPOCH_HELPER_TEST=1 O3K_EPOCH_HELPER_ROOT="$root" bash packaging/o3k-sync-storage-epoch failed-epoch || true
[ "$(cat "$root/storage/o3k-storage.env")" = 'O3K_STORAGE_AGENT_EPOCH=failed-epoch' ]
[ "$(cat "$root/o3kd.env")" = 'O3K_STORAGE_AGENT_EPOCH=old' ]
[ "$(cat "$root/o3k-compute.env")" = 'O3K_COMPUTE_PROFILE=libvirt' ]
[ ! -s "$root/systemctl.log" ]
cat > "$bin/mv" <<'EOF'
#!/bin/sh
exec /bin/mv "$@"
EOF
chmod +x "$bin/mv"
PATH="$bin:/usr/bin:/bin" O3K_HELPER_SYSTEMCTL_LOG="$root/systemctl.log" O3K_EPOCH_HELPER_TEST=1 O3K_EPOCH_HELPER_ROOT="$root" bash packaging/o3k-sync-storage-epoch retry-epoch
[ "$(cat "$root/o3kd.env")" = 'O3K_STORAGE_AGENT_EPOCH=retry-epoch' ]
[ "$(grep -c '^O3K_STORAGE_AGENT_EPOCH=' "$root/storage/o3k-storage.env")" -eq 1 ]
[ "$(grep -c '^O3K_STORAGE_AGENT_EPOCH=' "$root/o3kd.env")" -eq 1 ]
grep -qx 'O3K_STORAGE_AGENT_EPOCH=retry-epoch' "$root/storage/o3k-storage.env"
grep -qx 'O3K_COMPUTE_AGENT_EPOCH=retry-epoch' "$root/o3k-compute.env"
[ "$(wc -l < "$root/systemctl.log")" -eq 3 ]

# Older partial installations may have the files but lack the epoch keys.
# The post-join sync must repair those keys atomically and converge on repeat.
printf 'O3K_DATABASE_BACKEND=postgres\n' > "$root/storage/o3k-storage.env"
printf 'O3K_DATABASE_BACKEND=postgres\n' > "$root/o3kd.env"
printf 'O3K_COMPUTE_PROFILE=libvirt\n' > "$root/o3k-compute.env"
PATH="/usr/bin:/bin" O3K_EPOCH_HELPER_TEST=1 O3K_EPOCH_HELPER_ROOT="$root" bash packaging/o3k-sync-storage-epoch repair-epoch
grep -qx 'O3K_STORAGE_AGENT_EPOCH=repair-epoch' "$root/storage/o3k-storage.env"
grep -qx 'O3K_STORAGE_AGENT_EPOCH=repair-epoch' "$root/o3kd.env"
PATH="/usr/bin:/bin" O3K_EPOCH_HELPER_TEST=1 O3K_EPOCH_HELPER_ROOT="$root" bash packaging/o3k-sync-storage-epoch repair-epoch
[ "$(grep -c '^O3K_STORAGE_AGENT_EPOCH=' "$root/storage/o3k-storage.env")" -eq 1 ]
[ "$(grep -c '^O3K_STORAGE_AGENT_EPOCH=' "$root/o3kd.env")" -eq 1 ]
# Unsafe parent chains and target posture are rejected before staging, and a
# target or parent changed during staging is rechecked before any rename.
make_epoch_case() {
  local case_root="$1"
  mkdir -p "$case_root/storage"
  printf 'O3K_STORAGE_AGENT_EPOCH=old\n' >"$case_root/storage/o3k-storage.env"
  printf 'O3K_STORAGE_AGENT_EPOCH=old\n' >"$case_root/o3kd.env"
  chmod 0600 "$case_root/storage/o3k-storage.env" "$case_root/o3kd.env"
}
assert_epoch_unchanged() {
  local case_root="$1"
  [ "$(cat "$case_root/storage/o3k-storage.env")" = 'O3K_STORAGE_AGENT_EPOCH=old' ]
  [ "$(cat "$case_root/o3kd.env")" = 'O3K_STORAGE_AGENT_EPOCH=old' ]
  [ -z "$(find "$case_root" -maxdepth 2 -name '*.tmp-*' -print -quit)" ]
}

symlink_epoch_root=$(mktemp -d)
mkdir -p "$symlink_epoch_root/real-storage"
ln -s "$symlink_epoch_root/real-storage" "$symlink_epoch_root/storage"
mkdir "$symlink_epoch_root/daemon"
printf 'O3K_STORAGE_AGENT_EPOCH=old\n' >"$symlink_epoch_root/real-storage/o3k-storage.env"
printf 'O3K_STORAGE_AGENT_EPOCH=old\n' >"$symlink_epoch_root/o3kd.env"
if O3K_EPOCH_HELPER_TEST=1 O3K_EPOCH_HELPER_ROOT="$symlink_epoch_root" \
  bash packaging/o3k-sync-storage-epoch unsafe-parent 2>/dev/null; then
  echo 'epoch helper accepted a symlinked parent' >&2
  exit 1
fi
[ "$(cat "$symlink_epoch_root/real-storage/o3k-storage.env")" = 'O3K_STORAGE_AGENT_EPOCH=old' ]
[ "$(cat "$symlink_epoch_root/o3kd.env")" = 'O3K_STORAGE_AGENT_EPOCH=old' ]
rm -rf -- "$symlink_epoch_root"

writable_epoch_parent=$(mktemp -d)
make_epoch_case "$writable_epoch_parent"
chmod 0777 "$writable_epoch_parent/storage"
if O3K_EPOCH_HELPER_TEST=1 O3K_EPOCH_HELPER_ROOT="$writable_epoch_parent" \
  bash packaging/o3k-sync-storage-epoch unsafe-parent 2>/dev/null; then
  echo 'epoch helper accepted a world-writable parent' >&2
  exit 1
fi
chmod 0755 "$writable_epoch_parent/storage"
assert_epoch_unchanged "$writable_epoch_parent"
rm -rf -- "$writable_epoch_parent"

writable_epoch_target=$(mktemp -d)
make_epoch_case "$writable_epoch_target"
chmod 0666 "$writable_epoch_target/storage/o3k-storage.env"
if O3K_EPOCH_HELPER_TEST=1 O3K_EPOCH_HELPER_ROOT="$writable_epoch_target" \
  bash packaging/o3k-sync-storage-epoch unsafe-target 2>/dev/null; then
  echo 'epoch helper accepted a world-writable target' >&2
  exit 1
fi
chmod 0600 "$writable_epoch_target/storage/o3k-storage.env"
assert_epoch_unchanged "$writable_epoch_target"
rm -rf -- "$writable_epoch_target"

hardlink_epoch_target=$(mktemp -d)
make_epoch_case "$hardlink_epoch_target"
ln "$hardlink_epoch_target/storage/o3k-storage.env" \
  "$hardlink_epoch_target/storage/o3k-storage-alias.env"
if O3K_EPOCH_HELPER_TEST=1 O3K_EPOCH_HELPER_ROOT="$hardlink_epoch_target" \
  bash packaging/o3k-sync-storage-epoch unsafe-target 2>/dev/null; then
  echo 'epoch helper accepted a multiply-linked target' >&2
  exit 1
fi
[ "$(cat "$hardlink_epoch_target/storage/o3k-storage.env")" = 'O3K_STORAGE_AGENT_EPOCH=old' ]
[ "$(cat "$hardlink_epoch_target/storage/o3k-storage-alias.env")" = 'O3K_STORAGE_AGENT_EPOCH=old' ]
[ "$(stat -c '%h' "$hardlink_epoch_target/storage/o3k-storage.env")" -eq 2 ]
[ "$(cat "$hardlink_epoch_target/o3kd.env")" = 'O3K_STORAGE_AGENT_EPOCH=old' ]
[ -z "$(find "$hardlink_epoch_target" -maxdepth 2 -name '*.tmp-*' -print -quit)" ]
rm -rf -- "$hardlink_epoch_target"

foreign_epoch_target=$(mktemp -d)
make_epoch_case "$foreign_epoch_target"
chown 65534:65534 "$foreign_epoch_target/storage/o3k-storage.env"
if O3K_EPOCH_HELPER_TEST=1 O3K_EPOCH_HELPER_ROOT="$foreign_epoch_target" \
  bash packaging/o3k-sync-storage-epoch unsafe-target 2>/dev/null; then
  echo 'epoch helper accepted a foreign-owned target' >&2
  exit 1
fi
[ "$(cat "$foreign_epoch_target/storage/o3k-storage.env")" = 'O3K_STORAGE_AGENT_EPOCH=old' ]
[ "$(cat "$foreign_epoch_target/o3kd.env")" = 'O3K_STORAGE_AGENT_EPOCH=old' ]
rm -rf -- "$foreign_epoch_target"

foreign_epoch_parent=$(mktemp -d)
make_epoch_case "$foreign_epoch_parent"
chown 65534:65534 "$foreign_epoch_parent/storage"
if O3K_EPOCH_HELPER_TEST=1 O3K_EPOCH_HELPER_ROOT="$foreign_epoch_parent" \
  bash packaging/o3k-sync-storage-epoch unsafe-parent 2>/dev/null; then
  echo 'epoch helper accepted a foreign-owned parent' >&2
  exit 1
fi
[ "$(cat "$foreign_epoch_parent/storage/o3k-storage.env")" = 'O3K_STORAGE_AGENT_EPOCH=old' ]
[ "$(cat "$foreign_epoch_parent/o3kd.env")" = 'O3K_STORAGE_AGENT_EPOCH=old' ]
rm -rf -- "$foreign_epoch_parent"

symlink_epoch_target=$(mktemp -d)
make_epoch_case "$symlink_epoch_target"
mv "$symlink_epoch_target/storage/o3k-storage.env" "$symlink_epoch_target/storage/o3k-storage-real.env"
ln -s "$symlink_epoch_target/storage/o3k-storage-real.env" "$symlink_epoch_target/storage/o3k-storage.env"
if O3K_EPOCH_HELPER_TEST=1 O3K_EPOCH_HELPER_ROOT="$symlink_epoch_target" \
  bash packaging/o3k-sync-storage-epoch unsafe-target 2>/dev/null; then
  echo 'epoch helper accepted a symlinked target' >&2
  exit 1
fi
[ -L "$symlink_epoch_target/storage/o3k-storage.env" ]
[ "$(cat "$symlink_epoch_target/storage/o3k-storage-real.env")" = 'O3K_STORAGE_AGENT_EPOCH=old' ]
[ "$(cat "$symlink_epoch_target/o3kd.env")" = 'O3K_STORAGE_AGENT_EPOCH=old' ]
rm -rf -- "$symlink_epoch_target"

epoch_change_bin=$(mktemp -d)
cat >"$epoch_change_bin/sync" <<'EOF'
#!/bin/sh
/usr/bin/sync "$@"
if [ "${O3K_EPOCH_TEST_MUTATION:-}" = target ] && [ ! -e "$O3K_EPOCH_TEST_MARKER" ]; then
  : >"$O3K_EPOCH_TEST_MARKER"
  printf 'O3K_STORAGE_AGENT_EPOCH=attacker\n' >"$O3K_EPOCH_TEST_CASE/storage/o3k-storage.env"
elif [ "${O3K_EPOCH_TEST_MUTATION:-}" = parent ] && [ ! -e "$O3K_EPOCH_TEST_MARKER" ]; then
  : >"$O3K_EPOCH_TEST_MARKER"
  mv "$O3K_EPOCH_TEST_CASE/storage" "$O3K_EPOCH_TEST_CASE/storage-real"
  ln -s "$O3K_EPOCH_TEST_CASE/storage-real" "$O3K_EPOCH_TEST_CASE/storage"
fi
EOF
chmod 0755 "$epoch_change_bin/sync"

post_target_epoch=$(mktemp -d)
make_epoch_case "$post_target_epoch"
if PATH="$epoch_change_bin:/usr/bin:/bin" O3K_EPOCH_HELPER_TEST=1 \
  O3K_EPOCH_HELPER_ROOT="$post_target_epoch" O3K_EPOCH_TEST_MUTATION=target \
  O3K_EPOCH_TEST_MARKER="$post_target_epoch/mutated" \
  O3K_EPOCH_TEST_CASE="$post_target_epoch" \
  bash packaging/o3k-sync-storage-epoch staged-change 2>/dev/null; then
  echo 'epoch helper overwrote a target changed during staging' >&2
  exit 1
fi
[ "$(cat "$post_target_epoch/storage/o3k-storage.env")" = 'O3K_STORAGE_AGENT_EPOCH=attacker' ]
[ "$(cat "$post_target_epoch/o3kd.env")" = 'O3K_STORAGE_AGENT_EPOCH=old' ]
[ -z "$(find "$post_target_epoch" -maxdepth 2 -name '*.tmp-*' -print -quit)" ]
rm -rf -- "$post_target_epoch"

post_parent_epoch=$(mktemp -d)
make_epoch_case "$post_parent_epoch"
if PATH="$epoch_change_bin:/usr/bin:/bin" O3K_EPOCH_HELPER_TEST=1 \
  O3K_EPOCH_HELPER_ROOT="$post_parent_epoch" O3K_EPOCH_TEST_MUTATION=parent \
  O3K_EPOCH_TEST_MARKER="$post_parent_epoch/mutated" \
  O3K_EPOCH_TEST_CASE="$post_parent_epoch" \
  bash packaging/o3k-sync-storage-epoch staged-change 2>/dev/null; then
  echo 'epoch helper accepted a parent changed to a symlink during staging' >&2
  exit 1
fi
[ -L "$post_parent_epoch/storage" ]
[ "$(cat "$post_parent_epoch/storage-real/o3k-storage.env")" = 'O3K_STORAGE_AGENT_EPOCH=old' ]
[ "$(cat "$post_parent_epoch/o3kd.env")" = 'O3K_STORAGE_AGENT_EPOCH=old' ]
[ -z "$(find "$post_parent_epoch/storage-real" -maxdepth 1 -name '*.tmp-*' -print -quit)" ]
rm -rf -- "$post_parent_epoch"
rm -rf -- "$epoch_change_bin"

echo 'EA storage epoch helper: PASS'

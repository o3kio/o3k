#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT/packaging/config-env.sh"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT

env_file="$work/o3kd.env"
cat >"$env_file" <<'EOF'
O3K_COMPUTE_CLIENT_CA=/etc/o3k/tls/ca.pem
O3K_COMPUTE_AUTHORIZED_AGENTS=node-a=abcd
O3K_ENROLLMENT_SIGNER=/run/o3k/enrollment-issuer.sock
EOF
before="$(sha256sum "$env_file" | awk '{print $1}')"
o3k_upsert_env_setting "$env_file" O3K_COMPUTE_CLIENT_CA=/etc/o3k/tls/ca.pem
after="$(sha256sum "$env_file" | awk '{print $1}')"
[[ "$before" == "$after" ]]

# A necessary migration replaces the old value in place and keeps the rest of
# the environment file byte-for-byte ordered.
o3k_upsert_env_setting "$env_file" O3K_COMPUTE_CLIENT_CA=/etc/o3k/ea/compute-client-ca.pem
expected="$work/expected.env"
cat >"$expected" <<'EOF'
O3K_COMPUTE_CLIENT_CA=/etc/o3k/ea/compute-client-ca.pem
O3K_COMPUTE_AUTHORIZED_AGENTS=node-a=abcd
O3K_ENROLLMENT_SIGNER=/run/o3k/enrollment-issuer.sock
EOF
cmp -s "$expected" "$env_file"

ledger_digest="$(sha256sum "$env_file" | awk '{print $1}')"
printf 'o3k-config-file-v1\to3kd.env\t%s\n' "$ledger_digest" >"$work/.o3k-config-files"
o3k_verify_config_ledger "$work"
printf '\n# operator edit\n' >>"$env_file"
if o3k_verify_config_ledger "$work"; then
  echo 'modified config unexpectedly passed its ownership ledger' >&2
  exit 1
fi

storage_file="$work/storage/o3k-storage.env"
mkdir -p "$work/storage"
cat >"$storage_file" <<'EOF'
O3K_STORAGE_AGENT_EPOCH=epoch-a
O3K_STORAGE_VOLUME_GROUP=vg-a
EOF
semantic_digest="$(python3 - "$storage_file" <<'PY'
from hashlib import sha256
from pathlib import Path
import sys
p = Path(sys.argv[1])
lines = [b"O3K_STORAGE_AGENT_EPOCH=<epoch>\n" if x.startswith(b"O3K_STORAGE_AGENT_EPOCH=") else x for x in p.read_bytes().splitlines(keepends=True)]
print(sha256(b"".join(lines)).hexdigest())
PY
)"
printf 'o3k-config-file-v2\tstorage/o3k-storage.env\t%s\n' "$semantic_digest" >"$work/.o3k-config-files"
o3k_verify_config_ledger "$work"
sed -i 's/vg-a/vg-edited/' "$storage_file"
if o3k_verify_config_ledger "$work"; then
  echo 'non-epoch target edit unexpectedly passed semantic ledger' >&2
  exit 1
fi

# The storage epoch in the control-plane env is added by the sync helper after
# installation. Its semantic ledger therefore treats the missing value as the
# canonical epoch, while still rejecting unrelated edits.
daemon_digest="$(python3 - "$env_file" <<'PY'
from hashlib import sha256
from pathlib import Path
import sys
p = Path(sys.argv[1])
print(sha256(p.read_bytes() + b"O3K_STORAGE_AGENT_EPOCH=<epoch>\n").hexdigest())
PY
)"
printf 'o3k-config-file-v2\to3kd.env\t%s\n' "$daemon_digest" >"$work/.o3k-config-files"
o3k_verify_config_ledger "$work"
printf 'O3K_STORAGE_AGENT_EPOCH=epoch-a\n' >>"$env_file"
o3k_verify_config_ledger "$work"
printf '\n# operator edit\n' >>"$env_file"
if o3k_verify_config_ledger "$work"; then
  echo 'modified daemon config unexpectedly passed semantic ledger' >&2
  exit 1
fi
sed -i '/# operator edit/d' "$env_file"

compute_file="$work/o3k-compute.env"
cat >"$compute_file" <<'EOF'
O3K_COMPUTE_DATA_DIR=/var/lib/o3k/compute
O3K_COMPUTE_PROFILE=libvirt
EOF
compute_digest="$(python3 - "$compute_file" <<'PY'
from hashlib import sha256
from pathlib import Path
import sys
p = Path(sys.argv[1])
print(sha256(p.read_bytes() + b"O3K_COMPUTE_AGENT_EPOCH=<epoch>\n").hexdigest())
PY
)"
printf 'o3k-config-file-v2\to3k-compute.env\t%s\n' "$compute_digest" >"$work/.o3k-config-files"
o3k_verify_config_ledger "$work"
printf 'O3K_COMPUTE_AGENT_EPOCH=epoch-a\n' >>"$compute_file"
o3k_verify_config_ledger "$work"
sed -i 's/epoch-a/epoch-b/' "$compute_file"
o3k_verify_config_ledger "$work"
case_root="$work/cases"
mkdir "$case_root"
ln -s "$storage_file" "$case_root/symlink.env"
printf 'o3k-config-file-v1\tsymlink.env\t%s\n' "$(sha256sum "$storage_file" | awk '{print $1}')" >"$case_root/.o3k-config-files"
if o3k_verify_config_ledger "$case_root"; then
  echo 'symlink ledger target unexpectedly passed' >&2
  exit 1
fi
printf 'o3k-config-file-v1\to3kd.env\t%s\n' "$ledger_digest" >>"$case_root/.o3k-config-files"
duplicate_root="$work/duplicate"
mkdir "$duplicate_root"
cp "$env_file" "$duplicate_root/o3kd.env"
printf 'o3k-config-file-v1\to3kd.env\t%s\n' "$(sha256sum "$duplicate_root/o3kd.env" | awk '{print $1}')" >"$duplicate_root/.o3k-config-files"
printf 'o3k-config-file-v1\to3kd.env\t%s\n' "$ledger_digest" >>"$duplicate_root/.o3k-config-files"
if o3k_verify_config_ledger "$duplicate_root"; then
  echo 'duplicate ledger entry unexpectedly passed' >&2
  exit 1
fi

# Strict ledger grammar and containment: malformed, duplicate, traversal,
# absolute, escaped, dot, missing, symlinked, and malformed-epoch rows must all
# fail closed without changing target state.
matrix="$work/ledger-matrix"
mkdir -p "$matrix"
reset_ledger_case() {
  local name="$1" root="$matrix/$1"
  rm -rf -- "$root"
  mkdir -p "$root/storage"
  printf 'O3K_DATA_DIR=/var/lib/o3k\n' >"$root/o3kd.env"
  printf 'O3K_STORAGE_AGENT_EPOCH=epoch-a\n' >"$root/storage/o3k-storage.env"
  local env_digest storage_digest
  env_digest="$(sha256sum "$root/o3kd.env" | awk '{print $1}')"
  storage_digest="$(python3 - "$root/storage/o3k-storage.env" <<'PY'
from hashlib import sha256
from pathlib import Path
import sys
path = Path(sys.argv[1])
print(sha256(b"O3K_STORAGE_AGENT_EPOCH=<epoch>\n").hexdigest())
PY
)"
  printf 'o3k-config-file-v1\to3kd.env\t%s\no3k-config-file-v2\tstorage/o3k-storage.env\t%s\n' \
    "$env_digest" "$storage_digest" >"$root/.o3k-config-files"
}
expect_ledger_reject() {
  local name="$1"
  local root="$matrix/$name"
  if o3k_verify_config_ledger "$root" >/dev/null 2>&1; then
    echo "invalid ledger unexpectedly passed: $name" >&2
    exit 1
  fi
}

reset_ledger_case valid-matrix
o3k_verify_config_ledger "$matrix/valid-matrix"
o3k_config_ledger_has_entry "$matrix/valid-matrix" o3kd.env
if o3k_config_ledger_has_entry "$matrix/valid-matrix" missing.env; then
  echo 'ledger row lookup unexpectedly found a missing row' >&2
  exit 1
fi
if o3k_config_ledger_has_entry "$matrix/valid-matrix" $'o3kd.env\textra'; then
  echo 'ledger row lookup accepted a tab-containing key' >&2
  exit 1
fi

reset_ledger_case malformed-row
printf 'not-a-ledger-row\n' >>"$matrix/malformed-row/.o3k-config-files"
expect_ledger_reject malformed-row

reset_ledger_case unknown-marker
printf 'o3k-config-file-v3\to3kd.env\t%s\n' \
  "$(printf '%064d' 0)" >>"$matrix/unknown-marker/.o3k-config-files"
expect_ledger_reject unknown-marker

reset_ledger_case extra-column
printf 'o3k-config-file-v1\to3kd.env\t%s\textra\n' \
  "$(printf '%064d' 0)" >>"$matrix/extra-column/.o3k-config-files"
expect_ledger_reject extra-column

reset_ledger_case malformed-digest
printf 'o3k-config-file-v1\to3kd.env\tABCDEF\n' >>"$matrix/malformed-digest/.o3k-config-files"
expect_ledger_reject malformed-digest

reset_ledger_case absolute-path
printf 'o3k-config-file-v1\t/etc/passwd\t%s\n' \
  "$(printf '%064d' 0)" >>"$matrix/absolute-path/.o3k-config-files"
expect_ledger_reject absolute-path

reset_ledger_case traversal-path
printf 'o3k-config-file-v1\t../outside\t%s\n' \
  "$(printf '%064d' 0)" >>"$matrix/traversal-path/.o3k-config-files"
expect_ledger_reject traversal-path

reset_ledger_case dot-path
printf 'o3k-config-file-v1\t./o3kd.env\t%s\n' \
  "$(printf '%064d' 0)" >>"$matrix/dot-path/.o3k-config-files"
expect_ledger_reject dot-path

reset_ledger_case backslash-path
printf 'o3k-config-file-v1\tstorage\\o3k-storage.env\t%s\n' \
  "$(printf '%064d' 0)" >>"$matrix/backslash-path/.o3k-config-files"
expect_ledger_reject backslash-path

reset_ledger_case absent-target
printf 'o3k-config-file-v1\tabsent.env\t%s\n' \
  "$(printf '%064d' 0)" >>"$matrix/absent-target/.o3k-config-files"
expect_ledger_reject absent-target

reset_ledger_case directory-target
mkdir -p "$matrix/directory-target/adir"
printf 'o3k-config-file-v1\tadir\t%s\n' \
  "$(printf '%064d' 0)" >>"$matrix/directory-target/.o3k-config-files"
expect_ledger_reject directory-target

reset_ledger_case symlink-target
printf 'outside\n' >"$matrix/symlink-target/outside"
ln -s outside "$matrix/symlink-target/link.env"
printf 'o3k-config-file-v1\tlink.env\t%s\n' \
  "$(sha256sum "$matrix/symlink-target/outside" | awk '{print $1}')" \
  >>"$matrix/symlink-target/.o3k-config-files"
expect_ledger_reject symlink-target

reset_ledger_case symlink-parent
mkdir -p "$matrix/symlink-parent/outside"
printf 'nested\n' >"$matrix/symlink-parent/outside/file.env"
ln -s outside "$matrix/symlink-parent/subdir"
printf 'o3k-config-file-v1\tsubdir/file.env\t%s\n' \
  "$(sha256sum "$matrix/symlink-parent/outside/file.env" | awk '{print $1}')" \
  >>"$matrix/symlink-parent/.o3k-config-files"
expect_ledger_reject symlink-parent

reset_ledger_case symlink-ledger
rm -- "$matrix/symlink-ledger/.o3k-config-files"
printf 'outside\n' >"$matrix/symlink-ledger/outside-ledger"
ln -s outside-ledger "$matrix/symlink-ledger/.o3k-config-files"
expect_ledger_reject symlink-ledger

reset_ledger_case nonregular-ledger
rm -- "$matrix/nonregular-ledger/.o3k-config-files"
mkdir "$matrix/nonregular-ledger/.o3k-config-files"
expect_ledger_reject nonregular-ledger

rm -rf -- "$matrix/symlink-root"
ln -s valid-matrix "$matrix/symlink-root"
expect_ledger_reject symlink-root

reset_ledger_case non-directory-root
rm -rf -- "$matrix/non-directory-root"
printf 'not-a-directory\n' >"$matrix/non-directory-root"
expect_ledger_reject non-directory-root

reset_ledger_case v2-nonvolatile
sed -i 's/^o3k-config-file-v1\to3kd.env/o3k-config-file-v2\to3kd.env/' \
  "$matrix/v2-nonvolatile/.o3k-config-files"
expect_ledger_reject v2-nonvolatile

reset_ledger_case v2-malformed-epoch
printf 'O3K_STORAGE_AGENT_EPOCH=bad value\n' >"$matrix/v2-malformed-epoch/storage/o3k-storage.env"
expect_ledger_reject v2-malformed-epoch

reset_ledger_case v2-duplicate-epoch
printf 'O3K_STORAGE_AGENT_EPOCH=epoch-a\nO3K_STORAGE_AGENT_EPOCH=epoch-b\n' \
  >"$matrix/v2-duplicate-epoch/storage/o3k-storage.env"
expect_ledger_reject v2-duplicate-epoch

reset_ledger_case v2-absent-epoch
printf 'O3K_STORAGE_VOLUME_GROUP=vg-a\n' >"$matrix/v2-absent-epoch/storage/o3k-storage.env"
expect_ledger_reject v2-absent-epoch

# Atomic stdin publication never follows symlinks, never overwrites
# non-regular targets, leaves no sibling temporary, and applies the final mode.
atomic_root="$work/atomic-publication"
mkdir -p "$atomic_root"
printf 'first\n' | o3k_publish_stdin_atomic "$atomic_root/env" 0640
[[ "$(cat "$atomic_root/env")" == 'first' ]]
[[ "$(stat -c '%a' "$atomic_root/env")" == 640 ]]
[[ -z "$(find "$atomic_root" -maxdepth 1 -name 'env.tmp-*' -print -quit)" ]]
ln -s missing-target "$atomic_root/link"
if printf 'bad\n' | o3k_publish_stdin_atomic "$atomic_root/link" 0600 >/dev/null 2>&1; then
  echo 'atomic stdin publication followed a dangling symlink target' >&2
  exit 1
fi
[[ -L "$atomic_root/link" && ! -e "$atomic_root/link" ]]
mkdir "$atomic_root/directory"
if printf 'bad\n' | o3k_publish_stdin_atomic "$atomic_root/directory" 0600 >/dev/null 2>&1; then
  echo 'atomic stdin publication replaced a directory target' >&2
  exit 1
fi
[[ -d "$atomic_root/directory" ]]
[[ -z "$(find "$atomic_root" -maxdepth 1 -name '*.tmp-*' -print -quit)" ]]

ln -s env "$atomic_root/env-link"
if printf 'bad\n' | o3k_publish_stdin_atomic "$atomic_root/env-link" 0600 >/dev/null 2>&1; then
  echo 'atomic stdin publication followed a symlink to a regular file' >&2
  exit 1
fi
[[ -L "$atomic_root/env-link" && "$(cat "$atomic_root/env")" == 'first' ]]

# Environment upsert rejects symlink targets and duplicate keys without
# changing the target bytes or leaving a temporary.
ln -s "$env_file" "$work/symlink.env"
before_link="$(sha256sum "$env_file" | awk '{print $1}')"
if o3k_upsert_env_setting "$work/symlink.env" O3K_COMPUTE_CLIENT_CA=/etc/o3k/tls/ca.pem 2>/dev/null; then
  echo 'environment upsert followed a symlink target' >&2
  exit 1
fi
[[ "$(sha256sum "$env_file" | awk '{print $1}')" == "$before_link" ]]
duplicate_env="$work/duplicate.env"
printf 'KEY=one\nKEY=two\n' >"$duplicate_env"
duplicate_before="$(sha256sum "$duplicate_env" | awk '{print $1}')"
if o3k_upsert_env_setting "$duplicate_env" KEY=three 2>/dev/null; then
  echo 'environment upsert accepted duplicate keys' >&2
  exit 1
fi
[[ "$(sha256sum "$duplicate_env" | awk '{print $1}')" == "$duplicate_before" ]]
[[ -z "$(find "$work" -maxdepth 1 -name '*.tmp-*' -print -quit)" ]]

# Publication boundaries reject unsafe parent chains and target posture before
# and after staging, preserving existing bytes and leaving no temporary.
publish_safety="$work/publish-safety"
mkdir -p "$publish_safety/real" "$publish_safety/unsafe-parent" "$publish_safety/upsert-real"
ln -s "$publish_safety/real" "$publish_safety/link-parent"
printf 'keep\n' >"$publish_safety/real/through-link"
ln -s "$publish_safety/real" "$publish_safety/upsert-link"
printf 'KEY=keep\n' >"$publish_safety/upsert-real/env"

if printf 'new\n' | o3k_publish_stdin_atomic "$publish_safety/link-parent/file" 0600 >/dev/null 2>&1; then
  echo 'atomic stdin publication accepted a symlinked parent' >&2
  exit 1
fi
[[ ! -e "$publish_safety/real/file" && "$(cat "$publish_safety/real/through-link")" == 'keep' ]]

chmod 0777 "$publish_safety/unsafe-parent"
if printf 'new\n' | o3k_publish_stdin_atomic "$publish_safety/unsafe-parent/file" 0600 >/dev/null 2>&1; then
  echo 'atomic stdin publication accepted a world-writable parent' >&2
  exit 1
fi
[[ ! -e "$publish_safety/unsafe-parent/file" ]]

printf 'old\n' >"$publish_safety/world-target"
chmod 0666 "$publish_safety/world-target"
if printf 'new\n' | o3k_publish_stdin_atomic "$publish_safety/world-target" 0600 >/dev/null 2>&1; then
  echo 'atomic stdin publication accepted a world-writable target' >&2
  exit 1
fi
[[ "$(cat "$publish_safety/world-target")" == 'old' && "$(stat -c '%a' "$publish_safety/world-target")" == 666 ]]

printf 'old\n' >"$publish_safety/hardlink-target"
ln "$publish_safety/hardlink-target" "$publish_safety/hardlink-alias"
if printf 'new\n' | o3k_publish_stdin_atomic "$publish_safety/hardlink-target" 0600 >/dev/null 2>&1; then
  echo 'atomic stdin publication accepted a multiply-linked target' >&2
  exit 1
fi
[[ "$(cat "$publish_safety/hardlink-target")" == 'old' ]]
[[ "$(cat "$publish_safety/hardlink-alias")" == 'old' ]]
[[ "$(stat -c '%h' "$publish_safety/hardlink-target")" == 2 ]]

if [[ $EUID -eq 0 ]]; then
  mkdir "$publish_safety/foreign-parent"
  chown 65534:65534 "$publish_safety/foreign-parent"
  if printf 'new\n' | o3k_publish_stdin_atomic "$publish_safety/foreign-parent/file" 0600 >/dev/null 2>&1; then
    echo 'atomic stdin publication accepted a foreign-owned parent' >&2
    exit 1
  fi
  [[ ! -e "$publish_safety/foreign-parent/file" ]]
  printf 'foreign\n' >"$publish_safety/foreign-target"
  chown 65534:65534 "$publish_safety/foreign-target"
  if printf 'new\n' | o3k_publish_stdin_atomic "$publish_safety/foreign-target" 0600 >/dev/null 2>&1; then
    echo 'atomic stdin publication accepted a foreign-owned target' >&2
    exit 1
  fi
  [[ "$(cat "$publish_safety/foreign-target")" == 'foreign' ]]
fi

# A target replaced while stdin is still staging must not be overwritten.
post_target="$publish_safety/post-target"
printf 'original\n' >"$post_target"
mkfifo "$publish_safety/target-gate"
o3k_publish_stdin_atomic "$post_target" 0644 <"$publish_safety/target-gate" \
  >"$work/post-target.out" 2>&1 &
publisher_pid=$!
exec 8>"$publish_safety/target-gate"
for ((attempt = 0; attempt < 500; attempt++)); do
  if compgen -G "$post_target.tmp-*" >/dev/null; then
    break
  fi
  sleep 0.01
done
compgen -G "$post_target.tmp-*" >/dev/null || {
  echo 'target-change publication test did not reach staging' >&2
  exec 8>&-
  exit 1
}
printf 'intruder\n' >"$post_target"
exec 8>&-
if wait "$publisher_pid"; then
  echo 'atomic stdin publication overwrote a target changed during staging' >&2
  exit 1
fi
[[ "$(cat "$post_target")" == 'intruder' ]]
[[ -z "$(find "$publish_safety" -maxdepth 1 -name 'post-target.tmp-*' -print -quit)" ]]

# Replacing an existing parent directory with a symlink during staging must
# fail closed and never publish into the relocated directory.
post_parent="$publish_safety/post-parent"
mkdir "$post_parent"
mkfifo "$publish_safety/parent-gate"
o3k_publish_stdin_atomic "$post_parent/file" 0600 <"$publish_safety/parent-gate" \
  >"$work/post-parent.out" 2>&1 &
publisher_pid=$!
exec 8>"$publish_safety/parent-gate"
for ((attempt = 0; attempt < 500; attempt++)); do
  if compgen -G "$post_parent/file.tmp-*" >/dev/null; then
    break
  fi
  sleep 0.01
done
compgen -G "$post_parent/file.tmp-*" >/dev/null || {
  echo 'parent-change publication test did not reach staging' >&2
  exec 8>&-
  exit 1
}
mv "$post_parent" "$publish_safety/post-parent-real"
ln -s "$publish_safety/post-parent-real" "$post_parent"
exec 8>&-
if wait "$publisher_pid"; then
  echo 'atomic stdin publication accepted a parent changed to a symlink during staging' >&2
  exit 1
fi
[[ -L "$post_parent" && ! -e "$publish_safety/post-parent-real/file" ]]

if o3k_upsert_env_setting "$publish_safety/upsert-link/env" KEY=updated 2>/dev/null; then
  echo 'environment upsert accepted a symlinked parent' >&2
  exit 1
fi
[[ "$(cat "$publish_safety/upsert-real/env")" == 'KEY=keep' ]]

mkdir "$publish_safety/upsert-unsafe-parent"
printf 'KEY=keep\n' >"$publish_safety/upsert-unsafe-parent/env"
chmod 0777 "$publish_safety/upsert-unsafe-parent"
if o3k_upsert_env_setting "$publish_safety/upsert-unsafe-parent/env" KEY=updated 2>/dev/null; then
  echo 'environment upsert accepted a world-writable parent' >&2
  exit 1
fi
[[ "$(cat "$publish_safety/upsert-unsafe-parent/env")" == 'KEY=keep' ]]

printf 'KEY=keep\n' >"$publish_safety/upsert-world.env"
chmod 0666 "$publish_safety/upsert-world.env"
if o3k_upsert_env_setting "$publish_safety/upsert-world.env" KEY=updated 2>/dev/null; then
  echo 'environment upsert accepted a world-writable target' >&2
  exit 1
fi
[[ "$(cat "$publish_safety/upsert-world.env")" == 'KEY=keep' ]]

printf 'KEY=keep\n' >"$publish_safety/upsert-hardlink.env"
ln "$publish_safety/upsert-hardlink.env" "$publish_safety/upsert-hardlink-alias.env"
if o3k_upsert_env_setting "$publish_safety/upsert-hardlink.env" KEY=updated 2>/dev/null; then
  echo 'environment upsert accepted a multiply-linked target' >&2
  exit 1
fi
[[ "$(cat "$publish_safety/upsert-hardlink.env")" == 'KEY=keep' ]]
[[ "$(cat "$publish_safety/upsert-hardlink-alias.env")" == 'KEY=keep' ]]
[[ "$(stat -c '%h' "$publish_safety/upsert-hardlink.env")" == 2 ]]

if [[ $EUID -eq 0 ]]; then
  printf 'KEY=keep\n' >"$publish_safety/upsert-foreign.env"
  chown 65534:65534 "$publish_safety/upsert-foreign.env"
  if o3k_upsert_env_setting "$publish_safety/upsert-foreign.env" KEY=updated 2>/dev/null; then
    echo 'environment upsert accepted a foreign-owned target' >&2
    exit 1
  fi
  [[ "$(cat "$publish_safety/upsert-foreign.env")" == 'KEY=keep' ]]
fi
[[ -z "$(find "$publish_safety" -name '*.tmp-*' -print -quit)" ]]

echo 'Configuration environment migration contract: PASS'

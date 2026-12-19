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

echo 'Configuration environment migration contract: PASS'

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

echo 'Configuration environment migration contract: PASS'

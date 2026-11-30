#!/usr/bin/env bash
set -Eeuo pipefail
if [[ "$EUID" != 0 ]]; then
  command -v sudo >/dev/null || { echo "this test requires root or sudo" >&2; exit 2; }
  exec sudo -- "$0" "$@"
fi
ROOT=$(mktemp -d)
trap 'rm -rf -- "$ROOT"' EXIT
mkdir -p "$ROOT/storage"
identity="$ROOT/installation-identity.json"
printf '%s\n' '{"payload":{"installation_id":"11111111-1111-4111-8111-111111111111"},"verification_key":"00","signature":"00"}' >"$identity"
printf secret >"$ROOT/storage/ownership.key"
chmod 600 "$ROOT/storage/ownership.key"
cat >"$ROOT/storage/o3k-storage.env" <<EOF
O3K_STORAGE_VOLUME_GROUP=vg-test
O3K_STORAGE_THIN_POOL=pool-test
O3K_STORAGE_NAMESPACE=namespace-test
O3K_STORAGE_OWNERSHIP_KEY_FILE=$ROOT/storage/ownership.key
O3K_STORAGE_INSTALLATION_ID_FILE=$identity
EOF
sha_identity=$(sha256sum "$identity" | awk '{print $1}')
sha_key=$(sha256sum "$ROOT/storage/ownership.key" | awk '{print $1}')
sudo chown root:root "$ROOT/storage/ownership.key"
sha_env=$(sha256sum "$ROOT/storage/o3k-storage.env" | awk '{print $1}')
{
  printf 'o3k-config-file-v1\tinstallation-identity.json\t%s\n' "$sha_identity"
  printf 'o3k-config-file-v1\tstorage/ownership.key\t%s\n' "$sha_key"
  printf 'o3k-config-file-v1\tstorage/o3k-storage.env\t%s\n' "$sha_env"
} >"$ROOT/.o3k-config-files"
source packaging/ea-storage-admission.sh
o3k_check_storage_admission existing "$ROOT" vg-test pool-test namespace-test
echo "nested identity envelope accepted"
python3 - "$identity" <<'PY'
import json, sys
path = sys.argv[1]
value = json.load(open(path))
value["installation_id"] = value["payload"].pop("installation_id")
json.dump(value, open(path, "w"))
PY
identity_digest=$(sha256sum "$identity" | awk '{print $1}')
python3 - "$ROOT/.o3k-config-files" "$identity_digest" <<'PY'
from pathlib import Path
import sys
ledger = Path(sys.argv[1])
lines = ledger.read_text().splitlines()
updated = []
for line in lines:
    fields = line.split("\t")
    if len(fields) == 3 and fields[0] == "o3k-config-file-v1" and fields[1] == "installation-identity.json":
        fields[2] = sys.argv[2]
        line = "\t".join(fields)
    updated.append(line)
ledger.write_text("\n".join(updated) + "\n")
PY
if o3k_check_storage_admission existing "$ROOT" vg-test pool-test namespace-test 2>/dev/null; then
  echo "top-level identity envelope was accepted" >&2
  exit 1
fi
echo "top-level identity envelope rejected"

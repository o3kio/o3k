#!/usr/bin/env bash
# Sourced by install.sh; this is the authoritative pre-LVM storage admission
# boundary. Arguments: mode config-dir selected-vg selected-pool namespace.
o3k_check_storage_admission() {
  local mode="$1" root="$2" vg="$3" pool="$4" namespace="$5" path
  if [[ "$mode" == fresh ]]; then
    for path in "$root/installation-identity.json" "$root/storage/ownership.key" "$root/storage/o3k-storage.env"; do
      [[ -e "$path" || -L "$path" ]] && { echo "pre-existing storage identity transaction blocks fresh admission: $path" >&2; return 2; }
    done
    return 0
  fi
  for path in "$root/installation-identity.json" "$root/storage/ownership.key" "$root/storage/o3k-storage.env" "$root/.o3k-config-files"; do
    [[ -f "$path" && ! -L "$path" ]] || { echo "incomplete storage ownership state: $path" >&2; return 2; }
  done
  key_posture="$(stat -c '%u:%g:%a' "$root/storage/ownership.key" 2>/dev/null)"
  if [[ "${O3K_STORAGE_ADMISSION_TEST_OWNER:-0}" == 1 ]]; then
    [[ "$key_posture" == "$(id -u):$(id -g):600" ]] || return 2
  else
    [[ "$key_posture" == 0:0:600 ]] || return 2
  fi
  python3 - "$root/installation-identity.json" "$root/.o3k-config-files" "$root" "$vg" "$pool" "$namespace" <<'PY'
import hashlib, json, pathlib, sys
identity = pathlib.Path(sys.argv[1])
ledger = pathlib.Path(sys.argv[2])
root = pathlib.Path(sys.argv[3])
vg, pool, namespace = sys.argv[4:7]
try:
    value = json.loads(identity.read_text())
except (OSError, ValueError) as error:
    raise SystemExit(f'malformed installation identity: {error}')
if not isinstance(value, dict) or not isinstance(value.get('installation_id'), str) or not value['installation_id']:
    raise SystemExit('installation identity lacks installation_id')
env = (root / 'storage/o3k-storage.env').read_text().splitlines()
expected = {
    'O3K_STORAGE_VOLUME_GROUP': vg,
    'O3K_STORAGE_THIN_POOL': pool,
    'O3K_STORAGE_NAMESPACE': namespace,
    'O3K_STORAGE_OWNERSHIP_KEY_FILE': str(root / 'storage/ownership.key'),
    'O3K_STORAGE_INSTALLATION_ID_FILE': str(identity),
}
for key, expected_value in expected.items():
    if f'{key}={expected_value}' not in env:
        raise SystemExit(f'storage binding mismatch: {key}')
rows = {}
for line in ledger.read_text().splitlines():
    parts = line.split('\t')
    if len(parts) == 3 and parts[0] == 'o3k-config-file-v1': rows[parts[1]] = parts[2]
for rel in ('installation-identity.json', 'storage/ownership.key', 'storage/o3k-storage.env'):
    if rows.get(rel) != hashlib.sha256((root / rel).read_bytes()).hexdigest():
        raise SystemExit(f'ledger mismatch: {rel}')
PY
}

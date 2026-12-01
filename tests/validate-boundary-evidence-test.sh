#!/usr/bin/env bash
set -Eeuo pipefail
root="$(mktemp -d)"
trap 'rm -rf "$root"' EXIT
printf x >"$root/state-before-retry.tgz"
printf x >"$root/state-after-retry.tgz"
cat >"$root/status" <<'EOF'
first_status=97
retry_status=0
result=PASS
EOF
python3 - "$root/post-retry-snapshot.json" <<'PY'
import hashlib, json, sys
rows=["1|bootstrap|aa|t", "2|storage|bb|t"]
json.dump({"artifact_sha256":"a"*64,"source_sha":"b"*40,"tree_id":"c"*40,
 "transaction":{"artifact_sha256":"a"*64,"phase":"complete"},
 "migrations":{"status":"complete","applied":rows,"digest_sha256":hashlib.sha256("\n".join(rows).encode()).hexdigest()},
 "services":{"status":"pass"},"readiness":{"status":"pass"},
 "storage_ownership":{"status":"pass","foreign_resources_unchanged":True,"volume_group":"vg","thin_pool":"pool"}},open(sys.argv[1],"w"))
PY
python3 tests/validate-boundary-evidence.py "$root"
python3 - "$root/post-retry-snapshot.json" <<'PY'
import json, sys
p=sys.argv[1]; d=json.load(open(p)); d["migrations"]["digest_sha256"]="0"; json.dump(d,open(p,"w"))
PY
if python3 tests/validate-boundary-evidence.py "$root"; then
  echo 'validator accepted a migration digest mismatch' >&2; exit 1
fi
echo 'boundary evidence validator tests: PASS'

#!/usr/bin/env bash
set -Eeuo pipefail
guest_script="$(dirname "$0")/ea-installer-boundary-guest.sh"
grep -q 'validation_status=99' "$guest_script"
grep -q 'if \[\[ "\$validation_status" == 0 \]\]' "$guest_script"
if grep -A12 'expected_disposition.*clean_rebuild_required' "$guest_script" | grep -q 'if \[\[ "\$retry_status" == 0 \]\]'; then
  echo 'clean-rebuild branch must use validator result, not expected installer exit status' >&2
  exit 1
fi
root="$(mktemp -d)"
trap 'rm -rf "$root"' EXIT
artifact_sha="$(printf 'a%.0s' {1..64})"
printf '%s\n' "$artifact_sha" >"$root/artifact.sha256"
printf '%s\n' "$artifact_sha" >"$root/guest-artifact.sha256"
printf 'foreign-lvm-and-database-state\n' >"$root/foreign-before.txt"
cp "$root/foreign-before.txt" "$root/foreign-after.txt"
printf x >"$root/state-before-retry.tgz"
printf x >"$root/state-after-retry.tgz"
cat >"$root/state-before-retry.txt" <<'EOF'
transaction_contents_begin
o3k-install-transaction-v1 prefix=/usr/local
artifact_sha256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
profile=o3k-early-access-v1 authority=installation-local
storage_vg=vg
storage_thin_pool=pool
phase=payload
path=bin/o3kd
path=share/o3k/o3k-enrollment-issuer@.service
transaction_contents_end
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa /etc/o3k/installation-identity.json
bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb /etc/o3k/storage/ownership.key
dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd /etc/o3k/storage/o3k-storage.env
EOF
cat >"$root/state-after-retry.txt" <<'EOF'
absent /usr/local/share/o3k/.o3k-install-transaction
present /usr/local/share/o3k/.o3k-installed
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa /etc/o3k/installation-identity.json
bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb /etc/o3k/storage/ownership.key
dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd /etc/o3k/storage/o3k-storage.env
observed_manifest_source_commit=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
observed_statement_tree_id=cccccccccccccccccccccccccccccccccccccccc
manifest_sha256=eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee
observed_installation_id=install-test
expected_storage_tag=o3k_storage_test
expected_pool_tag=o3k_pool_test
EOF
cat >"$root/status" <<'EOF'
first_status=97
retry_status=0
result=PASS
EOF
python3 - "$root/post-retry-snapshot.json" <<'PY'
import hashlib, json, sys
rows=["1|bootstrap|aa|t", "2|storage|bb|t"]
json.dump({"artifact_sha256":"a"*64,"source_sha":"b"*40,"tree_id":"c"*40,
 "bundle_manifest_sha256":"e"*64,
 "transaction":{"artifact_sha256":"a"*64,"profile":"o3k-early-access-v1 authority=installation-local","prefix":"/usr/local","storage_vg":"vg","storage_thin_pool":"pool","phase":"payload","paths":["bin/o3kd","share/o3k/o3k-enrollment-issuer@.service"]},
 "migrations":{"status":"complete","applied":rows,"digest_sha256":hashlib.sha256("\n".join(rows).encode()).hexdigest()},
 "services":{"status":"pass"},"readiness":{"status":"pass"},
 "storage_ownership":{"status":"pass","foreign_resources_unchanged":True,"volume_group":"vg","thin_pool":"pool","vg_tags":"o3k_storage_test","pool_tags":"o3k_pool_test"}},open(sys.argv[1],"w"))
PY
validate() {
  python3 tests/validate-boundary-evidence.py "$root" "$artifact_sha" \
    "$root/foreign-before.txt" "$root/artifact.sha256" "$root/guest-artifact.sha256"
}
validate
cp "$root/post-retry-snapshot.json" "$root/post-retry-snapshot.original"
python3 - "$root/post-retry-snapshot.json" <<'PY'
import json, sys
p=sys.argv[1]; d=json.load(open(p)); d["transaction"]["paths"]=["/etc/shadow"]; json.dump(d,open(p,"w"))
PY
if validate; then
  echo 'validator accepted an unowned absolute transaction path' >&2; exit 1
fi
python3 - "$root/post-retry-snapshot.json" <<'PY'
import json, sys
p=sys.argv[1]; d=json.load(open(p)); d["transaction"]["paths"]=["../etc/passwd"]; json.dump(d,open(p,"w"))
PY
if validate; then
  echo 'validator accepted a transaction path traversal' >&2; exit 1
fi
cp "$root/post-retry-snapshot.original" "$root/post-retry-snapshot.json"
cp "$root/state-before-retry.txt" "$root/state-before-retry.original"
cp "$root/state-after-retry.txt" "$root/state-after-retry.original"
python3 - "$root/state-before-retry.txt" <<'PY'
import pathlib, sys
p=pathlib.Path(sys.argv[1]); value=p.read_text()
for path in ("/etc/o3k/installation-identity.json", "/etc/o3k/storage/ownership.key", "/etc/o3k/storage/o3k-storage.env"):
    import re
    value=re.sub(r"^[a-f0-9]{64} ("+re.escape(path)+r")$", r"absent \1", value, flags=re.M)
p.write_text(value)
PY
validate
cp "$root/state-before-retry.original" "$root/state-before-retry.txt"
python3 - "$root/state-after-retry.txt" <<'PY'
import pathlib, sys
p=pathlib.Path(sys.argv[1]); value=p.read_text()
value=value.replace("a"*64+" /etc/o3k/installation-identity.json", "f"*64+" /etc/o3k/installation-identity.json")
p.write_text(value)
PY
if validate; then
  echo 'validator accepted changed already-published installation identity' >&2; exit 1
fi
cp "$root/state-after-retry.original" "$root/state-after-retry.txt"
printf 'foreign state changed\n' >"$root/foreign-after.txt"
if validate; then
  echo 'validator accepted changed foreign-state evidence' >&2; exit 1
fi
cp "$root/foreign-before.txt" "$root/foreign-after.txt"
printf '%064d\n' 0 >"$root/guest-artifact.sha256"
if validate; then
  echo 'validator accepted a guest artifact digest mismatch' >&2; exit 1
fi
printf '%s\n' "$artifact_sha" >"$root/guest-artifact.sha256"
python3 - "$root/post-retry-snapshot.json" <<'PY'
import json, sys
p=sys.argv[1]; d=json.load(open(p)); d["migrations"]["digest_sha256"]="0"; json.dump(d,open(p,"w"))
PY
if validate; then
  echo 'validator accepted a migration digest mismatch' >&2; exit 1
fi
python3 - "$root/post-retry-snapshot.json" <<'PY'
import json, sys
p=sys.argv[1]; d=json.load(open(p)); d["migrations"]["digest_sha256"] = __import__('hashlib').sha256("\n".join(sorted(d["migrations"]["applied"])).encode()).hexdigest(); d["source_sha"] = "d"*40; json.dump(d,open(p,"w"))
PY
if validate; then
  echo 'validator accepted a source revision mismatch' >&2; exit 1
fi
python3 - "$root/post-retry-snapshot.json" <<'PY'
import json, sys
p=sys.argv[1]; d=json.load(open(p)); d["source_sha"] = "b"*40; d["storage_ownership"]["pool_tags"] = "o3k_pool_wrong"; json.dump(d,open(p,"w"))
PY
if validate; then
  echo 'validator accepted an ownership tag mismatch' >&2; exit 1
fi
python3 - "$root/post-retry-snapshot.json" <<'PY'
import hashlib, json, sys
p=sys.argv[1]; d=json.load(open(p)); rows=d["migrations"]["applied"]; d["migrations"]["digest_sha256"]=hashlib.sha256("\n".join(sorted(rows)).encode()).hexdigest(); d["source_sha"]="b"*40; d["storage_ownership"]["vg_tags"]="o3k_storage_test"; d["storage_ownership"]["pool_tags"]="o3k_pool_test"; json.dump(d,open(p,"w"))
PY
validate
sed -i 's/^bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb \/etc\/o3k\/storage\/ownership.key$/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee \/etc\/o3k\/storage\/ownership.key/' "$root/state-after-retry.txt"
if validate; then
  echo 'validator accepted changed ownership key continuity' >&2; exit 1
fi
sed -i 's/^eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee \/etc\/o3k\/storage\/ownership.key$/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb \/etc\/o3k\/storage\/ownership.key/' "$root/state-after-retry.txt"
sed -i 's/storage_vg=vg/storage_vg=foreign/' "$root/state-before-retry.txt"
if validate; then
  echo 'validator accepted a mismatched interrupted transaction tuple' >&2; exit 1
fi
echo 'boundary evidence validator tests: PASS'

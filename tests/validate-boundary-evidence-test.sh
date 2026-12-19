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
python3 - "$root/state-before-retry.txt" "$root/state-after-retry.txt" "$root/post-retry-snapshot.json" <<'PYFIXTURE'
import hashlib, json, pathlib, sys
before_path, after_path, snapshot_path = map(pathlib.Path, sys.argv[1:4])
artifact = "a" * 64
installation_id = "11111111-1111-4111-8111-111111111111"
site_id = "22222222-2222-4222-8222-222222222222"
transaction_id = "c" * 64
expected_storage = "o3k_storage_" + "1" * 64
expected_pool = "o3k_pool_" + "2" * 64
tx_tag = "o3k_tx_" + transaction_id
inst_tag = "o3k_inst_" + hashlib.sha256(installation_id.encode()).hexdigest()
pv_uuid = "aAAAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAAAA"
vg_uuid = "bBBBBB-BBBB-BBBB-BBBB-BBBB-BBBB-BBBBBB"
pool_uuid = "cCCCCC-CCCC-CCCC-CCCC-CCCC-CCCC-CCCCCC"
before = """transaction_contents_begin
o3k-install-transaction-v1 prefix=/usr/local
artifact_sha256=%s
profile=o3k-early-access-v1 authority=installation-local
storage_vg=vg
storage_thin_pool=pool
phase=payload
path=bin/o3kd
path=share/o3k/o3k-enrollment-issuer@.service
path=/etc/o3k/storage/o3k-storage-scope-v1.json
transaction_contents_end
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa /etc/o3k/installation-identity.json
bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb /etc/o3k/storage/ownership.key
dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd /etc/o3k/storage/o3k-storage.env
""" % artifact
identity = {
    "payload": {
        "format": "o3k-installation-identity-v1",
        "profile": "early-access-v1",
        "authority": "installation-local",
        "backend": "postgresql",
        "installation_id": installation_id,
        "site_id": site_id,
        "release_version": "test",
        "release_artifact_sha256": artifact,
        "data_root": "/var/lib/o3k",
        "config_root": "/etc/o3k",
        "data_root_device": 1,
        "data_root_inode": 2,
        "config_root_device": 1,
        "config_root_inode": 3,
    },
    "verification_key": "3" * 64,
    "signature": "4" * 128,
}
projection = {
    "schema": "o3k-storage-scope-v1",
    "transaction_id": transaction_id,
    "installation_id": installation_id,
    "site_id": site_id,
    "release_artifact_sha256": artifact,
    "device": {
        "path": "/dev/vdb",
        "dev_t": "8:16",
        "sysfs_path": "/sys/devices/pci0000:00/block/vdb",
        "identity_kind": "ID_SERIAL",
        "identity_value": "serial-test",
    },
    "pv": {"name": "/dev/vdb", "uuid": pv_uuid, "vg_uuid": vg_uuid},
    "volume_group": {"name": "vg", "uuid": vg_uuid, "type": "vg", "pv_count": 1},
    "thin_pool": {"name": "pool", "uuid": pool_uuid, "vg_uuid": vg_uuid, "type": "thin-pool"},
    "markers": {
        "storage_scope": expected_storage,
        "pool_scope": expected_pool,
        "transaction_tag": tx_tag,
        "installation_tag": inst_tag,
    },
    "membership": {"sole_pv": True, "sole_thin_pool": True},
}
def compact(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))
def posture(path, mode, owner):
    return f"posture {path} regular file 100 {mode} {owner}\n"
after = """absent /usr/local/share/o3k/.o3k-install-transaction
present /usr/local/share/o3k/.o3k-installed
posture_dir /etc/o3k/storage/.transaction directory 100 700 root:root
posture /etc/o3k/storage/o3k-storage-scope-v1.json regular file 100 640 root:o3k
posture /etc/o3k/installation-identity.json regular file 1000 644 root:root
posture /etc/o3k/installation-local.key regular file 32 644 root:root
posture /etc/o3k/storage/ownership.key regular file 64 600 root:root
posture /etc/o3k/storage/o3k-storage.env regular file 100 600 root:root
posture /etc/o3k/storage/.transaction/o3k-storage-transaction regular file 100 600 root:root
posture /etc/o3k/storage/.transaction/o3k-storage-transaction.lock regular file 100 600 root:root
posture /etc/o3k/.o3k-config-files regular file 100 600 root:root
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa /etc/o3k/installation-identity.json
bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb /etc/o3k/storage/ownership.key
dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd /etc/o3k/storage/o3k-storage.env
installation_identity_begin
%s
installation_identity_end
storage_scope_projection_begin
%s
storage_scope_projection_end
storage_transaction_record_begin
o3k-storage-transaction-v2
artifact_sha256=%s
installation_id=%s
site_id=%s
transaction_id=%s
device=/dev/vdb
device_dev_t=8:16
device_sysfs_path=/sys/devices/pci0000:00/block/vdb
device_identity=ID_SERIAL=serial-test
vg=vg
pool=pool
phase=owned
pv_uuid=%s
vg_uuid=%s
pool_uuid=%s
attempt_id=1111111111111111
attempt_seq=1
storage_transaction_record_end
observed_manifest_source_commit=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
observed_statement_tree_id=cccccccccccccccccccccccccccccccccccccccc
manifest_sha256=eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee
observed_installation_id=11111111-1111-4111-8111-111111111111
observed_site_id=22222222-2222-4222-8222-222222222222
observed_identity_artifact_sha256=%s
expected_storage_tag=%s
expected_pool_tag=%s
storage_scope_begin
O3K_STORAGE_VOLUME_GROUP=vg
O3K_STORAGE_THIN_POOL=pool
O3K_STORAGE_NAMESPACE=o3k
O3K_STORAGE_INSTALLATION_ID_FILE=/etc/o3k/installation-identity.json
O3K_STORAGE_OWNERSHIP_KEY_FILE=/etc/o3k/storage/ownership.key
storage_scope_end
observed_vg_tags=%s,%s,%s
observed_pool_tags=%s,%s,%s
""" % (compact(identity), compact(projection), artifact, installation_id, site_id,
       transaction_id, pv_uuid, vg_uuid, pool_uuid, artifact,
       expected_storage, expected_pool, expected_storage, tx_tag, inst_tag,
       expected_pool, tx_tag, inst_tag)
before_path.write_text(before, encoding="utf-8")
after_path.write_text(after, encoding="utf-8")
rows = ["1|bootstrap|aa|t", "2|storage|bb|t"]
json.dump({
    "artifact_sha256": artifact,
    "source_sha": "b" * 40,
    "tree_id": "c" * 40,
    "bundle_manifest_sha256": "e" * 64,
    "transaction": {
        "artifact_sha256": artifact,
        "profile": "o3k-early-access-v1 authority=installation-local",
        "prefix": "/usr/local",
        "storage_vg": "vg",
        "storage_thin_pool": "pool",
        "phase": "payload",
        "paths": [
            "bin/o3kd",
            "share/o3k/o3k-enrollment-issuer@.service",
            "/etc/o3k/storage/o3k-storage-scope-v1.json",
        ],
    },
    "migrations": {
        "status": "complete",
        "applied": rows,
        "digest_sha256": hashlib.sha256("\n".join(rows).encode()).hexdigest(),
    },
    "services": {"status": "pass"},
    "readiness": {"status": "pass"},
    "storage_ownership": {
        "status": "pass",
        "foreign_resources_unchanged": True,
        "volume_group": "vg",
        "thin_pool": "pool",
        "vg_tags": f"{expected_storage},{tx_tag},{inst_tag}",
        "pool_tags": f"{expected_pool},{tx_tag},{inst_tag}",
    },
}, snapshot_path.open("w"))
PYFIXTURE
cat >"$root/status" <<'EOF'
first_status=97
retry_status=0
result=PASS
EOF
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
p=sys.argv[1]; d=json.load(open(p)); rows=d["migrations"]["applied"]; d["migrations"]["digest_sha256"]=hashlib.sha256("\n".join(sorted(rows)).encode()).hexdigest(); d["source_sha"]="b"*40; d["storage_ownership"]["vg_tags"]="o3k_storage_"+"1"*64; d["storage_ownership"]["pool_tags"]="o3k_pool_"+"2"*64; json.dump(d,open(p,"w"))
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
cp "$root/state-before-retry.original" "$root/state-before-retry.txt"
cp "$root/state-after-retry.original" "$root/state-after-retry.txt"
sed -i 's/^phase=owned$/phase=pool-created/' "$root/state-after-retry.txt"
if validate; then
  echo 'validator accepted a non-owned storage transaction' >&2; exit 1
fi
cp "$root/state-after-retry.original" "$root/state-after-retry.txt"
sed -i 's/"installation_tag":"o3k_inst_[0-9a-f]*"/"installation_tag":"o3k_inst_" + "0"*64/' "$root/state-after-retry.txt"
if validate; then
  echo 'validator accepted a forged projection marker' >&2; exit 1
fi
cp "$root/state-after-retry.original" "$root/state-after-retry.txt"
sed -i 's/^posture \/etc\/o3k\/storage\/o3k-storage-scope-v1.json regular file 100 640 root:o3k$/posture \/etc\/o3k\/storage\/o3k-storage-scope-v1.json regular file 100 644 root:o3k/' "$root/state-after-retry.txt"
if validate; then
  echo 'validator accepted a world-readable storage scope projection' >&2; exit 1
fi
cp "$root/state-after-retry.original" "$root/state-after-retry.txt"
echo 'boundary evidence validator tests: PASS'

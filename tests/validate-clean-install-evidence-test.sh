#!/usr/bin/env bash
set -Eeuo pipefail
root="$(mktemp -d)"; trap 'rm -rf "$root"' EXIT
digest="$(printf x | sha256sum | awk '{print $1}')"
printf 'first_status=0\nfault_injection=disabled\n' >"$root/status"
printf '%s\n' "$digest" >"$root/artifact.sha256"
cp "$root/artifact.sha256" "$root/guest-artifact.sha256"
printf 'foreign\n' >"$root/foreign-before.txt"; cp "$root/foreign-before.txt" "$root/foreign-after.txt"
cp "$root/artifact.sha256" "$root/local"; cp "$root/artifact.sha256" "$root/guest"
python3 - "$root/state-after-install.txt" "$root/clean-snapshot.json" "$digest" <<'PYFIXTURE'
import hashlib, json, pathlib, sys
state_path, snapshot_path, artifact = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), sys.argv[3]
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
        "identity_value": "serial-clean",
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
state = """absent /usr/local/share/o3k/.o3k-install-transaction
present /usr/local/share/o3k/.o3k-installed
api_readiness_status=0
migration_status=0
posture_dir /etc/o3k/storage/.transaction directory 100 700 root:root
posture /etc/o3k/storage/o3k-storage-scope-v1.json regular file 100 640 root:o3k
posture /etc/o3k/installation-identity.json regular file 1000 644 root:root
posture /etc/o3k/installation-local.key regular file 32 644 root:root
posture /etc/o3k/storage/ownership.key regular file 64 600 root:root
posture /etc/o3k/storage/o3k-storage.env regular file 100 600 root:root
posture /etc/o3k/storage/.transaction/o3k-storage-transaction regular file 100 600 root:root
posture /etc/o3k/storage/.transaction/o3k-storage-transaction.lock regular file 100 600 root:root
posture /etc/o3k/.o3k-config-files regular file 100 600 root:root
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
device_identity=ID_SERIAL=serial-clean
vg=vg
pool=pool
phase=owned
pv_uuid=%s
vg_uuid=%s
pool_uuid=%s
attempt_id=1111111111111111
attempt_seq=1
storage_transaction_record_end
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
migration_rows_begin
1|init|abc|t
migration_rows_end
""" % (compact(identity), compact(projection), artifact, installation_id, site_id,
       transaction_id, pv_uuid, vg_uuid, pool_uuid, artifact,
       expected_storage, expected_pool, expected_storage, tx_tag, inst_tag,
       expected_pool, tx_tag, inst_tag)
state_path.write_text(state, encoding="utf-8")
rows = ["1|init|abc|t"]
snapshot_path.write_text(json.dumps({
    "artifact_sha256": artifact,
    "new_transaction": True,
    "foreign_resources_unchanged": True,
    "migration_digest_sha256": hashlib.sha256("\\n".join(rows).encode()).hexdigest(),
    "volume_group": "vg",
    "thin_pool": "pool",
}), encoding="utf-8")
PYFIXTURE
python3 tests/validate-clean-install-evidence.py "$root" "$digest" "$root/foreign-before.txt" "$root/local" "$root/guest"
printf 'changed\n' >"$root/foreign-after.txt"
if python3 tests/validate-clean-install-evidence.py "$root" "$digest" "$root/foreign-before.txt" "$root/local" "$root/guest"; then exit 1; fi
echo 'clean-install evidence validator tests: PASS'

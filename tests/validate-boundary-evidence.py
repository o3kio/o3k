#!/usr/bin/env python3
"""Fail-closed validation of one authenticated EA boundary result."""
import json
import pathlib
import sys

from validate_storage_ownership_evidence import EvidenceError, validate_ownership_state

if len(sys.argv) != 6:
    raise SystemExit(2)
root = pathlib.Path(sys.argv[1])
expected_artifact = sys.argv[2]
foreign_before_path = pathlib.Path(sys.argv[3])
artifact_sha_path = pathlib.Path(sys.argv[4])
guest_artifact_sha_path = pathlib.Path(sys.argv[5])
if len(expected_artifact) != 64 or any(c not in "0123456789abcdef" for c in expected_artifact):
    raise SystemExit("expected artifact digest is malformed")

def read_regular(path: pathlib.Path, label: str) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise SystemExit(f"missing or unsafe {label}")
    value = path.read_bytes()
    if not value:
        raise SystemExit(f"empty {label}")
    return value

if read_regular(artifact_sha_path, "local artifact digest evidence").decode().strip() != expected_artifact:
    raise SystemExit("local artifact digest does not match expected artifact")
if read_regular(guest_artifact_sha_path, "guest artifact digest evidence").decode().strip() != expected_artifact:
    raise SystemExit("guest artifact digest does not match expected artifact")
foreign_before = read_regular(foreign_before_path, "foreign state before evidence")
foreign_after = read_regular(root / "foreign-after.txt", "foreign state after evidence")
if foreign_before != foreign_after:
    raise SystemExit("foreign LVM/database evidence changed")
status = root / "status"
fields = dict(line.split("=", 1) for line in status.read_text().splitlines() if "=" in line)
if fields.get("expected_disposition") == "clean_rebuild_required":
    if fields.get("expected_retry") != "2" or fields.get("retry_status") != "2" or fields.get("result") != "PASS":
        raise SystemExit("non-resumable boundary did not fail closed")
    for name in ("state-before-retry.tgz", "state-after-retry.tgz"):
        if not (root / name).is_file() or (root / name).stat().st_size == 0:
            raise SystemExit(f"missing {name}")
    if (root / "post-retry-snapshot.json").exists():
        raise SystemExit("non-resumable boundary unexpectedly produced completion evidence")
    before = (root / "state-before-retry.txt").read_bytes()
    after = (root / "state-after-retry.txt").read_bytes()
    if before != after:
        raise SystemExit("fail-closed retry mutated durable state")
    print("PASS")
    raise SystemExit(0)
if fields.get("first_status") != "97" or fields.get("retry_status") != "0" or fields.get("result") != "PASS":
    raise SystemExit("boundary status is not a successful 97/0 result")
for name in ("state-before-retry.tgz", "state-after-retry.tgz"):
    if not (root / name).is_file() or (root / name).stat().st_size == 0:
        raise SystemExit(f"missing {name}")
snapshot = root / "post-retry-snapshot.json"
if snapshot.is_symlink() or not snapshot.is_file():
    raise SystemExit("missing post-retry-snapshot.json")
data = json.loads(snapshot.read_text())
required = {"artifact_sha256", "source_sha", "tree_id", "bundle_manifest_sha256", "transaction", "migrations", "services", "readiness", "storage_ownership"}
if set(data) != required:
    raise SystemExit("snapshot schema mismatch")
if data["artifact_sha256"] != expected_artifact:
    raise SystemExit("snapshot artifact digest differs from expected artifact")
transaction = data["transaction"]
if set(transaction) != {"artifact_sha256", "profile", "prefix", "storage_vg", "storage_thin_pool", "phase", "paths"}:
    raise SystemExit("transaction tuple schema mismatch")
if transaction["artifact_sha256"] != data["artifact_sha256"] or transaction["prefix"] != "/usr/local":
    raise SystemExit("transaction/artifact or prefix mismatch")
if transaction["profile"] != "o3k-early-access-v1 authority=installation-local" or transaction["phase"] != "payload":
    raise SystemExit("transaction profile or phase mismatch")
if not transaction["storage_vg"] or not transaction["storage_thin_pool"]:
    raise SystemExit("transaction storage selection is incomplete")
paths = transaction["paths"]
import re
absolute_owned_paths = {
    "/etc/o3k/o3kd.env", "/etc/o3k/doctor-profile.json",
    "/etc/o3k/admin-openrc", "/etc/o3k/clouds.yaml",
    "/etc/o3k/.o3k-config-files", "/etc/o3k/installation-identity.json",
    "/etc/o3k/installation-local.key", "/etc/o3k/storage/ownership.key",
    "/etc/o3k/storage/o3k-storage.env",
    "/etc/o3k/storage/o3k-storage-scope-v1.json",
    "/etc/o3k/storage/controller-client.pem",
    "/etc/o3k/storage/controller-client-key.pem",
    "/etc/systemd/system/o3k-storage.service.d/lvm-devices.conf",
    "/usr/local/libexec/o3k-sync-storage-epoch", "/etc/sudoers.d/o3k-sync-storage-epoch",
}
def owned_path_is_safe(path):
    if not isinstance(path, str) or not path or "\\" in path:
        return False
    if path.startswith("/"):
        return path in absolute_owned_paths
    parts = path.split("/")
    return (not any(part in ("", ".", "..") for part in parts)
            and bool(re.fullmatch(r"[A-Za-z0-9._@/-]+", path))
            and (path.startswith("bin/") or path.startswith("share/o3k/")))
if not isinstance(paths, list) or len(paths) != len(set(paths)) or any(not owned_path_is_safe(path) for path in paths):
    raise SystemExit("transaction owned-path set is malformed")
if "/etc/o3k/storage/o3k-storage-scope-v1.json" not in paths:
    raise SystemExit("transaction owned-path set omits the storage scope projection")
if data["migrations"].get("status") != "complete" or not data["migrations"].get("applied"):
    raise SystemExit("migration evidence incomplete")
rows = data["migrations"]["applied"]
if any(not isinstance(row, str) or len(row.split("|")) != 4 or row.split("|")[-1] != "t" for row in rows):
    raise SystemExit("migration rows malformed")
import hashlib
digest = hashlib.sha256("\n".join(sorted(rows)).encode()).hexdigest()
if data["migrations"].get("digest_sha256") != digest:
    raise SystemExit("migration digest mismatch")
for section in ("services", "readiness", "storage_ownership"):
    if data[section].get("status") != "pass":
        raise SystemExit(f"{section} evidence is not positive")
if data["storage_ownership"].get("foreign_resources_unchanged") is not True:
    raise SystemExit("foreign-state preservation is unproven")
if not data["storage_ownership"].get("volume_group") or not data["storage_ownership"].get("thin_pool"):
    raise SystemExit("storage ownership binding is incomplete")
if data["storage_ownership"]["volume_group"] != transaction["storage_vg"] or data["storage_ownership"]["thin_pool"] != transaction["storage_thin_pool"]:
    raise SystemExit("transaction and observed storage selections differ")
state = root / "state-after-retry.txt"
observed = dict(line.split("=", 1) for line in state.read_text().splitlines() if "=" in line)
before_state = root / "state-before-retry.txt"
before_text = before_state.read_text()
after_text = state.read_text()
if "transaction_contents_begin\n" not in before_text or "transaction_contents_begin\n" in after_text:
    raise SystemExit("transaction was not present before retry and absent after completion")
if "absent /usr/local/share/o3k/.o3k-installed" in after_text:
    raise SystemExit("completion ownership marker is absent")
raw_transaction = before_text.split("transaction_contents_begin\n", 1)[1].split("transaction_contents_end", 1)[0]
fields = {}
paths_before = []
for line in raw_transaction.splitlines():
    if line.startswith("o3k-install-transaction-v1 prefix="):
        fields["prefix"] = line.split("=", 1)[1]
    elif line.startswith("path="):
        paths_before.append(line.removeprefix("path="))
    elif "=" in line:
        key, value = line.split("=", 1)
        if key in fields:
            raise SystemExit("duplicate transaction field")
        fields[key] = value
if fields != {"prefix": transaction["prefix"], "artifact_sha256": transaction["artifact_sha256"], "profile": transaction["profile"], "storage_vg": transaction["storage_vg"], "storage_thin_pool": transaction["storage_thin_pool"], "phase": transaction["phase"]} or paths_before != paths:
    raise SystemExit("interrupted transaction does not match the validated tuple")
for path in ("/etc/o3k/installation-identity.json", "/etc/o3k/storage/ownership.key", "/etc/o3k/storage/o3k-storage.env"):
    prior = next((line.split()[0] for line in before_text.splitlines() if line.endswith(" " + path) and len(line.split()) == 2), None)
    current = next((line.split()[0] for line in after_text.splitlines() if line.endswith(" " + path) and len(line.split()) == 2), None)
    # The payload boundary precedes these publications; resume may create
    # absent records. Existing identity and ownership records remain exact.
    if prior and prior != "absent" and prior != current:
        raise SystemExit(f"published identity/ownership state changed across retry: {path}")
if observed.get("observed_manifest_source_commit") != data["source_sha"]:
    raise SystemExit("source revision was not observed from installed manifest")
if observed.get("observed_statement_tree_id") != data["tree_id"]:
    raise SystemExit("tree identity was not observed from signed admission statement")
if observed.get("manifest_sha256") != data["bundle_manifest_sha256"]:
    raise SystemExit("artifact manifest digest differs from signed admission statement")
if not observed.get("observed_installation_id"):
    raise SystemExit("installation identity was not observed")
expected_vg = observed.get("expected_storage_tag")
expected_pool = observed.get("expected_pool_tag")
if not expected_vg or not expected_pool:
    raise SystemExit("derived ownership tags were not observed")
if expected_vg not in data["storage_ownership"].get("vg_tags", "").split(","):
    raise SystemExit("VG tag does not match derived authenticated scope")
if expected_pool not in data["storage_ownership"].get("pool_tags", "").split(","):
    raise SystemExit("thin-pool tag does not match derived authenticated scope")
try:
    validate_ownership_state(
        after_text,
        expected_artifact,
        transaction["storage_vg"],
        transaction["storage_thin_pool"],
    )
except EvidenceError as error:
    raise SystemExit(f"storage ownership evidence invalid: {error}")
print("PASS")

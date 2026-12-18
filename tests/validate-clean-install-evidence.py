#!/usr/bin/env python3
"""Fail-closed validation of a fresh clean-rebuild guest result."""
import hashlib
import json
import pathlib
import sys

from validate_storage_ownership_evidence import EvidenceError, validate_ownership_state

if len(sys.argv) != 6:
    raise SystemExit(2)
root = pathlib.Path(sys.argv[1])
expected, foreign_before, local_digest, guest_digest = sys.argv[2:]
def regular(path):
    if path.is_symlink() or not path.is_file():
        raise SystemExit(f"missing unsafe evidence: {path}")
    return path.read_bytes()
if regular(root / "status").decode().splitlines()[:2] != ["first_status=0", "fault_injection=disabled"]:
    raise SystemExit("clean install did not run without fault injection")
if regular(root / "artifact.sha256").decode().strip() != expected or regular(root / "guest-artifact.sha256").decode().strip() != expected:
    raise SystemExit("artifact digest mismatch")
if regular(pathlib.Path(local_digest)).decode().strip() != expected or regular(pathlib.Path(guest_digest)).decode().strip() != expected:
    raise SystemExit("admitted artifact digest mismatch")
if regular(pathlib.Path(foreign_before)) != regular(root / "foreign-after.txt"):
    raise SystemExit("foreign state changed")
state = regular(root / "state-after-install.txt").decode()
if "absent /usr/local/share/o3k/.o3k-install-transaction" not in state or "absent /usr/local/share/o3k/.o3k-installed" in state:
    raise SystemExit("clean transaction/completion state is invalid")
if "api_readiness_status=0" not in state or "migration_status=0" not in state or "storage_scope_begin\n" not in state:
    raise SystemExit("clean readiness evidence incomplete")
rows = state.split("migration_rows_begin\n", 1)[1].split("migration_rows_end", 1)[0].strip().splitlines()
if not rows or hashlib.sha256("\n".join(sorted(rows)).encode()).hexdigest() != json.loads(regular(root / "clean-snapshot.json"))["migration_digest_sha256"]:
    raise SystemExit("migration digest mismatch")
snapshot = json.loads(regular(root / "clean-snapshot.json"))
if snapshot.get("artifact_sha256") != expected or snapshot.get("new_transaction") is not True or snapshot.get("foreign_resources_unchanged") is not True:
    raise SystemExit("clean snapshot binding is incomplete")
volume_group = snapshot.get("volume_group")
thin_pool = snapshot.get("thin_pool")
if not isinstance(volume_group, str) or not isinstance(thin_pool, str) or not volume_group or not thin_pool:
    raise SystemExit("clean snapshot storage selection is incomplete")
try:
    validate_ownership_state(state, expected, volume_group, thin_pool)
except EvidenceError as error:
    raise SystemExit(f"storage ownership evidence invalid: {error}")
print("PASS")

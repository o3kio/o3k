#!/usr/bin/env python3
"""Fail-closed validation of one authenticated EA boundary result."""
import json
import pathlib
import sys

root = pathlib.Path(sys.argv[1]) if len(sys.argv) == 2 else None
if root is None:
    raise SystemExit(2)
status = root / "status"
fields = dict(line.split("=", 1) for line in status.read_text().splitlines() if "=" in line)
if fields.get("first_status") != "97" or fields.get("retry_status") != "0" or fields.get("result") != "PASS":
    raise SystemExit("boundary status is not a successful 97/0 result")
for name in ("state-before-retry.tgz", "state-after-retry.tgz"):
    if not (root / name).is_file() or (root / name).stat().st_size == 0:
        raise SystemExit(f"missing {name}")
snapshot = root / "post-retry-snapshot.json"
if snapshot.is_symlink() or not snapshot.is_file():
    raise SystemExit("missing post-retry-snapshot.json")
data = json.loads(snapshot.read_text())
required = {"artifact_sha256", "source_sha", "tree_id", "transaction", "migrations", "services", "readiness", "storage_ownership"}
if set(data) != required:
    raise SystemExit("snapshot schema mismatch")
if data["transaction"].get("artifact_sha256") != data["artifact_sha256"]:
    raise SystemExit("transaction/artifact mismatch")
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
print("PASS")

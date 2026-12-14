#!/usr/bin/env python3
"""Exercise source/tree binding in development package admission."""
from __future__ import annotations

import hashlib
import json
import pathlib
import subprocess
import tarfile
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
VERIFY = ROOT / "tests/verify-ea-admission.py"
SOURCE = "7a1c3ea7c0588d4b5e2a899d3af8dd8ee649f3e4"
TREE = "19c7bc57c9b0ba78db5ead0a2fd907db6343849d"


def digest(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sign(key: pathlib.Path, statement: pathlib.Path, signature: pathlib.Path) -> None:
    subprocess.run(
        ["openssl", "pkeyutl", "-sign", "-inkey", str(key), "-rawin", "-in", str(statement), "-out", str(signature)],
        check=True,
    )


def run(archive: pathlib.Path, source: str, tree: str, statement: pathlib.Path,
        signature: pathlib.Path, public: pathlib.Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["python3", str(VERIFY), str(archive), source, tree, str(statement), str(signature), str(public)],
        text=True,
        capture_output=True,
        check=False,
    )


with tempfile.TemporaryDirectory(prefix="o3k-admission-binding-") as temp:
    root = pathlib.Path(temp)
    bundle = root / "o3k-fixture"
    packaging = bundle / "packaging"
    packaging.mkdir(parents=True)
    manifest_path = bundle / "manifest.json"
    installer_path = packaging / "install.sh"
    manifest_path.write_text(json.dumps({"source_commit": SOURCE, "source_tree": TREE}) + "\n")
    installer_path.write_text("#!/bin/sh\nexit 0\n")
    installer_path.chmod(0o755)
    archive = root / "fixture.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(bundle, arcname="./o3k-fixture")

    key = root / "private.pem"
    public = root / "public.pem"
    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(key)], check=True)
    subprocess.run(["openssl", "pkey", "-in", str(key), "-pubout", "-out", str(public)], check=True)

    statement = root / "statement.json"
    signature = root / "signature.bin"

    def write_statement(source: str, tree: str) -> None:
        statement.write_text(json.dumps({
            "source_sha": source,
            "tree_id": tree,
            "archive_sha256": digest(archive),
            "bundle_manifest_sha256": digest(manifest_path),
            "installer_sha256": digest(installer_path),
            "release_acceptance": False,
        }, sort_keys=True) + "\n")
        sign(key, statement, signature)

    write_statement(SOURCE, TREE)
    valid = run(archive, SOURCE, TREE, statement, signature, public)
    assert valid.returncode == 0, f"valid admission rejected: {valid.stderr}"

    # The signature, archive, and manifest integrity all remain valid. Only the
    # claimed source/tree identities are false. Admission must reject both.
    for wrong_source, wrong_tree in (("0" * 40, TREE), (SOURCE, "1" * 40)):
        write_statement(wrong_source, wrong_tree)
        result = run(archive, wrong_source, wrong_tree, statement, signature, public)
        assert result.returncode != 0, (
            "admission accepted a correctly signed statement whose source/tree "
            "differ from the bundle manifest"
        )

print("EA admission source/tree binding: PASS")

#!/usr/bin/env python3
"""Verify one source-bound, development-only EA release artifact."""
import hashlib
import json
import pathlib
import re
import subprocess
import sys
import tarfile
from typing import NoReturn


def fail(message: str) -> "NoReturn":
    raise SystemExit(message)


if len(sys.argv) != 7:
    fail("usage: verify-ea-admission.py ARCHIVE SOURCE_SHA TREE_ID STATEMENT SIGNATURE PUBLIC_KEY")
archive, source, tree, statement_path, signature, public_key = map(pathlib.Path, sys.argv[1:])
if not re.fullmatch(r"[0-9a-f]{40}", str(source)) or not re.fullmatch(r"[0-9a-f]{40}", str(tree)):
    fail("invalid source identity")
actual_archive = hashlib.sha256(archive.read_bytes()).hexdigest()
try:
    subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(public_key),
                    "-rawin", "-in", str(statement_path), "-sigfile", str(signature)],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
except (OSError, subprocess.CalledProcessError):
    fail("admission signature verification failed")
def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            fail("duplicate statement key")
        result[key] = value
    return result
statement = json.loads(statement_path.read_text(encoding="utf-8"), object_pairs_hook=unique)
required = {"source_sha", "tree_id", "archive_sha256", "bundle_manifest_sha256", "installer_sha256", "release_acceptance"}
if set(statement) != required or statement["source_sha"] != str(source) or statement["tree_id"] != str(tree):
    fail("statement source binding mismatch")
if statement["archive_sha256"] != actual_archive or statement["release_acceptance"] is not False:
    fail("statement artifact binding or release status mismatch")
for key in ("archive_sha256", "bundle_manifest_sha256", "installer_sha256"):
    if not isinstance(statement[key], str) or not re.fullmatch(r"[0-9a-f]{64}", statement[key]):
        fail("invalid statement digest")
try:
    with tarfile.open(archive, "r:gz") as bundle:
        members = bundle.getmembers()
        names = [member.name for member in members]
        if len(names) != len(set(names)):
            fail("duplicate archive member")
        normalized = {member.name.removeprefix("./"): member for member in members if member.name}
        roots = {pathlib.PurePosixPath(name).parts[0] for name in normalized if name}
        if len(roots) != 1 or any(not member.name.startswith("./") or member.issym() or member.islnk()
                                  or (not member.isdir() and not member.isfile())
                                  or ".." in pathlib.PurePosixPath(member.name).parts for member in members):
            fail("unsafe archive layout")
        manifest = normalized.get(f"{next(iter(roots))}/manifest.json")
        installer = normalized.get(f"{next(iter(roots))}/packaging/install.sh")
        if manifest is None or installer is None:
            fail("required bundle files missing")
        manifest_data = bundle.extractfile(manifest).read()
        installer_data = bundle.extractfile(installer).read()
except (OSError, tarfile.TarError, StopIteration, AttributeError):
    fail("invalid release archive")
if hashlib.sha256(manifest_data).hexdigest() != statement["bundle_manifest_sha256"]:
    fail("bundle manifest digest mismatch")
try:
    manifest = json.loads(manifest_data.decode("utf-8"), object_pairs_hook=unique)
except (UnicodeDecodeError, json.JSONDecodeError):
    fail("invalid bundle manifest")
if (not isinstance(manifest, dict)
        or manifest.get("source_commit") != str(source)
        or manifest.get("source_tree") != str(tree)):
    fail("bundle manifest source binding mismatch")
if hashlib.sha256(installer_data).hexdigest() != statement["installer_sha256"]:
    fail("installer digest mismatch")

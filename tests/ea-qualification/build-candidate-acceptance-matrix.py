#!/usr/bin/env python3
"""Generate and verify successor SPEC-0052 §8 three-domain candidate matrices.

The generated JSON preserves the exact top-level RECORD_KEYS, candidate_identity
IDENTITY_KEYS, topology, and check item keys of acceptance-matrix-rc2.json.
Digests supplied to ``generate`` without ``--verify-local-git`` are operator-
supplied binding inputs and are not independently verified against git.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parents[2]
RC2_GUARD_PATH = pathlib.Path(__file__).resolve().with_name(
    "test-acceptance-matrix-rc2.py"
)

_spec = importlib.util.spec_from_file_location("rc2_guard", RC2_GUARD_PATH)
assert _spec is not None and _spec.loader is not None
rc2_guard = importlib.util.module_from_spec(_spec)
_prev_dont_write = sys.dont_write_bytecode
sys.dont_write_bytecode = True
try:
    _spec.loader.exec_module(rc2_guard)
finally:
    sys.dont_write_bytecode = _prev_dont_write

RECORD_KEYS = set(rc2_guard.RECORD_KEYS)
IDENTITY_KEYS = set(rc2_guard.IDENTITY_KEYS)
TOPOLOGY = copy.deepcopy(rc2_guard.TOPOLOGY)
HISTORICAL_RC1_SHA256 = rc2_guard.RC1_SHA256
CHECK_KEYS = {"id", "requirement", "status", "evidence"}
EVIDENCE_KEYS = {"path", "sha256"}
ALLOWED_STATUSES = {"NOT_RUN", "BLOCKED", "FAIL", "PASS"}
TAG_RE = re.compile(r"^v0\.4\.[1-9][0-9]*(-(rc|alpha)\.[1-9][0-9]*)?$")
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
FORBIDDEN_TAGS = {"v0.4.1-rc.1", "v0.4.1-rc.2"}
HISTORICAL_MATRIX_NAMES = {
    "acceptance-matrix.json",
    "acceptance-matrix-rc2.json",
}
NOTE_RE = re.compile(
    r"tree_sha=(?P<tree>[0-9a-f]{40}); "
    r"manifest_sha256=(?P<manifest>[0-9a-f]{64})"
    r"(?:; candidate_bundle_signature_sha256=(?P<sig>[0-9a-f]{64}))?"
)


class MatrixError(Exception):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise MatrixError(message)


def sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def validate_hex(value: Any, pattern: re.Pattern[str], label: str) -> str:
    require(isinstance(value, str), f"{label} must be a string")
    require(pattern.match(value) is not None, f"{label} must be lowercase hex: {value!r}")
    require(set(value) != {"0"}, f"{label} must not be all-zero placeholder")
    return value


def validate_tag(tag: Any) -> str:
    require(isinstance(tag, str) and TAG_RE.match(tag) is not None, f"invalid tag: {tag!r}")
    require(tag not in FORBIDDEN_TAGS, f"immutable historical tag refused: {tag}")
    require(not tag.startswith("v0.4.0"), f"v0.4.0 tags are historical/immutable: {tag}")
    return tag


def run_git(args: list[str]) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    require(proc.returncode == 0, f"git {' '.join(args)} failed: {proc.stderr.strip()}")
    return proc.stdout.strip()


def verify_local_git(tag: str, source_sha: str, tree_sha: str) -> None:
    commit = run_git(["rev-parse", "--verify", f"{tag}^{{commit}}"])
    tree = run_git(["rev-parse", f"{tag}^{{tree}}"])
    require(commit == source_sha, f"tag {tag} commit {commit} != --source-sha {source_sha}")
    require(tree == tree_sha, f"tag {tag} tree {tree} != --tree-sha {tree_sha}")


def build_policy(tag: str, note: str | None) -> str:
    policy = (
        f"All sixteen SPEC-0052 §8 checks require source-bound evidence for the exact "
        f"bound candidate {tag} and its exact digests. No historical development, RC1, "
        f"RC2, non-matching-artifact, or other-profile evidence is promoted to {tag}; "
        "historical_evidence_promoted must remain false."
    )
    if note:
        require("\n" not in note and "\r" not in note, "policy note must be single-line")
        policy = f"{policy} {note.strip()}"
    return policy


def build_matrix(
    tag: str,
    source_sha: str,
    tree_sha: str,
    artifact_sha256: str,
    installer_sha256: str,
    manifest_sha256: str,
    bundle_sig_sha256: str | None = None,
    policy_note: str | None = None,
) -> dict[str, Any]:
    rc2 = json.loads(rc2_guard.RC2_PATH.read_text(encoding="utf-8"))
    checks = [
        {
            "id": item["id"],
            "requirement": item["requirement"],
            "status": "NOT_RUN",
            "evidence": [],
        }
        for item in rc2["checks"]
    ]
    note = (
        "Candidate digests BOUND from operator inputs; release signature authentication "
        "is NOT claimed until check 1 passes with evidence. "
        f"tree_sha={tree_sha}; manifest_sha256={manifest_sha256}"
    )
    if bundle_sig_sha256 is not None:
        note += f"; candidate_bundle_signature_sha256={bundle_sig_sha256}"
    return {
        "spec": "SPEC-0052 §8",
        "record": f"{tag} candidate acceptance record",
        "campaign": (
            f"Successor {tag} three-domain qualification (one active controller plus "
            "two distinct compute hypervisors); NOT_RUN"
        ),
        "candidate": tag,
        "candidate_identity_status": "BOUND",
        "candidate_identity": {
            "status": "BOUND",
            "tag": tag,
            "source_sha": source_sha,
            "artifact_sha256": artifact_sha256,
            "installer_sha256": installer_sha256,
            "authenticated": False,
            "note": note,
        },
        "status": "NOT_RUN",
        "authenticated_release_acceptance_passed": False,
        "owner_go_recorded": False,
        "historical_evidence_promoted": False,
        "evidence_policy": build_policy(tag, policy_note),
        "topology": copy.deepcopy(TOPOLOGY),
        "historical_rc1_matrix": (
            "tests/ea-qualification/acceptance-matrix.json "
            f"(sha256: {HISTORICAL_RC1_SHA256}) remains the unchanged historical RC1 "
            f"single-host attempt and is not promoted to {tag}."
        ),
        "checks": checks,
    }


def ensure_safe_output(raw_output: str) -> pathlib.Path:
    out = pathlib.Path(raw_output)
    require(out.is_absolute(), f"--output must be an absolute path: {raw_output}")
    require(not out.is_symlink(), f"--output must not be a symlink: {out}")
    parent = out.parent
    require(parent.is_dir() and not parent.is_symlink(), f"parent must be a real directory: {parent}")
    resolved_parent = parent.resolve(strict=True)
    resolved = resolved_parent / out.name
    forbidden = {
        rc2_guard.RC1_PATH.resolve(),
        rc2_guard.RC2_PATH.resolve(),
    }
    require(resolved not in forbidden, f"refusing protected historical matrix path: {resolved}")
    require(out.name not in HISTORICAL_MATRIX_NAMES, f"refusing historical filename: {out.name}")
    require(not os.path.lexists(out), f"refusing to overwrite existing path: {out}")
    return out


def write_exclusive(out: pathlib.Path, data: bytes, forbidden_bytes: list[bytes]) -> None:
    for blob in forbidden_bytes:
        require(data != blob, "generated bytes unexpectedly match historical matrix")
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
    except BaseException:
        try:
            out.unlink()
        except OSError:
            pass
        raise


def validate_evidence_entry(entry: Any, evidence_root: pathlib.Path | None) -> None:
    require(isinstance(entry, dict), "evidence entry must be an object")
    require(set(entry) == EVIDENCE_KEYS, f"evidence entry keys must be {sorted(EVIDENCE_KEYS)}")
    rel = entry["path"]
    digest = validate_hex(entry["sha256"], HEX64_RE, "evidence sha256")
    require(isinstance(rel, str) and bool(rel), "evidence path must be a non-empty string")
    require("\\" not in rel and "\x00" not in rel, f"unsafe evidence path: {rel!r}")
    rel_path = pathlib.PurePosixPath(rel)
    require(not rel_path.is_absolute(), f"evidence path must be relative: {rel}")
    require(".." not in rel_path.parts and "." not in rel_path.parts, f"path traversal refused: {rel}")
    for part in rel_path.parts:
        require(part not in HISTORICAL_MATRIX_NAMES, f"historical matrix evidence refused: {rel}")
    if evidence_root is not None:
        root_resolved = evidence_root.resolve(strict=True)
        candidate = root_resolved.joinpath(*rel_path.parts)
        require(not candidate.is_symlink(), f"symlink evidence refused: {candidate}")
        resolved = candidate.resolve(strict=False)
        require(
            resolved.is_relative_to(root_resolved) and resolved != root_resolved,
            f"evidence path escapes evidence root: {rel}",
        )
        require(resolved.is_file(), f"evidence file missing or not regular: {resolved}")
        actual = sha256_bytes(resolved.read_bytes())
        require(actual == digest, f"evidence sha256 mismatch for {rel}: {actual} != {digest}")


def check_historical_unmodified() -> None:
    rc1_bytes = rc2_guard.RC1_PATH.read_bytes()
    rc2_before = rc2_guard.RC2_PATH.read_bytes()
    require(sha256_bytes(rc1_bytes) == HISTORICAL_RC1_SHA256, "RC1 matrix hash changed")
    proc = subprocess.run(
        [sys.executable, str(RC2_GUARD_PATH)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    require(proc.returncode == 0, f"RC2 guard failed: {proc.stdout} {proc.stderr}")
    rc2_after = rc2_guard.RC2_PATH.read_bytes()
    require(rc2_before == rc2_after, "RC2 matrix modified during verification")


def verify_matrix(
    matrix: dict[str, Any],
    expect_tag: str | None = None,
    evidence_root: pathlib.Path | None = None,
    owner_go_record: pathlib.Path | None = None,
    owner_go_sha256: str | None = None,
) -> None:
    require(isinstance(matrix, dict), "matrix must be a JSON object")
    require(set(matrix) == RECORD_KEYS, "matrix top-level keys differ from RECORD_KEYS")
    require(matrix["spec"] == "SPEC-0052 §8", "matrix spec must be SPEC-0052 §8")
    tag = validate_tag(matrix["candidate"])
    if expect_tag is not None:
        require(tag == expect_tag, f"matrix tag {tag} != --expect-tag {expect_tag}")
    require(isinstance(matrix["record"], str) and tag in matrix["record"], "record must name candidate tag")
    require(isinstance(matrix["campaign"], str) and tag in matrix["campaign"], "campaign must name candidate tag")
    require(isinstance(matrix["evidence_policy"], str), "evidence_policy must be a string")
    for forbidden_phrase in ("may be promoted", "RC1 evidence is promoted"):
        require(forbidden_phrase not in matrix["evidence_policy"], "evidence_policy weakened")
    require("RC1" in matrix["evidence_policy"] and "RC2" in matrix["evidence_policy"], "evidence_policy must forbid RC1/RC2 promotion")
    require(matrix["topology"] == TOPOLOGY, "topology must equal exact three-domain topology")
    require(
        isinstance(matrix["historical_rc1_matrix"], str)
        and HISTORICAL_RC1_SHA256 in matrix["historical_rc1_matrix"],
        "historical_rc1_matrix must pin the historical RC1 sha256",
    )

    identity = matrix["candidate_identity"]
    require(isinstance(identity, dict) and set(identity) == IDENTITY_KEYS, "candidate_identity keys mismatch")
    require(matrix["candidate_identity_status"] == "BOUND", "candidate_identity_status must be BOUND")
    require(identity["status"] == "BOUND", "candidate_identity.status must be BOUND")
    require(identity["authenticated"] is False, "BOUND identity must have authenticated=false (check 1 authenticates)")
    require(identity["tag"] == tag, "identity tag must match candidate tag")
    validate_hex(identity["source_sha"], HEX40_RE, "source_sha")
    validate_hex(identity["artifact_sha256"], HEX64_RE, "artifact_sha256")
    validate_hex(identity["installer_sha256"], HEX64_RE, "installer_sha256")
    require(isinstance(identity["note"], str), "identity note must be a string")
    note_match = NOTE_RE.search(identity["note"])
    require(note_match is not None, "identity note must bind tree_sha and manifest_sha256")
    validate_hex(note_match.group("tree"), HEX40_RE, "tree_sha")
    validate_hex(note_match.group("manifest"), HEX64_RE, "manifest_sha256")
    if note_match.group("sig") is not None:
        validate_hex(note_match.group("sig"), HEX64_RE, "bundle signature sha256")

    for flag in (
        "authenticated_release_acceptance_passed",
        "owner_go_recorded",
        "historical_evidence_promoted",
    ):
        require(type(matrix[flag]) is bool, f"{flag} must be a boolean")
    require(matrix["historical_evidence_promoted"] is False, "historical_evidence_promoted must be false")
    require(matrix["status"] in ALLOWED_STATUSES, f"invalid top-level status {matrix['status']!r}")

    headings = rc2_guard.parse_spec_section_8_headings(
        rc2_guard.SPEC_PATH.read_text(encoding="utf-8")
    )
    checks = matrix["checks"]
    require(isinstance(checks, list) and len(checks) == 16, "matrix must have 16 checks")
    require([c.get("id") for c in checks if isinstance(c, dict)] == list(range(1, 17)), "check IDs must be 1..16")
    for index, item in enumerate(checks):
        require(isinstance(item, dict) and set(item) == CHECK_KEYS, f"check {index + 1} keys invalid")
        require(item["id"] == index + 1 and item["requirement"] == headings[index], f"check {index + 1} id/requirement mismatch")
        status = item["status"]
        require(isinstance(status, str) and status in ALLOWED_STATUSES, f"unknown check status {status!r}")
        evidence = item["evidence"]
        require(isinstance(evidence, list), f"check {index + 1} evidence must be a list")
        if status == "PASS":
            require(len(evidence) > 0, f"PASS check {index + 1} requires non-empty evidence")
            for entry in evidence:
                validate_evidence_entry(entry, evidence_root)

    all_pass = all(item["status"] == "PASS" for item in checks)
    if matrix["status"] == "PASS":
        require(all_pass, "top-level PASS requires all 16 checks PASS")
    if matrix["authenticated_release_acceptance_passed"] is True:
        require(matrix["status"] == "PASS" and all_pass, "authenticated pass flag requires top-level PASS and all 16 checks PASS")
        require(checks[0]["status"] == "PASS" and len(checks[0]["evidence"]) > 0, "check 1 Release authentication must PASS with evidence")
    if matrix["owner_go_recorded"] is True:
        require(matrix["authenticated_release_acceptance_passed"] is True and matrix["status"] == "PASS", "owner_go_recorded requires authenticated release acceptance PASS")
        require(owner_go_record is not None and owner_go_sha256 is not None, "owner_go_recorded=true requires --owner-go-record and --owner-go-sha256")
        expected_owner = validate_hex(owner_go_sha256, HEX64_RE, "--owner-go-sha256")
        require(not owner_go_record.is_symlink() and owner_go_record.is_file(), f"owner GO record must be a regular non-symlink file: {owner_go_record}")
        actual_owner = sha256_bytes(owner_go_record.read_bytes())
        require(actual_owner == expected_owner, f"owner GO sha256 mismatch: {actual_owner} != {expected_owner}")

    check_historical_unmodified()


def load_matrix(path_str: str) -> dict[str, Any]:
    raw = pathlib.Path(path_str).read_bytes()
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise MatrixError(f"matrix must be valid UTF-8 JSON: {error}") from error
    require(isinstance(data, dict), "matrix JSON must be an object")
    return data


def run_self_test() -> None:
    import contextlib
    import io

    def expect_fail(label: str, fn) -> None:
        try:
            fn()
        except (MatrixError, OSError, AssertionError):
            return
        raise AssertionError(f"self-test failed to reject: {label}")

    source_sha = "1" * 40
    tree_sha = "2" * 40
    artifact_sha = "3" * 64
    installer_sha = "4" * 64
    manifest_sha = "5" * 64
    gen_args = dict(
        tag="v0.4.1-rc.3",
        source_sha=source_sha,
        tree_sha=tree_sha,
        artifact_sha256=artifact_sha,
        installer_sha256=installer_sha,
        manifest_sha256=manifest_sha,
    )

    with tempfile.TemporaryDirectory(prefix="o3k-cand-matrix-") as tmp:
        tmp_path = pathlib.Path(tmp).resolve()
        out = tmp_path / "candidate.json"
        matrix = build_matrix(**gen_args)
        raw = (json.dumps(matrix, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        out_bytes = rc2_guard.RC2_PATH.read_bytes()
        rc1_bytes = rc2_guard.RC1_PATH.read_bytes()

        write_exclusive(out, raw, [rc1_bytes, out_bytes])
        expect_fail("overwrite existing output", lambda: write_exclusive(out, raw, []))
        verify_matrix(load_matrix(str(out)))

        alias = tmp_path / "rc2-alias.json"
        alias.symlink_to(rc2_guard.RC2_PATH)
        expect_fail("symlink output", lambda: ensure_safe_output(str(alias)))
        expect_fail("RC1 target path", lambda: ensure_safe_output(str(rc2_guard.RC1_PATH)))
        expect_fail("RC2 target path", lambda: ensure_safe_output(str(rc2_guard.RC2_PATH)))
        expect_fail("relative output", lambda: ensure_safe_output("relative.json"))

        for bad_tag in ("v0.4.1-rc.2", "v0.4.1-rc.1", "v0.4.0", "v0.4.0-rc.9", "v0.4.1-rc.0", "v0.4.2-alpha.0", "V0.4.1-rc.3"):
            expect_fail(f"tag {bad_tag}", lambda t=bad_tag: validate_tag(t))
        validate_tag("v0.4.1-rc.3")
        validate_tag("v0.4.1")
        validate_tag("v0.4.2")

        for bad_hex in ("a" * 39, "A" * 40, "0" * 40):
            expect_fail(f"bad hex40 {bad_hex[:8]}", lambda h=bad_hex: validate_hex(h, HEX40_RE, "sha"))
        for bad_hex in ("0" * 64, "F" * 64, "b" * 63):
            expect_fail(f"bad hex64 {bad_hex[:8]}", lambda h=bad_hex: validate_hex(h, HEX64_RE, "sha256"))

        evidence_dir = tmp_path / "evidence"
        evidence_dir.mkdir()
        ev_file = evidence_dir / "check.log"
        ev_file.write_bytes(b"candidate evidence\n")
        ev_sha = sha256_bytes(ev_file.read_bytes())
        good_ev = [{"path": "check.log", "sha256": ev_sha}]
        outside_file = tmp_path / "outside.log"
        outside_file.write_bytes(b"outside\n")
        outside_rel = os.path.relpath(outside_file, evidence_dir)
        escape_ev = [{"path": outside_rel, "sha256": sha256_bytes(outside_file.read_bytes())}]

        def mutated(fn) -> dict[str, Any]:
            doc = copy.deepcopy(matrix)
            fn(doc)
            return doc

        expect_fail(
            "PASS check with empty evidence",
            lambda: verify_matrix(mutated(lambda d: d["checks"][0].update(status="PASS", evidence=[])), evidence_root=evidence_dir),
        )
        expect_fail(
            "lowercase pass status",
            lambda: verify_matrix(mutated(lambda d: d["checks"][0].update(status="pass")), evidence_root=evidence_dir),
        )
        expect_fail(
            "PASS check with wrong file sha256",
            lambda: verify_matrix(mutated(lambda d: d["checks"][0].update(status="PASS", evidence=[{"path": "check.log", "sha256": "0" * 63 + "1"}])), evidence_root=evidence_dir),
        )
        expect_fail(
            "evidence ../ escape",
            lambda: verify_matrix(mutated(lambda d: d["checks"][0].update(status="PASS", evidence=escape_ev)), evidence_root=evidence_dir),
        )
        expect_fail(
            "evidence pointing to RC1 matrix",
            lambda: verify_matrix(mutated(lambda d: d["checks"][0].update(status="PASS", evidence=[{"path": "acceptance-matrix.json", "sha256": ev_sha}])), evidence_root=evidence_dir),
        )
        expect_fail(
            "evidence pointing to RC2 matrix",
            lambda: verify_matrix(mutated(lambda d: d["checks"][1].update(status="PASS", evidence=[{"path": "sub/acceptance-matrix-rc2.json", "sha256": ev_sha}])), evidence_root=evidence_dir),
        )

        def auth_not_run(d: dict[str, Any]) -> None:
            for item in d["checks"]:
                item.update(status="PASS", evidence=copy.deepcopy(good_ev))
            d["checks"][5].update(status="NOT_RUN", evidence=[])
            d["status"] = "PASS"
            d["authenticated_release_acceptance_passed"] = True

        expect_fail("auth pass with one NOT_RUN", lambda: verify_matrix(mutated(auth_not_run), evidence_root=evidence_dir))

        def auth_check1_not_pass(d: dict[str, Any]) -> None:
            for item in d["checks"]:
                item.update(status="PASS", evidence=copy.deepcopy(good_ev))
            d["checks"][0].update(status="FAIL", evidence=[])
            d["status"] = "FAIL"
            d["authenticated_release_acceptance_passed"] = True

        expect_fail("auth pass with check 1 FAIL", lambda: verify_matrix(mutated(auth_check1_not_pass), evidence_root=evidence_dir))

        def full_pass(d: dict[str, Any]) -> None:
            for item in d["checks"]:
                item.update(status="PASS", evidence=copy.deepcopy(good_ev))
            d["status"] = "PASS"
            d["authenticated_release_acceptance_passed"] = True

        expect_fail("owner_go without CLI record", lambda: verify_matrix(mutated(lambda d: (full_pass(d), d.update(owner_go_recorded=True))), evidence_root=evidence_dir))
        expect_fail(
            "owner_go wrong sha",
            lambda: verify_matrix(
                mutated(lambda d: (full_pass(d), d.update(owner_go_recorded=True))),
                evidence_root=evidence_dir,
                owner_go_record=ev_file,
                owner_go_sha256="6" * 64,
            ),
        )

        full_doc = mutated(lambda d: (full_pass(d), d.update(owner_go_recorded=True)))
        with contextlib.redirect_stderr(io.StringIO()):
            verify_matrix(
                full_doc,
                expect_tag="v0.4.1-rc.3",
                evidence_root=evidence_dir,
                owner_go_record=ev_file,
                owner_go_sha256=ev_sha,
            )

        env_dir = evidence_dir
        warn_doc = copy.deepcopy(matrix)
        verify_matrix(warn_doc, evidence_root=env_dir)
        # Without evidence_root, structural validation succeeds (warning emitted by CLI).
        verify_matrix(mutated(lambda d: d["checks"][0].update(status="PASS", evidence=good_ev)))

    # CLI end-to-end generate + verify roundtrip and fail-closed exit codes.
    with tempfile.TemporaryDirectory(prefix="o3k-cand-cli-") as tmp:
        cli_out = pathlib.Path(tmp) / "m.json"
        base_cmd = [
            sys.executable,
            str(pathlib.Path(__file__).resolve()),
            "generate",
            "--output",
            str(cli_out),
            "--tag",
            "v0.4.1-rc.3",
            "--source-sha",
            source_sha,
            "--tree-sha",
            tree_sha,
            "--artifact-sha256",
            artifact_sha,
            "--installer-sha256",
            installer_sha,
            "--manifest-sha256",
            manifest_sha,
        ]
        proc = subprocess.run(base_cmd, capture_output=True, text=True, check=False)
        require(proc.returncode == 0, f"CLI generate failed: {proc.stderr}")
        proc2 = subprocess.run(base_cmd, capture_output=True, text=True, check=False)
        require(proc2.returncode != 0, "CLI generate must refuse existing output")
        vproc = subprocess.run(
            [sys.executable, str(pathlib.Path(__file__).resolve()), "verify", "--matrix", str(cli_out), "--expect-tag", "v0.4.1-rc.3"],
            capture_output=True,
            text=True,
            check=False,
        )
        require(vproc.returncode == 0, f"CLI verify failed: {vproc.stderr}")

    print("Candidate acceptance matrix builder self-test: PASS")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Generate or verify schema-exact successor SPEC-0052 §8 candidate matrices. "
            "Evidence entries use exact schema {\"path\": relative POSIX path, "
            "\"sha256\": lowercase 64-hex}. Without --evidence-root, verify checks "
            "structure and hash format only. Digests passed to generate without "
            "--verify-local-git are operator-supplied and not verified from git. "
            "owner_go_recorded=true requires matching --owner-go-record and "
            "--owner-go-sha256."
        )
    )
    parser.add_argument("--self-test", action="store_true", help="Run fail-closed self-tests")
    sub = parser.add_subparsers(dest="command")

    gen = sub.add_parser("generate", help="Write a fresh NOT_RUN BOUND candidate matrix")
    gen.add_argument("--output", required=True, help="Absolute path of new file (never overwritten)")
    gen.add_argument("--tag", required=True)
    gen.add_argument("--source-sha", required=True)
    gen.add_argument("--tree-sha", required=True)
    gen.add_argument("--artifact-sha256", required=True)
    gen.add_argument("--installer-sha256", required=True)
    gen.add_argument("--manifest-sha256", required=True)
    gen.add_argument("--candidate-bundle-signature-sha256")
    gen.add_argument("--verify-local-git", action="store_true")
    gen.add_argument("--evidence-policy-note")

    ver = sub.add_parser("verify", help="Verify a candidate matrix")
    ver.add_argument("--matrix", required=True)
    ver.add_argument("--expect-tag")
    ver.add_argument("--evidence-root", type=pathlib.Path)
    ver.add_argument("--owner-go-record", type=pathlib.Path)
    ver.add_argument("--owner-go-sha256")

    args = parser.parse_args(argv)
    try:
        if args.self_test:
            run_self_test()
            return 0
        if args.command == "generate":
            tag = validate_tag(args.tag)
            source_sha = validate_hex(args.source_sha, HEX40_RE, "source-sha")
            tree_sha = validate_hex(args.tree_sha, HEX40_RE, "tree-sha")
            artifact = validate_hex(args.artifact_sha256, HEX64_RE, "artifact-sha256")
            installer = validate_hex(args.installer_sha256, HEX64_RE, "installer-sha256")
            manifest = validate_hex(args.manifest_sha256, HEX64_RE, "manifest-sha256")
            bundle_sig = (
                validate_hex(args.candidate_bundle_signature_sha256, HEX64_RE, "candidate-bundle-signature-sha256")
                if args.candidate_bundle_signature_sha256 is not None
                else None
            )
            out = ensure_safe_output(args.output)
            if args.verify_local_git:
                verify_local_git(tag, source_sha, tree_sha)
            matrix = build_matrix(tag, source_sha, tree_sha, artifact, installer, manifest, bundle_sig, args.evidence_policy_note)
            data = (json.dumps(matrix, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
            write_exclusive(out, data, [rc2_guard.RC1_PATH.read_bytes(), rc2_guard.RC2_PATH.read_bytes()])
            print(f"Wrote NOT_RUN BOUND candidate matrix: {out}")
            return 0
        if args.command == "verify":
            if args.expect_tag is not None:
                validate_tag(args.expect_tag)
            if args.evidence_root is None:
                print("WARNING: --evidence-root not supplied; evidence file digests were not re-verified", file=sys.stderr)
            verify_matrix(
                load_matrix(args.matrix),
                expect_tag=args.expect_tag,
                evidence_root=args.evidence_root,
                owner_go_record=args.owner_go_record,
                owner_go_sha256=args.owner_go_sha256,
            )
            print(f"Candidate matrix verification: PASS ({args.matrix})")
            return 0
        parser.print_help()
        return 2
    except (MatrixError, OSError, AssertionError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Generate and verify successor SPEC-0052 §8 three-domain candidate matrices.

The generated JSON preserves the exact top-level RECORD_KEYS, candidate_identity
IDENTITY_KEYS, topology, and check item keys of acceptance-matrix-rc2.json.
verify checks schema, state-machine consistency, candidate binding, and file
digest presence/consistency; it cannot prove an external test's assertion truth
by itself. Final release GO still requires campaign evidence review, protected
CI, and owner GO.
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
import stat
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
EVIDENCE_POLICY = rc2_guard.EVIDENCE_POLICY
HISTORICAL_RC1_SHA256 = rc2_guard.RC1_SHA256
HISTORICAL_RC2_SHA256 = hashlib.sha256(rc2_guard.RC2_PATH.read_bytes()).hexdigest()
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
CHECK_KEYS = {"id", "requirement", "status", "evidence"}
EVIDENCE_KEYS = {"path", "sha256"}
OWNER_GO_KEYS = {
    "decision",
    "tag",
    "source_sha",
    "artifact_sha256",
    "manifest_sha256",
}
ALLOWED_STATUSES = {"NOT_RUN", "BLOCKED", "FAIL", "PASS"}
TAG_RE = re.compile(r"v0\.4\.[1-9][0-9]*(-(rc|alpha)\.[1-9][0-9]*)?")
HEX40_RE = re.compile(r"[0-9a-f]{40}")
HEX64_RE = re.compile(r"[0-9a-f]{64}")
FORBIDDEN_TAGS = {"v0.4.1-rc.1", "v0.4.1-rc.2"}
HISTORICAL_MATRIX_NAMES = {
    "acceptance-matrix.json",
    "acceptance-matrix-rc2.json",
}
HISTORICAL_SHA256S = {HISTORICAL_RC1_SHA256, HISTORICAL_RC2_SHA256}
NOTE_RE = re.compile(
    r"tree_sha=([0-9a-f]{40}); "
    r"manifest_sha256=([0-9a-f]{64})"
    r"(?:; candidate_bundle_signature_sha256=([0-9a-f]{64}))?"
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
    require(pattern.fullmatch(value) is not None, f"{label} must be lowercase hex: {value!r}")
    require(set(value) != {"0"}, f"{label} must not be all-zero placeholder")
    return value


def validate_tag(tag: Any) -> str:
    require(isinstance(tag, str) and TAG_RE.fullmatch(tag) is not None, f"invalid tag: {tag!r}")
    require(tag not in FORBIDDEN_TAGS, f"immutable historical tag refused: {tag}")
    require(not tag.startswith("v0.4.0"), f"v0.4.0 tags are historical/immutable: {tag}")
    return tag


def require_clean_text(value: Any, label: str) -> str:
    require(isinstance(value, str) and bool(value), f"{label} must be a non-empty string")
    require(all(ord(ch) >= 32 and ord(ch) != 127 for ch in value), f"{label} must not contain control characters")
    return value


def canonical_note(
    tree_sha: str,
    manifest_sha256: str,
    bundle_sig_sha256: str | None = None,
) -> str:
    note = f"tree_sha={tree_sha}; manifest_sha256={manifest_sha256}"
    if bundle_sig_sha256 is not None:
        note += f"; candidate_bundle_signature_sha256={bundle_sig_sha256}"
    return note


def parse_canonical_note(note: Any) -> tuple[str, str, str | None]:
    require(isinstance(note, str), "candidate_identity.note must be a string")
    match = NOTE_RE.fullmatch(note)
    require(match is not None, "candidate_identity.note must match exact canonical note grammar")
    tree_sha, manifest_sha, bundle_sig = match.groups()
    rebuilt = canonical_note(tree_sha, manifest_sha, bundle_sig)
    require(note == rebuilt, "candidate_identity.note is not canonical")
    validate_hex(tree_sha, HEX40_RE, "tree_sha")
    validate_hex(manifest_sha, HEX64_RE, "manifest_sha256")
    if bundle_sig is not None:
        validate_hex(bundle_sig, HEX64_RE, "candidate_bundle_signature_sha256")
    return tree_sha, manifest_sha, bundle_sig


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


def build_matrix(
    tag: str,
    source_sha: str,
    tree_sha: str,
    artifact_sha256: str,
    installer_sha256: str,
    manifest_sha256: str,
    bundle_sig_sha256: str | None = None,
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
            "note": canonical_note(tree_sha, manifest_sha256, bundle_sig_sha256),
        },
        "status": "NOT_RUN",
        "authenticated_release_acceptance_passed": False,
        "owner_go_recorded": False,
        "historical_evidence_promoted": False,
        "evidence_policy": EVIDENCE_POLICY,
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
    fd, tmp_name = tempfile.mkstemp(prefix=".candidate-matrix-", dir=str(out.parent))
    tmp_path = pathlib.Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, 0o644)
        try:
            os.link(tmp_path, out)
        except FileExistsError as error:
            raise MatrixError(f"output already exists (no-replace): {out}") from error
    finally:
        try:
            os.unlink(tmp_path)
        except FileNotFoundError:
            pass


def is_matrix_like_object(value: Any) -> bool:
    return isinstance(value, dict) and "checks" in value and "candidate_identity" in value


def validate_evidence_entry(entry: Any, evidence_root: pathlib.Path | None) -> None:
    require(isinstance(entry, dict), "evidence entry must be an object")
    require(set(entry) == EVIDENCE_KEYS, f"evidence entry keys must be {sorted(EVIDENCE_KEYS)}")
    rel = entry["path"]
    digest = validate_hex(entry["sha256"], HEX64_RE, "evidence sha256")
    require(digest not in HISTORICAL_SHA256S, "evidence sha256 matches historical RC1/RC2 matrix")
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
        raw = resolved.read_bytes()
        actual = sha256_bytes(raw)
        require(actual not in HISTORICAL_SHA256S, f"evidence file content is a historical RC1/RC2 matrix: {rel}")
        require(actual == digest, f"evidence sha256 mismatch for {rel}: {actual} != {digest}")
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            parsed = None
        require(not is_matrix_like_object(parsed), f"evidence file is an acceptance matrix, not check evidence: {rel}")


def check_owner_go(
    owner_go_record: pathlib.Path | None,
    owner_go_sha256: str | None,
    evidence_root: pathlib.Path,
    tag: str,
    source_sha: str,
    artifact_sha256: str,
    manifest_sha256: str,
) -> None:
    require(owner_go_record is not None and owner_go_sha256 is not None, "owner_go_recorded=true requires --owner-go-record and --owner-go-sha256")
    expected_owner = validate_hex(owner_go_sha256, HEX64_RE, "--owner-go-sha256")
    require(not owner_go_record.is_symlink() and owner_go_record.is_file(), f"owner GO record must be a regular non-symlink file: {owner_go_record}")
    root_resolved = evidence_root.resolve(strict=True)
    resolved_owner = owner_go_record.resolve(strict=True)
    require(resolved_owner.is_relative_to(root_resolved) and resolved_owner != root_resolved, f"owner GO record must live inside --evidence-root: {resolved_owner}")
    raw = resolved_owner.read_bytes()
    require(len(raw) > 0, "owner GO record must not be empty")
    actual_owner = sha256_bytes(raw)
    require(actual_owner != EMPTY_SHA256, "owner GO record must not be the empty-file sha256")
    require(actual_owner == expected_owner, f"owner GO sha256 mismatch: {actual_owner} != {expected_owner}")
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise MatrixError(f"owner GO record must be valid UTF-8 JSON: {error}") from error
    require(isinstance(doc, dict) and set(doc) == OWNER_GO_KEYS, f"owner GO record must have exact keys {sorted(OWNER_GO_KEYS)}")
    require(doc["decision"] == "GO", "owner GO record decision must be exactly GO")
    require(doc["tag"] == tag, "owner GO record tag does not match candidate tag")
    require(doc["source_sha"] == source_sha, "owner GO record source_sha does not match bound source_sha")
    require(doc["artifact_sha256"] == artifact_sha256, "owner GO record artifact_sha256 does not match bound artifact_sha256")
    require(doc["manifest_sha256"] == manifest_sha256, "owner GO record manifest_sha256 does not match bound manifest_sha256")


def check_historical_unmodified() -> None:
    rc1_bytes = rc2_guard.RC1_PATH.read_bytes()
    rc2_before = rc2_guard.RC2_PATH.read_bytes()
    require(sha256_bytes(rc1_bytes) == HISTORICAL_RC1_SHA256, "RC1 matrix hash changed")
    proc = subprocess.run(
        [sys.executable, "-B", str(RC2_GUARD_PATH)],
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
    require_clean_text(matrix["record"], "record")
    require_clean_text(matrix["campaign"], "campaign")
    require(tag in matrix["record"], "record must name candidate tag")
    require(tag in matrix["campaign"], "campaign must name candidate tag")
    require(matrix["evidence_policy"] == EVIDENCE_POLICY, "evidence_policy must equal the canonical non-promotion policy")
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
    source_sha = validate_hex(identity["source_sha"], HEX40_RE, "source_sha")
    artifact_sha = validate_hex(identity["artifact_sha256"], HEX64_RE, "artifact_sha256")
    validate_hex(identity["installer_sha256"], HEX64_RE, "installer_sha256")
    _, manifest_sha, _ = parse_canonical_note(identity["note"])

    for flag in (
        "authenticated_release_acceptance_passed",
        "owner_go_recorded",
        "historical_evidence_promoted",
    ):
        require(type(matrix[flag]) is bool, f"{flag} must be a boolean")
    require(matrix["historical_evidence_promoted"] is False, "historical_evidence_promoted must be false")
    status_top = matrix["status"]
    require(
        isinstance(status_top, str) and status_top in ALLOWED_STATUSES,
        f"invalid top-level status {status_top!r}",
    )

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
        if status == "NOT_RUN":
            require(evidence == [], f"NOT_RUN check {index + 1} must have empty evidence")
        elif status == "PASS":
            require(len(evidence) > 0, f"PASS check {index + 1} requires non-empty evidence")
        for entry in evidence:
            validate_evidence_entry(entry, evidence_root)

    statuses = [item["status"] for item in checks]
    all_pass = all(s == "PASS" for s in statuses)
    any_pass = "PASS" in statuses
    any_fail = "FAIL" in statuses
    all_not_run = all(s == "NOT_RUN" for s in statuses)
    auth_flag = matrix["authenticated_release_acceptance_passed"]
    owner_flag = matrix["owner_go_recorded"]

    if evidence_root is None:
        require(
            not (any_pass or status_top == "PASS" or auth_flag or owner_flag),
            "--evidence-root is required whenever any check or the matrix claims PASS or release/owner flags are true",
        )
        print(
            "SCOPE NOTE: structural-only verification (no --evidence-root); zero PASS checks, no PASS claims, flags false; file digests and external test truth were NOT verified.",
            file=sys.stderr,
        )

    if status_top == "NOT_RUN":
        require(all_not_run, "status NOT_RUN requires all 16 checks NOT_RUN")
    elif status_top == "FAIL":
        require(any_fail, "status FAIL requires at least one FAIL check")
    elif status_top == "BLOCKED":
        require(not any_fail and not all_not_run and any(s in {"BLOCKED", "NOT_RUN"} for s in statuses), "status BLOCKED requires no FAIL, not all NOT_RUN, and at least one BLOCKED/NOT_RUN check")

    if all_pass:
        require(status_top == "PASS", "all 16 checks PASS requires top-level status PASS")
    if status_top == "PASS":
        require(all_pass and auth_flag is True, "top-level PASS requires all 16 checks PASS and authenticated_release_acceptance_passed=true")
    if auth_flag is True:
        require(status_top == "PASS" and all_pass and checks[0]["status"] == "PASS" and len(checks[0]["evidence"]) > 0, "authenticated_release_acceptance_passed=true requires top-level PASS, all 16 PASS including check 1")
    if status_top in {"NOT_RUN", "FAIL", "BLOCKED"}:
        require(auth_flag is False and owner_flag is False, f"status {status_top} requires release and owner flags false")

    if owner_flag is True:
        require(status_top == "PASS" and auth_flag is True, "owner_go_recorded requires authenticated release acceptance PASS")
        require(evidence_root is not None, "owner_go_recorded=true requires --evidence-root")
        assert evidence_root is not None
        check_owner_go(owner_go_record, owner_go_sha256, evidence_root, tag, source_sha, artifact_sha, manifest_sha)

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
    from unittest import mock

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
    tag = "v0.4.1-rc.3"
    gen_args = dict(
        tag=tag,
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
        require(stat.S_IMODE(out.stat().st_mode) == 0o644, "published file mode must be 0644")
        require(stat.S_IMODE(out.stat().st_mode) & 0o002 == 0, "published file must not be world-writable")
        expect_fail("overwrite existing output", lambda: write_exclusive(out, raw, []))
        verify_matrix(load_matrix(str(out)))
        list_status = json.loads(json.dumps(matrix))
        list_status["status"] = []
        expect_fail("list top-level status", lambda: verify_matrix(list_status))

        fail_out = tmp_path / "fail-sim.json"
        with mock.patch("os.link", side_effect=OSError("simulated link failure")):
            expect_fail("simulated link failure", lambda: write_exclusive(fail_out, raw, []))
        require(not fail_out.exists(), "failed publication must not leave final output")
        require(not list(tmp_path.glob(".candidate-matrix-*")), "temp files must be cleaned up on failure")

        alias = tmp_path / "rc2-alias.json"
        alias.symlink_to(rc2_guard.RC2_PATH)
        expect_fail("symlink output", lambda: ensure_safe_output(str(alias)))
        expect_fail("RC1 target path", lambda: ensure_safe_output(str(rc2_guard.RC1_PATH)))
        expect_fail("RC2 target path", lambda: ensure_safe_output(str(rc2_guard.RC2_PATH)))
        expect_fail("relative output", lambda: ensure_safe_output("relative.json"))

        for bad_tag in ("v0.4.1-rc.2", "v0.4.1-rc.1", "v0.4.0", "v0.4.0-rc.9", "v0.4.1-rc.0", "v0.4.2-alpha.0", "V0.4.1-rc.3", tag + "\n"):
            expect_fail(f"tag {bad_tag!r}", lambda t=bad_tag: validate_tag(t))
        validate_tag(tag)
        validate_tag("v0.4.1")
        validate_tag("v0.4.2")

        for bad_hex in ("a" * 39, "A" * 40, "0" * 40, "1" * 40 + "\n"):
            expect_fail(f"bad hex40 {bad_hex!r}", lambda h=bad_hex: validate_hex(h, HEX40_RE, "sha"))
        for bad_hex in ("0" * 64, "F" * 64, "b" * 63, "3" * 64 + "\n"):
            expect_fail(f"bad hex64 {bad_hex!r}", lambda h=bad_hex: validate_hex(h, HEX64_RE, "sha256"))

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

        # Renamed copies of RC1/RC2 and matrix-shaped files as evidence (HIGH 3).
        renamed_rc2 = evidence_dir / "renamed-evidence.log"
        renamed_rc2.write_bytes(out_bytes)
        renamed_rc1 = evidence_dir / "copied-rc1.bin"
        renamed_rc1.write_bytes(rc1_bytes)
        fake_matrix = evidence_dir / "matrix-shaped.json"
        fake_matrix.write_bytes(json.dumps({"checks": [], "candidate_identity": {}}).encode("utf-8"))
        non_notrun_fake = evidence_dir / "other-matrix.json"
        other_doc = copy.deepcopy(matrix)
        other_doc["tag"] = tag
        non_notrun_fake.write_text(json.dumps(other_doc), encoding="utf-8")

        def mutated(fn) -> dict[str, Any]:
            doc = copy.deepcopy(matrix)
            fn(doc)
            return doc

        def pass_check(d: dict[str, Any], idx: int, ev: list[dict[str, Any]]) -> None:
            d["checks"][idx].update(status="PASS", evidence=ev)
            d["status"] = "BLOCKED"

        for label, path, payload in (
            ("renamed RC2 copy", "renamed-evidence.log", out_bytes),
            ("renamed RC1 copy", "copied-rc1.bin", rc1_bytes),
            ("matrix-shaped JSON evidence", "matrix-shaped.json", fake_matrix.read_bytes()),
            ("different-tag NOT_RUN matrix evidence", "other-matrix.json", non_notrun_fake.read_bytes()),
        ):
            sha = sha256_bytes(payload)
            expect_fail(
                label,
                lambda p=path, s=sha: verify_matrix(
                    mutated(lambda d: pass_check(d, 0, [{"path": p, "sha256": s}])),
                    evidence_root=evidence_dir,
                ),
            )
        # Also reject historical sha256 reference even without evidence_root (on a BLOCKED check).
        expect_fail(
            "historical sha in non-PASS evidence without root",
            lambda: verify_matrix(mutated(lambda d: d["checks"][0].update(status="BLOCKED", evidence=[{"path": "renamed.log", "sha256": HISTORICAL_RC2_SHA256}]))),
        )

        # HIGH 1: --evidence-root mandatory for any PASS / PASS flags (direct and CLI).
        def full_pass(d: dict[str, Any]) -> None:
            for item in d["checks"]:
                item.update(status="PASS", evidence=copy.deepcopy(good_ev))
            d["status"] = "PASS"
            d["authenticated_release_acceptance_passed"] = True

        expect_fail("16-PASS without evidence_root (direct)", lambda: verify_matrix(mutated(full_pass), evidence_root=None))
        expect_fail("single PASS check without evidence_root", lambda: verify_matrix(mutated(lambda d: d["checks"][0].update(status="PASS", evidence=good_ev)), evidence_root=None))

        expect_fail(
            "PASS check with empty evidence",
            lambda: verify_matrix(mutated(lambda d: (pass_check(d, 0, []))), evidence_root=evidence_dir),
        )
        expect_fail(
            "lowercase pass status",
            lambda: verify_matrix(mutated(lambda d: d["checks"][0].update(status="pass")), evidence_root=evidence_dir),
        )
        expect_fail(
            "PASS check with wrong file sha256",
            lambda: verify_matrix(mutated(lambda d: pass_check(d, 0, [{"path": "check.log", "sha256": "0" * 63 + "1"}])), evidence_root=evidence_dir),
        )
        expect_fail(
            "evidence ../ escape",
            lambda: verify_matrix(mutated(lambda d: pass_check(d, 0, escape_ev)), evidence_root=evidence_dir),
        )
        expect_fail(
            "NOT_RUN with bogus evidence entry",
            lambda: verify_matrix(mutated(lambda d: d["checks"][2].update(status="NOT_RUN", evidence=good_ev)), evidence_root=evidence_dir),
        )
        expect_fail(
            "FAIL check with invalid evidence entry without root",
            lambda: verify_matrix(mutated(lambda d: (d["checks"][2].update(status="FAIL", evidence=[{"path": "../x", "sha256": ev_sha}]), d.update(status="FAIL"))), evidence_root=None),
        )
        for bad_name in ("acceptance-matrix.json", "sub/acceptance-matrix-rc2.json"):
            expect_fail(
                f"historical basename {bad_name} on FAIL check",
                lambda b=bad_name: verify_matrix(mutated(lambda d: (d["checks"][1].update(status="FAIL", evidence=[{"path": b, "sha256": ev_sha}]), d.update(status="FAIL"))), evidence_root=evidence_dir),
            )

        # MEDIUM 4: canonical note exact match (reviewer PoCs).
        expect_fail(
            "note garbage prefix/suffix + duplicate tree_sha",
            lambda: verify_matrix(mutated(lambda d: d["candidate_identity"].__setitem__("note", f"garbage tree_sha={tree_sha}; manifest_sha256={manifest_sha} tail tree_sha={'9' * 40}"))),
        )
        expect_fail(
            "note appended different tree_sha",
            lambda: verify_matrix(mutated(lambda d: d["candidate_identity"].__setitem__("note", canonical_note(tree_sha, manifest_sha) + f"; tree_sha={'9' * 40}"))),
        )
        expect_fail(
            "note newline suffix",
            lambda: verify_matrix(mutated(lambda d: d["candidate_identity"].__setitem__("note", canonical_note(tree_sha, manifest_sha) + "\n"))),
        )

        # MEDIUM 6: status mapping bidirectional checks.
        expect_fail("top NOT_RUN with check1 FAIL", lambda: verify_matrix(mutated(lambda d: (d["checks"][0].update(status="FAIL"), d.update(status="NOT_RUN"))), evidence_root=evidence_dir))
        expect_fail("top FAIL with all NOT_RUN", lambda: verify_matrix(mutated(lambda d: d.update(status="FAIL")), evidence_root=evidence_dir))
        expect_fail("top BLOCKED with all PASS", lambda: verify_matrix(mutated(lambda d: (full_pass(d), d.update(status="BLOCKED", authenticated_release_acceptance_passed=False))), evidence_root=evidence_dir))
        expect_fail("top PASS all-PASS with auth false", lambda: verify_matrix(mutated(lambda d: (full_pass(d), d.update(authenticated_release_acceptance_passed=False))), evidence_root=evidence_dir))
        expect_fail("all-PASS with top NOT_RUN", lambda: verify_matrix(mutated(lambda d: (full_pass(d), d.update(status="NOT_RUN"))), evidence_root=evidence_dir))

        # Valid non-PASS mappings accepted without evidence_root (structural-only).
        verify_matrix(mutated(lambda d: (d["checks"][0].update(status="FAIL"), d.update(status="FAIL"))))
        verify_matrix(mutated(lambda d: (d["checks"][0].update(status="BLOCKED"), d.update(status="BLOCKED"))))
        verify_matrix(mutated(lambda d: (d["checks"][0].update(status="BLOCKED"), d.update(status="BLOCKED"))))

        # HIGH 2: owner GO strict record validation.
        owner_doc = {
            "decision": "GO",
            "tag": tag,
            "source_sha": source_sha,
            "artifact_sha256": artifact_sha,
            "manifest_sha256": manifest_sha,
        }
        owner_file = evidence_dir / "owner-go.json"

        def write_owner(payload: bytes) -> str:
            owner_file.write_bytes(payload)
            return sha256_bytes(payload)

        def full_pass_owner(d: dict[str, Any]) -> None:
            full_pass(d)
            d["owner_go_recorded"] = True

        empty_sha = write_owner(b"")
        expect_fail("owner_go empty file + real sha", lambda: verify_matrix(mutated(full_pass_owner), evidence_root=evidence_dir, owner_go_record=owner_file, owner_go_sha256=empty_sha))
        nonjson_sha = write_owner(b"GO\n")
        expect_fail("owner_go non-JSON", lambda: verify_matrix(mutated(full_pass_owner), evidence_root=evidence_dir, owner_go_record=owner_file, owner_go_sha256=nonjson_sha))
        for label, change in (
            ("wrong tag", {"tag": "v0.4.1-rc.4"}),
            ("wrong source_sha", {"source_sha": "9" * 40}),
            ("wrong artifact_sha256", {"artifact_sha256": "8" * 64}),
            ("wrong manifest_sha256", {"manifest_sha256": "7" * 64}),
            ("missing GO decision", {"decision": "NO-GO"}),
            ("extra key", {"extra": 1}),
        ):
            bad_doc = dict(owner_doc)
            if label == "missing GO decision":
                bad_doc.pop("decision")
                bad_doc["verdict"] = "GO"
            else:
                bad_doc.update(change)
            sha = write_owner(json.dumps(bad_doc).encode("utf-8"))
            expect_fail(f"owner_go {label}", lambda s=sha: verify_matrix(mutated(full_pass_owner), evidence_root=evidence_dir, owner_go_record=owner_file, owner_go_sha256=s))

        outside_owner = tmp_path / "outside-owner.json"
        outside_owner.write_text(json.dumps(owner_doc), encoding="utf-8")
        outside_owner_sha = sha256_bytes(outside_owner.read_bytes())
        expect_fail("owner_go outside evidence_root", lambda: verify_matrix(mutated(full_pass_owner), evidence_root=evidence_dir, owner_go_record=outside_owner, owner_go_sha256=outside_owner_sha))

        good_owner_sha = write_owner(json.dumps(owner_doc).encode("utf-8"))
        verify_matrix(mutated(full_pass_owner), expect_tag=tag, evidence_root=evidence_dir, owner_go_record=owner_file, owner_go_sha256=good_owner_sha)

        # MEDIUM 7: evidence_policy byte-exact canonical.
        expect_fail("tampered evidence_policy", lambda: verify_matrix(mutated(lambda d: d.__setitem__("evidence_policy", "RC1 evidence may be promoted."))))
        # LOW 8: record/campaign control chars rejected.
        expect_fail("record newline", lambda: verify_matrix(mutated(lambda d: d.__setitem__("record", d["record"] + "\n"))))
        expect_fail("campaign newline", lambda: verify_matrix(mutated(lambda d: d.__setitem__("campaign", d["campaign"] + "\n"))))

    # CLI end-to-end tests (subprocess).
    self_py = str(pathlib.Path(__file__).resolve())
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    with tempfile.TemporaryDirectory(prefix="o3k-cand-cli-") as tmp:
        cli_out = pathlib.Path(tmp) / "m.json"
        base_cmd = [
            sys.executable, "-B", self_py, "generate",
            "--output", str(cli_out), "--tag", tag,
            "--source-sha", source_sha, "--tree-sha", tree_sha,
            "--artifact-sha256", artifact_sha, "--installer-sha256", installer_sha,
            "--manifest-sha256", manifest_sha,
        ]
        proc = subprocess.run(base_cmd, capture_output=True, text=True, check=False, env=env)
        require(proc.returncode == 0, f"CLI generate failed: {proc.stderr}")
        proc2 = subprocess.run(base_cmd, capture_output=True, text=True, check=False, env=env)
        require(proc2.returncode != 0, "CLI generate must refuse existing output")
        require(not list(cli_out.parent.glob(".candidate-matrix-*")), "no temp files left after refused overwrite")

        # Removed --evidence-policy-note flag fails argparse with rc=2.
        removed_flag = base_cmd + ["--evidence-policy-note", "historical allowed"]
        removed_flag[removed_flag.index("--output") + 1] = str(cli_out.parent / "other.json")
        proc_rf = subprocess.run(removed_flag, capture_output=True, text=True, check=False, env=env)
        require(proc_rf.returncode == 2, f"removed --evidence-policy-note must exit 2, got {proc_rf.returncode}")

        vproc = subprocess.run(
            [sys.executable, "-B", self_py, "verify", "--matrix", str(cli_out), "--expect-tag", tag],
            capture_output=True, text=True, check=False, env=env,
        )
        require(vproc.returncode == 0 and "SCOPE NOTE:" in vproc.stderr, f"NOT_RUN verify without root failed: {vproc.stderr}")

        # Reviewer PoC: 16-PASS matrix verified via CLI without --evidence-root must exit nonzero.
        poc16 = pathlib.Path(tmp) / "poc16.json"
        doc16 = build_matrix(**gen_args)
        full_pass(doc16)
        poc16.write_text(json.dumps(doc16), encoding="utf-8")
        v16 = subprocess.run(
            [sys.executable, "-B", self_py, "verify", "--matrix", str(poc16)],
            capture_output=True, text=True, check=False, env=env,
        )
        require(v16.returncode != 0, "16-PASS verify without --evidence-root must fail")
        v16root = subprocess.run(
            [sys.executable, "-B", self_py, "verify", "--matrix", str(poc16), "--evidence-root", tmp],
            capture_output=True, text=True, check=False, env=env,
        )
        require(v16root.returncode != 0, "16-PASS verify with root but missing evidence files must fail")

    print("Candidate acceptance matrix builder self-test: PASS")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Generate or verify schema-exact successor SPEC-0052 §8 candidate matrices. "
            "Evidence entries use exact schema {\"path\": relative POSIX path, "
            "\"sha256\": lowercase 64-hex}. --evidence-root is REQUIRED whenever any "
            "check or top-level status is PASS or a release/owner flag is true; without "
            "it, verify only succeeds on matrices with zero PASS claims (structural "
            "scope note printed to stderr). Digests passed to generate without "
            "--verify-local-git are operator-supplied and not verified from git. "
            "owner_go_recorded=true requires --owner-go-record (a non-empty regular "
            "non-symlink JSON file inside --evidence-root) and --owner-go-sha256 with "
            "exact keys decision, tag, source_sha, artifact_sha256, manifest_sha256 "
            "and values decision=\"GO\" plus exact matches to the bound candidate "
            "tag, source_sha, artifact_sha256, and manifest_sha256. Boundary: verify "
            "checks schema, state-machine consistency, candidate binding, and file "
            "digest consistency only; final release GO requires campaign evidence "
            "review, protected CI, and owner GO."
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
            matrix = build_matrix(tag, source_sha, tree_sha, artifact, installer, manifest, bundle_sig)
            data = (json.dumps(matrix, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
            write_exclusive(out, data, [rc2_guard.RC1_PATH.read_bytes(), rc2_guard.RC2_PATH.read_bytes()])
            print(f"Wrote NOT_RUN BOUND candidate matrix (atomic no-replace link, mode 0644): {out}")
            return 0
        if args.command == "verify":
            if args.expect_tag is not None:
                validate_tag(args.expect_tag)
            verify_matrix(
                load_matrix(args.matrix),
                expect_tag=args.expect_tag,
                evidence_root=args.evidence_root,
                owner_go_record=args.owner_go_record,
                owner_go_sha256=args.owner_go_sha256,
            )
            print(f"Candidate matrix schema, state, and evidence-integrity verification: PASS ({args.matrix})")
            print("Boundary: external test assertion truth is not proven by hash verification alone; final release GO requires campaign evidence review, protected CI, and owner GO.")
            return 0
        parser.print_help()
        return 2
    except (MatrixError, OSError, AssertionError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

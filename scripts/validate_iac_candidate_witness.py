#!/usr/bin/env python3
"""Validate an EA candidate P13.7 IaC witness record (issue #1437).

Exit conventions (fail-closed for release tooling):
  * 0: structurally valid witness whose result is PASS, with inner P13.7
       evidence hash binding and validate_p13_7_evidence.py subprocess PASS
       (or a structurally valid FAIL record only when --allow-failed-record).
  * 2: any validation failure, OR result != PASS without --allow-failed-record.

Scope note: exit 0 proves schema, byte-to-pin manifest/bundle consistency, and
consistency with validate_p13_7_evidence.py. Candidate authenticity still
anchors externally to signed release digests (artifact_sha256/manifest_sha256):
this witness never verifies release signatures (release_signature_verified is
always false). Terraform is always NOT_RUN here.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import importlib.util
import json
import pathlib
import re
import subprocess
import sys
import tempfile
from typing import Any

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
ROOT_DIR = SCRIPT_DIR.parent
P13_VALIDATOR = SCRIPT_DIR / "validate_p13_7_evidence.py"
CONTRACT_REL = "contracts/iac-openstack-profile-v1.yaml"

EXPECTED_ARTIFACT_TYPE = "o3k-ea-candidate-iac-witness"
EXPECTED_PROFILE = "o3k-early-access-v1"
EXPECTED_IAC_PROFILE = "p13-iac-compatibility-v1"
EXPECTED_RUNTIME_POSTURE = "p13-harness-spawned-daemons-from-verified-bundle-binaries"
EXPECTED_CLAIM_SCOPE = "bounded profile operations only; not full OpenStack parity"
EXPECTED_TERRAFORM_NOT_RUN_REASON = "P13.7 harness executes OpenTofu 1.12.6 only"
EXPECTED_SCOPE_SOURCE = "contracts/iac-openstack-profile-v1.yaml provider_evidence"
EXPECTED_UNVERIFIED_REASON = (
    "contract provider_evidence is provider-unverified (route_evidence: missing); "
    "P13.7 OpenTofu graph also exercises these network resources"
)
LIFECYCLE_GROUP_LABEL = "provider-lifecycle-verified (bounded P13.2 subset)"
UNVERIFIED_TIER = "provider-unverified"

TAG_RE = re.compile(r"v0\.4\.[1-9][0-9]*(-(rc|alpha)\.[1-9][0-9]*)?")
FORBIDDEN_TAGS = {"v0.4.1-rc.1", "v0.4.1-rc.2"}
HEX40_RE = re.compile(r"[0-9a-f]{40}")
HEX64_RE = re.compile(r"[0-9a-f]{64}")
PASSWORD_URI_RE = re.compile(r"postgres(?:ql)?://([^:\s/@]+):([^@\s]+)@")
GATES = [f"R{i}" for i in range(1, 11)]

CANDIDATE_KEYS = {
    "tag", "source_sha", "tree_sha", "artifact_sha256",
    "installer_sha256", "manifest_sha256",
}
RB_KEYS = {
    "bundle_dir_basename", "binary_paths", "binary_sha256", "all_match_sha256s",
    "bundle_verifier_full_mode", "release_signature_verified",
    "manifest_sha256_verified", "artifact_pin_in_manifest",
}
TC_KEYS = {
    "opentofu_version", "provider", "provider_version", "provider_sha256",
    "provider_archive_sha256", "provider_modified",
}
REQUIRED_KEYS = {
    "artifact_type", "schema_version", "candidate", "profile", "iac_profile",
    "runtime_posture", "release_bundle", "toolchain", "gates",
    "contract_non_unverified_resources", "contract_provider_unverified_resources",
    "provider_evidence_tiers", "scope_source", "contract_provider_unverified_reason",
    "engines", "terraform_detail", "witness_passed", "result",
    "not_spec_0052_evidence", "tested_runtime_head_is_self_reported",
    "compatibility_claim_scope", "evidence_files", "pg_admin_url_supplied",
}
ALLOWED_EVIDENCE_FILES = {
    "p13-7-evidence.json", "harness-stdout.log", "harness-stderr.log",
}


class Failure(Exception):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise Failure(message)


def sha256_file(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def validate_tag(tag: Any) -> str:
    require(isinstance(tag, str) and TAG_RE.fullmatch(tag) is not None,
            f"invalid tag: {tag!r}")
    require(tag not in FORBIDDEN_TAGS, f"immutable historical tag refused: {tag}")
    require(not tag.startswith("v0.4.0"), f"v0.4.0 tag refused: {tag}")
    return tag


def validate_hex(value: Any, pattern: re.Pattern[str], label: str) -> str:
    require(isinstance(value, str) and pattern.fullmatch(value) is not None,
            f"{label} must be lowercase hex of expected length: {value!r}")
    require(set(value) != {"0"}, f"{label} must not be all-zero")
    return value


def load_module(path: pathlib.Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    require(spec is not None and spec.loader is not None, f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    prev = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = prev
    return module


def expected_scope(root: pathlib.Path) -> dict:
    """Derive scope lists and tiers from contracts/iac-openstack-profile-v1.yaml."""
    try:
        import yaml
    except ModuleNotFoundError as exc:
        raise Failure("PyYAML (python3-yaml) is required to parse the IaC contract") from exc
    contract_path = pathlib.Path(root) / CONTRACT_REL
    try:
        contract = yaml.safe_load(contract_path.read_text(encoding="utf-8"))
        resources = contract["resources"]
    except Exception as exc:
        raise Failure(f"could not parse {contract_path}: {exc}") from exc
    require(isinstance(resources, list) and resources, "contract resources must be non-empty")
    tiers = {
        "provider-verified": [],
        LIFECYCLE_GROUP_LABEL: [],
        "bounded-provider-lifecycle-verified": [],
        UNVERIFIED_TIER: [],
    }
    for row in resources:
        name = row.get("resource") if isinstance(row, dict) else None
        pe = row.get("provider_evidence") if isinstance(row, dict) else None
        require(isinstance(name, str) and isinstance(pe, str),
                "each contract resource needs resource and provider_evidence strings")
        if pe == "provider-verified":
            tiers["provider-verified"].append(name)
        elif pe.startswith("provider-lifecycle-verified (bounded P13.2") and pe.endswith(" subset)"):
            tiers[LIFECYCLE_GROUP_LABEL].append(name)
        elif pe == "bounded-provider-lifecycle-verified":
            tiers["bounded-provider-lifecycle-verified"].append(name)
        elif pe == UNVERIFIED_TIER:
            tiers[UNVERIFIED_TIER].append(name)
        else:
            raise Failure(f"unrecognized provider_evidence label for {name}: {pe!r}")
    for label in tiers:
        tiers[label] = sorted(tiers[label])
        require(len(tiers[label]) == len(set(tiers[label])), f"duplicate resource in tier {label}")
    non_unverified = sorted(
        set(tiers["provider-verified"])
        | set(tiers[LIFECYCLE_GROUP_LABEL])
        | set(tiers["bounded-provider-lifecycle-verified"])
    )
    return {
        "contract_non_unverified_resources": non_unverified,
        "contract_provider_unverified_resources": list(tiers[UNVERIFIED_TIER]),
        "provider_evidence_tiers": tiers,
    }


def build_valid_p13_evidence(source_sha: str, provider_sha256: str) -> dict:
    """Build a valid P13.7 fixture from validate_p13_7_evidence.self_test's literal."""
    source = P13_VALIDATOR.read_text(encoding="utf-8")
    tree = ast.parse(source)
    assign = None
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "self_test":
            for stmt in node.body:
                if isinstance(stmt, ast.Assign) and any(
                    isinstance(t, ast.Name) and t.id == "valid" for t in stmt.targets
                ):
                    assign = stmt
                    break
    require(assign is not None, "could not locate valid fixture in P13.7 validator")
    module = load_module(P13_VALIDATOR, "p13_7_evidence_validator_fixture")
    namespace = {
        name: getattr(module, name)
        for name in (
            "EXPECTED_ARTIFACT_TYPE", "EXPECTED_PHASE", "EXPECTED_PROFILE",
            "EXPECTED_OPENTOFU", "EXPECTED_PROVIDER", "EXPECTED_IMAGE_SHA256",
            "GATE_REQUIRED_KEYS",
        )
    }
    expr = ast.Expression(body=assign.value)
    ast.fix_missing_locations(expr)
    doc = eval(compile(expr, str(P13_VALIDATOR), "eval"), dict(namespace))
    doc["tested_runtime_head_sha"] = source_sha
    doc["toolchain"]["provider_binary_sha256"] = provider_sha256
    doc["toolchain"]["provider_archive_sha256"] = hashlib.sha256(b"provider-archive").hexdigest()
    return doc


def read_sums(bundle: pathlib.Path) -> dict[str, str]:
    sums = {}
    sums_path = bundle / "SHA256SUMS"
    require(sums_path.is_file() and not sums_path.is_symlink(), "bundle SHA256SUMS missing")
    for line in sums_path.read_text(encoding="utf-8").splitlines():
        if line.strip() and len(line) >= 67:
            digest, name = line[:64], line[66:]
            if name.startswith("./"):
                name = name[2:]
            sums[name] = digest
    return sums


def check_bundle_binding(doc: dict, bundle_dir: pathlib.Path, passed: bool) -> None:
    bundle = pathlib.Path(bundle_dir).resolve()
    cand = doc["candidate"]
    rb = doc["release_bundle"]
    sums = read_sums(bundle)
    for comp in ("o3kd", "network", "compute"):
        rel = rb["binary_paths"][comp]
        bpath = (bundle / rel).resolve()
        require(bpath.is_relative_to(bundle) and bpath.is_file(),
                f"bundle binary escapes bundle or missing: {comp}")
        digest = sha256_file(bpath)
        require(digest == rb["binary_sha256"][comp],
                f"bundle binary {comp} sha256 differs from witness")
        require(sums.get(rel) == digest, f"bundle binary {comp} not matching SHA256SUMS")

    manifest_path = bundle / "manifest.json"
    require(manifest_path.is_file() and not manifest_path.is_symlink(),
            "bundle manifest.json must be a regular non-symlink file")
    manifest_sha = sha256_file(manifest_path)
    require(manifest_sha == cand["manifest_sha256"],
            "bundle manifest.json sha256 differs from candidate manifest_sha256")
    require(sums.get("manifest.json") == manifest_sha, "SHA256SUMS entry for manifest.json mismatch")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    require(isinstance(manifest, dict), "manifest.json must be object")
    require(manifest.get("source_commit") == cand["source_sha"], "manifest source_commit mismatch")
    require(manifest.get("source_tree") == cand["tree_sha"], "manifest source_tree mismatch")
    expected_version = cand["tag"][1:] if cand["tag"].startswith("v") else cand["tag"]
    require(manifest.get("version") == expected_version, "manifest version mismatch")
    require(manifest.get("installer_sha256") == cand["installer_sha256"],
            "manifest installer_sha256 mismatch")
    installer_path = bundle / "packaging/get-o3k.sh"
    require(installer_path.is_file() and not installer_path.is_symlink(),
            "bundle packaging/get-o3k.sh missing or non-regular")
    installer_sha = sha256_file(installer_path)
    require(installer_sha == cand["installer_sha256"],
            "bundled get-o3k.sh sha256 differs from installer_sha256")
    require(sums.get("packaging/get-o3k.sh") == installer_sha,
            "SHA256SUMS entry for packaging/get-o3k.sh mismatch")
    if "release_artifact_sha256" in manifest and manifest["release_artifact_sha256"] is not None:
        require(manifest["release_artifact_sha256"] == cand["artifact_sha256"],
                "manifest release_artifact_sha256 differs from artifact_sha256")
    if passed:
        require("release_artifact_sha256" in manifest and manifest["release_artifact_sha256"] is not None,
                "PASS witness requires release_artifact_sha256 pin in manifest")
        require(rb["artifact_pin_in_manifest"] is True, "PASS requires artifact_pin_in_manifest")


def check_evidence_files(doc: dict, evidence_dir: pathlib.Path | None, passed: bool) -> None:
    ef = doc["evidence_files"]
    require(isinstance(ef, dict) and set(ef).issubset(ALLOWED_EVIDENCE_FILES),
            f"evidence_files keys must be subset of {sorted(ALLOWED_EVIDENCE_FILES)}")
    for name, digest in ef.items():
        validate_hex(digest, HEX64_RE, f"evidence_files[{name}]")
    inner_rel = "p13-7-evidence.json"
    if passed:
        require(inner_rel in ef, "PASS witness must bind p13-7-evidence.json")
        require("harness-stdout.log" in ef and "harness-stderr.log" in ef,
                "PASS witness must bind redacted harness logs")
    if evidence_dir is None:
        if passed:
            raise Failure("evidence_dir is required to validate a PASS witness")
        return
    ev = pathlib.Path(evidence_dir)
    for name, digest in ef.items():
        fpath = ev / name
        require(fpath.is_file() and not fpath.is_symlink(), f"evidence file missing: {name}")
        require(sha256_file(fpath) == digest, f"evidence file sha256 mismatch: {name}")
        if name in ("harness-stdout.log", "harness-stderr.log"):
            text = fpath.read_text(encoding="utf-8", errors="replace")
            for match in PASSWORD_URI_RE.finditer(text):
                require(match.group(2) in ("<redacted>", "****"),
                        f"unredacted PostgreSQL password URI in {name}")


def validate_witness(
    doc: dict,
    evidence_dir: pathlib.Path | None = None,
    bundle_dir: pathlib.Path | None = None,
    allow_failed_record: bool = False,
    root: pathlib.Path | None = None,
) -> dict:
    root = pathlib.Path(root) if root is not None else ROOT_DIR
    require(isinstance(doc, dict), "witness must be a JSON object")
    require(set(doc) == REQUIRED_KEYS,
            f"witness exact top-level keys mismatch (extra={sorted(set(doc) - REQUIRED_KEYS)}, "
            f"missing={sorted(REQUIRED_KEYS - set(doc))})")
    require(doc["artifact_type"] == EXPECTED_ARTIFACT_TYPE, "artifact_type mismatch")
    require(doc["schema_version"] == 1 and type(doc["schema_version"]) is int,
            "schema_version must be integer 1")
    require(doc["profile"] == EXPECTED_PROFILE, "profile mismatch")
    require(doc["iac_profile"] == EXPECTED_IAC_PROFILE, "iac_profile mismatch")
    require(doc["runtime_posture"] == EXPECTED_RUNTIME_POSTURE, "runtime_posture mismatch")
    require(doc["not_spec_0052_evidence"] is True, "not_spec_0052_evidence must be true")
    require(doc["tested_runtime_head_is_self_reported"] is True,
            "tested_runtime_head_is_self_reported must be true")
    require(doc["compatibility_claim_scope"] == EXPECTED_CLAIM_SCOPE,
            "compatibility_claim_scope mismatch")

    cand = doc["candidate"]
    require(isinstance(cand, dict) and set(cand) == CANDIDATE_KEYS,
            "candidate keys mismatch")
    validate_tag(cand["tag"])
    validate_hex(cand["source_sha"], HEX40_RE, "source_sha")
    validate_hex(cand["tree_sha"], HEX40_RE, "tree_sha")
    for key in ("artifact_sha256", "installer_sha256", "manifest_sha256"):
        validate_hex(cand[key], HEX64_RE, key)

    rb = doc["release_bundle"]
    require(isinstance(rb, dict) and set(rb) == RB_KEYS, "release_bundle exact keys mismatch")
    require(isinstance(rb.get("bundle_dir_basename"), str) and rb["bundle_dir_basename"],
            "bundle_dir_basename missing")
    for key in ("all_match_sha256s", "bundle_verifier_full_mode", "manifest_sha256_verified"):
        require(rb.get(key) is True, f"release_bundle.{key} must be true")
    require(rb.get("release_signature_verified") is False,
            "release_bundle.release_signature_verified must be false (no signature check is performed)")
    require(type(rb.get("artifact_pin_in_manifest")) is bool,
            "artifact_pin_in_manifest must be bool")
    for key in ("binary_paths", "binary_sha256"):
        require(isinstance(rb.get(key), dict) and set(rb[key]) == {"o3kd", "network", "compute"},
                f"release_bundle.{key} keys mismatch")
    for comp in ("o3kd", "network", "compute"):
        rel = rb["binary_paths"][comp]
        require(isinstance(rel, str) and rel and not rel.startswith("/")
                and ".." not in pathlib.PurePosixPath(rel).parts
                and "target" not in pathlib.PurePosixPath(rel).parts,
                f"unsafe binary_paths.{comp}: {rel!r}")
        validate_hex(rb["binary_sha256"][comp], HEX64_RE, f"binary_sha256.{comp}")

    tc = doc["toolchain"]
    require(isinstance(tc, dict) and set(tc) == TC_KEYS, "toolchain exact keys mismatch")
    require(tc.get("opentofu_version") == "1.12.6", "opentofu_version must be 1.12.6")
    require(tc.get("provider") == "terraform-provider-openstack/openstack", "provider mismatch")
    require(tc.get("provider_version") == "3.4.0", "provider_version must be 3.4.0")
    validate_hex(tc.get("provider_sha256"), HEX64_RE, "provider_sha256")
    validate_hex(tc.get("provider_archive_sha256"), HEX64_RE, "provider_archive_sha256")
    require(tc.get("provider_modified") is False, "provider_modified must be false")

    exp = expected_scope(root)
    for key, value in exp.items():
        require(doc[key] == value, f"{key} does not match contract provider_evidence metadata")
    require(isinstance(doc["contract_non_unverified_resources"], list)
            and isinstance(doc["contract_provider_unverified_resources"], list)
            and not (set(doc["contract_non_unverified_resources"])
                     & set(doc["contract_provider_unverified_resources"])),
            "contract non-unverified and provider-unverified lists must be disjoint")
    require(doc["scope_source"] == EXPECTED_SCOPE_SOURCE, "scope_source mismatch")
    require(doc["contract_provider_unverified_reason"] == EXPECTED_UNVERIFIED_REASON,
            "contract_provider_unverified_reason mismatch")

    require(isinstance(doc["pg_admin_url_supplied"], bool), "pg_admin_url_supplied must be bool")
    result = doc["result"]
    require(result in ("PASS", "FAIL"), "result must be PASS or FAIL")
    engines = doc["engines"]
    require(isinstance(engines, dict) and set(engines) == {"opentofu", "terraform"},
            "engines exact keys mismatch")
    require(engines["terraform"] == "NOT_RUN",
            "engines.terraform must always be NOT_RUN in this witness")
    td = doc["terraform_detail"]
    require(isinstance(td, dict) and set(td) == {"status", "reason"}
            and td["status"] == "NOT_RUN" and td["reason"] == EXPECTED_TERRAFORM_NOT_RUN_REASON,
            "terraform_detail must record the fixed OpenTofu-only NOT_RUN reason")

    if result == "PASS":
        require(doc["witness_passed"] is True and type(doc["witness_passed"]) is bool,
                "PASS requires witness_passed is True")
        require(engines["opentofu"] == "PASS", "PASS requires engines.opentofu == PASS")
        require(rb["artifact_pin_in_manifest"] is True,
                "PASS requires artifact_pin_in_manifest is True")
    else:
        require(doc["witness_passed"] is False and type(doc["witness_passed"]) is bool,
                "FAIL requires witness_passed is False")
        require(engines["opentofu"] == "FAIL", "FAIL requires engines.opentofu == FAIL")

    require(isinstance(doc["gates"], dict), "gates must be object")

    if result != "PASS":
        check_evidence_files(doc, evidence_dir, passed=False)
        require(allow_failed_record, "witness result is FAIL (use --allow-failed-record for forensics)")
        if bundle_dir is not None:
            check_bundle_binding(doc, pathlib.Path(bundle_dir), passed=False)
        return {"result": "FAIL"}

    require(set(doc["gates"]) == set(GATES)
            and all(doc["gates"][g] == "passed" for g in GATES),
            "PASS witness requires all R1..R10 gates passed")
    check_evidence_files(doc, evidence_dir, passed=True)
    inner_path = pathlib.Path(evidence_dir) / "p13-7-evidence.json"
    proc = subprocess.run(
        [sys.executable, "-B", str(P13_VALIDATOR), str(inner_path)],
        capture_output=True, text=True, check=False,
    )
    require(proc.returncode == 0,
            f"inner P13.7 evidence failed validator: {proc.stderr.strip()[-400:]}")

    inner = json.loads(inner_path.read_text(encoding="utf-8"))
    require(inner.get("tested_runtime_head_sha") == cand["source_sha"],
            "inner tested_runtime_head_sha differs from candidate source_sha")
    itc = inner.get("toolchain", {})
    require(itc.get("provider_binary_sha256") == tc["provider_sha256"],
            "inner provider_binary_sha256 differs from witness provider_sha256")
    require(itc.get("provider_archive_sha256") == tc["provider_archive_sha256"],
            "inner provider_archive_sha256 differs from witness provider_archive_sha256")
    require(itc.get("provider_modified") is False, "inner provider_modified not false")
    inner_gates = {row["gate"]: row["result"] for row in inner.get("gates", [])}
    require(all(inner_gates.get(g) == "passed" for g in GATES)
            and doc["gates"] == inner_gates,
            "witness gates do not match inner evidence gates")

    if bundle_dir is not None:
        check_bundle_binding(doc, bundle_dir, passed=True)
    return {"result": "PASS"}


def make_valid_witness_doc(cand: dict, provider_sha256: str, provider_archive_sha256: str,
                           inner_sha256: str, root: pathlib.Path | None = None) -> dict:
    exp = expected_scope(root or ROOT_DIR)
    return {
        "artifact_type": EXPECTED_ARTIFACT_TYPE,
        "schema_version": 1,
        "candidate": cand,
        "profile": EXPECTED_PROFILE,
        "iac_profile": EXPECTED_IAC_PROFILE,
        "runtime_posture": EXPECTED_RUNTIME_POSTURE,
        "release_bundle": {
            "bundle_dir_basename": "o3k-0.4.1-rc.3",
            "binary_paths": {
                "o3kd": "bin/o3kd", "network": "bin/o3k-network", "compute": "bin/o3k-compute",
            },
            "binary_sha256": {"o3kd": "a" * 64, "network": "b" * 64, "compute": "c" * 64},
            "all_match_sha256s": True,
            "bundle_verifier_full_mode": True,
            "release_signature_verified": False,
            "manifest_sha256_verified": True,
            "artifact_pin_in_manifest": True,
        },
        "toolchain": {
            "opentofu_version": "1.12.6",
            "provider": "terraform-provider-openstack/openstack",
            "provider_version": "3.4.0",
            "provider_sha256": provider_sha256,
            "provider_archive_sha256": provider_archive_sha256,
            "provider_modified": False,
        },
        "gates": {g: "passed" for g in GATES},
        **exp,
        "scope_source": EXPECTED_SCOPE_SOURCE,
        "contract_provider_unverified_reason": EXPECTED_UNVERIFIED_REASON,
        "engines": {"opentofu": "PASS", "terraform": "NOT_RUN"},
        "terraform_detail": {
            "status": "NOT_RUN", "reason": EXPECTED_TERRAFORM_NOT_RUN_REASON,
        },
        "witness_passed": True,
        "result": "PASS",
        "not_spec_0052_evidence": True,
        "tested_runtime_head_is_self_reported": True,
        "compatibility_claim_scope": EXPECTED_CLAIM_SCOPE,
        "evidence_files": {
            "p13-7-evidence.json": inner_sha256,
            "harness-stdout.log": hashlib.sha256(b"").hexdigest(),
            "harness-stderr.log": hashlib.sha256(b"").hexdigest(),
        },
        "pg_admin_url_supplied": False,
    }


def self_test() -> None:
    builder = load_module(
        ROOT_DIR / "tests/ea-qualification/build-candidate-acceptance-matrix.py",
        "candidate_matrix_builder_for_tag_parity",
    )
    for good in ("v0.4.1", "v0.4.1-rc.3", "v0.4.2-alpha.1", "v0.4.10"):
        validate_tag(good)
        builder.validate_tag(good)
    for bad in ("v0.4.0", "v0.4.0-rc.9", "v0.4.1-rc.1", "v0.4.1-rc.2",
                "v0.4.1-rc.0", "V0.4.1", "v0.4.1-rc.3\n", "v0.4.1-rc.3x"):
        for fn in (validate_tag, builder.validate_tag):
            try:
                fn(bad)
            except Exception:
                pass
            else:
                raise Failure(f"self-test: tag rule accepted {bad!r}")

    cand = {
        "tag": "v0.4.1-rc.3",
        "source_sha": "1" * 40,
        "tree_sha": "2" * 40,
        "artifact_sha256": "3" * 64,
        "installer_sha256": "4" * 64,
        "manifest_sha256": "5" * 64,
    }
    provider_sha = "6" * 64
    with tempfile.TemporaryDirectory() as tmp:
        ev_dir = pathlib.Path(tmp)
        inner_path = ev_dir / "p13-7-evidence.json"
        inner_doc = build_valid_p13_evidence(cand["source_sha"], provider_sha)
        inner_path.write_text(json.dumps(inner_doc, indent=2, sort_keys=True) + "\n")
        archive_sha = inner_doc["toolchain"]["provider_archive_sha256"]
        (ev_dir / "harness-stdout.log").write_bytes(b"")
        (ev_dir / "harness-stderr.log").write_bytes(b"")
        base = make_valid_witness_doc(cand, provider_sha, archive_sha, sha256_file(inner_path))
        validate_witness(base, evidence_dir=ev_dir)

        def expect_fail(label: str, mutate, **kwargs):
            doc = json.loads(json.dumps(base))
            mutate(doc)
            try:
                validate_witness(doc, evidence_dir=ev_dir, **kwargs)
            except Failure:
                return
            raise Failure(f"self-test FAILED: {label} accepted")

        expect_fail("wrong tag", lambda d: d["candidate"].__setitem__("tag", "v0.4.1-rc.2"))
        expect_fail("zero source sha", lambda d: d["candidate"].__setitem__("source_sha", "0" * 40))
        expect_fail("provider_modified true", lambda d: d["toolchain"].__setitem__("provider_modified", True))
        expect_fail("wrong tofu version", lambda d: d["toolchain"].__setitem__("opentofu_version", "1.11.0"))
        expect_fail("wrong provider version", lambda d: d["toolchain"].__setitem__("provider_version", "3.5.0"))
        expect_fail("not_spec_0052 false", lambda d: d.__setitem__("not_spec_0052_evidence", False))
        expect_fail("all_match false", lambda d: d["release_bundle"].__setitem__("all_match_sha256s", False))
        expect_fail("bundle_verifier_full_mode false", lambda d: d["release_bundle"].__setitem__("bundle_verifier_full_mode", False))
        expect_fail("release_signature_verified true", lambda d: d["release_bundle"].__setitem__("release_signature_verified", True))
        expect_fail("legacy full_bundle_verification key", lambda d: d["release_bundle"].__setitem__("full_bundle_verification", True))
        expect_fail("provider_archive mismatch", lambda d: d["toolchain"].__setitem__("provider_archive_sha256", "8" * 64))
        expect_fail("terraform PASS", lambda d: d["engines"].__setitem__("terraform", "PASS"))
        expect_fail("terraform FAIL", lambda d: d["engines"].__setitem__("terraform", "FAIL"))
        expect_fail("extra terraform_evidence key", lambda d: d.__setitem__("terraform_evidence", {"status": "PASS"}))
        expect_fail("opentofu FAIL on PASS result", lambda d: d["engines"].__setitem__("opentofu", "FAIL"))
        expect_fail("witness_passed false on PASS", lambda d: d.__setitem__("witness_passed", False))
        expect_fail("wrong NOT_RUN reason", lambda d: d["terraform_detail"].__setitem__("reason", "other"))
        expect_fail("unknown evidence_files key", lambda d: d["evidence_files"].__setitem__("extra.log", "a" * 64))
        expect_fail("missing unverified entry", lambda d: d["contract_provider_unverified_resources"].pop())
        expect_fail("promote provider-unverified resource", lambda d: d["contract_non_unverified_resources"].append(d["contract_provider_unverified_resources"][0]))
        expect_fail("promote provider-unverified tier", lambda d: d["provider_evidence_tiers"].__setitem__("provider-unverified", []))
        expect_fail("stale verified_resource_scope key", lambda d: (d.__setitem__("verified_resource_scope", d.pop("contract_non_unverified_resources"))))

        # Contract-driven --root behavior: changing provider_evidence updates expected lists.
        alt_root = ev_dir / "alt-root"
        (alt_root / "contracts").mkdir(parents=True)
        import copy, yaml
        contract = yaml.safe_load((ROOT_DIR / CONTRACT_REL).read_text(encoding="utf-8"))
        for r in contract["resources"]:
            if r["resource"] == "openstack_images_image_v2":
                r["provider_evidence"] = "provider-unverified"
        (alt_root / CONTRACT_REL).write_text(yaml.safe_dump(contract), encoding="utf-8")
        alt_exp = expected_scope(alt_root)
        require(len(alt_exp["contract_non_unverified_resources"]) == 8
                and len(alt_exp["contract_provider_unverified_resources"]) == 6,
                "self-test: alt contract expected 8/6 split")
        alt_doc = json.loads(json.dumps(base))
        alt_doc.update(alt_exp)
        validate_witness(alt_doc, evidence_dir=ev_dir, root=alt_root)
        try:
            validate_witness(alt_doc, evidence_dir=ev_dir)
        except Failure:
            pass
        else:
            raise Failure("self-test: alt scope accepted against default repo root")
        try:
            validate_witness(base, evidence_dir=ev_dir, root=alt_root)
        except Failure:
            pass
        else:
            raise Failure("self-test: stale 9/5 lists accepted against modified contract root")

        # Tampered inner evidence and log secret scan.
        raw = inner_path.read_bytes()
        inner_path.write_bytes(raw + b" ")
        expect_fail("tampered inner hash", lambda d: None)
        inner_path.write_bytes(raw)
        bad_inner = json.loads(json.dumps(inner_doc))
        bad_inner["gates"][4].pop("checksum_match")
        inner_path.write_text(json.dumps(bad_inner))
        expect_fail("inner R5 proof removed with updated hash",
                    lambda d: d["evidence_files"].__setitem__("p13-7-evidence.json", sha256_file(inner_path)))
        inner_path.write_bytes(raw)

        fail_doc = json.loads(json.dumps(base))
        fail_doc["result"] = "FAIL"
        fail_doc["witness_passed"] = False
        fail_doc["engines"]["opentofu"] = "FAIL"
        validate_witness(fail_doc, evidence_dir=ev_dir, allow_failed_record=True)
        try:
            validate_witness(fail_doc, evidence_dir=ev_dir)
        except Failure:
            pass
        else:
            raise Failure("self-test: FAIL witness accepted without --allow-failed-record")

        secret_log = ev_dir / "harness-stderr.log"
        secret_log.write_text("connect postgresql://user:PlainPass123@127.0.0.1/db\n")
        leak_doc = json.loads(json.dumps(fail_doc))
        leak_doc["evidence_files"]["harness-stderr.log"] = sha256_file(secret_log)
        try:
            validate_witness(leak_doc, evidence_dir=ev_dir, allow_failed_record=True)
        except Failure:
            pass
        else:
            raise Failure("self-test: unredacted password URI in log accepted")
        secret_log.write_bytes(b"")

        wpath = ev_dir / "candidate-iac-witness.json"
        wpath.write_text(json.dumps(base))
        ok = subprocess.run([sys.executable, "-B", str(pathlib.Path(__file__).resolve()), str(wpath),
                             "--evidence-dir", str(ev_dir)], capture_output=True, text=True)
        require(ok.returncode == 0, f"self-test CLI PASS failed: {ok.stderr}")

    print("IaC candidate witness validator self-test: PASS")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("witness", nargs="?", help="candidate-iac-witness.json path")
    parser.add_argument("--evidence-dir", help="dir holding evidence files (default: witness dir)")
    parser.add_argument("--bundle-dir", help="optional verified bundle dir to re-check manifest/SHA256SUMS/binary sha256")
    parser.add_argument("--root", default=str(ROOT_DIR),
                        help="repo root containing contracts/iac-openstack-profile-v1.yaml")
    parser.add_argument("--allow-failed-record", action="store_true",
                        help="exit 0 for a structurally valid result=FAIL record (forensic use only)")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    if not args.witness:
        parser.error("witness path is required unless --self-test")
    wpath = pathlib.Path(args.witness)
    doc = json.loads(wpath.read_text(encoding="utf-8"))
    ev_dir = pathlib.Path(args.evidence_dir) if args.evidence_dir else wpath.resolve().parent
    outcome = validate_witness(
        doc, evidence_dir=ev_dir,
        bundle_dir=pathlib.Path(args.bundle_dir) if args.bundle_dir else None,
        allow_failed_record=args.allow_failed_record,
        root=pathlib.Path(args.root),
    )
    print(f"IaC candidate witness validation: result={outcome['result']}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Failure as error:
        print(f"IaC candidate witness validator: FAIL: {error}", file=sys.stderr)
        sys.exit(2)

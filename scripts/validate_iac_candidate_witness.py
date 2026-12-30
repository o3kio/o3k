#!/usr/bin/env python3
"""Validate an EA candidate P13.7 IaC witness record (issue #1437).

Exit conventions (fail-closed for release tooling):
  * 0: structurally valid witness whose result is PASS, with inner P13.7
       evidence hash binding and validate_p13_7_evidence.py subprocess PASS
       (or a structurally valid FAIL record only when --allow-failed-record).
  * 2: any validation failure, OR result != PASS without --allow-failed-record.

`--self-test` runs positive and mutation cases, including parity with the
candidate tag rule in build-candidate-acceptance-matrix.py.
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

EXPECTED_ARTIFACT_TYPE = "o3k-ea-candidate-iac-witness"
EXPECTED_PROFILE = "o3k-early-access-v1"
EXPECTED_IAC_PROFILE = "p13-iac-compatibility-v1"
EXPECTED_RUNTIME_POSTURE = "p13-harness-spawned-daemons-from-verified-bundle-binaries"
EXPECTED_CLAIM_SCOPE = "bounded profile operations only; not full OpenStack parity"
EXPECTED_TERRAFORM_NOT_RUN_REASON = "P13.7 harness executes OpenTofu 1.12.6 only"
EXPECTED_UNVERIFIED_REASON = "route_evidence: missing"

TAG_RE = re.compile(r"v0\.4\.[1-9][0-9]*(-(rc|alpha)\.[1-9][0-9]*)?")
FORBIDDEN_TAGS = {"v0.4.1-rc.1", "v0.4.1-rc.2"}
HEX40_RE = re.compile(r"[0-9a-f]{40}")
HEX64_RE = re.compile(r"[0-9a-f]{64}")
GATES = [f"R{i}" for i in range(1, 11)]

VERIFIED_RESOURCES = [
    "openstack_images_image_v2",
    "openstack_compute_flavor_v2",
    "openstack_compute_keypair_v2",
    "openstack_networking_network_v2",
    "openstack_networking_subnet_v2",
    "openstack_networking_port_v2",
    "openstack_compute_instance_v2",
    "openstack_blockstorage_volume_v3",
    "openstack_compute_volume_attach_v2",
]
UNVERIFIED_RESOURCES = [
    "openstack_networking_secgroup_v2",
    "openstack_networking_secgroup_rule_v2",
    "openstack_networking_router_v2",
    "openstack_networking_router_interface_v2",
    "openstack_networking_floatingip_v2",
]

CANDIDATE_KEYS = {
    "tag", "source_sha", "tree_sha", "artifact_sha256",
    "installer_sha256", "manifest_sha256",
}
REQUIRED_KEYS = {
    "artifact_type", "schema_version", "candidate", "profile", "iac_profile",
    "runtime_posture", "release_bundle", "toolchain", "gates",
    "verified_resource_scope", "excluded_unverified_resources",
    "excluded_unverified_reason", "engines", "terraform_detail",
    "terraform_evidence", "witness_passed", "result", "not_spec_0052_evidence",
    "compatibility_claim_scope", "evidence_files", "pg_admin_url_supplied",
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


def validate_witness(
    doc: dict,
    evidence_dir: pathlib.Path | None = None,
    bundle_dir: pathlib.Path | None = None,
    allow_failed_record: bool = False,
) -> dict:
    require(isinstance(doc, dict), "witness must be a JSON object")
    missing = sorted(REQUIRED_KEYS - set(doc))
    require(not missing, f"witness missing required keys: {missing}")
    require(doc["artifact_type"] == EXPECTED_ARTIFACT_TYPE, "artifact_type mismatch")
    require(doc["schema_version"] == 1 and type(doc["schema_version"]) is int,
            "schema_version must be integer 1")
    require(doc["profile"] == EXPECTED_PROFILE, "profile mismatch")
    require(doc["iac_profile"] == EXPECTED_IAC_PROFILE, "iac_profile mismatch")
    require(doc["runtime_posture"] == EXPECTED_RUNTIME_POSTURE, "runtime_posture mismatch")
    require(doc["not_spec_0052_evidence"] is True, "not_spec_0052_evidence must be true")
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
    require(isinstance(rb, dict), "release_bundle must be object")
    require(isinstance(rb.get("bundle_dir_basename"), str) and rb["bundle_dir_basename"],
            "bundle_dir_basename missing")
    for key in ("all_match_sha256s", "full_bundle_verification"):
        require(rb.get(key) is True, f"release_bundle.{key} must be true")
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
    require(isinstance(tc, dict), "toolchain must be object")
    require(tc.get("opentofu_version") == "1.12.6", "opentofu_version must be 1.12.6")
    require(tc.get("provider") == "terraform-provider-openstack/openstack", "provider mismatch")
    require(tc.get("provider_version") == "3.4.0", "provider_version must be 3.4.0")
    validate_hex(tc.get("provider_sha256"), HEX64_RE, "provider_sha256")
    validate_hex(tc.get("provider_archive_sha256"), HEX64_RE, "provider_archive_sha256")
    require(tc.get("provider_modified") is False, "provider_modified must be false")

    vscope = doc["verified_resource_scope"]
    excl = doc["excluded_unverified_resources"]
    require(isinstance(vscope, list) and all(isinstance(x, str) for x in vscope),
            "verified_resource_scope must be string list")
    require(isinstance(excl, list) and all(isinstance(x, str) for x in excl),
            "excluded_unverified_resources must be string list")
    require(len(vscope) == len(set(vscope)) and set(vscope) == set(VERIFIED_RESOURCES),
            "verified_resource_scope must list exactly the 9 verified contract resources")
    require(len(excl) == len(set(excl)) and set(excl) == set(UNVERIFIED_RESOURCES),
            "excluded_unverified_resources must list exactly the 5 provider-unverified resources")
    require(not (set(vscope) & set(UNVERIFIED_RESOURCES)),
            "verified_resource_scope overlaps unverified resources")
    require(doc["excluded_unverified_reason"] == EXPECTED_UNVERIFIED_REASON,
            "excluded_unverified_reason mismatch")

    require(isinstance(doc["pg_admin_url_supplied"], bool), "pg_admin_url_supplied must be bool")
    result = doc["result"]
    require(result in ("PASS", "FAIL"), "result must be PASS or FAIL")
    require(type(doc["witness_passed"]) is bool and doc["witness_passed"] == (result == "PASS"),
            "witness_passed must be true iff result == PASS")

    engines = doc["engines"]
    require(isinstance(engines, dict) and set(engines) == {"opentofu", "terraform"},
            "engines keys mismatch")
    require(engines["opentofu"] in ("PASS", "FAIL"), "engines.opentofu invalid")
    require(engines["terraform"] in ("NOT_RUN", "PASS", "FAIL"), "engines.terraform invalid")
    tf_ev = doc["terraform_evidence"]
    if engines["terraform"] == "NOT_RUN":
        require(tf_ev is None, "terraform_evidence must be null when terraform is NOT_RUN")
        td = doc["terraform_detail"]
        require(isinstance(td, dict) and td.get("status") == "NOT_RUN"
                and td.get("reason") == EXPECTED_TERRAFORM_NOT_RUN_REASON,
                "terraform_detail must record the NOT_RUN reason")
    else:
        require(isinstance(tf_ev, dict), "non-NOT_RUN terraform requires terraform_evidence record")
        require(set(tf_ev) == {"sha256", "version", "status"}, "terraform_evidence keys mismatch")
        validate_hex(tf_ev["sha256"], HEX64_RE, "terraform_evidence.sha256")
        require(isinstance(tf_ev["version"], str) and tf_ev["version"].strip(),
                "terraform_evidence.version missing")
        require(tf_ev["status"] in ("PASS", "FAIL") and tf_ev["status"] == engines["terraform"],
                "terraform_evidence.status must equal engines.terraform")

    require(isinstance(doc["gates"], dict), "gates must be object")
    require(isinstance(doc["evidence_files"], dict), "evidence_files must be object")

    if result != "PASS":
        require(allow_failed_record, "witness result is FAIL (use --allow-failed-record for forensics)")
        return {"result": "FAIL"}

    require(engines["opentofu"] == "PASS", "PASS witness requires engines.opentofu == PASS")
    require(set(doc["gates"]) == set(GATES)
            and all(doc["gates"][g] == "passed" for g in GATES),
            "PASS witness requires all R1..R10 gates passed")

    inner_rel = "p13-7-evidence.json"
    inner_hash = doc["evidence_files"].get(inner_rel)
    validate_hex(inner_hash, HEX64_RE, "evidence_files[p13-7-evidence.json]")
    require(evidence_dir is not None, "evidence_dir is required to validate a PASS witness")
    inner_path = pathlib.Path(evidence_dir) / inner_rel
    require(inner_path.is_file() and not inner_path.is_symlink(),
            f"inner evidence missing or non-regular: {inner_path}")
    actual_hash = sha256_file(inner_path)
    require(actual_hash == inner_hash, "inner P13.7 evidence sha256 mismatch")

    proc = subprocess.run(
        [sys.executable, str(P13_VALIDATOR), str(inner_path)],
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
    require(itc.get("provider_modified") is False, "inner provider_modified not false")
    inner_gates = {row["gate"]: row["result"] for row in inner.get("gates", [])}
    require(all(inner_gates.get(g) == "passed" for g in GATES)
            and doc["gates"] == inner_gates,
            "witness gates do not match inner evidence gates")

    if bundle_dir is not None:
        bundle_real = pathlib.Path(bundle_dir).resolve()
        sums = {}
        sums_path = bundle_real / "SHA256SUMS"
        if sums_path.is_file():
            for line in sums_path.read_text(encoding="utf-8").splitlines():
                if line.strip() and len(line) >= 66:
                    digest, name = line[:64], line[64:].strip().lstrip("*")
                    if name.startswith("./"):
                        name = name[2:]
                    sums[name] = digest
        for comp in ("o3kd", "network", "compute"):
            bpath = (bundle_real / rb["binary_paths"][comp]).resolve()
            require(bpath.is_relative_to(bundle_real) and bpath.is_file(),
                    f"bundle binary escapes bundle: {comp}")
            digest = sha256_file(bpath)
            require(digest == rb["binary_sha256"][comp],
                    f"bundle binary {comp} sha256 differs from witness")
            if sums:
                require(sums.get(rb["binary_paths"][comp]) == digest,
                        f"bundle binary {comp} sha256 not in SHA256SUMS")

    return {"result": "PASS"}


def make_valid_witness_doc(cand: dict, provider_sha256: str, provider_archive_sha256: str,
                           inner_sha256: str) -> dict:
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
            "full_bundle_verification": True,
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
        "verified_resource_scope": list(VERIFIED_RESOURCES),
        "excluded_unverified_resources": list(UNVERIFIED_RESOURCES),
        "excluded_unverified_reason": EXPECTED_UNVERIFIED_REASON,
        "engines": {"opentofu": "PASS", "terraform": "NOT_RUN"},
        "terraform_detail": {
            "status": "NOT_RUN", "reason": EXPECTED_TERRAFORM_NOT_RUN_REASON,
        },
        "terraform_evidence": None,
        "witness_passed": True,
        "result": "PASS",
        "not_spec_0052_evidence": True,
        "compatibility_claim_scope": EXPECTED_CLAIM_SCOPE,
        "evidence_files": {"p13-7-evidence.json": inner_sha256},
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
        expect_fail("unverified overlap", lambda d: d["verified_resource_scope"].append(UNVERIFIED_RESOURCES[0]))
        expect_fail("missing unverified entry", lambda d: d["excluded_unverified_resources"].pop())
        expect_fail("all 14 claimed verified", lambda d: d.__setitem__("verified_resource_scope", d["verified_resource_scope"] + d["excluded_unverified_resources"]))
        expect_fail("terraform PASS without record", lambda d: d["engines"].__setitem__("terraform", "PASS"))
        expect_fail("terraform NOT_RUN with record", lambda d: (d.__setitem__("terraform_evidence", {"sha256": "7" * 64, "version": "1.9.0", "status": "PASS"})))
        expect_fail("all-zero inner hash", lambda d: d["evidence_files"].__setitem__("p13-7-evidence.json", "0" * 64))
        expect_fail("witness_passed mismatch", lambda d: d.__setitem__("witness_passed", False))

        # Tampered inner evidence: hash mismatch and inner validator rejection.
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
        try:
            validate_witness(fail_doc, evidence_dir=ev_dir)
        except Failure:
            pass
        else:
            raise Failure("self-test: FAIL witness accepted without --allow-failed-record")
        validate_witness(fail_doc, evidence_dir=ev_dir, allow_failed_record=True)

        # CLI exit-code checks (0 and 2) via subprocess without shell.
        wpath = ev_dir / "candidate-iac-witness.json"
        wpath.write_text(json.dumps(base))
        ok = subprocess.run([sys.executable, str(pathlib.Path(__file__).resolve()), str(wpath),
                             "--evidence-dir", str(ev_dir)], capture_output=True, text=True)
        require(ok.returncode == 0, f"self-test CLI PASS failed: {ok.stderr}")
        wpath.write_text(json.dumps(fail_doc))
        bad = subprocess.run([sys.executable, str(pathlib.Path(__file__).resolve()), str(wpath),
                              "--evidence-dir", str(ev_dir)], capture_output=True, text=True)
        require(bad.returncode == 2, "self-test CLI must exit 2 on FAIL result")
        forensic = subprocess.run([sys.executable, str(pathlib.Path(__file__).resolve()), str(wpath),
                                   "--allow-failed-record"], capture_output=True, text=True)
        require(forensic.returncode == 0, "self-test --allow-failed-record must exit 0")

    print("IaC candidate witness validator self-test: PASS")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("witness", nargs="?", help="candidate-iac-witness.json path")
    parser.add_argument("--evidence-dir", help="dir holding p13-7-evidence.json (default: witness dir)")
    parser.add_argument("--bundle-dir", help="optional verified bundle dir to re-check binary sha256")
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
    )
    print(f"IaC candidate witness validation: result={outcome['result']}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Failure as error:
        print(f"IaC candidate witness validator: FAIL: {error}", file=sys.stderr)
        sys.exit(2)

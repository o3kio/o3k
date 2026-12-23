#!/usr/bin/env python3
"""Guard the RC2 acceptance record invariants and RC1 historical separation."""
from __future__ import annotations

import hashlib
import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[2]
RC2_PATH = ROOT / "tests/ea-qualification/acceptance-matrix-rc2.json"
RC1_PATH = ROOT / "tests/ea-qualification/acceptance-matrix.json"
# The RC1 single-host attempt is historical and must not be rewritten as RC2.
RC1_SHA256 = "3c47321e0bbc84a305073176e0f9b87d217be3a193146981f03cd03cff0433e5"


def check(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def load(path: pathlib.Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    check(isinstance(data, dict), f"{path.name} must be a JSON object")
    return data


rc2 = load(RC2_PATH)
check(rc2.get("spec") == "SPEC-0052 §8", "RC2 matrix must bind SPEC-0052 §8")
check(rc2.get("status") == "NOT_RUN", "RC2 matrix status must be NOT_RUN")
check("three-domain" in rc2.get("campaign", ""), "RC2 campaign must name the three-domain topology")

check(rc2.get("candidate_identity_status") == "PENDING", "RC2 candidate identity status must be PENDING")
identity = rc2.get("candidate_identity")
check(isinstance(identity, dict), "RC2 candidate_identity must be an object")
check(identity.get("status") == "PENDING", "nested candidate identity status must be PENDING")
for field in ("tag", "source_sha", "artifact_sha256", "installer_sha256"):
    check(identity.get(field) is None, f"RC2 candidate identity {field} must remain null")
check(identity.get("authenticated") is False, "RC2 candidate identity must remain unauthenticated")

for flag in (
    "authenticated_release_acceptance_passed",
    "owner_go_recorded",
    "historical_evidence_promoted",
):
    check(rc2.get(flag) is False, f"RC2 matrix flag {flag} must remain false")

topology = rc2.get("topology")
check(isinstance(topology, dict), "RC2 topology must be an object")
check(topology.get("total_domains") == 3, "RC2 topology must have three domains total")
check(topology.get("controller_domains") == 1, "RC2 topology must have one active controller")
check(topology.get("compute_hypervisors") == 2, "RC2 topology must have two compute hypervisors")
check(
    "One active controller plus two distinct compute hypervisors" == topology.get("description"),
    "RC2 topology description must state one active controller plus two distinct compute hypervisors",
)

checks = rc2.get("checks")
check(isinstance(checks, list) and len(checks) == 16, "RC2 matrix must contain all 16 SPEC-0052 §8 checks")
check([check_item.get("id") for check_item in checks] == list(range(1, 17)), "RC2 check IDs must be 1..16")
for check_item in checks:
    check(isinstance(check_item.get("requirement"), str) and check_item["requirement"], "each RC2 check needs a requirement")
    check(check_item.get("status") == "NOT_RUN", f"RC2 check {check_item.get('id')} must remain NOT_RUN")
    check(check_item.get("evidence") == [], f"RC2 check {check_item.get('id')} must not claim evidence")
check("Two-hypervisor placement" in checks[5]["requirement"], "RC2 check 6 must be two-hypervisor placement")
check("Host identity lifecycle" in checks[10]["requirement"], "RC2 check 11 must be host identity lifecycle")

check(
    hashlib.sha256(RC1_PATH.read_bytes()).hexdigest() == RC1_SHA256,
    "RC1 historical acceptance matrix must remain byte-for-byte unchanged",
)
rc1 = load(RC1_PATH)
check(rc1.get("candidate") == "v0.4.1-rc.1", "RC1 matrix candidate must remain v0.4.1-rc.1")
check(rc1.get("status") == "FAIL", "RC1 matrix status must remain FAIL")
check("RC1 single-host attempt" in rc1.get("campaign", ""), "RC1 matrix campaign must remain the RC1 single-host attempt")
check(rc1["checks"][5]["requirement"] == "Three-host placement", "RC1 check 6 must retain its historical requirement")
check(rc1["checks"][10]["requirement"] == "Host lifecycle", "RC1 check 11 must retain its historical requirement")
check("RC2" not in RC1_PATH.read_text(encoding="utf-8"), "RC1 historical matrix must not be promoted to RC2")

print("RC2 acceptance matrix invariants: PASS")

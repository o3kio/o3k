#!/usr/bin/env python3
"""Guard the RC2 acceptance record invariants and RC1 historical separation."""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[2]
RC2_PATH = ROOT / "tests/ea-qualification/acceptance-matrix-rc2.json"
RC1_PATH = ROOT / "tests/ea-qualification/acceptance-matrix.json"
SPEC_PATH = ROOT / "docs/specs/SPEC-0052-early-access-profile-and-acceptance.md"
# The RC1 single-host attempt is historical and must not be rewritten as RC2.
RC1_SHA256 = "3c47321e0bbc84a305073176e0f9b87d217be3a193146981f03cd03cff0433e5"

TOPOLOGY = {
    "total_domains": 3,
    "controller_domains": 1,
    "compute_hypervisors": 2,
    "description": "One active controller plus two distinct compute hypervisors",
    "check_6": "Two-hypervisor placement: prove placement across both eligible compute hypervisors; no three-hypervisor placement claim.",
    "check_11": "Host identity lifecycle: join, drain, remove, and re-enroll a compute identity on one of those two existing domains; no replacement of a third VM or physical host.",
}
RECORD_KEYS = {
    "spec",
    "record",
    "campaign",
    "candidate",
    "candidate_identity_status",
    "candidate_identity",
    "status",
    "authenticated_release_acceptance_passed",
    "owner_go_recorded",
    "historical_evidence_promoted",
    "evidence_policy",
    "topology",
    "historical_rc1_matrix",
    "checks",
}
IDENTITY_KEYS = {
    "status",
    "tag",
    "source_sha",
    "artifact_sha256",
    "installer_sha256",
    "authenticated",
    "note",
}
RECORD = "RC2 acceptance record"
CAMPAIGN = (
    "RC2 three-domain qualification (one active controller plus two distinct "
    "compute hypervisors); not started"
)
CANDIDATE = "v0.4.1-rc.2 (provisional; identity pending)"
HISTORICAL_RC1_MATRIX = (
    "tests/ea-qualification/acceptance-matrix.json remains the unchanged "
    "historical RC1 single-host attempt and is not promoted to RC2."
)
IDENTITY_NOTE = (
    "No RC2 tag, source-bound artifact, installer digest, or authenticated "
    "release identity is claimed. Candidate identity is provisional pending "
    "publication and authentication."
)
EVIDENCE_POLICY = (
    "All sixteen SPEC-0052 §8 checks require source-bound evidence for the exact "
    "authenticated RC2 candidate. No historical development, RC1, or other-profile "
    "evidence is promoted to RC2."
)
CHECK_HEADING_RE = re.compile(r"^(\d+)\.\s+\*\*(.+?):\*\*(?:\s+|$)")
SECTION_8_RE = re.compile(r"^## 8\. .*$", re.MULTILINE)
SECTION_9_RE = re.compile(r"^## 9\. .*$", re.MULTILINE)


def check(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def load_json_bytes(raw: bytes, name: str) -> dict:
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise AssertionError(f"{name} must be valid UTF-8 JSON: {error}") from error
    check(isinstance(data, dict), f"{name} must be a JSON object")
    return data


def load(path: pathlib.Path) -> dict:
    return load_json_bytes(path.read_bytes(), path.name)


def parse_spec_section_8_headings(spec_text: str) -> list[str]:
    section_match = SECTION_8_RE.search(spec_text)
    check(section_match is not None, "SPEC-0052 §8 heading must exist")
    section_start = section_match.end()
    section_end_match = SECTION_9_RE.search(spec_text, section_start)
    check(section_end_match is not None, "SPEC-0052 §9 heading must follow §8")
    section = spec_text[section_start : section_end_match.start()]

    headings: list[tuple[int, str]] = []
    for line in section.splitlines():
        stripped = line.strip()
        if not re.match(r"^\d+\.", stripped):
            continue
        match = CHECK_HEADING_RE.match(stripped)
        check(
            match is not None,
            f"SPEC-0052 §8 numbered check has unexpected heading format: {stripped!r}",
        )
        headings.append((int(match.group(1)), match.group(2).strip()))

    check(
        len(headings) == 16,
        f"SPEC-0052 §8 must contain exactly 16 numbered bold check headings, found {len(headings)}",
    )
    check(
        [number for number, _ in headings] == list(range(1, 17)),
        "SPEC-0052 §8 check headings must be numbered exactly 1..16",
    )
    return [heading for _, heading in headings]


def validate_record(rc2: dict, spec_text: str, rc1_bytes: bytes) -> None:
    check(isinstance(rc2, dict), "RC2 matrix must be a JSON object")
    check(
        set(rc2) == RECORD_KEYS,
        "RC2 matrix must contain exactly the expected top-level keys",
    )
    check(rc2.get("spec") == "SPEC-0052 §8", "RC2 matrix must bind SPEC-0052 §8")
    check(rc2.get("record") == RECORD, "RC2 matrix record must remain the RC2 acceptance record")
    check(rc2.get("status") == "NOT_RUN", "RC2 matrix status must be NOT_RUN")
    check(
        rc2.get("candidate") == CANDIDATE,
        "RC2 matrix candidate must remain provisional with pending identity",
    )
    campaign = rc2.get("campaign")
    check(isinstance(campaign, str), "RC2 campaign must be a string")
    check(
        campaign == CAMPAIGN,
        "RC2 campaign must remain the not-started three-domain RC2 qualification",
    )
    check(
        rc2.get("candidate_identity_status") == "PENDING",
        "RC2 candidate identity status must be PENDING",
    )
    identity = rc2.get("candidate_identity")
    check(isinstance(identity, dict), "RC2 candidate_identity must be an object")
    check(
        set(identity) == IDENTITY_KEYS,
        "RC2 candidate_identity must contain exactly the expected keys",
    )
    check(
        identity.get("status") == "PENDING",
        "nested candidate identity status must be PENDING",
    )
    check(
        identity.get("note") == IDENTITY_NOTE,
        "RC2 candidate identity note must not claim authenticated identity",
    )
    for field in ("tag", "source_sha", "artifact_sha256", "installer_sha256"):
        check(field in identity, f"RC2 candidate identity must include {field}")
        check(
            identity.get(field) is None,
            f"RC2 candidate identity {field} must remain null",
        )
    check(
        identity.get("authenticated") is False,
        "RC2 candidate identity must remain unauthenticated",
    )

    for flag in (
        "authenticated_release_acceptance_passed",
        "owner_go_recorded",
        "historical_evidence_promoted",
    ):
        check(flag in rc2, f"RC2 matrix must include flag {flag}")
        check(rc2.get(flag) is False, f"RC2 matrix flag {flag} must remain false")

    check(
        "evidence_policy" in rc2,
        "RC2 matrix must include evidence_policy",
    )
    check(
        rc2.get("evidence_policy") == EVIDENCE_POLICY,
        "RC2 evidence_policy must forbid historical evidence promotion",
    )
    policy = rc2.get("evidence_policy")
    check(
        isinstance(policy, str)
        and "No historical development, RC1, or other-profile evidence is promoted to RC2."
        in policy,
        "RC2 evidence_policy must explicitly forbid historical promotion",
    )

    check(
        rc2.get("historical_rc1_matrix") == HISTORICAL_RC1_MATRIX,
        "RC2 historical_rc1_matrix note must retain the RC1 separation claim",
    )

    topology = rc2.get("topology")
    check(isinstance(topology, dict), "RC2 topology must be an object")
    check(
        topology == TOPOLOGY,
        "RC2 topology must match the exact three-domain RC2 topology/check 6/check 11 record",
    )

    headings = parse_spec_section_8_headings(spec_text)

    checks = rc2.get("checks")
    check(
        isinstance(checks, list) and len(checks) == 16,
        "RC2 matrix must contain all 16 SPEC-0052 §8 checks",
    )
    for check_item in checks:
        check(isinstance(check_item, dict), "each RC2 check must be an object")
    check(
        [check_item.get("id") for check_item in checks] == list(range(1, 17)),
        "RC2 check IDs must be 1..16",
    )
    check(
        [check_item.get("requirement") for check_item in checks] == headings,
        "RC2 check requirements must exactly match the SPEC-0052 §8 numbered headings",
    )
    for check_item in checks:
        check(
            set(check_item) == {"id", "requirement", "status", "evidence"},
            f"RC2 check {check_item.get('id')} must contain only id, requirement, status, and evidence",
        )
        check(
            isinstance(check_item.get("requirement"), str)
            and bool(check_item["requirement"]),
            "each RC2 check needs a requirement",
        )
        check(
            check_item.get("status") == "NOT_RUN",
            f"RC2 check {check_item.get('id')} must remain NOT_RUN",
        )
        check(
            isinstance(check_item.get("evidence"), list)
            and check_item.get("evidence") == [],
            f"RC2 check {check_item.get('id')} must not claim evidence",
        )

    check(
        hashlib.sha256(rc1_bytes).hexdigest() == RC1_SHA256,
        "RC1 historical acceptance matrix must remain byte-for-byte unchanged",
    )
    rc1 = load_json_bytes(rc1_bytes, RC1_PATH.name)
    check(
        rc1.get("candidate") == "v0.4.1-rc.1",
        "RC1 matrix candidate must remain v0.4.1-rc.1",
    )
    check(rc1.get("status") == "FAIL", "RC1 matrix status must remain FAIL")
    check(
        "RC1 single-host attempt" in rc1.get("campaign", ""),
        "RC1 matrix campaign must remain the RC1 single-host attempt",
    )
    check(
        rc1["checks"][5]["requirement"] == "Three-host placement",
        "RC1 check 6 must retain its historical requirement",
    )
    check(
        rc1["checks"][10]["requirement"] == "Host lifecycle",
        "RC1 check 11 must retain its historical requirement",
    )
    check(
        "RC2" not in rc1_bytes.decode("utf-8"),
        "RC1 historical matrix must not be promoted to RC2",
    )


def run_self_test() -> None:
    base_rc2 = load(RC2_PATH)
    base_spec = SPEC_PATH.read_text(encoding="utf-8")
    base_rc1 = RC1_PATH.read_bytes()
    validate_record(copy.deepcopy(base_rc2), base_spec, base_rc1)

    doc_mutations = {}

    def doc_mutation(label: str, mutate) -> None:
        candidate = copy.deepcopy(base_rc2)
        mutate(candidate)
        doc_mutations[label] = candidate

    doc_mutation(
        "requirement drift",
        lambda doc: doc["checks"][0].__setitem__("requirement", "Release verification"),
    )
    doc_mutation(
        "topology description drift",
        lambda doc: doc["topology"].__setitem__(
            "description", "One active controller plus three compute hypervisors"
        ),
    )
    doc_mutation(
        "topology check_6 drift",
        lambda doc: doc["topology"].__setitem__(
            "check_6", "Three-hypervisor placement claim."
        ),
    )
    doc_mutation(
        "topology check_11 drift",
        lambda doc: doc["topology"].__setitem__(
            "check_11", "Replace a third VM or physical host."
        ),
    )
    doc_mutation(
        "candidate identity status drift",
        lambda doc: doc.__setitem__("candidate_identity_status", "AUTHENTICATED"),
    )
    doc_mutation(
        "nested candidate identity status drift",
        lambda doc: doc["candidate_identity"].__setitem__("status", "AUTHENTICATED"),
    )
    doc_mutation(
        "candidate identity tag claimed",
        lambda doc: doc["candidate_identity"].__setitem__("tag", "v0.4.1-rc.2"),
    )
    doc_mutation(
        "candidate identity source_sha claimed",
        lambda doc: doc["candidate_identity"].__setitem__("source_sha", "0" * 40),
    )
    doc_mutation(
        "candidate identity artifact_sha256 claimed",
        lambda doc: doc["candidate_identity"].__setitem__("artifact_sha256", "0" * 64),
    )
    doc_mutation(
        "candidate identity installer_sha256 claimed",
        lambda doc: doc["candidate_identity"].__setitem__("installer_sha256", "0" * 64),
    )
    doc_mutation(
        "candidate identity authenticated",
        lambda doc: doc["candidate_identity"].__setitem__("authenticated", True),
    )
    doc_mutation(
        "acceptance flag true",
        lambda doc: doc.__setitem__("authenticated_release_acceptance_passed", True),
    )
    doc_mutation(
        "owner GO flag true",
        lambda doc: doc.__setitem__("owner_go_recorded", True),
    )
    doc_mutation(
        "historical evidence promoted flag true",
        lambda doc: doc.__setitem__("historical_evidence_promoted", True),
    )
    doc_mutation(
        "evidence policy weakened",
        lambda doc: doc.__setitem__(
            "evidence_policy",
            "Historical RC1 evidence may be promoted to RC2 after review.",
        ),
    )
    doc_mutation(
        "matrix status claimed",
        lambda doc: doc.__setitem__("status", "PASS"),
    )
    doc_mutation(
        "campaign rewritten as completed PASS claim",
        lambda doc: doc.__setitem__(
            "campaign",
            "RC2 three-domain qualification (one active controller plus two distinct compute hypervisors); PASS",
        ),
    )
    doc_mutation(
        "campaign non-string type",
        lambda doc: doc.__setitem__("campaign", ["RC2", "not started"]),
    )
    doc_mutation(
        "check status claimed",
        lambda doc: doc["checks"][0].__setitem__("status", "PASS"),
    )
    doc_mutation(
        "check evidence claimed",
        lambda doc: doc["checks"][0].__setitem__("evidence", ["rc1-evidence.txt"]),
    )
    doc_mutation(
        "check extra qualification field",
        lambda doc: doc["checks"][0].__setitem__("qualified", True),
    )
    doc_mutation(
        "non-object check entry",
        lambda doc: doc["checks"].__setitem__(0, "not-an-object"),
    )
    doc_mutation(
        "unknown top-level key",
        lambda doc: doc.__setitem__("qualification_status", "PASS"),
    )
    doc_mutation(
        "unknown candidate identity key",
        lambda doc: doc["candidate_identity"].__setitem__("qualified", True),
    )
    doc_mutation(
        "record narrative rewritten",
        lambda doc: doc.__setitem__("record", "RC2 qualification acceptance record"),
    )
    doc_mutation(
        "candidate narrative rewritten",
        lambda doc: doc.__setitem__("candidate", "v0.4.1-rc.2 (authenticated)"),
    )
    doc_mutation(
        "historical RC1 matrix narrative rewritten",
        lambda doc: doc.__setitem__(
            "historical_rc1_matrix",
            "tests/ea-qualification/acceptance-matrix.json is promoted to RC2.",
        ),
    )
    doc_mutation(
        "candidate identity note rewritten",
        lambda doc: doc["candidate_identity"].__setitem__(
            "note", "RC2 candidate identity is authenticated."
        ),
    )
    doc_mutation(
        "missing candidate identity tag",
        lambda doc: doc["candidate_identity"].pop("tag"),
    )
    doc_mutation(
        "missing top-level candidate",
        lambda doc: doc.pop("candidate"),
    )
    doc_mutation(
        "missing top-level checks",
        lambda doc: doc.pop("checks"),
    )

    for label, candidate in doc_mutations.items():
        try:
            validate_record(candidate, base_spec, base_rc1)
        except AssertionError:
            pass
        else:
            raise AssertionError(f"self-test failed to reject mutation: {label}")

    heading_mutations = {
        "spec heading text drift": base_spec.replace(
            "**Release authentication:**", "**Release verification:**", 1
        ),
        "spec heading malformed": base_spec.replace(
            "**Release authentication:**", "Release authentication:", 1
        ),
        "spec heading removed": base_spec.replace(
            "1. **Release authentication:** verify release signature/provenance/Sigstore, manifest, bundle and each executable; reject changed digest, wrong identity and malformed bundle.\n",
            "",
            1,
        ),
        "spec extra numbered heading": base_spec.replace(
            "16. **Rebuild/data protection:**",
            "17. **Extra check:** unexpected check.\n16. **Rebuild/data protection:**",
            1,
        ),
    }
    for label, mutated_spec in heading_mutations.items():
        check(mutated_spec != base_spec, f"self-test mutation did not apply: {label}")
        try:
            validate_record(copy.deepcopy(base_rc2), mutated_spec, base_rc1)
        except AssertionError:
            pass
        else:
            raise AssertionError(f"self-test failed to reject mutation: {label}")

    rc1_mutations = {
        "RC1 bytes changed": base_rc1 + b"\n",
        "RC1 promoted to RC2": base_rc1.replace(
            b'"v0.4.1-rc.1"', b'"v0.4.1-rc.2"', 1
        ),
    }
    for label, mutated_rc1 in rc1_mutations.items():
        check(mutated_rc1 != base_rc1, f"self-test mutation did not apply: {label}")
        try:
            validate_record(copy.deepcopy(base_rc2), base_spec, mutated_rc1)
        except AssertionError:
            pass
        else:
            raise AssertionError(f"self-test failed to reject mutation: {label}")

    print("RC2 acceptance matrix guard self-test: PASS")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--self-test", action="store_true", help="Run fail-closed mutation fixtures"
    )
    args = parser.parse_args()
    if args.self_test:
        run_self_test()
        return 0
    validate_record(
        load(RC2_PATH),
        SPEC_PATH.read_text(encoding="utf-8"),
        RC1_PATH.read_bytes(),
    )
    print("RC2 acceptance matrix invariants: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

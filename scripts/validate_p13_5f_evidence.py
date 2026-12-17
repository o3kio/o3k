#!/usr/bin/env python3
"""Validate the P13.5F backend-parity aggregate evidence artifact."""

from __future__ import annotations

import argparse
import copy
import json
import re
from pathlib import Path


SHA1 = re.compile(r"^[0-9a-f]{40}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
BASELINE_GATES = 11
SCENARIOS = {
    "stable_read", "import", "mutable_drift_reconvergence", "native_deletion_recreation",
    "independent_replacement", "router_interface_relationship", "volume_attachment_relationship",
    "read_retry", "pre_commit_retry", "committed_update_response_loss", "committed_delete_response_loss",
    "operation_replay", "relationship_replay", "lost_create_response",
}
STORE_ARTIFACT = "docs/compatibility/p13-5/p13-5f-postgres-store-conformance-evidence.json"
STORE_SUITE_COMMANDS = {
    "postgres_p13_f1": "cargo test -p o3k-store --test postgres_p13_f1 --all-features -- --ignored --nocapture",
    "postgres_p13_b1": "cargo test -p o3k-store --test postgres_p13_b1 --all-features -- --ignored --nocapture",
    "postgres_p13_4_storage": "cargo test -p o3k-store --test postgres_p13_4_storage --all-features -- --ignored --nocapture",
}
STORE_SCOPE = "store and persistence conformance only; not provider-level PG1-PG7 parity"
STORE_PARITY_CLAIM = "blocked_pending_provider_level_pg1_pg7_evidence"
STORE_DOCUMENT_KEYS = {
    "artifact_type", "schema_version", "phase", "tested_o3k_head_sha",
    "profile", "backend", "database_isolation", "provider_modified",
    "scope", "suites", "aggregate", "parity_claim",
}
STORE_SUITE_KEYS = {"command", "passed", "failed"}
STORE_AGGREGATE_SECTION_KEYS = {"passed", "failed", "result"}
STORE_AGGREGATE_KEYS = {
    "artifact", "tested_o3k_head_sha", "aggregate_passed",
    *STORE_SUITE_COMMANDS,
}
AGGREGATE_DOCUMENT_KEYS = {
    "artifact_type", "schema_version", "phase", "source_head_sha",
    "starting_main_sha", "profile", "canonical_authority", "toolchain",
    "evidence_references", "backend_results", "scenario_matrix",
    "postgresql_store_tests", "postgresql_provider_tests", "known_deviations",
    "deferred_p13_6", "cleanup", "postgres_provider_parity_evidence",
    "final_aggregate_verdict",
}


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def require_exact_int(value: object, message: str) -> int:
    require(type(value) is int, message)
    return value


def require_exact_keys(value: dict, expected: set[str], message: str) -> None:
    require(set(value) == expected, message)


def require_sha1(value: object, message: str) -> None:
    require(isinstance(value, str) and SHA1.fullmatch(value) is not None, message)


def require_sha256(value: object, message: str) -> None:
    require(isinstance(value, str) and SHA256.fullmatch(value) is not None, message)


def validate_store_evidence(document: dict) -> None:
    require(isinstance(document, dict), "PostgreSQL store conformance evidence must be a JSON object")
    require_exact_keys(document, STORE_DOCUMENT_KEYS, "store conformance document schema is invalid")
    require(
        document.get("artifact_type") == "o3k-p13-5f-postgres-store-conformance-evidence",
        "invalid store conformance artifact_type",
    )
    schema_version = document.get("schema_version")
    require(type(schema_version) is int and schema_version == 1, "unsupported store conformance schema_version")
    require(document.get("phase") == "P13.5", "invalid store conformance phase")
    require(document.get("profile") == "p13-iac-compatibility-v1", "invalid store conformance profile")
    require(document.get("backend") == "postgresql", "store conformance evidence is not PostgreSQL-backed")
    require(
        document.get("database_isolation") == "dedicated disposable database; removed after execution",
        "store conformance isolation evidence is missing",
    )
    require(document.get("provider_modified") is False, "store conformance provider must be unmodified")
    require(document.get("scope") == STORE_SCOPE, "invalid store conformance scope")
    require(document.get("parity_claim") == STORE_PARITY_CLAIM, "invalid store conformance parity_claim")
    require_sha1(document.get("tested_o3k_head_sha"), "invalid store conformance tested_o3k_head_sha")

    suites = document.get("suites")
    require(isinstance(suites, dict), "store conformance suites are missing")
    require(set(suites) == set(STORE_SUITE_COMMANDS), "store conformance suites are incomplete")
    total_passed = 0
    total_failed = 0
    for name, expected_command in STORE_SUITE_COMMANDS.items():
        suite = suites[name]
        require(isinstance(suite, dict), f"store conformance suite {name} must be an object")
        require_exact_keys(suite, STORE_SUITE_KEYS, f"store conformance suite {name} schema is invalid")
        require(suite.get("command") == expected_command, f"store conformance suite {name} command is invalid")
        passed = require_exact_int(suite.get("passed"), f"store conformance suite {name} passed count is invalid")
        failed = require_exact_int(suite.get("failed"), f"store conformance suite {name} failed count is invalid")
        require(passed > 0, f"store conformance suite {name} passed count is invalid")
        require(failed == 0, f"store conformance suite {name} failed count must be zero")
        total_passed += passed
        total_failed += failed

    aggregate = document.get("aggregate")
    require(isinstance(aggregate, dict), "store conformance aggregate is missing")
    require_exact_keys(aggregate, STORE_AGGREGATE_SECTION_KEYS, "store conformance aggregate schema is invalid")
    aggregate_passed = require_exact_int(aggregate.get("passed"), "store conformance aggregate passed count is invalid")
    aggregate_failed = require_exact_int(aggregate.get("failed"), "store conformance aggregate failed count is invalid")
    require(aggregate_passed == total_passed, "store conformance aggregate passed count does not equal suite sum")
    require(aggregate_failed == total_failed == 0, "store conformance aggregate contains failures")
    require(aggregate.get("result") == "passed", "store conformance aggregate result is not passed")


def validate_store_binding(store_tests: object, store_document: dict) -> None:
    require(isinstance(store_tests, dict), "postgresql_store_tests is missing")
    require_exact_keys(store_tests, STORE_AGGREGATE_KEYS, "postgresql_store_tests schema is invalid")
    require(store_tests.get("artifact") == STORE_ARTIFACT, "postgresql_store_tests artifact reference is invalid")
    aggregate_head = store_tests.get("tested_o3k_head_sha")
    require_sha1(aggregate_head, "invalid postgresql_store_tests tested_o3k_head_sha")
    validate_store_evidence(store_document)
    # The store conformance run head is independent of the aggregate
    # provider-parity source_head_sha, but it must bind to the referenced
    # store artifact and every aggregate store-test row.
    require(
        store_document.get("tested_o3k_head_sha") == aggregate_head,
        "PostgreSQL store conformance evidence is not bound to aggregate tested head",
    )
    aggregate_passed = require_exact_int(
        store_tests.get("aggregate_passed"), "postgresql_store_tests aggregate_passed is invalid"
    )
    require(
        aggregate_passed == store_document["aggregate"]["passed"],
        "postgresql_store_tests aggregate_passed does not match referenced artifact",
    )
    for name, expected_command in STORE_SUITE_COMMANDS.items():
        row = store_tests[name]
        require(isinstance(row, dict), f"postgresql_store_tests suite {name} must be an object")
        require_exact_keys(row, {"command", "passed"}, f"postgresql_store_tests suite {name} schema is invalid")
        require(row.get("command") == expected_command, f"postgresql_store_tests suite {name} command is invalid")
        passed = require_exact_int(
            row.get("passed"), f"postgresql_store_tests suite {name} passed count is invalid"
        )
        require(
            passed == store_document["suites"][name]["passed"],
            f"postgresql_store_tests suite {name} passed count does not match referenced artifact",
        )


def validate_aggregate_document_shape(document: object) -> None:
    require(isinstance(document, dict), "aggregate evidence must be a JSON object")
    require_exact_keys(document, AGGREGATE_DOCUMENT_KEYS, "aggregate evidence schema is invalid")


def require_valid_verdict(document: dict) -> str:
    verdict = document.get("final_aggregate_verdict")
    require(isinstance(verdict, str) and verdict in {"passed", "blocked"}, "invalid aggregate verdict")
    return verdict


def validate_scenario_matrix(matrix: object, verdict: str) -> None:
    require(isinstance(matrix, list), "scenario_matrix is missing")
    require(len(matrix) == len(SCENARIOS), "scenario matrix contains duplicate or missing rows")
    require(
        all(isinstance(row, dict) and isinstance(row.get("scenario"), str) for row in matrix),
        "scenario matrix rows must have string scenario names",
    )
    require({row["scenario"] for row in matrix} == SCENARIOS, "scenario matrix does not cover P13.5 scenarios")
    for cells in matrix:
        scenario = cells["scenario"]
        backends = {key: value for key, value in cells.items() if key != "scenario"}
        require(set(backends) == {"sqlite", "postgresql"}, f"{scenario} is missing a backend")
        for backend, result in backends.items():
            expected = "expected_ambiguous" if scenario == "lost_create_response" else "passed"
            if verdict == "blocked" and result == "blocked":
                continue
            require(result == expected, f"{scenario}/{backend} result is {result!r}, expected {expected!r}")


def validate(document: dict) -> None:
    validate_aggregate_document_shape(document)
    require(document.get("artifact_type") == "o3k-p13-5f-backend-parity-aggregate-evidence", "invalid artifact_type")
    schema_version = document.get("schema_version")
    require(type(schema_version) is int and schema_version == 1, "unsupported schema_version")
    require(document.get("phase") == "P13.5", "invalid phase")
    require(document.get("profile") == "p13-iac-compatibility-v1", "invalid profile")
    verdict = require_valid_verdict(document)
    require_sha1(document.get("source_head_sha"), "invalid source_head_sha")
    toolchain = document.get("toolchain", {})
    require(isinstance(toolchain, dict), "toolchain is missing")
    require(toolchain.get("opentofu") == "1.12.6", "unexpected OpenTofu version")
    require(toolchain.get("provider") == "terraform-provider-openstack/openstack 3.4.0", "unexpected provider version")
    require_sha256(toolchain.get("provider_binary_sha256"), "invalid provider hash")
    require(toolchain.get("provider_modified") is False, "provider must be unmodified")

    backends = document.get("backend_results", {})
    require(isinstance(backends, dict), "backend_results is missing")
    require(set(backends) == {"sqlite", "postgresql"}, "both backend results are required")
    for name, result in backends.items():
        require(isinstance(result, dict), f"{name} backend result must be an object")
        require(result.get("provider_matrix") == "passed", f"{name} provider matrix did not pass")
        run = result.get("gated_provider_run", {})
        require(isinstance(run, dict), f"{name} gated provider run is missing")
        gates = run.get("gate_count", run.get("gates", run.get("scenarios")))
        passed = run.get("passed_gates", run.get("passed", run.get("final_plan_noop")))
        require(type(gates) is int and gates == BASELINE_GATES, f"{name} gate count is not {BASELINE_GATES}")
        require(type(passed) is int and passed == BASELINE_GATES, f"{name} does not pass every baseline gate")
        if name == "postgresql":
            require(run.get("database_isolation") == "fresh public schema before every gate", "PostgreSQL isolation evidence is missing")

    references = document.get("evidence_references", {})
    require(isinstance(references, dict), "evidence_references is missing")
    require(set(references) == {"p13_5a", "p13_5b", "p13_5c", "p13_5d", "p13_5e"}, "A-E evidence references are incomplete")
    repository = Path(__file__).resolve().parents[1]
    for name, reference in references.items():
        require(isinstance(reference, str), f"{name} evidence reference must be a path string")
        path = repository / reference
        require(path.is_file(), f"missing {name} evidence artifact: {reference}")
        require(path.suffix == ".json", f"{name} evidence reference is not JSON: {reference}")

    store_tests = document.get("postgresql_store_tests")
    require(isinstance(store_tests, dict), "postgresql_store_tests is missing")
    store_reference = store_tests.get("artifact")
    require(store_reference == STORE_ARTIFACT, "postgresql_store_tests artifact reference is invalid")
    store_path = repository / store_reference
    require(store_path.is_file(), "missing PostgreSQL store conformance evidence artifact")
    try:
        store_document = json.loads(store_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        raise ValueError(f"PostgreSQL store conformance evidence is not valid JSON: {error}") from error
    validate_store_binding(store_tests, store_document)

    if verdict == "passed":
        parity_reference = document.get("postgres_provider_parity_evidence")
        require(isinstance(parity_reference, str), "PG1-PG7 evidence reference is missing")
        parity_path = repository / parity_reference
        require(parity_path.is_file(), "missing PG1-PG7 provider parity evidence")
        parity = json.loads(parity_path.read_text(encoding="utf-8"))
        require(isinstance(parity, dict), "PG1-PG7 evidence must be a JSON object")
        require(parity.get("artifact_type") == "o3k-p13-5f-postgres-provider-parity", "invalid PG1-PG7 evidence artifact")
        require(parity.get("backend") == "postgresql", "PG1-PG7 evidence is not PostgreSQL-backed")
        require(parity.get("tested_o3k_head_sha") == document.get("source_head_sha"), "PG1-PG7 evidence is not bound to aggregate source")
        rows = parity.get("scenarios", [])
        require(isinstance(rows, list), "PG1-PG7 scenarios are missing")
        require(len(rows) == 7 and all(isinstance(row, dict) and row.get("result") == "passed" for row in rows), "PG1-PG7 evidence does not pass every scenario")

    validate_scenario_matrix(document.get("scenario_matrix", []), verdict)

    cleanup = document.get("cleanup", {})
    require(isinstance(cleanup, dict), "cleanup evidence is missing")
    require(all(cleanup.get(key) == "passed" for key in ("local_server", "provider_matrix", "lvm_profile")), "cleanup evidence is incomplete")


def self_test() -> None:
    store_document = {
        "artifact_type": "o3k-p13-5f-postgres-store-conformance-evidence",
        "schema_version": 1,
        "phase": "P13.5",
        "tested_o3k_head_sha": "a" * 40,
        "profile": "p13-iac-compatibility-v1",
        "backend": "postgresql",
        "database_isolation": "dedicated disposable database; removed after execution",
        "provider_modified": False,
        "scope": STORE_SCOPE,
        "suites": {
            "postgres_p13_f1": {
                "command": STORE_SUITE_COMMANDS["postgres_p13_f1"],
                "passed": 18,
                "failed": 0,
            },
            "postgres_p13_b1": {
                "command": STORE_SUITE_COMMANDS["postgres_p13_b1"],
                "passed": 4,
                "failed": 0,
            },
            "postgres_p13_4_storage": {
                "command": STORE_SUITE_COMMANDS["postgres_p13_4_storage"],
                "passed": 1,
                "failed": 0,
            },
        },
        "aggregate": {"passed": 23, "failed": 0, "result": "passed"},
        "parity_claim": STORE_PARITY_CLAIM,
    }
    store_tests = {
        "artifact": STORE_ARTIFACT,
        "tested_o3k_head_sha": "a" * 40,
        "aggregate_passed": 23,
        "postgres_p13_f1": {
            "command": STORE_SUITE_COMMANDS["postgres_p13_f1"],
            "passed": 18,
        },
        "postgres_p13_b1": {
            "command": STORE_SUITE_COMMANDS["postgres_p13_b1"],
            "passed": 4,
        },
        "postgres_p13_4_storage": {
            "command": STORE_SUITE_COMMANDS["postgres_p13_4_storage"],
            "passed": 1,
        },
    }
    validate_store_binding(store_tests, store_document)

    scenario_matrix = [
        {
            "scenario": scenario,
            "sqlite": "expected_ambiguous" if scenario == "lost_create_response" else "passed",
            "postgresql": "expected_ambiguous" if scenario == "lost_create_response" else "passed",
        }
        for scenario in sorted(SCENARIOS)
    ]
    require(require_valid_verdict({"final_aggregate_verdict": "passed"}) == "passed", "valid verdict rejected")
    validate_scenario_matrix(copy.deepcopy(scenario_matrix), "passed")

    def expect_clean_value_error(label: str, action) -> None:
        try:
            action()
        except ValueError:
            return
        except Exception as error:
            raise AssertionError(
                f"expected clean ValueError for {label}, got {type(error).__name__}: {error}"
            ) from error
        raise AssertionError(f"malformed aggregate evidence was not rejected: {label}")

    for bad_verdict in ([], {}, 1):
        expect_clean_value_error(
            f"non-string final_aggregate_verdict {bad_verdict!r}",
            lambda bad_verdict=bad_verdict: require_valid_verdict({"final_aggregate_verdict": bad_verdict}),
        )
    for bad_scenario in ([], {}, 1):
        candidate_matrix = copy.deepcopy(scenario_matrix)
        candidate_matrix[0]["scenario"] = bad_scenario
        expect_clean_value_error(
            f"non-string scenario {bad_scenario!r}",
            lambda candidate_matrix=candidate_matrix: validate_scenario_matrix(candidate_matrix, "passed"),
        )

    aggregate_stub = {key: None for key in AGGREGATE_DOCUMENT_KEYS}
    validate_aggregate_document_shape(aggregate_stub)
    aggregate_stub["unexpected"] = True
    try:
        validate_aggregate_document_shape(aggregate_stub)
    except (ValueError, TypeError):
        pass
    else:
        raise AssertionError("store evidence mutation was not rejected: aggregate document extra field")

    def expect_invalid(label: str, mutate) -> None:
        candidate_tests = copy.deepcopy(store_tests)
        candidate_document = copy.deepcopy(store_document)
        mutate(candidate_tests, candidate_document)
        try:
            validate_store_binding(candidate_tests, candidate_document)
        except (ValueError, TypeError):
            return
        raise AssertionError(f"store evidence mutation was not rejected: {label}")

    expect_invalid("wrong artifact reference", lambda tests, _doc: tests.__setitem__("artifact", "docs/other.json"))
    expect_invalid("short tested head", lambda tests, _doc: tests.__setitem__("tested_o3k_head_sha", "a" * 39))
    expect_invalid("non-string store tested head", lambda _tests, doc: doc.__setitem__("tested_o3k_head_sha", 123))
    expect_invalid("non-string aggregate tested head", lambda tests, _doc: tests.__setitem__("tested_o3k_head_sha", 123))
    expect_invalid(
        "binding head mismatch",
        lambda tests, doc: tests.__setitem__("tested_o3k_head_sha", "b" * 40),
    )
    expect_invalid("wrong schema version", lambda _tests, doc: doc.__setitem__("schema_version", 2))
    expect_invalid("boolean schema version", lambda _tests, doc: doc.__setitem__("schema_version", True))
    expect_invalid("wrong backend", lambda _tests, doc: doc.__setitem__("backend", "sqlite"))
    expect_invalid("wrong profile", lambda _tests, doc: doc.__setitem__("profile", "other-profile"))
    expect_invalid("wrong scope", lambda _tests, doc: doc.__setitem__("scope", "provider parity"))
    expect_invalid("wrong parity claim", lambda _tests, doc: doc.__setitem__("parity_claim", "passed"))
    expect_invalid("extra store document field", lambda _tests, doc: doc.__setitem__("unexpected", True))
    expect_invalid(
        "extra suite",
        lambda _tests, doc: doc["suites"].__setitem__(
            "postgres_p13_extra",
            {"command": "true", "passed": 1, "failed": 0},
        ),
    )
    expect_invalid(
        "extra suite field",
        lambda _tests, doc: doc["suites"]["postgres_p13_f1"].__setitem__("unexpected", True),
    )
    expect_invalid(
        "extra store aggregate field",
        lambda _tests, doc: doc["aggregate"].__setitem__("unexpected", True),
    )
    expect_invalid(
        "extra postgresql_store_tests field",
        lambda tests, _doc: tests.__setitem__("unexpected", True),
    )
    expect_invalid(
        "extra postgresql_store_tests suite field",
        lambda tests, _doc: tests["postgres_p13_f1"].__setitem__("unexpected", True),
    )
    expect_invalid(
        "suite failure",
        lambda _tests, doc: doc["suites"]["postgres_p13_b1"].__setitem__("failed", 1),
    )
    expect_invalid(
        "boolean suite passed count",
        lambda _tests, doc: doc["suites"]["postgres_p13_f1"].__setitem__("passed", True),
    )
    expect_invalid(
        "boolean suite failed count",
        lambda _tests, doc: doc["suites"]["postgres_p13_f1"].__setitem__("failed", False),
    )
    expect_invalid(
        "float suite passed count",
        lambda _tests, doc: doc["suites"]["postgres_p13_f1"].__setitem__("passed", 18.0),
    )
    expect_invalid(
        "boolean aggregate passed count",
        lambda _tests, doc: doc["aggregate"].__setitem__("passed", True),
    )
    expect_invalid(
        "boolean store aggregate_passed",
        lambda tests, _doc: tests.__setitem__("aggregate_passed", True),
    )
    expect_invalid(
        "artifact aggregate sum mismatch",
        lambda _tests, doc: doc["suites"]["postgres_p13_f1"].__setitem__("passed", 19),
    )
    expect_invalid(
        "artifact aggregate passed sum mismatch",
        lambda _tests, doc: doc["aggregate"].__setitem__("passed", 24),
    )
    expect_invalid(
        "aggregate failed mismatch",
        lambda _tests, doc: doc["aggregate"].__setitem__("failed", 1),
    )
    expect_invalid(
        "aggregate_passed binding mismatch",
        lambda tests, _doc: tests.__setitem__("aggregate_passed", 24),
    )
    expect_invalid(
        "suite passed mismatch",
        lambda tests, _doc: tests["postgres_p13_b1"].__setitem__("passed", 5),
    )
    expect_invalid(
        "suite command mismatch",
        lambda tests, _doc: tests["postgres_p13_f1"].__setitem__("command", "cargo test"),
    )
    expect_invalid(
        "missing suite",
        lambda _tests, doc: doc["suites"].pop("postgres_p13_b1"),
    )
    print("P13.5F aggregate evidence validator self-test: PASS")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("evidence", nargs="?", type=Path)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test()
    elif args.evidence is not None:
        validate(json.loads(args.evidence.read_text(encoding="utf-8")))
        print("P13.5F aggregate evidence: PASS")
    else:
        parser.error("provide evidence or --self-test")


if __name__ == "__main__":
    main()

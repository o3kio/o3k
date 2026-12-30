#!/usr/bin/env python3
"""Fail-closed structural validator for #1436 LVM interruption guest evidence."""

from __future__ import annotations

import copy
import io
import json
import pathlib
import re
import sys
import tempfile
from contextlib import redirect_stderr

ARTIFACT_TYPE = "o3k-lvm-interruption-evidence-v1"
PHASES = ("disk-selected", "pv-created", "vg-created", "pool-created", "owned")
OUTCOMES = {"resumed": 0, "clean_rebuild_required": 2}

TOP_KEYS = {
    "artifact_type",
    "schema_version",
    "candidate",
    "fault",
    "retry",
    "storage",
    "transaction",
    "canary",
    "foreign_lvm_unchanged",
    "result",
    "single_host_phase_evidence",
    "reboot_recovery_proven",
    "cross_host_evidence",
}
CANDIDATE_KEYS = {
    "source_sha",
    "tree_sha",
    "artifact_sha256",
    "installer_sha256",
    "bundle_manifest_sha256",
    "bundle_sha256sums_sha256",
}
FAULT_KEYS = {"phase", "first_status", "fault_reached", "log_sha256"}
RETRY_KEYS = {"status", "outcome", "log_sha256"}
STORAGE_KEYS = {"device", "stable_id_sha256"}
TX_KEYS = {
    "transaction_id",
    "installation_id",
    "phase_before_retry",
    "phase_after_retry",
    "record_sha256_before_retry",
}
CANARY_KEYS = {
    "vg",
    "lv",
    "pv_uuid",
    "vg_uuid",
    "lv_uuid",
    "byte_sha256_before",
    "byte_sha256_after",
    "unchanged",
}


def _hex(value, length: int, label: str, errors: list[str]) -> None:
    if not isinstance(value, str) or not re.fullmatch(rf"[0-9a-f]{{{length}}}", value):
        errors.append(f"{label} must be {length} lowercase hex characters")
    elif int(value, 16) == 0:
        errors.append(f"{label} must not be all zero")


def _is_true(value) -> bool:
    return type(value) is bool and value is True


def _exact_keys(obj, expected: set[str], label: str, errors: list[str]) -> bool:
    if not isinstance(obj, dict):
        errors.append(f"{label} must be an object")
        return False
    missing = sorted(expected - set(obj))
    extra = sorted(set(obj) - expected)
    if missing or extra:
        errors.append(f"{label} keys mismatch (missing={missing}, extra={extra})")
        return False
    return True


def validate_evidence(data) -> list[str]:
    errors: list[str] = []
    if not _exact_keys(data, TOP_KEYS, "evidence", errors):
        return errors
    if data["artifact_type"] != ARTIFACT_TYPE or not isinstance(data["artifact_type"], str):
        errors.append("artifact_type mismatch")
    if type(data["schema_version"]) is not int or data["schema_version"] != 1:
        errors.append("schema_version must be integer 1")
    if data["result"] != "PASS" or not isinstance(data["result"], str):
        errors.append("result must be PASS")
    if not _is_true(data["foreign_lvm_unchanged"]):
        errors.append("foreign_lvm_unchanged must be boolean true")
    if not _is_true(data["single_host_phase_evidence"]):
        errors.append("single_host_phase_evidence must be boolean true")
    if type(data["reboot_recovery_proven"]) is not bool or data["reboot_recovery_proven"] is not False:
        errors.append("reboot_recovery_proven must be boolean false")
    if data["cross_host_evidence"] != "NOT_RUN":
        errors.append("cross_host_evidence must be NOT_RUN")

    candidate = data["candidate"]
    if _exact_keys(candidate, CANDIDATE_KEYS, "candidate", errors):
        _hex(candidate["source_sha"], 40, "candidate.source_sha", errors)
        _hex(candidate["tree_sha"], 40, "candidate.tree_sha", errors)
        for field in ("artifact_sha256", "installer_sha256", "bundle_manifest_sha256", "bundle_sha256sums_sha256"):
            _hex(candidate[field], 64, f"candidate.{field}", errors)

    fault = data["fault"]
    if _exact_keys(fault, FAULT_KEYS, "fault", errors):
        if fault["phase"] not in PHASES or not isinstance(fault["phase"], str):
            errors.append("fault.phase is not in the 5-phase allowlist")
        if type(fault["first_status"]) is not int or fault["first_status"] != 97:
            errors.append("fault.first_status must be integer 97")
        if not _is_true(fault["fault_reached"]):
            errors.append("fault.fault_reached must be boolean true")
        _hex(fault["log_sha256"], 64, "fault.log_sha256", errors)

    retry = data["retry"]
    if _exact_keys(retry, RETRY_KEYS, "retry", errors):
        outcome = retry["outcome"]
        if not isinstance(outcome, str) or outcome not in OUTCOMES:
            errors.append("retry.outcome must be resumed or clean_rebuild_required")
        elif type(retry["status"]) is not int or retry["status"] != OUTCOMES[outcome]:
            errors.append("retry.status does not match retry.outcome")
        _hex(retry["log_sha256"], 64, "retry.log_sha256", errors)

    storage = data["storage"]
    if _exact_keys(storage, STORAGE_KEYS, "storage", errors):
        device = storage["device"]
        if not isinstance(device, str) or not device.startswith("/dev/") or ".." in device or any(c.isspace() for c in device):
            errors.append("storage.device must be a canonical /dev path")
        _hex(storage["stable_id_sha256"], 64, "storage.stable_id_sha256", errors)

    tx = data["transaction"]
    if _exact_keys(tx, TX_KEYS, "transaction", errors):
        _hex(tx["transaction_id"], 64, "transaction.transaction_id", errors)
        installation_id = tx["installation_id"]
        if not isinstance(installation_id, str) or not re.fullmatch(
            r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", installation_id
        ):
            errors.append("transaction.installation_id must be a canonical lowercase UUID")
        for field in ("phase_before_retry", "phase_after_retry"):
            if tx[field] not in PHASES or not isinstance(tx[field], str):
                errors.append(f"transaction.{field} is not an allowed phase")
        if fault.get("phase") in PHASES and tx.get("phase_before_retry") != fault.get("phase"):
            errors.append("transaction.phase_before_retry differs from fault.phase")
        if tx.get("phase_before_retry") != tx.get("phase_after_retry") and retry.get("outcome") != "resumed":
            errors.append("non-resumed retry changed durable transaction phase")
        if tx.get("phase_after_retry") != "owned" and retry.get("outcome") == "resumed":
            errors.append("resumed retry did not reach owned phase")
        _hex(tx["record_sha256_before_retry"], 64, "transaction.record_sha256_before_retry", errors)

    canary = data["canary"]
    if _exact_keys(canary, CANARY_KEYS, "canary", errors):
        for field in ("vg", "lv", "pv_uuid", "vg_uuid", "lv_uuid"):
            if not isinstance(canary[field], str) or not canary[field] or any(c.isspace() for c in canary[field]):
                errors.append(f"canary.{field} must be a non-empty identifier")
        _hex(canary["byte_sha256_before"], 64, "canary.byte_sha256_before", errors)
        _hex(canary["byte_sha256_after"], 64, "canary.byte_sha256_after", errors)
        if canary["byte_sha256_before"] != canary["byte_sha256_after"]:
            errors.append("canary byte digest changed")
        if not _is_true(canary["unchanged"]):
            errors.append("canary.unchanged must be boolean true")
    return errors


def load_and_validate(path: pathlib.Path) -> list[str]:
    try:
        if path.is_symlink() or not path.is_file():
            return [f"missing or unsafe evidence file: {path}"]
        with path.open(encoding="utf-8") as stream:
            data = json.load(stream)
    except (OSError, ValueError) as error:
        return [f"cannot read evidence JSON: {error}"]
    return validate_evidence(data)


def _self_test() -> int:
    valid = {
        "artifact_type": ARTIFACT_TYPE,
        "schema_version": 1,
        "candidate": {
            "source_sha": "a" * 40,
            "tree_sha": "b" * 40,
            "artifact_sha256": "c" * 64,
            "installer_sha256": "d" * 64,
            "bundle_manifest_sha256": "e" * 64,
            "bundle_sha256sums_sha256": "f" * 64,
        },
        "fault": {"phase": "pv-created", "first_status": 97, "fault_reached": True, "log_sha256": "1" * 64},
        "retry": {"status": 0, "outcome": "resumed", "log_sha256": "2" * 64},
        "storage": {"device": "/dev/vdb", "stable_id_sha256": "3" * 64},
        "transaction": {
            "transaction_id": "4" * 64,
            "installation_id": "11111111-1111-4111-8111-111111111111",
            "phase_before_retry": "pv-created",
            "phase_after_retry": "owned",
            "record_sha256_before_retry": "5" * 64,
        },
        "canary": {
            "vg": "o3kforeignabcd",
            "lv": "foreignlv",
            "pv_uuid": "pv-uuid-1",
            "vg_uuid": "vg-uuid-1",
            "lv_uuid": "lv-uuid-1",
            "byte_sha256_before": "6" * 64,
            "byte_sha256_after": "6" * 64,
            "unchanged": True,
        },
        "foreign_lvm_unchanged": True,
        "result": "PASS",
        "single_host_phase_evidence": True,
        "reboot_recovery_proven": False,
        "cross_host_evidence": "NOT_RUN",
    }

    def mutate(path, value):
        def apply(doc):
            target = doc
            for part in path[:-1]:
                target = target[part]
            target[path[-1]] = value
        return apply

    tampers = [
        mutate(["canary", "unchanged"], False),
        mutate(["canary", "unchanged"], "true"),
        mutate(["canary", "byte_sha256_after"], "7" * 64),
        mutate(["foreign_lvm_unchanged"], "true"),
        mutate(["fault", "first_status"], 1),
        mutate(["fault", "first_status"], True),
        mutate(["fault", "fault_reached"], "true"),
        mutate(["fault", "phase"], "manifest"),
        mutate(["candidate", "source_sha"], "z" * 40),
        mutate(["candidate", "artifact_sha256"], "0" * 64),
        mutate(["storage", "stable_id_sha256"], "ABC"),
        mutate(["retry", "status"], "0"),
        mutate(["retry", "status"], 2),
        mutate(["retry", "outcome"], "unknown"),
        mutate(["result"], "FAIL"),
        mutate(["reboot_recovery_proven"], True),
        mutate(["cross_host_evidence"], "PASS"),
        lambda doc: doc.update({"unexpected": 1}),
        lambda doc: doc.pop("canary"),
        mutate(["transaction", "phase_after_retry"], "pool-created"),
    ]
    if validate_evidence(valid):
        return 1
    with tempfile.TemporaryDirectory() as tmp:
        good = pathlib.Path(tmp) / "good.json"
        good.write_text(json.dumps(valid), encoding="utf-8")
        sink = io.StringIO()
        with redirect_stderr(sink):
            if main([str(good)]) != 0:
                return 1
        for index, tamper in enumerate(tampers):
            doc = copy.deepcopy(valid)
            tamper(doc)
            if not validate_evidence(doc):
                print(f"self-test tamper {index} was not rejected", file=sys.stderr)
                return 1
            bad = pathlib.Path(tmp) / f"bad-{index}.json"
            bad.write_text(json.dumps(doc), encoding="utf-8")
            with redirect_stderr(sink):
                if main([str(bad)]) != 2:
                    return 1
    print("self-test PASS")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args == ["--self-test"]:
        return _self_test()
    if len(args) != 1 or args[0] in ("-h", "--help"):
        print("usage: validate-lvm-interruption-evidence.py EVIDENCE_JSON | --self-test", file=sys.stderr)
        return 2
    errors = load_and_validate(pathlib.Path(args[0]))
    if errors:
        for error in errors:
            print(f"FAIL: {error}", file=sys.stderr)
        return 2
    print("PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

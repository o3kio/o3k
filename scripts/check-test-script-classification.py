#!/usr/bin/env python3
"""Check tests/ and scripts/ classification inventory.

The manifest classifies every repository entry under ``tests/`` and
``scripts/`` as active-CI, evidence-only, or historical:

- ``active-ci`` is derived deterministically from path references in
  ``.github/workflows`` and transitive references/imports from those files.
- ``evidence-only`` and ``historical`` entries are explicit in the manifest and
  must include a reason. They must not also be active-CI.

Usage:
    python3 scripts/check-test-script-classification.py [--root REPO_ROOT]
    python3 scripts/check-test-script-classification.py --write
    python3 scripts/check-test-script-classification.py --self-test
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import sys
import tempfile

MANIFEST_RELATIVE_PATH = pathlib.Path(
    "docs/maintainability/test-script-classification.json"
)
SCHEMA = "o3k.test-script-classification.v1"
ALLOWED_EXPLICIT = {"evidence-only", "historical"}
EXCLUDED_DIRS = {".git", "__pycache__", ".pytest_cache", "node_modules", "target"}
PATH_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_.-])((?:tests|scripts)/[A-Za-z0-9_.\-/]+)")
RELATIVE_PATH_RE = re.compile(
    r"(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|"
    r"dirname\s+[^)\n]*\))"
    r"\s*/\s*([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*"
    r"\.(?:sh|py|md|json|txt|yaml|yml|js|mjs|ts|tf|c|rs))"
)
PYTHON_PATH_JOIN_RE = re.compile(
    r"/\s*[\"']([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*"
    r"\.(?:sh|py|md|json|txt|yaml|yml|js|mjs|ts|tf|c|rs))[\"']"
)
IMPORT_RE = re.compile(
    r"^\s*(?:from|import)\s+([A-Za-z_][A-Za-z0-9_]*)", re.MULTILINE
)
SHELL_FOR_RE = re.compile(
    r"\bfor\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\s+(.*?);\s*do\b(.*?)\bdone\b",
    re.DOTALL,
)


def repository_entries(root: pathlib.Path) -> list[str]:
    entries: list[str] = []
    for base in ("tests", "scripts"):
        base_path = root / base
        if not base_path.exists():
            continue
        for path in base_path.rglob("*"):
            if not path.is_file():
                continue
            if path.suffix == ".pyc":
                continue
            if any(part in EXCLUDED_DIRS for part in path.parts):
                continue
            entries.append(path.relative_to(root).as_posix())
    return sorted(entries)


def resolve_reference(
    root: pathlib.Path, all_entries: set[str], raw_token: str
) -> set[str]:
    if ".." in raw_token or "*" in raw_token or "?" in raw_token:
        return set()
    token = raw_token.rstrip(".,;:'\"`)]}")
    if token in all_entries:
        return {token}
    token_path = root / token
    if token_path.is_dir():
        prefix = token.rstrip("/") + "/"
        return {entry for entry in all_entries if entry.startswith(prefix)}
    return set()


def resolve_relative_reference(
    root: pathlib.Path,
    all_entries: set[str],
    owner: str,
    raw_token: str,
) -> set[str]:
    token = raw_token.rstrip(".,;:'\"`)]}")
    if not token or ".." in token or "*" in token or "?" in token:
        return set()
    candidates: set[str] = set()
    if token in all_entries:
        candidates.add(token)
    relative = os.path.normpath(
        (pathlib.PurePosixPath(owner).parent / token).as_posix()
    ).replace("\\", "/")
    if relative in all_entries:
        candidates.add(relative)
    return candidates


def extract_active_references(
    root: pathlib.Path,
    all_entries: set[str],
    owner: str,
    text: str,
) -> set[str]:
    candidates: set[str] = set()
    for match in PATH_TOKEN_RE.finditer(text):
        candidates |= resolve_reference(root, all_entries, match.group(1))
    for match in RELATIVE_PATH_RE.finditer(text):
        candidates |= resolve_relative_reference(
            root, all_entries, owner, match.group(1)
        )
    for match in SHELL_FOR_RE.finditer(text):
        variable = match.group(1)
        items_text = match.group(2).replace("\\\n", " ").replace("\\", " ")
        body = match.group(3)
        if not re.search(
            rf"(?:tests|scripts)/\$\{{?{re.escape(variable)}\}}?",
            body,
        ):
            continue
        for item in re.split(r"\s+", items_text):
            item = item.strip().strip("\"'")
            if not item or item.startswith("#"):
                continue
            candidates |= resolve_relative_reference(
                root, all_entries, owner, item
            )
    if owner.endswith(".py"):
        for match in PYTHON_PATH_JOIN_RE.finditer(text):
            candidates |= resolve_relative_reference(
                root, all_entries, owner, match.group(1)
            )
    for match in IMPORT_RE.finditer(text):
        module = match.group(1)
        for candidate in (
            f"scripts/{module}.py",
            f"tests/{module}.py",
            (
                pathlib.PurePosixPath(owner).parent / f"{module}.py"
            ).as_posix(),
        ):
            if candidate in all_entries:
                candidates.add(candidate)
    return candidates


def strip_comment_lines(path: pathlib.Path, text: str) -> str:
    if path.suffix not in {".sh", ".py", ".yml", ".yaml"}:
        return text
    return "\n".join(
        line for line in text.splitlines() if not line.lstrip().startswith("#")
    )


def derive_active_ci(root: pathlib.Path, all_entries: set[str]) -> dict[str, str]:
    active: dict[str, str] = {}
    workflow_dir = root / ".github" / "workflows"
    workflows = sorted(
        list(workflow_dir.glob("*.yml")) + list(workflow_dir.glob("*.yaml")),
        key=lambda p: p.relative_to(root).as_posix(),
    ) if workflow_dir.exists() else []
    for workflow in workflows:
        rel_workflow = workflow.relative_to(root).as_posix()
        text = strip_comment_lines(
            workflow, workflow.read_text(encoding="utf-8", errors="replace")
        )
        for entry in sorted(
            extract_active_references(root, all_entries, rel_workflow, text)
        ):
            active.setdefault(entry, f"workflow:{rel_workflow}")

    changed = True
    while changed:
        changed = False
        for entry in sorted(list(active)):
            path = root / entry
            try:
                text = strip_comment_lines(
                    path, path.read_text(encoding="utf-8", errors="replace")
                )
            except OSError:
                continue
            candidates = extract_active_references(
                root, all_entries, entry, text
            )
            for candidate in sorted(candidates):
                if candidate not in active:
                    active[candidate] = f"referenced-by:{entry}"
                    changed = True
    return active


def validate_explicit(raw: object) -> dict[str, dict[str, str]]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ValueError("manifest 'explicit' must be a JSON object")
    explicit: dict[str, dict[str, str]] = {}
    for path, record in sorted(raw.items()):
        if not isinstance(path, str) or not path:
            raise ValueError("explicit entry path must be a non-empty string")
        if not isinstance(record, dict):
            raise ValueError(f"explicit entry {path!r} must be an object")
        classification = record.get("classification")
        reason = record.get("reason")
        if classification not in ALLOWED_EXPLICIT:
            raise ValueError(
                f"explicit entry {path!r} classification must be one of "
                f"{sorted(ALLOWED_EXPLICIT)}"
            )
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError(
                f"explicit entry {path!r} must include a non-empty reason"
            )
        explicit[path] = {"classification": classification, "reason": reason}
    return explicit


def load_manifest(root: pathlib.Path) -> dict:
    path = root / MANIFEST_RELATIVE_PATH
    if not path.exists():
        raise ValueError(f"classification manifest missing: {MANIFEST_RELATIVE_PATH}")
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        raise ValueError(f"classification manifest is not valid JSON: {error}") from error
    if not isinstance(document, dict):
        raise ValueError("classification manifest must be a JSON object")
    if document.get("schema") != SCHEMA:
        raise ValueError(
            f"classification manifest schema must be {SCHEMA!r}"
        )
    return document


def build_manifest_text(
    root: pathlib.Path,
    explicit: dict[str, dict[str, str]],
) -> tuple[str, list[str]]:
    all_entries = set(repository_entries(root))
    active = derive_active_ci(root, all_entries)
    missing = sorted(all_entries - set(active) - set(explicit))
    stale_explicit = sorted(set(explicit) - all_entries)
    conflicts = sorted(set(active) & set(explicit))
    problems: list[str] = []
    if missing:
        problems.append(
            "Unclassified entries under tests/ or scripts/ (add explicit "
            "historical/evidence-only classification or reference from workflow):\n"
            + "\n".join(f"  {path}" for path in missing)
        )
    if stale_explicit:
        problems.append(
            "Explicit manifest entries no longer exist:\n"
            + "\n".join(f"  {path}" for path in stale_explicit)
        )
    if conflicts:
        problems.append(
            "Explicit entries are also workflow-referenced active-CI:\n"
            + "\n".join(f"  {path}" for path in conflicts)
        )
    if problems:
        return "", problems
    document = {
        "schema": SCHEMA,
        "description": (
            "Generated active-CI entries are derived from .github/workflows "
            "references and transitive references/imports. Evidence-only and "
            "historical entries are explicit and must include a reason. Run "
            "scripts/check-test-script-classification.py --write to refresh "
            "generated active-CI entries after manifest edits."
        ),
        "generated_active_ci": [
            {"path": path, "basis": active[path]} for path in sorted(active)
        ],
        "explicit": {
            path: explicit[path] for path in sorted(explicit)
        },
    }
    return json.dumps(document, indent=2) + "\n", []


def check_manifest(root: pathlib.Path) -> list[str]:
    document = load_manifest(root)
    try:
        explicit = validate_explicit(document.get("explicit"))
        text, problems = build_manifest_text(root, explicit)
        if problems:
            return problems
        expected = json.loads(text)
    except ValueError as error:
        return [str(error)]
    stored_active = document.get("generated_active_ci")
    if not isinstance(stored_active, list):
        return ["manifest 'generated_active_ci' must be a list"]
    stored_paths: dict[str, object] = {}
    problems: list[str] = []
    for entry in stored_active:
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            problems.append(
                "manifest generated_active_ci entries must be objects with a string path"
            )
            continue
        path = entry["path"]
        if path in stored_paths:
            problems.append(f"duplicate generated_active_ci entry: {path}")
            continue
        stored_paths[path] = entry.get("basis")
    expected_paths = {
        entry["path"]: entry["basis"]
        for entry in expected["generated_active_ci"]
    }
    missing = sorted(set(expected_paths) - set(stored_paths))
    stale = sorted(set(stored_paths) - set(expected_paths))
    changed = sorted(
        path
        for path in set(expected_paths) & set(stored_paths)
        if expected_paths[path] != stored_paths[path]
    )
    if missing:
        problems.append(
            "generated_active_ci is missing workflow-derived entries "
            "(run --write):\n" + "\n".join(f"  {path}" for path in missing)
        )
    if stale:
        problems.append(
            "generated_active_ci has stale entries not derived from workflows "
            "(run --write):\n" + "\n".join(f"  {path}" for path in stale)
        )
    if changed:
        problems.append(
            "generated_active_ci basis is stale (run --write):\n"
            + "\n".join(f"  {path}" for path in changed)
        )
    return problems


def write_manifest(root: pathlib.Path) -> None:
    manifest_path = root / MANIFEST_RELATIVE_PATH
    explicit: dict[str, dict[str, str]] = {}
    if manifest_path.exists():
        try:
            explicit = validate_explicit(load_manifest(root).get("explicit"))
        except ValueError as error:
            raise ValueError(str(error)) from error
    text, problems = build_manifest_text(root, explicit)
    if problems:
        raise ValueError("\n".join(problems))
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(text, encoding="utf-8")


def run_self_test() -> None:
    with tempfile.TemporaryDirectory(prefix="o3k-script-class.") as tmp:
        root = pathlib.Path(tmp)
        (root / ".github" / "workflows").mkdir(parents=True)
        (root / "tests").mkdir()
        (root / "scripts").mkdir()
        (root / ".github" / "workflows" / "ci.yml").write_text(
            "steps:\n"
            "  - run: bash tests/active.sh\n"
            "  - run: python3 scripts/helper.py\n",
            encoding="utf-8",
        )
        (root / "tests" / "active.sh").write_text(
            "#!/usr/bin/env bash\n"
            "bash scripts/nested.sh\n"
            "# bash tests/commented.sh\n"
            "for helper in loop-one.sh loop-two.sh; do\n"
            "  bash \"tests/$helper\"\n"
            "done\n"
            "source \"$(dirname \"$0\")/sibling.sh\"\n",
            encoding="utf-8",
        )
        (root / "scripts" / "nested.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        (root / "scripts" / "helper.py").write_text(
            "from localmod import value\nprint(value)\n", encoding="utf-8"
        )
        (root / "scripts" / "localmod.py").write_text("value = 1\n", encoding="utf-8")
        (root / "tests" / "loop-one.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        (root / "tests" / "loop-two.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        (root / "tests" / "sibling.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        (root / "tests" / "commented.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        (root / "tests" / "historical.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        (root / "scripts" / "evidence.py").write_text("#!/usr/bin/env python3\n", encoding="utf-8")
        (root / "tests" / "fixture.json").write_text("{}\n", encoding="utf-8")
        explicit = {
            "tests/commented.sh": {
                "classification": "historical",
                "reason": "self-test comment-only reference",
            },
            "tests/historical.sh": {
                "classification": "historical",
                "reason": "self-test historical entry",
            },
            "scripts/evidence.py": {
                "classification": "evidence-only",
                "reason": "self-test evidence validator",
            },
            "tests/fixture.json": {
                "classification": "evidence-only",
                "reason": "self-test fixture",
            },
        }
        # Initial write fails until explicit entries exist in the manifest.
        manifest_path = root / MANIFEST_RELATIVE_PATH
        manifest_path.parent.mkdir(parents=True)
        manifest_path.write_text(
            json.dumps({"schema": SCHEMA, "generated_active_ci": [], "explicit": explicit}),
            encoding="utf-8",
        )
        write_manifest(root)
        assert not check_manifest(root), "self-test valid manifest failed"
        document = json.loads(manifest_path.read_text(encoding="utf-8"))
        active_paths = {
            entry["path"] for entry in document["generated_active_ci"]
        }
        assert {
            "tests/loop-one.sh",
            "tests/loop-two.sh",
            "tests/sibling.sh",
        } <= active_paths, active_paths

        # A new unclassified entry must fail both check and write.
        (root / "tests" / "new-unclassified.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        assert check_manifest(root), "unclassified new entry unexpectedly passed"
        try:
            write_manifest(root)
        except ValueError:
            pass
        else:
            raise AssertionError("--write accepted unclassified entry")
        (root / "tests" / "new-unclassified.sh").unlink()

        # A new workflow-referenced entry is missing until --write refreshes.
        (root / "tests" / "new-active.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        (root / ".github" / "workflows" / "ci.yml").write_text(
            "steps:\n"
            "  - run: bash tests/active.sh\n"
            "  - run: python3 scripts/helper.py\n"
            "  - run: bash tests/new-active.sh\n",
            encoding="utf-8",
        )
        assert check_manifest(root), "new workflow reference was not detected"
        write_manifest(root)
        assert not check_manifest(root), "manifest did not refresh active entry"

        # Explicit entries cannot conflict with active-CI or be malformed.
        document = json.loads(manifest_path.read_text(encoding="utf-8"))
        document["explicit"]["tests/active.sh"] = {
            "classification": "historical",
            "reason": "conflict",
        }
        manifest_path.write_text(json.dumps(document), encoding="utf-8")
        assert check_manifest(root), "active/explicit conflict unexpectedly passed"

        document = json.loads(json.dumps({
            "schema": SCHEMA,
            "generated_active_ci": document["generated_active_ci"],
            "explicit": explicit,
        }))
        document["explicit"]["tests/historical.sh"]["classification"] = "unknown"
        manifest_path.write_text(json.dumps(document), encoding="utf-8")
        assert check_manifest(root), "invalid explicit classification unexpectedly passed"

        document["explicit"]["tests/historical.sh"]["classification"] = "historical"
        document["explicit"]["tests/historical.sh"]["reason"] = " "
        manifest_path.write_text(json.dumps(document), encoding="utf-8")
        assert check_manifest(root), "empty explicit reason unexpectedly passed"

        # Stale generated active entries fail.
        manifest_path.write_text(
            json.dumps({
                "schema": SCHEMA,
                "generated_active_ci": [],
                "explicit": explicit,
            }),
            encoding="utf-8",
        )
        write_manifest(root)
        document = json.loads(manifest_path.read_text(encoding="utf-8"))
        document["generated_active_ci"] = document["generated_active_ci"][:-1]
        manifest_path.write_text(json.dumps(document), encoding="utf-8")
        assert check_manifest(root), "stale active inventory unexpectedly passed"
    print("tests/scripts classification guard self-test passed.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=".", help="Repository root")
    parser.add_argument(
        "--write",
        action="store_true",
        help="Regenerate active-CI entries while preserving explicit classifications",
    )
    parser.add_argument(
        "--self-test", action="store_true", help="Run deterministic negative fixture"
    )
    args = parser.parse_args()
    if args.self_test:
        run_self_test()
        return 0
    root = pathlib.Path(args.root).resolve()
    try:
        if args.write:
            write_manifest(root)
            print(f"Updated {MANIFEST_RELATIVE_PATH.as_posix()}.")
            return 0
        problems = check_manifest(root)
    except ValueError as error:
        print(f"Classification check failed: {error}", file=sys.stderr)
        return 1
    if problems:
        print("tests/scripts classification check failed:", file=sys.stderr)
        for problem in problems:
            print(f"  {problem}", file=sys.stderr)
        return 1
    document = load_manifest(root)
    explicit = document["explicit"]
    counts = {"active-ci": len(document["generated_active_ci"]), "evidence-only": 0, "historical": 0}
    for record in explicit.values():
        counts[record["classification"]] += 1
    print(
        "tests/scripts classification check passed: "
        f"{counts['active-ci']} active-CI, "
        f"{counts['evidence-only']} evidence-only, "
        f"{counts['historical']} historical."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

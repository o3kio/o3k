#!/usr/bin/env python3
"""Verify same-commit release documentation and emit a deterministic record.

Reuses the existing documentation checks and site test suite. The emitted JSON
record binds the result to the exact source commit, records fixed check
statuses, and always states ``site_deployed: false``. It contains no timestamp,
host path, or console output so identical verified source produces identical
bytes.

Usage:
    python3 scripts/docs/verify-release-docs.py --output target/release-docs.json
    python3 scripts/docs/verify-release-docs.py --source-commit "$GITHUB_SHA" \
        --output target/release-docs.json
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import subprocess
import sys

CHECK_NAMES = (
    "generated_exports",
    "markdown_links",
    "site_self_test",
    "documentation_site",
)
COMMIT_RE = re.compile(r"[0-9a-f]{40}\Z")


def fail(message: str) -> None:
    print(f"release documentation verification failed: {message}", file=sys.stderr)
    raise SystemExit(1)


def git_head(root: pathlib.Path) -> str:
    try:
        result = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError) as error:
        fail(f"cannot resolve repository HEAD ({error})")
    head = result.stdout.strip()
    if not COMMIT_RE.fullmatch(head):
        fail("repository HEAD is not a 40-character lowercase commit SHA")
    return head


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=".", help="repository root")
    parser.add_argument(
        "--python",
        default=os.environ.get("O3K_DOCS_PYTHON") or sys.executable,
        help="Python with pinned documentation-site dependencies",
    )
    parser.add_argument(
        "--source-commit",
        default=None,
        help="expected source commit (must match repository HEAD)",
    )
    parser.add_argument(
        "--output",
        required=True,
        help="path for the deterministic documentation verification record",
    )
    args = parser.parse_args()

    root = pathlib.Path(args.root).resolve()
    head = git_head(root)
    if args.source_commit is not None:
        if not COMMIT_RE.fullmatch(args.source_commit):
            fail("--source-commit must be a 40-character lowercase commit SHA")
        if args.source_commit != head:
            fail("--source-commit must match the repository checkout HEAD")
        source_commit = args.source_commit
    else:
        source_commit = head

    docs_python = args.python
    env = os.environ.copy()
    env["O3K_DOCS_PYTHON"] = docs_python
    env.setdefault("TZ", "UTC")
    env.setdefault("PYTHONHASHSEED", "0")

    commands = {
        "generated_exports": [
            docs_python,
            "scripts/docs/generate-exports.py",
            "--check",
        ],
        "markdown_links": [
            docs_python,
            "scripts/check-markdown-links.py",
            "--root",
            str(root),
        ],
        "site_self_test": [
            docs_python,
            "scripts/docs/check-site.py",
            "--self-test",
        ],
        "documentation_site": ["bash", "tests/docs-site.sh"],
    }

    checks: dict[str, str] = {}
    for name in CHECK_NAMES:
        result = subprocess.run(
            commands[name],
            cwd=root,
            env=env,
            check=False,
        )
        checks[name] = "passed" if result.returncode == 0 else "failed"

    status = "passed" if all(value == "passed" for value in checks.values()) else "failed"
    record = {
        "artifact_type": "release-documentation-verification",
        "schema_version": 1,
        "source_commit": source_commit,
        "status": status,
        "site_deployed": False,
        "checks": checks,
    }
    output = pathlib.Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(record, indent=2, sort_keys=True, ensure_ascii=True) + "\n",
        encoding="utf-8",
    )
    print(f"release documentation verification {status}: {output}")
    return 0 if status == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())

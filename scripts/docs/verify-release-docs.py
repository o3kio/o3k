#!/usr/bin/env python3
"""Verify same-commit release documentation and emit a deterministic record.

Reuses the existing documentation checks and site test suite. The emitted JSON
record carries the declared ``source_commit``, fixed check statuses, and
``site_deployed: false``. It contains no timestamp, host path, or console
output so the same reported result for the same source tree produces identical
bytes. The record is a governance declaration, not authenticated proof that
the checks ran elsewhere.

The source checkout must be clean before and after the checks, and HEAD must
remain unchanged while they run. Output destinations are validated without
filesystem side effects and must be outside the checkout or under ignored,
untracked ``target/``; the record is then written atomically. These rules
prevent a dirty or concurrently modified tree from being presented as
same-commit evidence.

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
import stat
import subprocess
import sys
import tempfile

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


def require_clean_checkout(root: pathlib.Path, phase: str) -> None:
    try:
        result = subprocess.run(
            [
                "git",
                "-C",
                str(root),
                "status",
                "--porcelain",
                "--untracked-files=all",
            ],
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError) as error:
        fail(f"cannot verify repository checkout cleanliness ({error})")
    if result.stdout.strip():
        fail(f"repository checkout is not clean {phase}")


def _reject_symlink_components(
    path: pathlib.Path, label: str, *, final_must_be_directory: bool
) -> None:
    """Reject symlink path components and non-directory parents.

    Missing components are allowed; the caller creates them and then repeats
    the check so a symlink cannot be introduced through the create operation.
    """
    current = pathlib.Path(path.anchor)
    parts = path.parts[1:]
    for index, part in enumerate(parts):
        current = current / part
        try:
            info = current.lstat()
        except FileNotFoundError:
            continue
        except OSError as error:
            fail(f"cannot inspect {label} path component {current} ({error})")
        is_final = index == len(parts) - 1
        if stat.S_ISLNK(info.st_mode):
            fail(f"{label} path must not contain a symlink: {current}")
        if not is_final or final_must_be_directory:
            if not stat.S_ISDIR(info.st_mode):
                fail(f"{label} parent is not a directory: {current}")


def _validate_output_path(
    raw_output: str, repo_root: pathlib.Path
) -> pathlib.Path:
    """Validate a destination without creating files or directories.

    Checkout outputs must be ignored, untracked files below ``target/``.
    Existing symlink components, tracked files, and non-ignored destinations
    are rejected. Parent directories are created only after the documentation
    checks and cleanliness assertions have completed.
    """
    if not raw_output or "\x00" in raw_output:
        fail("output path is empty or contains a NUL byte")
    output = pathlib.Path(os.path.abspath(raw_output))
    if output.name in ("", ".", ".."):
        fail("output path must name a regular file")
    parent = output.parent

    _reject_symlink_components(
        parent, "output parent", final_must_be_directory=True
    )
    canonical_parent = pathlib.Path(os.path.realpath(parent))
    if canonical_parent != parent:
        fail(f"output parent must not resolve through a symlink: {parent}")
    canonical = canonical_parent / output.name

    try:
        info = output.lstat()
    except FileNotFoundError:
        pass
    except OSError as error:
        fail(f"cannot inspect output path {output} ({error})")
    else:
        if stat.S_ISLNK(info.st_mode):
            fail(f"output path must not be a symlink: {output}")
        if not stat.S_ISREG(info.st_mode):
            fail(f"output path must be a regular file: {output}")

    repository = pathlib.Path(os.path.realpath(repo_root))
    try:
        inside_checkout = os.path.commonpath(
            [str(repository), str(canonical)]
        ) == str(repository)
    except ValueError:
        inside_checkout = False
    if inside_checkout:
        relative = os.path.relpath(canonical, repository)
        target_prefix = "target" + os.sep
        if relative == "target" or not relative.startswith(target_prefix):
            fail(
                "output path inside the checkout must be under the ignored "
                f"target/ directory: {relative}"
            )
        try:
            tracked = subprocess.run(
                [
                    "git",
                    "-C",
                    str(repository),
                    "ls-files",
                    "--error-unmatch",
                    "--",
                    relative,
                ],
                check=False,
                capture_output=True,
                timeout=10,
            )
        except (OSError, subprocess.SubprocessError) as error:
            fail(f"cannot verify output path is untracked ({error})")
        if tracked.returncode == 0:
            fail(f"output path must not be a tracked file: {relative}")
        try:
            ignored = subprocess.run(
                [
                    "git",
                    "-C",
                    str(repository),
                    "check-ignore",
                    "-q",
                    "--",
                    relative,
                ],
                check=False,
                timeout=10,
            )
        except (OSError, subprocess.SubprocessError) as error:
            fail(f"cannot verify output path is ignored ({error})")
        if ignored.returncode != 0:
            fail(f"output path under target/ is not ignored by git: {relative}")
    return canonical


def write_atomic(
    output: pathlib.Path, payload: str, repo_root: pathlib.Path
) -> None:
    """Create the validated parent and atomically write ``payload``."""
    # Re-run the side-effect-free checks after the documentation checks; only
    # then create the parent, and validate once more before replacing output.
    validated = _validate_output_path(str(output), repo_root)
    if validated != output:
        fail(f"output path changed during documentation verification: {output}")
    try:
        output.parent.mkdir(parents=True, exist_ok=True)
    except OSError as error:
        fail(f"cannot create output parent directory {output.parent} ({error})")
    validated = _validate_output_path(str(output), repo_root)
    if validated != output:
        fail(f"output path changed while creating its parent: {output}")

    # Re-check immediately before replacement. The output itself may have been
    # created or changed while the documentation checks were running.
    _reject_symlink_components(
        output.parent, "output parent", final_must_be_directory=True
    )
    try:
        info = output.lstat()
    except FileNotFoundError:
        pass
    except OSError as error:
        fail(f"cannot inspect output path {output} ({error})")
    else:
        if stat.S_ISLNK(info.st_mode):
            fail(f"output path must not be a symlink: {output}")
        if not stat.S_ISREG(info.st_mode):
            fail(f"output path must be a regular file: {output}")

    descriptor = -1
    temporary_name = ""
    try:
        descriptor, temporary_name = tempfile.mkstemp(
            dir=output.parent,
            prefix=f".{output.name}.",
            suffix=".tmp",
        )
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            descriptor = -1
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary_name, output)
        temporary_name = ""
    except OSError as error:
        fail(f"cannot atomically write output {output} ({error})")
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        if temporary_name:
            try:
                os.unlink(temporary_name)
            except FileNotFoundError:
                pass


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

    output = _validate_output_path(args.output, root)
    require_clean_checkout(root, "before documentation verification")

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

    final_head = git_head(root)
    if final_head != head:
        fail("repository HEAD changed during documentation verification")
    require_clean_checkout(root, "after documentation verification")

    status = "passed" if all(value == "passed" for value in checks.values()) else "failed"
    record = {
        "artifact_type": "release-documentation-verification",
        "schema_version": 1,
        "source_commit": source_commit,
        "status": status,
        "site_deployed": False,
        "checks": checks,
    }
    payload = json.dumps(record, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    write_atomic(output, payload, root)
    print(f"release documentation verification {status}: {output}")
    return 0 if status == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())

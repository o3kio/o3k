#!/usr/bin/env python3
"""Fail if docs/ARCHITECTURE.md presents a release older than the workspace as current.

The workspace version is the single machine-readable release identity. An
architecture document may mention a superseded release for historical context,
but any older version must be explicitly marked historical in its paragraph.
"""

import argparse
import pathlib
import re
import sys


VERSION_TOKEN = re.compile(
    r"(?<![0-9A-Za-z._-])v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)(?![0-9A-Za-z._-])"
)
SEMVER = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$")
HISTORICAL_MARKER = re.compile(
    r"(?i)\b(historical|superseded|prior|previous|former|rejected|ineligible)\b"
)


def parse_version(value):
    match = SEMVER.fullmatch(value)
    if not match:
        raise ValueError(f"unsupported version syntax: {value!r}")
    major, minor, patch, prerelease = match.groups()
    return (int(major), int(minor), int(patch)), prerelease


def prerelease_key(prerelease):
    if prerelease is None:
        return (1, ())
    identifiers = []
    for token in prerelease.split("."):
        if token.isdigit():
            identifiers.append((0, int(token), ""))
        else:
            identifiers.append((1, 0, token))
    return (0, tuple(identifiers))


def compare_versions(left, right):
    left_core, left_pre = parse_version(left)
    right_core, right_pre = parse_version(right)
    if left_core != right_core:
        return -1 if left_core < right_core else 1
    left_key = prerelease_key(left_pre)
    right_key = prerelease_key(right_pre)
    if left_key == right_key:
        return 0
    return -1 if left_key < right_key else 1


def workspace_version(root):
    cargo_toml = root / "Cargo.toml"
    text = cargo_toml.read_text(encoding="utf-8")
    section = re.search(
        r"(?ms)^\[workspace\.package\]\s*\n(.*?)(?=^\[|\Z)", text
    )
    if not section:
        raise ValueError(f"{cargo_toml}: missing [workspace.package] section")
    match = re.search(r'(?m)^version\s*=\s*"([^"]+)"\s*$', section.group(1))
    if not match:
        raise ValueError(f"{cargo_toml}: missing [workspace.package] version")
    version = match.group(1)
    parse_version(version)
    return version


def paragraphs(text):
    current = []
    start_line = 1
    for number, line in enumerate(text.splitlines(), 1):
        if line.strip():
            if not current:
                start_line = number
            current.append((number, line))
        elif current:
            yield start_line, current
            current = []
    if current:
        yield start_line, current


def validate(root):
    cargo_version = workspace_version(root)
    architecture_path = root / "docs" / "ARCHITECTURE.md"
    text = architecture_path.read_text(encoding="utf-8")
    errors = []
    for _, lines in paragraphs(text):
        paragraph_text = "\n".join(line for _, line in lines)
        historical = bool(HISTORICAL_MARKER.search(paragraph_text))
        for number, line in lines:
            for match in VERSION_TOKEN.finditer(line):
                version = match.group(1)
                if compare_versions(version, cargo_version) >= 0:
                    continue
                if historical:
                    continue
                errors.append(
                    f"docs/ARCHITECTURE.md:{number}: release v{version} is older "
                    f"than workspace version {cargo_version} and is not marked "
                    "historical; update the current maturity statement or mark "
                    "the older release explicitly historical"
                )
    return errors


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--root",
        type=pathlib.Path,
        default=pathlib.Path(__file__).resolve().parents[1],
        help="repository root (defaults to the checkout containing this script)",
    )
    args = parser.parse_args()
    root = args.root.resolve()
    try:
        errors = validate(root)
    except (OSError, ValueError) as error:
        print(f"Current release claim validation FAILED: {error}", file=sys.stderr)
        return 1
    if errors:
        print("Current release claim validation FAILED:", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 1
    print(
        "Current release claim validation passed: docs/ARCHITECTURE.md does "
        "not present a release older than the workspace version as current."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Fail if docs/ARCHITECTURE.md presents a release older than the workspace as current.

The workspace version is the single machine-readable release identity. An
architecture document may mention a superseded release for historical context,
but an older release token must be directly qualified as historical within its
own sentence/clause. Fenced code blocks are ignored.
"""

import argparse
import pathlib
import re
import sys


RELEASE_TOKEN = re.compile(
    r"(?<![0-9A-Za-z._-])"
    r"(v?\d+\.\d+\.\d+(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?)"
    r"(?![0-9A-Za-z_-]|\.[0-9A-Za-z])"
)
SEMVER = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$")
RELEASE_CONTEXT = re.compile(
    r"(?i)\b(?:release|maturity|version|o3k|alpha|beta|rc|release[- ]candidate)\b"
)
HISTORICAL_PHRASE = (
    r"(?:historical(?:ly)?|superseded|rejected|ineligible|legacy|"
    r"former(?:ly)?|previously|previous|prior|earlier|"
    r"no\s+longer\s+current|not\s+(?:the\s+)?current|"
    r"(?:formerly|previously|once)\s+current)"
)
# A historical marker only suppresses an old token when it directly qualifies
# that token in the same short clause (before or after it).
DIRECT_HISTORICAL_BEFORE = re.compile(
    r"(?i)\b" + HISTORICAL_PHRASE + r"\b[^.;!?\n]{0,80}$"
)
DIRECT_HISTORICAL_AFTER = re.compile(
    r"(?i)^[^.;!?\n]{0,80}\b" + HISTORICAL_PHRASE + r"\b"
)
HISTORICAL_QUALIFIER = re.compile(r"(?i)\b" + HISTORICAL_PHRASE + r"\b")
CURRENT_CLAIM = re.compile(r"(?i)\b(?:current(?:ly)?|now|today)\b")
# Clauses end at sentence punctuation, semicolons, contrast words, and
# conjunctions so a historical marker cannot cover a later current claim in
# the same paragraph or sentence.
CLAUSE_BOUNDARY = re.compile(
    r"(?<=[.!?;])\s+"
    r"|\s*[—–]\s*"
    r"|\b(?:but|however|whereas|while)\b"
    r"|\band\b"
    r"|,\s+(?=(?:current(?:ly)?|now|today|the current|the target)\b)",
    re.IGNORECASE,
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


def visible_paragraphs(text):
    """Yield paragraphs as lists of (line_number, line), excluding fenced code."""
    paragraph = []
    in_fence = False
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.lstrip()
        if stripped.startswith("```") or stripped.startswith("~~~"):
            if paragraph:
                yield paragraph
                paragraph = []
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        if not line.strip():
            if paragraph:
                yield paragraph
                paragraph = []
            continue
        paragraph.append((number, line))
    if paragraph:
        yield paragraph


def flatten_paragraph(lines):
    chars = []
    line_map = []
    for number, line in lines:
        if chars:
            chars.append(" ")
            line_map.append(line_map[-1])
        for char in line:
            chars.append(char)
            line_map.append(number)
    return "".join(chars), line_map


def clause_for(text, position):
    start = 0
    end = len(text)
    for boundary in CLAUSE_BOUNDARY.finditer(text):
        if boundary.start() <= position and boundary.end() <= position:
            start = boundary.end()
        elif boundary.start() >= position:
            end = boundary.start()
            break
    return start, end


def validate(root):
    cargo_version = workspace_version(root)
    architecture_path = root / "docs" / "ARCHITECTURE.md"
    text = architecture_path.read_text(encoding="utf-8")
    errors = []
    for lines in visible_paragraphs(text):
        paragraph_text, line_map = flatten_paragraph(lines)
        for match in RELEASE_TOKEN.finditer(paragraph_text):
            token = match.group(1)
            version = token[1:] if token.startswith("v") else token
            if compare_versions(version, cargo_version) >= 0:
                continue
            clause_start, clause_end = clause_for(paragraph_text, match.start())
            clause = paragraph_text[clause_start:clause_end]
            _, prerelease = parse_version(version)
            release_looking = (
                token.startswith("v")
                or prerelease is not None
                or bool(RELEASE_CONTEXT.search(clause))
            )
            if not release_looking:
                continue
            token_start = match.start() - clause_start
            token_end = token_start + len(match.group(0))
            clause_without_qualifiers = HISTORICAL_QUALIFIER.sub(" ", clause)
            current_claim = bool(CURRENT_CLAIM.search(clause_without_qualifiers))
            directly_qualified = bool(
                DIRECT_HISTORICAL_BEFORE.search(clause[:token_start])
                or DIRECT_HISTORICAL_AFTER.search(clause[token_end:])
            )
            if directly_qualified and not current_claim:
                continue
            number = line_map[match.start()]
            errors.append(
                f"docs/ARCHITECTURE.md:{number}: release {token} is older "
                f"than workspace version {cargo_version} and is not directly "
                "qualified as historical in its sentence/clause; update the "
                "current maturity statement or mark the older release "
                "explicitly historical"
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

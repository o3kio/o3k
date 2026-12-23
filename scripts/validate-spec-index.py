#!/usr/bin/env python3
"""Validate the specification collection index against source metadata.

This is a bounded, fail-closed consistency validator for
``docs/specs/index.md``. It checks the index table shape, strict per-row
SPEC links, exact source/index title and declared ``Status:`` agreement, and
the documented SPEC-0040/SPEC-0043 missing-status exception note. It does not
choose or normalize lifecycle statuses and never edits normative spec text.

Canonical ``Status:`` metadata is accepted only at the start of a bounded
header metadata region immediately below the H1 title, outside fenced code
blocks and HTML comments. Later body or prose mentions are not metadata.

Usage:
    python3 scripts/validate-spec-index.py [--root REPO_ROOT]
"""

from __future__ import annotations

import argparse
import pathlib
import re
import sys

EXPECTED_HEADER_CELLS = [
    "Specification",
    "Title",
    "Declared `Status:` in source",
]
SEPARATOR_CELL_RE = re.compile(r"^:?-{3,}:?$")
SPEC_LINK_RE = re.compile(
    r"^\[(SPEC-[0-9]+-[A-Za-z0-9][A-Za-z0-9._-]*\.md)\]"
    r"\((SPEC-[0-9]+-[A-Za-z0-9][A-Za-z0-9._-]*\.md)\)$"
)
SPEC_FILENAME_RE = re.compile(
    r"^SPEC-([0-9]+)-[A-Za-z0-9][A-Za-z0-9._-]*\.md$"
)
HEADING_RE = re.compile(r"^(#{1,6})[ \t]+(.*?)[ \t]*$")
CANONICAL_STATUS_RE = re.compile(r"^Status:[ \t]*(.*)$")
MALFORMED_STATUS_RE = re.compile(
    r"^(?:"
    r"(?i:status)[ \t]*[:=]"
    r"|Status[ \t]*$"
    r"|Status[ \t]+(?!(?:is|are|was|were|be|been|being|has|have|had|"
    r"can|may|might|should|will|would|shall|remains?|becomes?|of|for|"
    r"in|on|at|to|from|by|with|without|not|no)\b)\S.*"
    r")"
)
METADATA_KEY_RE = re.compile(
    r"^[A-Z][A-Za-z0-9_-]*(?:[ \t]+[A-Za-z0-9_/-]+)*[ \t]*:"
)
H1_RE = re.compile(r"^#[ \t]+(.+?)[ \t]*$")
FENCE_OPEN_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")

EXCEPTION_STATUS_CELL = (
    "Not declared — bounded metadata follow-up (see note below)"
)
EXCEPTION_SPEC_FILES = {
    "SPEC-0040": "SPEC-0040-native-resource-action-schemas.md",
    "SPEC-0043": "SPEC-0043-native-quota-v1.md",
}
EXCEPTION_FILENAME_TO_ID = {
    filename: spec_id for spec_id, filename in EXCEPTION_SPEC_FILES.items()
}
ALLOWED_NON_SPEC_MARKDOWN = frozenset(
    {
        "index.md",
        "TESTLAB_API_BASELINE.md",
    }
)
FOLLOW_UP_HEADING_TITLE = "known metadata follow-ups"
ISSUE_1404_RE = re.compile(r"#1404(?![0-9])|issues/1404(?![0-9])")
NOT_DECLARED_RE = re.compile(
    r"\bnot\s+declared\b"
    r"|\bundeclared\b"
    r"|\bno\s+(?:declared\s+)?`?status`?(?:\s+(?:field|header|metadata))?\b"
    r"|\b(?:have|has|had|contains?|declares?|includes?)\s+no\s+"
    r"(?:declared\s+)?`?status`?(?:\s+(?:field|header|metadata))?\b"
    r"|\b(?:do|does|did)\s+not\s+(?:have|contain|declare|include)\s+"
    r"(?:a\s+|an\s+|the\s+|any\s+)?(?:declared\s+)?`?status`?"
    r"(?:\s+(?:field|header|metadata))?\b"
    r"|\b(?:don't|doesn't|didn't)\s+(?:have|contain|declare|include)\s+"
    r"(?:a\s+|an\s+|the\s+|any\s+)?(?:declared\s+)?`?status`?"
    r"(?:\s+(?:field|header|metadata))?\b"
    r"|\b(?:have|has|had)\s+not\s+(?:declared|contained|included)\s+"
    r"(?:a\s+|an\s+|the\s+|any\s+)?(?:declared\s+)?`?status`?"
    r"(?:\s+(?:field|header|metadata))?\b"
    r"|\b(?:lack|lacks|lacked|lacking|without)\s+"
    r"(?:a\s+|an\s+|the\s+|any\s+)?(?:declared\s+)?`?status`?"
    r"(?:\s+(?:field|header|metadata))?\b"
    r"|\bstatus\b[^.]{0,60}\b(?:is\s+|are\s+)?"
    r"(?:not\s+declared|undeclared|missing)\b"
    r"|\bmissing\s+(?:a\s+|an\s+|the\s+|its\s+|their\s+)?"
    r"(?:declared\s+)?`?status`?(?:\s+(?:field|header|metadata))?\b",
    re.IGNORECASE,
)
COORDINATED_ID_GAP_RE = re.compile(
    r"^[*_`]*\s*(?:,|and|or|&)?\s*[*_`]*$", re.IGNORECASE
)


def split_table_row(line: str) -> list[str] | None:
    """Split a strict Markdown pipe-table row into trimmed cells."""
    if line != line.strip() or not line.startswith("|") or not line.endswith("|"):
        return None
    body = line[1:-1]
    return [cell.strip() for cell in body.split("|")]


def find_heading_indices(lines: list[str], level: int, title: str) -> list[int]:
    expected = title.casefold()
    matches = []
    for index, line in enumerate(lines):
        heading = HEADING_RE.match(line)
        if not heading:
            continue
        if len(heading.group(1)) == level and heading.group(2).strip().casefold() == expected:
            matches.append(index)
    return matches


def section_lines(lines: list[str], heading_index: int) -> list[tuple[int, str]]:
    result: list[tuple[int, str]] = []
    for index in range(heading_index + 1, len(lines)):
        if HEADING_RE.match(lines[index]):
            break
        result.append((index + 1, lines[index]))
    return result


def scan_html_comment_state(line: str, in_comment: bool) -> bool:
    """Track HTML comment state across a single line."""
    pos = 0
    while pos < len(line):
        if in_comment:
            end = line.find("-->", pos)
            if end == -1:
                return True
            in_comment = False
            pos = end + 3
        else:
            start = line.find("<!--", pos)
            if start == -1:
                return False
            in_comment = True
            pos = start + 4
    return in_comment


def classify_markdown_blocks(lines: list[str]) -> list[bool]:
    """Mark lines that are fenced-code or HTML-comment content/markers."""
    blocked = [False] * len(lines)
    fence_char: str | None = None
    fence_len = 0
    in_comment = False
    for index, line in enumerate(lines):
        if fence_char is not None:
            blocked[index] = True
            if re.fullmatch(
                rf" {{0,3}}{re.escape(fence_char)}{{{fence_len},}}[ \t]*",
                line,
            ):
                fence_char = None
                fence_len = 0
            continue
        if in_comment:
            blocked[index] = True
            in_comment = scan_html_comment_state(line, in_comment)
            continue
        if "<!--" in line or "-->" in line:
            blocked[index] = True
            in_comment = scan_html_comment_state(line, False)
            continue
        fence_match = FENCE_OPEN_RE.match(line)
        if fence_match:
            blocked[index] = True
            fence_char = fence_match.group(1)[0]
            fence_len = len(fence_match.group(1))
    return blocked


def parse_status_metadata(
    filename: str, lines: list[str], errors: list[str]
) -> str | None:
    """Parse canonical Status metadata from the bounded header region."""
    if not lines:
        return None
    blocked = classify_markdown_blocks(lines)

    index = 1
    while index < len(lines) and not lines[index].strip():
        index += 1
    if index >= len(lines):
        return None
    if blocked[index] or HEADING_RE.match(lines[index]):
        return None

    line = lines[index]
    if MALFORMED_STATUS_RE.match(line) and not CANONICAL_STATUS_RE.match(line):
        errors.append(
            f"{filename}: malformed Status metadata at line {index + 1}: {line!r}"
        )
        return None
    if not CANONICAL_STATUS_RE.match(line):
        return None

    status_index = index
    canonical_match = CANONICAL_STATUS_RE.match(lines[status_index])
    assert canonical_match is not None
    first_value = canonical_match.group(1).strip()
    if not first_value:
        errors.append(
            f"{filename}: empty Status metadata at line {status_index + 1}"
        )
        return None

    continuation: list[str] = []
    next_index = status_index + 1
    while next_index < len(lines):
        continuation_line = lines[next_index]
        if not continuation_line.strip():
            break
        if HEADING_RE.match(continuation_line):
            break
        if blocked[next_index]:
            errors.append(
                f"{filename}: ambiguous Status metadata at line {next_index + 1}: "
                f"fenced-code or HTML-comment text {continuation_line!r} cannot "
                "continue or close Status metadata"
            )
            return None
        if CANONICAL_STATUS_RE.match(continuation_line):
            errors.append(
                f"{filename}: multiple canonical column-0 `Status:` metadata "
                f"headers (lines {status_index + 1}, {next_index + 1})"
            )
            return None
        if MALFORMED_STATUS_RE.match(continuation_line):
            errors.append(
                f"{filename}: malformed Status metadata at line {next_index + 1}: "
                f"{continuation_line!r}"
            )
            return None
        if METADATA_KEY_RE.match(continuation_line):
            break
        continuation.append(continuation_line.strip())
        next_index += 1

    scan_index = next_index
    while scan_index < len(lines):
        scan_line = lines[scan_index]
        if not scan_line.strip():
            scan_index += 1
            continue
        if HEADING_RE.match(scan_line) or blocked[scan_index]:
            break
        if CANONICAL_STATUS_RE.match(scan_line):
            errors.append(
                f"{filename}: multiple canonical column-0 `Status:` metadata "
                f"headers (lines {status_index + 1}, {scan_index + 1})"
            )
            return None
        if MALFORMED_STATUS_RE.match(scan_line):
            errors.append(
                f"{filename}: malformed Status metadata at line {scan_index + 1}: "
                f"{scan_line!r}"
            )
            return None
        if METADATA_KEY_RE.match(scan_line):
            scan_index += 1
            continue
        break

    return " ".join([first_value, *continuation])


def spec_id_in_text(text: str, spec_id: str) -> bool:
    pattern = rf"(?<![A-Za-z0-9]){re.escape(spec_id)}(?![0-9])"
    return re.search(pattern, text) is not None


def note_units(normalized_text: str) -> list[str]:
    return [
        unit.strip()
        for unit in re.split(r"(?<=[.!?])\s+|;\s*", normalized_text)
        if unit.strip()
    ]


def exception_id_matches(text: str) -> list[tuple[int, int, str]]:
    joined = "|".join(
        re.escape(spec_id) for spec_id in sorted(EXCEPTION_SPEC_FILES)
    )
    pattern = re.compile(
        rf"(?<![A-Za-z0-9])(?P<spec_id>{joined})(?![0-9])"
    )
    return [
        (match.start(), match.end(), match.group("spec_id"))
        for match in pattern.finditer(text)
    ]


def not_declared_scope(
    unit: str, matches: list[tuple[int, int, str]], position: int
) -> str:
    current_end = matches[position][1]
    next_position = position + 1
    while next_position < len(matches):
        next_start = matches[next_position][0]
        if not COORDINATED_ID_GAP_RE.fullmatch(unit[current_end:next_start]):
            return unit[current_end:next_start]
        current_end = matches[next_position][1]
        next_position += 1
    return unit[current_end:]


def note_has_not_declared_claim(normalized_text: str, spec_id: str) -> bool:
    for unit in note_units(normalized_text):
        matches = exception_id_matches(unit)
        for position, (_, _, matched_id) in enumerate(matches):
            if matched_id != spec_id:
                continue
            if NOT_DECLARED_RE.search(not_declared_scope(unit, matches, position)):
                return True
    return False


def note_invents_acceptance(normalized_text: str, spec_id: str) -> bool:
    emphasis = r"[*_`]*"
    all_ids = "|".join(
        re.escape(candidate) for candidate in sorted(EXCEPTION_SPEC_FILES)
    )
    spec_token = (
        rf"{emphasis}(?<![A-Za-z0-9]){re.escape(spec_id)}(?![0-9]){emphasis}"
    )
    coordinated_id = (
        rf"{emphasis}(?<![A-Za-z0-9])(?:{all_ids})(?![0-9]){emphasis}"
    )
    coordinated = rf"(?:\s*(?:,|and|or|&)\s*{coordinated_id})*"
    adverb = (
        r"(?:now|currently|already|formally|recently|officially|"
        r"explicitly|provisionally)"
    )
    modifier = (
        r"(?:declared|recorded|considered|marked|designated|regarded|"
        r"treated)"
    )
    acceptance_core = r"(?:accepted|normative|approved)"
    acceptance_word = (
        rf"{emphasis}(?:(?:a|an|the)\s+)?"
        rf"(?:{adverb}\s+)?"
        rf"(?:{modifier}\s+)?"
        rf"(?:as\s+)?"
        rf"(?:{adverb}\s+)?"
        rf"(?:(?:a|an|the)\s+)?"
        rf"{acceptance_core}{emphasis}(?![A-Za-z0-9_])"
    )
    status_object = r"(?:(?:a\s+|an\s+|the\s+)?(?:declared\s+)?status\s*)?"
    separator = r"(?:[:=\-–—]\s*)?"
    copula = (
        r"(?:is|are|was|were|remains?|becomes?|gets?|became|"
        r"has\s+been|have\s+been)"
    )
    assertion_verb = (
        r"(?:now\s+)?(?:has|have|had|declare[sd]?|contains?|contained|"
        r"includes?|included)"
    )
    pattern = re.compile(
        spec_token
        + coordinated
        + r"(?:"
        # Direct/possessive/status forms, including copula/as and adverbs.
        + r"(?:\s*['’]s)?\s*(?:status\s*)?"
        + r"(?:[:=\-–—]\s*|as\s+|"
        + copula
        + r"\s+)"
        + acceptance_word
        + r"|"
        # Verb assertions such as "has Status: Accepted",
        # "has an accepted status", or "now declares accepted".
        + r"\s+"
        + assertion_verb
        + r"\s+"
        + status_object
        + separator
        + acceptance_word
        + r"|"
        # Contrast forms such as "has no status but is accepted".
        + r"\s+(?:has|have|had|contains?|declares?)\s+no\s+"
        + r"(?:declared\s+)?`?status`?(?:\s+(?:field|header|metadata))?"
        + r"\s*,?\s*(?:but|and|yet|however|though|although)\s+"
        + r"(?:(?:it|they)\s+)?"
        + copula
        + r"\s+"
        + acceptance_word
        + r")",
        re.IGNORECASE,
    )
    return any(pattern.search(unit) for unit in note_units(normalized_text))


def validate_exception_note(
    index_lines: list[str],
    allowlisted_declared_ids: set[str],
    missing_exception_required: bool,
    errors: list[str],
) -> None:
    headings = find_heading_indices(index_lines, 2, FOLLOW_UP_HEADING_TITLE)
    if len(headings) > 1:
        errors.append(
            "docs/specs/index.md: expected exactly one "
            "`## Known metadata follow-ups` section for the documented "
            "SPEC-0040/SPEC-0043 status exception"
        )
        return
    if not headings:
        if missing_exception_required:
            errors.append(
                "docs/specs/index.md: expected exactly one "
                "`## Known metadata follow-ups` section for the documented "
                "SPEC-0040/SPEC-0043 status exception"
            )
        return

    section = "\n".join(line for _, line in section_lines(index_lines, headings[0]))
    normalized = re.sub(r"\s+", " ", section).strip()

    for spec_id in EXCEPTION_SPEC_FILES:
        if not spec_id_in_text(normalized, spec_id):
            errors.append(
                f"docs/specs/index.md: `## Known metadata follow-ups` must name "
                f"{spec_id}"
            )
    if not ISSUE_1404_RE.search(normalized):
        errors.append(
            "docs/specs/index.md: `## Known metadata follow-ups` must reference "
            "issue #1404"
        )

    for spec_id in EXCEPTION_SPEC_FILES:
        has_claim = note_has_not_declared_claim(normalized, spec_id)
        if spec_id in allowlisted_declared_ids:
            if has_claim:
                errors.append(
                    f"docs/specs/index.md: stale `## Known metadata follow-ups` "
                    f"note claims {spec_id} status is not declared, but its "
                    "source declares `Status:` metadata"
                )
        elif not has_claim:
            errors.append(
                f"docs/specs/index.md: `## Known metadata follow-ups` must tie "
                f"a not-declared status claim to {spec_id}"
            )
        if note_invents_acceptance(normalized, spec_id):
            errors.append(
                f"docs/specs/index.md: `## Known metadata follow-ups` invents an "
                f"acceptance status for {spec_id}"
            )


def walk_specs_entries(directory: pathlib.Path):
    for entry in sorted(directory.iterdir(), key=lambda path: path.name):
        yield entry
        if not entry.is_symlink() and entry.is_dir():
            yield from walk_specs_entries(entry)


def validate(root: pathlib.Path) -> list[str]:
    errors: list[str] = []
    specs_dir = root / "docs" / "specs"
    if specs_dir.is_symlink():
        return ["docs/specs: directory must not be a symlink"]
    if not specs_dir.is_dir():
        return [f"docs/specs: directory is missing under root {root}"]

    index_path = specs_dir / "index.md"
    if index_path.is_symlink():
        return ["docs/specs/index.md: must be a regular file, not a symlink"]
    if not index_path.exists():
        return ["docs/specs/index.md: file is missing"]
    if not index_path.is_file():
        return ["docs/specs/index.md: must be a regular file"]
    try:
        index_text = index_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        return [f"docs/specs/index.md: cannot read file: {error}"]

    index_lines = index_text.splitlines()
    spec_headings = find_heading_indices(index_lines, 2, "Specifications")
    if len(spec_headings) != 1:
        errors.append(
            "docs/specs/index.md: expected exactly one `## Specifications` "
            f"heading (found {len(spec_headings)})"
        )
        return errors

    section = [
        (line_number, line)
        for line_number, line in section_lines(index_lines, spec_headings[0])
        if line.strip()
    ]
    if not section:
        errors.append(
            "docs/specs/index.md: `## Specifications` section has no table"
        )
        return errors

    for line_number, line in section:
        if not line.startswith("|"):
            errors.append(
                "docs/specs/index.md: unexpected non-table content in "
                f"`## Specifications` at line {line_number}: {line!r}"
            )
            return errors

    header_line_number, header_line = section[0]
    header_cells = split_table_row(header_line)
    if header_cells is None:
        errors.append(
            "docs/specs/index.md: malformed `## Specifications` table header "
            f"at line {header_line_number}"
        )
        return errors
    if len(header_cells) != 3:
        errors.append(
            "docs/specs/index.md: `## Specifications` table header must have "
            f"exactly 3 columns at line {header_line_number} (got "
            f"{len(header_cells)})"
        )
        return errors
    if header_cells != EXPECTED_HEADER_CELLS:
        errors.append(
            "docs/specs/index.md: `## Specifications` header cells must be "
            f"exactly {EXPECTED_HEADER_CELLS!r} at line {header_line_number} "
            f"(got {header_cells!r})"
        )
        return errors

    if len(section) < 2:
        errors.append(
            "docs/specs/index.md: `## Specifications` table is missing its "
            "separator row"
        )
        return errors
    separator_line_number, separator_line = section[1]
    separator_cells = split_table_row(separator_line)
    if (
        separator_cells is None
        or len(separator_cells) != 3
        or any(not SEPARATOR_CELL_RE.fullmatch(cell) for cell in separator_cells)
    ):
        errors.append(
            "docs/specs/index.md: malformed `## Specifications` table separator "
            f"at line {separator_line_number}"
        )
        return errors

    rows: dict[str, dict[str, object]] = {}
    for line_number, line in section[2:]:
        cells = split_table_row(line)
        if cells is None:
            errors.append(
                f"docs/specs/index.md: malformed table row at line "
                f"{line_number}: {line!r}"
            )
            continue
        if len(cells) != 3:
            errors.append(
                f"docs/specs/index.md: malformed row at line {line_number}: "
                f"expected 3 cells, got {len(cells)}"
            )
            continue
        spec_cell, title_cell, status_cell = cells
        link_match = SPEC_LINK_RE.fullmatch(spec_cell)
        if not link_match:
            errors.append(
                f"docs/specs/index.md: row at line {line_number} specification "
                f"cell must be exactly one SPEC link `[SPEC-<digits>-<name>.md]"
                f"(SPEC-<digits>-<name>.md)` (got {spec_cell!r})"
            )
            continue
        label, destination = link_match.group(1), link_match.group(2)
        if label != destination:
            errors.append(
                f"docs/specs/index.md: row at line {line_number} SPEC link label "
                f"{label!r} does not equal destination {destination!r}"
            )
            continue
        filename = destination
        if ".." in filename or "\\" in filename or "/" in filename:
            errors.append(
                f"docs/specs/index.md: row at line {line_number} has unsafe SPEC "
                f"link target {filename!r}"
            )
            continue
        if not title_cell:
            errors.append(
                f"docs/specs/index.md: row at line {line_number} ({filename}) "
                "has an empty Title cell"
            )
            continue
        if not status_cell:
            errors.append(
                f"docs/specs/index.md: row at line {line_number} ({filename}) "
                "has an empty declared-status cell"
            )
            continue
        if filename in rows:
            errors.append(
                f"docs/specs/index.md: duplicate row for {filename} at line "
                f"{line_number} (first at line {rows[filename]['line']})"
            )
            continue
        rows[filename] = {
            "line": line_number,
            "title": title_cell,
            "status": status_cell,
        }

    discovered: set[str] = set()
    for entry in walk_specs_entries(specs_dir):
        relative = entry.relative_to(specs_dir).as_posix()
        is_markdown_name = entry.name.lower().endswith(".md")
        if entry.is_symlink():
            errors.append(
                f"docs/specs/{relative}: symlink entries are not allowed"
            )
            continue
        if entry.is_dir():
            if is_markdown_name:
                errors.append(
                    f"docs/specs/{relative}: Markdown source must be a regular "
                    "file, not a directory"
                )
            continue
        if not is_markdown_name:
            continue
        if "/" not in relative and entry.name in ALLOWED_NON_SPEC_MARKDOWN:
            continue
        if "/" in relative:
            errors.append(
                f"docs/specs/{relative}: unexpected Markdown file outside "
                "docs/specs root"
            )
            continue
        filename_match = SPEC_FILENAME_RE.fullmatch(entry.name)
        if not filename_match:
            errors.append(
                f"docs/specs/{entry.name}: unexpected Markdown filename; only "
                "SPEC-<digits>-<name>.md, index.md, and "
                "TESTLAB_API_BASELINE.md are allowed"
            )
            continue
        if not entry.is_file():
            errors.append(
                f"docs/specs/{entry.name}: spec source must be a regular file"
            )
            continue
        discovered.add(entry.name)

    numeric_ids: dict[int, list[str]] = {}
    for filename in sorted(discovered):
        filename_match = SPEC_FILENAME_RE.fullmatch(filename)
        assert filename_match is not None
        numeric_id = int(filename_match.group(1))
        numeric_ids.setdefault(numeric_id, []).append(filename)
    for numeric_id, filenames in sorted(numeric_ids.items()):
        if len(filenames) > 1:
            errors.append(
                f"docs/specs: duplicate numeric SPEC ID {numeric_id}: "
                f"{', '.join(filenames)}"
            )

    indexed = set(rows)
    for filename in sorted(discovered - indexed):
        errors.append(
            f"docs/specs/{filename}: spec source is not indexed in "
            "docs/specs/index.md"
        )
    for filename in sorted(indexed - discovered):
        errors.append(
            f"docs/specs/index.md: row at line {rows[filename]['line']} references "
            f"missing or non-regular spec source {filename}"
        )

    allowlisted_declared_ids: set[str] = set()
    allowlisted_missing_ids: set[str] = set()
    for filename in sorted(discovered & indexed):
        row = rows[filename]
        spec_path = specs_dir / filename
        try:
            text = spec_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as error:
            errors.append(f"docs/specs/{filename}: cannot read file: {error}")
            continue
        lines = text.splitlines()
        if not lines or not H1_RE.match(lines[0]):
            errors.append(
                f"docs/specs/{filename}: first line must be an H1 title (`# ...`)"
            )
            source_title = None
        else:
            source_title = H1_RE.match(lines[0]).group(1).strip()
            if not source_title:
                errors.append(
                    f"docs/specs/{filename}: first-line H1 title is empty"
                )
                source_title = None
            elif source_title != row["title"]:
                errors.append(
                    f"docs/specs/{filename}: index Title at line {row['line']} is "
                    f"{row['title']!r} but source H1 title is {source_title!r}"
                )

        source_status = parse_status_metadata(filename, lines, errors)
        allowlisted_id = EXCEPTION_FILENAME_TO_ID.get(filename)
        index_status = row["status"]

        if source_status is None:
            if allowlisted_id is not None:
                allowlisted_missing_ids.add(allowlisted_id)
                if index_status != EXCEPTION_STATUS_CELL:
                    errors.append(
                        f"docs/specs/{filename}: missing source Status for "
                        f"documented exception spec requires index declared-status "
                        f"cell exactly {EXCEPTION_STATUS_CELL!r} (got "
                        f"{index_status!r} at line {row['line']})"
                    )
            else:
                errors.append(
                    f"docs/specs/{filename}: missing canonical column-0 `Status:` "
                    "metadata header"
                )
        else:
            if allowlisted_id is not None:
                allowlisted_declared_ids.add(allowlisted_id)
            if index_status == EXCEPTION_STATUS_CELL:
                errors.append(
                    f"docs/specs/{filename}: stale exception status cell at line "
                    f"{row['line']} ({EXCEPTION_STATUS_CELL!r}) but source declares "
                    f"Status {source_status!r}"
                )
            elif index_status != source_status:
                errors.append(
                    f"docs/specs/{filename}: index declared Status at line "
                    f"{row['line']} is {index_status!r} but source Status is "
                    f"{source_status!r}"
                )

    validate_exception_note(
        index_lines,
        allowlisted_declared_ids,
        bool(allowlisted_missing_ids),
        errors,
    )
    return errors


def main(argv: list[str] | None = None) -> int:
    default_root = pathlib.Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(
        description=(
            "Validate docs/specs/index.md title/status consistency against "
            "SPEC source metadata."
        )
    )
    parser.add_argument(
        "--root",
        type=pathlib.Path,
        default=default_root,
        help="Repository root (default: parent of scripts/).",
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()
    errors = validate(root)
    if errors:
        print("Specification index validation failed:", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 1
    specs_dir = root / "docs" / "specs"
    count = sum(
        1
        for entry in walk_specs_entries(specs_dir)
        if entry.name.startswith("SPEC-") and entry.name.endswith(".md")
    )
    print(f"Specification index validation passed ({count} specs).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

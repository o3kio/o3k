#!/usr/bin/env python3
"""
validate-adr-index.py

Validates ADR index integrity, lifecycle states, supersession links, affected-service metadata,
duplicate ADR numbers, broken links in docs/adr and docs/specs, normative source ownership,
and CI detection of contradictory summaries in summary documents.

Usage:
    python3 scripts/validate-adr-index.py [--update-index] [--root REPO_ROOT]
"""

import argparse
import html
import json
import pathlib
import re
import sys
import unicodedata
import urllib.parse

ALLOWED_STATUSES = {"draft", "proposed", "accepted", "rejected", "superseded"}
STATUS_WORD_PATTERN = r"(?:accepted|proposed|draft|rejected|superseded)"
# SPEC authorities may declare the non-lifecycle authority value ``Normative``.
# Include it in declaration/sequence grammar so it cannot hide a conflicting
# lifecycle value while remaining invalid as an ADR lifecycle status.
STATUS_VALUE_WORD_PATTERN = rf"(?:{STATUS_WORD_PATTERN}|normative)"
# Lifecycle words treat underscore as a separator, not as part of a word.
# This keeps ``accepted_superseded`` visible to the validator while avoiding
# matches inside ordinary words such as ``unaccepted`` or ``acceptedness``.
STATUS_TOKEN_START = r"(?<![^\W_])"
STATUS_TOKEN_END = r"(?![^\W_])"
STATUS_DECLARATION_START_RE = re.compile(
    rf"^{STATUS_WORD_PATTERN}{STATUS_TOKEN_END}", re.IGNORECASE
)
STATUS_VALUE_DECLARATION_START_RE = re.compile(
    rf"^{STATUS_VALUE_WORD_PATTERN}{STATUS_TOKEN_END}", re.IGNORECASE
)
STATUS_VALUE_WORD_RE = re.compile(
    rf"{STATUS_TOKEN_START}({STATUS_VALUE_WORD_PATTERN}){STATUS_TOKEN_END}",
    re.IGNORECASE,
)
STATUS_LABEL_RE = re.compile(
    rf"{STATUS_TOKEN_START}Status[ \t]*:", re.IGNORECASE
)
# Lifecycle claims may use a colon, dash, or bare whitespace after ``Status``
# (``Status — superseded``). This is intentionally separate from the metadata
# header grammar, which only accepts ``Status:``.
STATUS_LABEL_CLAIM_RE = re.compile(
    rf"{STATUS_TOKEN_START}Status(?:[ \t]*(?::|-)|[ \t]+)"
    rf"(?=[ \t]*(?:currently[ \t]+)?{STATUS_WORD_PATTERN}{STATUS_TOKEN_END})",
    re.IGNORECASE,
)
# Function words that may join two lifecycle values without turning the
# Status line into qualified single-state prose.  A second lifecycle word
# separated only by these words is an ambiguous multi-state declaration
# (``Accepted but is also Superseded``); genuine qualifying prose contains
# content words and remains valid (``Accepted historical governance
# decision; superseded for Early Access governance by ADR-0191``).
STATUS_SEQUENCE_FILLER_WORDS = frozenset(
    """
    a an the this that these those it its it's s t
    and or but nor yet so then than as while whilst with within without
    is am are was were be been being
    have has had having do does did doing
    can could may might must shall should will would
    not no never
    of to in on at by for from into onto upon about above below over under
    again further once here there when where why how all any both each few
    more most other some such only own same too very just also plus
    currently subsequently previously formerly now still already even ever
    however therefore thus hence moreover furthermore besides instead
    otherwise remains remain remained
    """.split()
)
STATUS_SEQUENCE_SEPARATOR_CLASS = r"[\s._;,!/\\|+:()\[\]{}?\-= >\u2010-\u2015\u2192\u21d2]*"
STATUS_WRAPPED_TRAILING = r"[\s\)\];.!|}]*"
STATUS_DECLARATION_SEPARATOR = (
    r"(?:[ \t]*(?::|[\-\u2010-\u2015>]+|\u2192|\u21d2)[ \t]*|[ \t]+)"
)
# ``=`` and ``/`` are accepted as noncanonical declaration separators only
# when the label is structurally positioned; ordinary prose such as ``the
# status = accepted notation`` remains prose.
STATUS_EXTENDED_DECLARATION_SEPARATOR = (
    r"(?:[ \t]*(?::|[\-\u2010-\u2015>=/]+|\u2192|\u21d2)[ \t]*|[ \t]+)"
)
STATUS_EXTENDED_SEPARATOR_LABEL_RE = re.compile(
    rf"{STATUS_TOKEN_START}Status(?=[ \t]*[=/])"
    rf"{STATUS_EXTENDED_DECLARATION_SEPARATOR}"
    rf"(?=(?:currently[ \t]+)?{STATUS_WORD_PATTERN}{STATUS_TOKEN_END})",
    re.IGNORECASE,
)
STATUS_LABEL_ANY_CLAIM_RE = re.compile(
    rf"{STATUS_TOKEN_START}Status{STATUS_DECLARATION_SEPARATOR}"
    rf"(?=(?:currently[ \t]+)?{STATUS_WORD_PATTERN}{STATUS_TOKEN_END})",
    re.IGNORECASE,
)
STATUS_NONCANONICAL_LABEL_CLAIM_RE = re.compile(
    rf"{STATUS_TOKEN_START}Status(?:[ \t]*(?:[\-\u2010-\u2015>=/]|\u2192|\u21d2)[ \t]*|[ \t]+)"
    rf"(?=(?:currently[ \t]+)?{STATUS_WORD_PATTERN}{STATUS_TOKEN_END})",
    re.IGNORECASE,
)
STATUS_CODE_LABEL_STRUCTURAL_RE = re.compile(
    rf"`+Status`+(?:[ \t]*(?::|[\-\u2010-\u2015>=/]+|"
    rf"\u2192|\u21d2)[ \t]*)",
    re.IGNORECASE,
)
RELATION_CODE_LABEL_STRUCTURAL_RE = re.compile(
    rf"`+(?:Supersedes|Superseded(?:[ \t_\-\u2010-\u2015]+)by)`+"
    rf"[ \t]*:",
    re.IGNORECASE,
)
# A non-heading Status label with a value is a declaration even when the
# value is not one of the canonical lifecycle words.  This catches ambiguous
# ``Status: pending``/``Status -> unknown`` forms without treating a prose
# noun phrase such as ``implementation status: green`` as metadata.
STATUS_STRUCTURAL_LABEL_RE = re.compile(
    rf"{STATUS_TOKEN_START}Status(?:[ \t]*(?::|[\-\u2010-\u2015>]+|"
    rf"\u2192|\u21d2)[ \t]*)(?=\S)",
    re.IGNORECASE,
)
# Noncanonical ``=``/``/`` separators are declarations only when the value is
# a lifecycle word.  This avoids treating ordinary prose such as
# ``status/release material`` as metadata while still rejecting
# ``Status/Superseded`` and ``Status = Superseded``.
STATUS_STRUCTURAL_EXTENDED_LABEL_RE = re.compile(
    rf"{STATUS_TOKEN_START}Status(?=[ \t]*[=/])"
    rf"{STATUS_EXTENDED_DECLARATION_SEPARATOR}"
    rf"(?=(?:currently[ \t]+)?{STATUS_WORD_PATTERN}{STATUS_TOKEN_END})",
    re.IGNORECASE,
)
ACCEPTED_BY_METADATA_RE = re.compile(
    r"^[ \t]*Accepted[ \t_\-\u2010-\u2015]+by[ \t]*:",
    re.IGNORECASE,
)
BARE_STATUS_LINE_RE = re.compile(
    rf"^[ \t]*(?:(?:[-+*]|\d+[.)])[ \t]+)?"
    rf"(?P<status>{STATUS_WORD_PATTERN})[ \t]*(?P<punct>[.!]?)[ \t]*$",
    re.IGNORECASE,
)
BARE_STATUS_VALUE_LINE_RE = re.compile(
    rf"^[ \t]*(?:(?:[-+*]|\d+[.)])[ \t]+)?"
    rf"(?P<status>{STATUS_VALUE_WORD_PATTERN})[ \t]*"
    rf"(?P<punct>[.!]?)[ \t]*$",
    re.IGNORECASE,
)
ESCAPABLE_PUNCTUATION = set("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~")
ESCAPED_LPAREN_MARK = "\u0005"
ESCAPED_RPAREN_MARK = "\u0006"
ESCAPED_LBRACKET_MARK = "\u0007"
ESCAPED_RBRACKET_MARK = "\u0008"
ESCAPED_BACKTICK_MARK = "\u000e"
ESCAPED_BACKSLASH_MARK = "\u000f"
ADR_REFERENCE_RE = re.compile(
    rf"{STATUS_TOKEN_START}ADR-\d{{4}}{STATUS_TOKEN_END}", re.IGNORECASE
)
PROPOSED_SOURCE_ALLOWED_PREFIXES = (
    "docs/adr/",
    "docs/specs/",
    "contracts/",
    "compatibility/",
    "proto/",
)
NORMATIVE_DENIED_LIFECYCLES = frozenset(
    {"draft", "proposed", "rejected", "superseded"}
)
NORMATIVE_DATA_EXTENSIONS = {
    "compatibility": {".yaml", ".yml", ".json", ".toml"},
    "contracts": {".md", ".yaml", ".yml", ".json", ".toml", ".proto"},
    "proto": {".proto"},
    "workflows": {".yaml", ".yml"},
}
NORMATIVE_EXACT_AUTHORITIES = {
    "docs/CLEAN_IMPLEMENTATION.md": "policy",
    "docs/roadmap/early-access-traceability.md": "policy",
}
# Summary authorities are governed by role, not by whichever table column
# currently names them. Keep the canonical summary set covered even if a
# document is moved into a normative/proposed-source cell; declared summary
# cells are added to this set dynamically as well.
INHERENT_SUMMARY_AUTHORITIES = frozenset(
    {
        "AGENTS.md",
        "README.md",
        "crates/o3k-network/tests/fabric_conformance.rs",
        "docs/ARCHITECTURE.md",
        "docs/INSTALLER.md",
        "docs/PRODUCT_REQUIREMENTS.md",
        "docs/PROJECT_CHARTER.md",
        "docs/ROADMAP.md",
        "docs/TEST_STRATEGY.md",
        "docs/archive/prompts/P11_IMPLEMENTATION_PROMPT.md",
        "docs/archive/prompts/P11_REALM_OVERLAY_IMPLEMENTATION_PROMPT.md",
        "docs/compatibility/p13-1/p13-2-managed-resource-requirements.yaml",
        "docs/compatibility/p13-3/p13-3a-security-group-provider-contract.json",
        "docs/compatibility/p13-3/p13-3c-router-architecture-decision-request.md",
        "docs/plan/p12-iam-production-federation-plan.md",
        "docs/prompts/p12-iam/README.md",
        "docs/specs/SPEC-0052-early-access-profile-and-acceptance.md",
    }
)


def slugify(text: str) -> str:
    text = text.lower()
    text = re.sub(r"[^\w\s-]", "", text)
    text = re.sub(r"[\s_]+", "-", text)
    return text.strip("-")


STATUS_HEADER_RE = re.compile(
    r"^([ \t]*)Status[ \t]*:[ \t]*(.*)$", re.MULTILINE | re.IGNORECASE
)
STATUS_HEADING_RE = re.compile(
    r"^##[ \t]+Status[ \t]*(?:[ \t]+#+[ \t]*)?\r?$",
    re.MULTILINE | re.IGNORECASE,
)
STATUS_HEADING_ANY_RE = re.compile(
    r"^(?P<indent>[ \t]{0,3})(?P<hashes>#{1,6})[ \t]+"
    r"(?P<title>.*?)(?:[ \t]+#+[ \t]*)?\r?$",
    re.MULTILINE | re.IGNORECASE,
)
SETEXT_HEADING_RE = re.compile(
    r"^(?P<indent>[ \t]{0,3})(?P<title>[^\n]+?)\n"
    r"(?P=indent)(?P<underline>=+|-+)[ \t]*\r?$",
    re.MULTILINE,
)
STATUS_SEPARATOR_CLASS = r"[\s._;,!/\\|+:\-\u2010-\u2015]*"
MULTIPLE_BARE_STATUS_RE = re.compile(
    rf"^{STATUS_SEPARATOR_CLASS}{STATUS_VALUE_WORD_PATTERN}"
    rf"(?:{STATUS_SEPARATOR_CLASS}{STATUS_VALUE_WORD_PATTERN})*"
    rf"{STATUS_SEPARATOR_CLASS}$",
    re.IGNORECASE,
)
RELATION_METADATA_LINE_RE = re.compile(
    r"^([ \t]*)(Supersedes|Superseded(?:[ \t_\-\u2010-\u2015]+)by)"
    r"[ \t]*:[ \t]*(.*)$",
    re.MULTILINE | re.IGNORECASE,
)


# Unicode Default_Ignorable_Code_Point ranges, mirroring Unicode 16.0
# DerivedCoreProperties.txt.  Python's ``unicodedata`` does not expose this
# derived property, so keep the small, stable table here.  These characters
# must never be able to hide a lifecycle keyword,
# metadata key, relation target, or local path: Hangul fillers (U+115F,
# U+1160, U+3164, U+FFA0) are letters, not format characters, and therefore
# need explicit coverage in addition to Cf/Mark/Control categories.
DEFAULT_IGNORABLE_RANGES = (
    (0x00AD, 0x00AD),      # soft hyphen
    (0x034F, 0x034F),      # combining grapheme joiner
    (0x061C, 0x061C),      # Arabic letter mark
    (0x115F, 0x1160),      # Hangul choseong/jungseong filler
    (0x17B4, 0x17B5),      # Khmer inherent vowels
    (0x180B, 0x180F),      # Mongolian free variation selectors/separator
    (0x200B, 0x200F),      # zero-width/directional format characters
    (0x202A, 0x202E),      # bidi embedding controls
    (0x2060, 0x206F),      # word joiner/invisible operators
    (0x3164, 0x3164),      # Hangul filler
    (0xFE00, 0xFE0F),      # variation selectors
    (0xFEFF, 0xFEFF),      # zero-width no-break space/BOM
    (0xFFA0, 0xFFA0),      # halfwidth Hangul filler
    (0xFFF0, 0xFFF8),      # reserved default ignorables
    (0x1BCA0, 0x1BCA3),    # shorthand format controls
    (0x1D173, 0x1D17A),    # musical format controls
    (0xE0000, 0xE0000),    # reserved language-tag slot
    (0xE0001, 0xE0001),    # language tag
    (0xE0002, 0xE007F),    # tag components
    (0xE0080, 0xE00FF),    # reserved tag space
    (0xE0100, 0xE01EF),    # variation selectors supplement
    (0xE01F0, 0xE0FFF),    # reserved variation-selector space
)


def _is_default_ignorable_code_point(char: str) -> bool:
    """Return whether ``char`` is a Unicode Default_Ignorable_Code_Point."""
    codepoint = ord(char)
    return any(
        start <= codepoint <= end for start, end in DEFAULT_IGNORABLE_RANGES
    )


def _normalize_metadata_text(text: str) -> str:
    """Return the strict safe-subset view of ADR metadata text.

    Metadata is line-oriented, so line endings and indentation remain visible
    while compatibility forms, Unicode format characters, Unicode dashes and
    whitespace, and backslash escapes are normalized. Format characters are
    rejected by the metadata parsers rather than silently deleted: deleting
    one could either manufacture or hide a declaration.
    """
    lines = []
    for raw in text.splitlines(keepends=True):
        body, ending = _split_line_ending(raw)
        body = unicodedata.normalize("NFKC", body)
        body = "".join(
            "-" if unicodedata.category(char) == "Pd" else char
            for char in body
        )
        body = "".join(" " if char.isspace() else char for char in body)
        body = _normalize_escapes(body)
        lines.append(body + ending)
    return "".join(lines)


def _reject_unicode_format_characters(text: str, context: str) -> None:
    """Reject characters that can hide or forge governed declarations.

    Format characters are never deleted because deletion can join tokens. Raw
    C0 controls other than tab/line endings are rejected before the inline
    parser installs its private link markers, and combining marks/variation
    selectors are rejected rather than being allowed to disguise a lifecycle
    keyword or metadata key.
    """
    for char in text:
        category = unicodedata.category(char)
        if (
            category == "Cf"
            or category.startswith("M")
            or (category == "Cc" and char not in "\t\r\n")
            or _is_default_ignorable_code_point(char)
        ):
            raise ValueError(
                f"{context}: Unicode format, combining, and unsafe control "
                "characters are not allowed in governed metadata"
            )


def _first_status_word(raw_status: str) -> str:
    """Return the first lifecycle/authority word of a Status value, if any.

    SPEC authorities may use the explicit ``Normative`` value in addition to
    the ADR lifecycle vocabulary. Its qualified prose form (``Status:
    Normative; ...``) is normalized the same way as ``Accepted; ...``.
    """
    stripped = raw_status.strip()
    match = STATUS_VALUE_DECLARATION_START_RE.match(stripped)
    if match:
        return match.group(0).lower()
    parts = stripped.split()
    return parts[0].strip(".").lower() if parts else ""


def _status_sequence_residual_is_empty(between: str) -> bool:
    """Return whether text only joins adjacent status declarations.

    Parenthesized/bracketed asides and punctuation are structural.  The
    remaining words must all be function/filler words; any content word makes
    the second lifecycle value part of qualified prose rather than a separate
    ambiguous declaration.
    """
    between = re.sub(r"[\(\[\{][^\)\]\}]*[\)\]\}]", " ", between)
    words = re.findall(r"[^\W_]+", between.casefold(), re.UNICODE)
    return all(
        word in STATUS_SEQUENCE_FILLER_WORDS for word in words
    )


def _status_suffix_has_qualifying_prose(text: str, status_end: int) -> bool:
    """Return whether a status word is followed by real qualifying prose.

    Parenthesized/bracketed asides and punctuation are structural.  Thus a
    terminal second lifecycle value remains ambiguous in ``Accepted pending
    approval Superseded (formerly)`` while a genuine qualification continues
    to assert prose (``Accepted historical decision; superseded for Early
    Access governance by ADR-0191``).
    """
    suffix = re.sub(r"[(\[{][^)\]}]*[)\]}]", " ", text[status_end:])
    residual = re.sub(
        r"[\s._;,!/\\|+:\-–—−=>()\[\]{}?&\u2192\u21d2]+",
        "",
        suffix,
    )
    return bool(residual)


def _asserted_status_value_words(text: str):
    """Return non-negated lifecycle/authority words in a Status value.

    The first declaration word is included even though it starts the value;
    later words are filtered through the same negation/uncertainty grammar
    used for index annotations.  ``Normative`` remains an authority value,
    not a lifecycle state.
    """
    first = STATUS_VALUE_DECLARATION_START_RE.match(text)
    if not first:
        return []
    words = [(first.group(0).lower(), first.start(), first.end())]
    for match in STATUS_VALUE_WORD_RE.finditer(text, first.end()):
        if _has_negated_lifecycle_prefix(text, match.start()):
            continue
        words.append((match.group(1).lower(), match.start(), match.end()))
    return words


def _is_historical_authority_qualification(text: str, words) -> bool:
    """Return whether a two-state Status value is a recognized qualified form.

    The canonical historical example is ADR-0190's ``Accepted historical ...;
    superseded for Early Access governance by ADR-0191``. A general accepted
    partial-supersession clause is also structurally recognized when it uses
    the ``superseded for <scope> by ADR-xxxx`` form; scope contents, negation,
    target matching, and metadata agreement are validated later by the
    partial-supersession parser. Arbitrary second states with trailing prose
    remain ambiguous.
    """
    if [word for word, _, _ in words] != ["accepted", "superseded"]:
        return False
    if re.search(
        rf"\baccepted\b[^;\n]{{0,200}}\bhistorical\b[^;\n]{{0,200}};"
        rf"[^;\n]{{0,200}}\bsuperseded\b[^;\n]{{0,200}}"
        rf"\bfor\b[^;\n]{{0,200}}\bby\b[^;\n]{{0,60}}"
        rf"{STATUS_TOKEN_START}ADR-\d{{4}}{STATUS_TOKEN_END}",
        text,
        re.IGNORECASE,
    ):
        return True
    return bool(
        re.search(
            rf"\baccepted\b[^;\n]*;\s*"
            rf"superseded\s+for\s+[^;\n]+?\s+by\s+"
            rf"{STATUS_TOKEN_START}ADR-\d{{4}}{STATUS_TOKEN_END}",
            text,
            re.IGNORECASE,
        )
    )


def _contains_compound_status_declaration(
    text: str, *, count_distinct_states: bool = False
) -> bool:
    """Return whether text starts with joined lifecycle declarations.

    Qualified prose remains valid because a lifecycle word followed by real
    words is not a compound declaration. Negated lifecycle words are not
    assertions. The same rule is used for the primary Status value and for
    additional bare declaration lines.

    ``Normative`` is a SPEC authority value rather than an ADR lifecycle.
    Once it is the primary value, an ``Accepted`` qualifier followed by real
    prose remains valid (``Normative; accepted baseline``), while every
    denied lifecycle word conflicts with normative authority regardless of
    the prose around it. Repeated Normative declarations also fail closed.
    """
    first = STATUS_VALUE_DECLARATION_START_RE.match(text)
    if not first:
        return False
    first_word = first.group(0).lower()
    if count_distinct_states:
        asserted = _asserted_status_value_words(text)
        distinct_lifecycles = {
            word for word, _, _ in asserted if word in ALLOWED_STATUSES
        }
        if len(distinct_lifecycles) > 1:
            return not _is_historical_authority_qualification(text, asserted)
        # ``Normative`` is an authority value, not another lifecycle state.
        # The explicit accepted/normative pair is a supported authority
        # combination; every other repeated/qualified form falls through to
        # the conservative sequence checks below.
        if len(asserted) == 2 and {word for word, _, _ in asserted} == {
            "accepted",
            "normative",
        }:
            return False
    for status_match in STATUS_VALUE_WORD_RE.finditer(text, first.end()):
        if _has_negated_lifecycle_prefix(text, status_match.start()):
            continue
        status_word = status_match.group(1).lower()
        if first_word == "normative":
            if status_word in NORMATIVE_DENIED_LIFECYCLES or status_word == "normative":
                return True
            if (
                status_word == "accepted"
                and _status_suffix_has_qualifying_prose(
                    text, status_match.end()
                )
            ):
                continue
        between = text[first.end() : status_match.start()]
        if _status_sequence_residual_is_empty(between):
            return True
        # A second lifecycle value that ends the declaration is ambiguous
        # even when arbitrary content words introduce it (``Accepted pending
        # approval Superseded``).  A genuine qualified clause continues with
        # substantive prose (``Accepted historical decision; superseded for
        # Early Access governance by ADR-0191``).  ``Normative`` is an
        # authority qualifier, not an ADR lifecycle assertion, unless it is
        # the declared value itself (handled above).
        if (
            first_word != "normative"
            and status_word != "normative"
            and not _status_suffix_has_qualifying_prose(
                text, status_match.end()
            )
        ):
            return True
    return False


def _protect_escaped_parentheses(text: str) -> str:
    return text.replace(r"\(", ESCAPED_LPAREN_MARK).replace(r"\)", ESCAPED_RPAREN_MARK)


def _restore_escaped_parentheses(text: str) -> str:
    return (
        text.replace(ESCAPED_LPAREN_MARK, "(")
        .replace(ESCAPED_RPAREN_MARK, ")")
        .replace(ESCAPED_LBRACKET_MARK, "[")
        .replace(ESCAPED_RBRACKET_MARK, "]")
        .replace(ESCAPED_BACKTICK_MARK, "`")
        .replace(ESCAPED_BACKSLASH_MARK, "\\")
    )


def _status_section_lines(text: str, start: int):
    """Return lines after ``start`` up to the next Markdown heading."""
    lines = text[start:].splitlines()
    section = []
    for index, line in enumerate(lines):
        if re.match(r"^[ ]{0,3}#{1,6}(?:[ \t]|$)", line):
            break
        if (
            index + 1 < len(lines)
            and line.strip()
            and not re.match(r"^[ ]{0,3}(?:[-+*]|\d+[.)])[ \t]+", line)
            and re.match(r"^[ ]{0,3}(?:=+|-+)[ \t]*$", lines[index + 1])
        ):
            break
        section.append(line)
    return section


def _validate_single_line_status(raw_status: str, context: str):
    """Reject repeated Status labels and ambiguous multi-state declarations.

    Qualified lifecycle prose such as ``Accepted historical decision;
    superseded for Early Access by ADR-0191`` remains valid. A second asserted
    lifecycle state (``Accepted Superseded``, ``Accepted and/or Superseded``,
    ``Accepted but Superseded``, ``Accepted → Superseded``, or a parenthesized
    state) fails closed. A lifecycle word followed by genuine qualifying prose
    is not a second declaration.
    """
    normalized = _inline_views(raw_status, {})["lifecycle"].strip()
    if _has_status_declaration_label(normalized):
        raise ValueError(
            f"{context}: Repeated Status label in a single Status declaration"
        )
    if RELATION_RE.search(normalized):
        raise ValueError(
            f"{context}: Supersession relation in Status metadata must use "
            "the Supersedes/Superseded-by fields"
        )
    if _contains_compound_status_declaration(
        normalized, count_distinct_states=True
    ):
        raise ValueError(
            f"{context}: Multiple lifecycle declarations in one Status value"
        )
    first = STATUS_VALUE_DECLARATION_START_RE.match(normalized)
    if not first:
        return
    remainder = normalized[first.end() :]
    if remainder.strip() and MULTIPLE_BARE_STATUS_RE.fullmatch(remainder):
        raise ValueError(
            f"{context}: Multiple lifecycle declarations in one Status value"
        )

    parenthetical = re.match(r"^[\s]*[\(\[{{][\s]*(.*)$", remainder)
    if parenthetical and re.match(
        rf"^(?:currently[ \t]+)?{STATUS_VALUE_WORD_PATTERN}{STATUS_TOKEN_END}",
        parenthetical.group(1),
        re.IGNORECASE,
    ):
        raise ValueError(
            f"{context}: Multiple lifecycle declarations in one Status value"
        )


def _strip_declaration_wrappers(text: str) -> str:
    """Strip block/list decorations from a live declaration line.

    The declaration view has already removed list markers and masked
    fenced/quoted/indented examples.  This helper handles the remaining
    safe-subset decorations that must not hide a declaration: headings,
    task-list checkboxes, and surrounding whitespace.
    """
    candidate = text.strip()
    heading = re.match(r"^#{1,6}[ \t]+(.*)$", candidate)
    if heading:
        candidate = heading.group(1).strip()
        candidate = re.sub(r"[ \t]+#+[ \t]*$", "", candidate).strip()
    task = re.match(r"^\[[ xX]\][ \t]+(.*)$", candidate)
    if task:
        candidate = task.group(1).strip()
    return candidate


def _is_proposed_amendment_annotation(lines, index: int) -> bool:
    """Return whether an annotation belongs to a proposed-amendment section.

    Accepted contracts may carry explicitly scoped proposed amendments (for
    example SPEC-0044).  The exception is structural: the immediately
    preceding nonblank line must be the amendment heading.  A proposed
    annotation elsewhere still conflicts with an accepted primary Status.
    """
    for previous in range(index - 1, -1, -1):
        stripped = lines[previous].strip()
        if not stripped:
            continue
        heading = re.match(r"^[ ]{0,3}#{1,6}[ \t]+(.*)$", stripped)
        if not heading:
            return False
        title = re.sub(r"[ \t]+#+[ \t]*$", "", heading.group(1))
        return "proposed amendment" in title.casefold()
    return False


def _annotation_matches_primary(
    value: str, primary_status: str, lines, index: int
) -> bool:
    """Return whether a decorated annotation agrees with primary Status.

    Qualified annotations may describe the primary lifecycle in more detail.
    A different lifecycle state is not a qualification: it is a conflicting
    declaration.  The only cross-lifecycle forms are the explicit
    ``accepted``/``normative`` authority combination and a proposed amendment
    in an explicitly proposed-amendment section.
    """
    asserted = _asserted_status_value_words(value)
    lifecycle_states = []
    for word, _, _ in asserted:
        if word in ALLOWED_STATUSES and word not in lifecycle_states:
            lifecycle_states.append(word)
    if len(lifecycle_states) != 1:
        return False
    annotation_state = lifecycle_states[0]
    primary_state = _first_status_word(primary_status)
    if primary_state == "normative":
        return annotation_state == "accepted"
    if annotation_state == primary_state:
        return True
    return (
        primary_state == "accepted"
        and annotation_state == "proposed"
        and _is_proposed_amendment_annotation(lines, index)
    )


def _is_multiline_bold_status_annotation(
    lines, index: int, primary_status: str = None
) -> bool:
    """Return whether a bold Status line is a prose annotation.

    The repository uses bold amendment annotations such as
    ``**Status: Accepted contract amendment (2026-12-18).** This
    subsection ...`` and a multiline ADR-0189 annotation.  A standalone
    decorated declaration such as ``**Status: Superseded**`` is not an
    annotation.  The distinction is structural: the bold span must carry a
    qualified lifecycle value and be followed by prose (on the same line or
    a continuation line in the same paragraph).  When the primary Status is
    supplied, the annotation must also agree with it.
    """
    stripped = lines[index].strip()
    match = re.match(
        r"^(?P<delim>\*\*|__)Status[ \t]*:[ \t]*(?P<value>.*)$",
        stripped,
        re.IGNORECASE,
    )
    if not match:
        return False
    delimiter = match.group("delim")
    value = match.group("value")
    closing_index = value.find(delimiter)
    if closing_index != -1:
        after_close = value[closing_index + len(delimiter) :]
        if not after_close.strip():
            return False
        value = value[:closing_index]
    else:
        closed_later = False
        for following in lines[index + 1 :]:
            if not following.strip():
                return False
            if delimiter in following:
                closed_later = True
                break
        if not closed_later:
            return False
    value = value.strip()
    first = STATUS_VALUE_DECLARATION_START_RE.match(value)
    if not first:
        return False
    if not _status_suffix_has_qualifying_prose(value, first.end()):
        return False
    try:
        _validate_single_line_status(value, "bold Status annotation")
    except ValueError:
        return False
    if primary_status is not None and not _annotation_matches_primary(
        value, primary_status, lines, index
    ):
        return False
    return True


def _reject_code_span_declaration_keys(
    text: str, declaration_text: str, context: str
) -> None:
    """Reject a code-span metadata key with a live declaration value.

    A whole declaration inside a code span is an example and stays masked.
    The ambiguous form is a code-span key followed by a live value
    (`` `Status`: Superseded``); it must not evade metadata validation
    merely because the key itself is formatted as code.
    """
    _, claim_text = _markdown_views(text)
    claim_lines = claim_text.splitlines()
    declaration_lines = declaration_text.splitlines()
    if len(claim_lines) != len(declaration_lines):
        return
    for claim_line, declaration_line in zip(claim_lines, declaration_lines):
        if not declaration_line.strip():
            continue
        if STATUS_CODE_LABEL_STRUCTURAL_RE.search(claim_line):
            raise ValueError(
                f"{context}: code-span Status key introduces a live "
                f"declaration: {claim_line.strip()!r}"
            )
        if RELATION_CODE_LABEL_STRUCTURAL_RE.search(claim_line):
            raise ValueError(
                f"{context}: code-span relation key introduces live "
                f"supersession metadata: {claim_line.strip()!r}"
            )


def _is_bare_additional_status_declaration(normalized: str) -> bool:
    """Return whether a line is a standalone lifecycle declaration.

    Qualified continuation prose such as ``accepted for the portable
    lifecycle`` is valid. A bare lifecycle line, an optional list marker, a
    connector-led lifecycle line, or a relation-style ``Superseded by ...``
    declaration is not.
    """
    candidate = normalized.strip()
    if BARE_STATUS_VALUE_LINE_RE.fullmatch(candidate):
        return True
    connector_led = re.match(
        rf"^(?:and|or|then|also|plus|but|yet|&){STATUS_SEPARATOR_CLASS}",
        candidate,
        re.IGNORECASE,
    )
    sequence_candidate = candidate[connector_led.end() :] if connector_led else candidate
    if _contains_compound_status_declaration(sequence_candidate):
        return True
    if connector_led and STATUS_VALUE_DECLARATION_START_RE.match(
        sequence_candidate
    ):
        return True
    return bool(RELATION_RE.match(candidate))


def _reject_additional_status_lines(
    lines, context: str, primary_status: str = None
):
    """Reject lifecycle declarations throughout the Status section.

    Blank lines do not end governance. Qualified prose remains valid, while a
    bare lifecycle line, a connector-led lifecycle line, or another Status
    label anywhere before the next heading fails closed. ``Accepted-by:`` is
    provenance metadata, not a second lifecycle declaration, and prose such as
    ``Proposed amendments ...`` is not a bare lifecycle declaration.
    """
    for index, line in enumerate(lines):
        if not line.strip():
            continue
        if ACCEPTED_BY_METADATA_RE.match(line):
            continue
        normalized = _inline_views(line, {})["lifecycle"].strip()
        probe = _strip_declaration_wrappers(normalized)
        if _has_status_declaration_label(probe):
            if _is_multiline_bold_status_annotation(
                lines, index, primary_status
            ):
                continue
            raise ValueError(
                f"{context}: Additional Status label in the Status section: "
                f"{line.strip()!r}"
            )
        if RELATION_METADATA_LINE_RE.match(probe):
            continue
        if _is_bare_additional_status_declaration(probe):
            raise ValueError(
                f"{context}: Additional lifecycle declaration after Status: "
                f"{line.strip()!r}"
            )


def _contains_ambiguous_status_label(text: str) -> bool:
    """Return whether text contains a structural Status label with a value.

    A label at the start of a line/decoration/prefix is a declaration even if
    its value is not a canonical lifecycle word.  When ``status`` follows an
    ordinary word (``implementation status: green``) it is a noun in prose,
    not a metadata label.
    """
    for pattern in (
        STATUS_STRUCTURAL_LABEL_RE,
        STATUS_STRUCTURAL_EXTENDED_LABEL_RE,
    ):
        for match in pattern.finditer(text):
            prefix = text[: match.start()]
            if re.search(r"[^\W_][ \t]+$", prefix, re.UNICODE):
                continue
            return True
    return False


def _has_extended_status_declaration_label(text: str) -> bool:
    """Return whether ``=``/``/`` introduces a structural Status value.

    Noncanonical separators are declarations only at a structural boundary
    (or after an explicit declaration adverb), so a prose noun such as ``the
    status = accepted notation`` is not metadata.
    """
    for match in STATUS_EXTENDED_SEPARATOR_LABEL_RE.finditer(text):
        prefix = text[: match.start()]
        if not re.search(r"[^\W_][ \t]+$", prefix, re.UNICODE):
            return True
        if re.search(
            r"\b(?:currently|formerly|previously|now)[ \t]+$",
            prefix,
            re.IGNORECASE,
        ):
            return True
    return False


def _has_status_declaration_label(text: str) -> bool:
    """Return whether text carries a structural Status declaration label."""
    return bool(
        STATUS_LABEL_RE.search(text)
        or STATUS_LABEL_ANY_CLAIM_RE.search(text)
        or _has_extended_status_declaration_label(text)
    )


def _reject_document_wide_status_declarations(
    text: str,
    context: str,
    primary_section_start: int,
    primary_section_end: int,
    primary_status: str = None,
) -> None:
    """Reject Status declarations outside the primary Status section.

    A later heading does not make a second lifecycle declaration harmless.
    Decorated/prefixed Status labels, task-list declarations, headings, and
    standalone lifecycle lines are all declarations.  Ordinary prose such as
    ``accepted.`` continuing a sentence, a multiline bold subsection
    annotation, and ``Accepted-by:`` provenance metadata remain valid.
    """
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if not line.strip():
            continue
        if ACCEPTED_BY_METADATA_RE.match(line):
            continue
        normalized = _inline_views(line, {})["lifecycle"]
        stripped = _strip_declaration_wrappers(normalized)
        has_status_label = bool(
            STATUS_LABEL_ANY_CLAIM_RE.search(stripped)
            or _has_extended_status_declaration_label(stripped)
            or re.fullmatch(r"Status[ \t]*:[ \t]*", stripped, re.IGNORECASE)
        )
        if has_status_label:
            if _is_multiline_bold_status_annotation(
                lines, index, primary_status
            ):
                continue
            if primary_section_start <= index < primary_section_end:
                continue
            raise ValueError(
                f"{context}: Additional Status declaration outside the "
                f"primary Status section: {line.strip()!r}"
            )
        if primary_section_start <= index < primary_section_end:
            continue
        is_atx_heading = bool(
            re.match(r"^[ ]{0,3}#{1,6}(?:[ \t]|$)", normalized)
        )
        is_setext_heading = bool(
            index + 1 < len(lines)
            and lines[index + 1].strip()
            and re.match(
                r"^[ ]{0,3}(?:=+|-+)[ \t]*$", lines[index + 1]
            )
        )
        if (
            not is_atx_heading
            and not is_setext_heading
            and _contains_ambiguous_status_label(stripped)
        ):
            raise ValueError(
                f"{context}: Ambiguous Status declaration outside the "
                f"primary Status section: {line.strip()!r}"
            )
        bare = BARE_STATUS_VALUE_LINE_RE.match(stripped)
        compound = _contains_compound_status_declaration(stripped)
        if not bare and not compound:
            continue
        previous_is_boundary = index == 0 or not lines[index - 1].strip()
        if not previous_is_boundary and index > 0:
            previous = lines[index - 1].strip()
            previous_is_boundary = bool(
                re.match(r"^[ ]{0,3}#{1,6}(?:[ \t]|$)", previous)
            )
        # A period-terminated lifecycle word continuing a prose sentence is
        # ordinary language (for example ``could never be\naccepted.``). A
        # standalone declaration, including one ending in ``.``, at a block
        # boundary is still a second declaration. Compound declarations are
        # never ordinary single-word prose and fail closed everywhere.
        if bare and bare.group("punct") and not previous_is_boundary:
            continue
        raise ValueError(
            f"{context}: Additional lifecycle declaration outside the "
            f"primary Status section: {line.strip()!r}"
        )


def _is_status_heading_title(title: str) -> bool:
    """Return whether a heading title declares Status metadata.

    The canonical ``## Status`` section is handled separately. Other heading
    levels, emphasis/HTML/link decorations, lifecycle-valued same-line
    headings, and empty ``Status:`` headings are unsupported declaration
    forms. Prose titles such as ``Status note`` or ``Status: historical``
    remain ordinary headings.
    """
    title = _inline_views(title, {})["lifecycle"].strip()
    if title.lower() == "status":
        return True
    label = re.match(
        rf"^Status[ \t]*(?::|[\-\u2010-\u2015>=/]|\u2192|\u21d2)[ \t]*(.*)$",
        title,
        re.IGNORECASE,
    )
    if label:
        value = label.group(1).strip()
        if not value:
            return True
        value = re.sub(r"^(?:[*_~`]+)", "", value).strip()
        return bool(STATUS_VALUE_DECLARATION_START_RE.match(value))
    bare = re.match(r"^Status[ \t]+(.*)$", title, re.IGNORECASE)
    if not bare:
        return False
    value = re.sub(r"^(?:[*_~`]+)", "", bare.group(1).strip()).strip()
    return bool(
        value and STATUS_VALUE_DECLARATION_START_RE.match(value)
    )


def _status_heading_candidates(text: str):
    """Return noncanonical headings that declare a Status-like section.

    ``## Status`` is the only supported section form. Other ATX levels,
    indented/setext variants, and lifecycle-valued same-line headings are
    still declarations when they appear; they must not be ignored while a
    canonical header supplies the parsed value.
    """
    candidates = []
    for match in STATUS_HEADING_ANY_RE.finditer(text):
        line = match.group(0)
        if STATUS_HEADING_RE.fullmatch(line):
            continue
        if _is_status_heading_title(match.group("title")):
            candidates.append(line.strip())
    for match in SETEXT_HEADING_RE.finditer(text):
        title = match.group("title").strip()
        if title.startswith("#"):
            continue
        if _is_status_heading_title(title):
            candidates.append(" ".join(match.group(0).split()))
    return candidates


SELF_SUBJECT_PATTERN = (
    r"\b(?:this|the)\s+(?:ADR|decision|document|specification|spec|record)\b"
)
SELF_CURRENT_PREDICATE_RE = re.compile(
    r"\b(?:is|are|remains?|becomes?|has|have|currently|now)\b",
    re.IGNORECASE,
)
SELF_STATUS_SEPARATOR_WORDS = frozenset(
    """
    a an the this that these those it its
    and or but nor yet so then than as while whilst with within without
    is am are be been being remains remain became become becomes
    has have having currently previously formerly now still already even
    also only just too very in into state status lifecycle
    not no never
    """.split()
)
SELF_STATUS_FOLLOWING_PREPOSITIONS = frozenset(
    """
    by for in on at to from with without under over after before during
    through via per because since until unless if when while though although
    pending subject as now today currently still presently already
    """.split()
)
# Later clauses may reintroduce the explicit self subject only through a
# coreferential pronoun.  Discourse/conjunction markers are optional; arbitrary
# noun phrases are not coreferential merely because they follow a boundary.
SELF_COREFERENTIAL_DISCOURSE_MARKERS = (
    "accordingly",
    "additionally",
    "also",
    "although",
    "and",
    "besides",
    "but",
    "consequently",
    "conversely",
    "finally",
    "further",
    "furthermore",
    "hence",
    "however",
    "instead",
    "meanwhile",
    "moreover",
    "nevertheless",
    "nonetheless",
    "so",
    "still",
    "then",
    "therefore",
    "though",
    "thus",
    "whereas",
    "while",
    "whilst",
    "yet",
)
SELF_COREFERENTIAL_PREDICATE_PREFIX_WORDS = frozenset(
    """
    already also currently even formerly just now only previously still then
    too very
    """.split()
)
# Coordinators and contrast/concessive boundaries may join two predicates
# about the same subject (``not rejected yet superseded``).  Conditional and
# causal subordinators are deliberately excluded: ``accepted if superseded``
# does not assert the latter state.
SELF_PREDICATE_SEGMENT_SEPARATOR_RE = re.compile(
    r"\b(?:and|but|or|nor|yet|so|however|instead|whereas|while|"
    r"although|though)\b"
    r"|\bdespite(?:[\s_\-]+being)?\b"
    r"|\bnotwithstanding\b"
    r"|\bin[\s_\-]+spite[\s_\-]+of\b",
    re.IGNORECASE,
)
SELF_COREFERENTIAL_SUBORDINATOR_PATTERN = (
    r"\b(?:because|since|unless|until|although|though|whereas|while|if|"
    r"when|whenever)\b"
)
SELF_COREFERENTIAL_FINITE_VERB_PATTERN = (
    r"(?:am|is|are|was|were|be|been|being|has|have|had|remains?|"
    r"becomes?|do|does|did|can|could|may|might|must|shall|should|will|"
    r"would)"
)
# A relative pronoun starts a new predicate region only when it introduces a
# clause with its own finite verb.  The optional determiner/noun slot covers
# ``that the board is`` while avoiding demonstrative uses such as ``that day``.
SELF_COREFERENTIAL_RELATIVE_CLAUSE_PATTERN = (
    rf"\b(?:that|which|who)\b(?=[\s,]+"
    rf"(?:(?:the|a|an|this|that|these|those|its|their|our|your|my|his|her)"
    rf"[\s,]+)?"
    rf"(?:[^\W\d_]+[\s,]+)?"
    rf"{SELF_COREFERENTIAL_FINITE_VERB_PATTERN}\b)"
)
SELF_COREFERENTIAL_PREFIX_BOUNDARY_RE = re.compile(
    rf"(?:{SELF_COREFERENTIAL_SUBORDINATOR_PATTERN})"
    rf"|\b(?:that|which|who)\b",
    re.IGNORECASE,
)
SELF_COREFERENTIAL_REGION_BOUNDARY_RE = re.compile(
    rf"(?:{SELF_COREFERENTIAL_SUBORDINATOR_PATTERN})"
    rf"|(?:{SELF_COREFERENTIAL_RELATIVE_CLAUSE_PATTERN})",
    re.IGNORECASE,
)
SELF_COREFERENTIAL_PRONOUN_FOLLOW_WORDS = frozenset(
    """
    am is are was were be been being has have had do does did
    remains remain became become becomes
    can could may might must shall should will would
    currently now already also even formerly just only previously still then
    too very not no never
    """.split()
)
SELF_COREFERENTIAL_HISTORICAL_WORDS = frozenset(
    """
    was were had did
    """.split()
)
SELF_STATUS_ONLY_PREFIX_WORDS = frozenset(
    """
    a an the this that these those its their our your my his her
    be been being not no never formerly previously
    """.split()
)
SELF_COREFERENTIAL_SUBJECT_RE = re.compile(
    r"^[\s>*_~`#+\-]*"
    r"(?:(?:"
    + "|".join(
        re.escape(marker)
        for marker in SELF_COREFERENTIAL_DISCOURSE_MARKERS
    )
    + r")[\s,]+)*"
    r"(?:(?P<it>it)(?:(?P<clitic>['’]s)\b|\b)"
    r"|(?P<pronoun>this|that|which)\b)",
    re.IGNORECASE,
)
BARE_RELATION_START_RE = re.compile(
    rf"^(?:superseded(?:[\s_\-\u2010-\u2015]+)by|supersedes)"
    rf"(?![ \t]*:)\b",
    re.IGNORECASE,
)
SELF_RELATION_ASSERTION_RE = re.compile(
    SELF_SUBJECT_PATTERN
    + r"[^.\n]{0,160}?\b(?:"
    + r"(?:is|are|remains?|becomes?|has|have|currently|now)\b"
    + r"[^.\n]{0,100}?\b(?:superseded(?:[\s_\-\u2010-\u2015]+)by|supersedes)\b"
    + r"|(?:do|does)[\s_\-\u2010-\u2015]+"
    + r"(?:[^\W_]+[\s_\-\u2010-\u2015]+){0,3}?supersede\b"
    + r"|(?:has|have)[\s_\-\u2010-\u2015]+"
    + r"(?:(?!(?:been|being)(?![^\W_]))[^\W_]+[\s_\-\u2010-\u2015]+)"
    + r"{0,3}?superseded\b"
    + r"|(?:is|are|remains?|becomes?|has|have)[\s_\-\u2010-\u2015]+"
    + r"(?:[^\W_]+[\s_\-\u2010-\u2015]+){0,4}?superseding\b"
    + r"|supersedes\b"
    + r")",
    re.IGNORECASE,
)


def _is_active_supersession_status(text: str, start: int) -> bool:
    """Return whether ``superseded`` at ``start`` is an active verb.

    ``This decision has superseded ADR-0002`` says that this record supersedes
    the target; it does not assert that this record is itself Superseded.
    Passive ``has been superseded`` remains a lifecycle-state assertion.
    """
    if not re.match(r"superseded(?![^\W_])", text[start:], re.IGNORECASE):
        return False
    prefix = text[:start]
    return bool(
        re.search(
            r"\b(?:has|have)[\s_\-\u2010-\u2015]+"
            r"(?:(?!(?:been|being)(?![^\W_]))[^\W_]+[\s_\-\u2010-\u2015]+)"
            r"{0,3}?$",
            prefix,
            re.IGNORECASE,
        )
    )


def _self_subject_predicate_statuses(
    clause_text: str,
    content_start: int,
    absolute_clause_start: int,
    content_end=None,
):
    """Return asserted lifecycle words in one clause's predicate region.

    ``content_start`` points just past the current predicate or clitic in
    ``clause_text`` and ``content_end`` bounds the selected coordinated
    predicate segment.  ``absolute_clause_start`` keeps returned offsets in
    the original document so negation checks see the correct clause-local
    prefix.
    """
    if content_end is None:
        content_end = len(clause_text)
    asserted = []
    predicate_text = clause_text[content_start:content_end]
    previous_end = 0
    seen_status = False
    for status_match in STATUS_WORD_RE.finditer(predicate_text):
        between = predicate_text[previous_end : status_match.start()]
        # A contrast/subordinator boundary is structural punctuation for
        # coordinated states, not an ordinary intervening noun.  Remove the
        # boundary phrase before checking the remaining function-word
        # separators; ``_has_negated_lifecycle_prefix`` then decides whether
        # the later state is asserted or freshly negated.
        between_without_boundary = NEGATION_SCOPE_BOUNDARY_RE.sub(
            " ", between
        )
        words = re.findall(
            r"[^\W_]+", between_without_boundary.casefold(), re.UNICODE
        )
        if any(word not in SELF_STATUS_SEPARATOR_WORDS for word in words):
            continue
        after = predicate_text[status_match.end() :]
        following = re.match(r"[ \t]*([^\W\d_]+)", after, re.UNICODE)
        if seen_status and following:
            word = following.group(1).casefold()
            if (
                word not in SELF_STATUS_FOLLOWING_PREPOSITIONS
                and word not in MID_SENTENCE_STATUS_ADVERBS
                and word not in {"state", "status", "lifecycle"}
            ):
                # A coordinated status followed by an ordinary noun is
                # adjectival (``accepted and proposed changes``), not a
                # second asserted lifecycle state.
                continue
        asserted.append(
            (
                absolute_clause_start + content_start + status_match.start(),
                status_match.group(1).lower(),
            )
        )
        previous_end = status_match.end()
        seen_status = True
    return asserted


def _coordinated_spans(text: str, start: int, end: int):
    """Split a predicate region at coordinated/contrastive boundaries."""
    spans = []
    segment_start = start
    for match in SELF_PREDICATE_SEGMENT_SEPARATOR_RE.finditer(
        text, start, end
    ):
        spans.append((segment_start, match.start()))
        segment_start = match.end()
    spans.append((segment_start, end))
    return spans


def _trim_predicate_segment(text: str, start: int, end: int):
    """Trim separator punctuation/space around one coordinated segment."""
    leading = re.match(r"^[\s,;:/\\|+\-–—]*", text[start:end])
    start += leading.end()
    while end > start and text[end - 1].isspace():
        end -= 1
    return start, end


def _first_word(text: str, start: int, end: int):
    match = re.search(r"[^\W_]+", text[start:end], re.UNICODE)
    if not match:
        return None, None
    return match.group(0).casefold(), start + match.start()


def _segment_current_predicate_start(text: str, start: int, end: int):
    """Return ``(content_start, blocked)`` for a current predicate segment.

    ``blocked`` means the segment contains a current predicate but it belongs
    to a new/subordinate subject, so later coordinated segments must not be
    attributed to the original subject either.
    """
    predicate = SELF_CURRENT_PREDICATE_RE.search(text, start, end)
    if not predicate:
        return None, False
    prefix = text[start : predicate.start()]
    if SELF_COREFERENTIAL_PREFIX_BOUNDARY_RE.search(prefix):
        return None, True
    words = re.findall(r"[^\W_]+", prefix.casefold(), re.UNICODE)
    allowed_prefix = (
        SELF_COREFERENTIAL_PREDICATE_PREFIX_WORDS
        | MID_SENTENCE_STATUS_ADVERBS
        | {"not", "no", "never"}
    )
    if any(word not in allowed_prefix for word in words):
        return None, True
    return predicate.end(), False


def _coreferential_region_end(text: str, start: int, end: int):
    """Return ``(region_end, boundary_found)`` before a subordinate clause."""
    boundary = SELF_COREFERENTIAL_REGION_BOUNDARY_RE.search(text, start, end)
    if boundary:
        return boundary.start(), True
    return end, False


def _coreferential_is_determiner(text: str, subject_match, end: int):
    """Return whether clause-initial ``this``/``that``/``which`` is a determiner."""
    if not subject_match.group("pronoun"):
        return False
    tail = text[subject_match.end() : end]
    following = re.match(r"[\s,]*([^\W_]+)", tail, re.UNICODE)
    if not following:
        return False
    word = following.group(1).casefold()
    pronoun_follow_words = (
        SELF_COREFERENTIAL_PRONOUN_FOLLOW_WORDS
        | MID_SENTENCE_STATUS_ADVERBS
    )
    return word not in pronoun_follow_words


def _status_only_predicate_start(text: str, start: int, end: int):
    """Classify a coordinated status-only segment.

    Returns ``(found_status, content_start)``.  A status followed by an
    ordinary noun is adjectival/new-subject material (``proposed changes``),
    not a predicate about the coreferential subject.  A status followed by a
    preposition, adverb, state noun, punctuation, or the segment end is a
    predicate.
    """
    allowed_prefix = (
        SELF_STATUS_ONLY_PREFIX_WORDS
        | MID_SENTENCE_STATUS_ADVERBS
        | MID_SENTENCE_STATUS_PREPOSITIONS
        | MID_SENTENCE_STATUS_DETERMINERS
    )
    prefix_words = []
    for match in re.finditer(r"[^\W_]+", text[start:end], re.UNICODE):
        word = match.group(0).casefold()
        if STATUS_WORD_RE.fullmatch(match.group(0)):
            if any(item not in allowed_prefix for item in prefix_words):
                return True, None
            after = text[start + match.end() : end]
            following = re.match(
                r"[\s,;:/\\|+\-–—]*([^\W\d_]+)", after, re.UNICODE
            )
            if following:
                following_word = following.group(1).casefold()
                if (
                    following_word not in SELF_STATUS_FOLLOWING_PREPOSITIONS
                    and following_word not in MID_SENTENCE_STATUS_ADVERBS
                    and following_word not in {"state", "status", "lifecycle"}
                ):
                    return True, None
            return True, start + match.start()
        prefix_words.append(word)
    return False, None


def _status_first_predicate_start(text: str, start: int, end: int):
    """Classify a status-first segment before lexical current predicates.

    A segment such as ``superseded now`` must be recognized as a status
    complement before ``now`` is treated as an independent current predicate
    with the status as a disallowed subject prefix.  The shortcut is limited
    to status-only prefixes that cannot themselves introduce a new nominal
    subject or a current predicate; determiner-led noun phrases and forms
    such as ``is accepted``/``currently accepted`` continue through the
    ordinary current-predicate path.
    """
    found_status, status_start = _status_only_predicate_start(
        text, start, end
    )
    if not found_status or status_start is None:
        return False, None
    prefix = text[start:status_start]
    if SELF_CURRENT_PREDICATE_RE.search(prefix):
        return False, None
    words = re.findall(r"[^\W_]+", prefix.casefold(), re.UNICODE)
    if any(word in MID_SENTENCE_STATUS_DETERMINERS for word in words):
        return False, None
    return True, status_start


def _predicate_regions_from_segments(
    text: str, first_start: int, subject_match=None
):
    """Return subject-owned current predicate regions in a clause.

    The first segment may contain the explicit/coreferential subject's current
    predicate.  Later coordinated segments are considered only when they are
    an implicit current predicate, another coreferential pronoun, a
    status-only predicate, or a transparent historical/verbless predicate.
    New noun subjects and relative/subordinate clauses stop the subject's
    predicate region without necessarily ending the outer coreference chain.

    Returns ``False`` only for clause-initial determiner use of
    ``this``/``that``/``which``, which genuinely breaks the chain.  Otherwise
    returns ``(regions, stop)`` where each region is a
    ``(content_start, content_end)`` pair.
    """
    regions = []
    current_context = False
    spans = _coordinated_spans(text, first_start, len(text))
    _, first_end = spans[0]

    if subject_match is not None:
        if _coreferential_is_determiner(text, subject_match, first_end):
            return False
        if subject_match.group("clitic"):
            content_start = subject_match.end()
            current_context = True
            if content_start < first_end:
                region_end, boundary = _coreferential_region_end(
                    text, content_start, first_end
                )
                if region_end > content_start:
                    regions.append((content_start, region_end))
                if boundary:
                    return regions, True
        else:
            content_start, blocked = _segment_current_predicate_start(
                text, subject_match.end(), first_end
            )
            if blocked:
                return regions, True
            if content_start is not None:
                current_context = True
                region_end, boundary = _coreferential_region_end(
                    text, content_start, first_end
                )
                if region_end > content_start:
                    regions.append((content_start, region_end))
                if boundary:
                    return regions, True
            elif SELF_COREFERENTIAL_REGION_BOUNDARY_RE.search(
                text, subject_match.end(), first_end
            ):
                return regions, True
    else:
        content_start, blocked = _segment_current_predicate_start(
            text, first_start, first_end
        )
        if blocked:
            return regions, True
        if content_start is not None:
            current_context = True
            region_end, boundary = _coreferential_region_end(
                text, content_start, first_end
            )
            if region_end > content_start:
                regions.append((content_start, region_end))
            if boundary:
                return regions, True
        elif SELF_COREFERENTIAL_REGION_BOUNDARY_RE.search(
            text, first_start, first_end
        ):
            return regions, True

    for raw_start, raw_end in spans[1:]:
        start, end = _trim_predicate_segment(text, raw_start, raw_end)
        if start >= end:
            continue
        segment_text = text[start:end]

        coreferential = SELF_COREFERENTIAL_SUBJECT_RE.match(segment_text)
        if coreferential:
            nested = _predicate_regions_from_segments(
                segment_text, coreferential.end(), coreferential
            )
            if nested is False:
                return regions, True
            nested_regions, nested_stop = nested
            regions.extend(
                (start + nested_start, start + nested_end)
                for nested_start, nested_end in nested_regions
            )
            current_context = bool(nested_regions)
            if nested_stop:
                return regions, True
            continue

        status_first, status_start = _status_first_predicate_start(
            text, start, end
        )
        if status_first:
            if not current_context:
                # A status-only segment after a historical predicate remains
                # historical (``was accepted and superseded``).
                continue
            region_end, boundary = _coreferential_region_end(
                text, status_start, end
            )
            if region_end > status_start:
                regions.append((status_start, region_end))
            if boundary:
                return regions, True
            continue

        content_start, blocked = _segment_current_predicate_start(
            text, start, end
        )
        if content_start is not None:
            current_context = True
            region_end, boundary = _coreferential_region_end(
                text, content_start, end
            )
            if region_end > content_start:
                regions.append((content_start, region_end))
            if boundary:
                return regions, True
            continue
        if blocked:
            return regions, True

        first_word, _ = _first_word(text, start, end)
        if first_word in SELF_COREFERENTIAL_HISTORICAL_WORDS:
            # ``was``/``were``/``had``/``did`` segments are historical, not
            # current predicates.  They remain transparent to a later
            # explicit current predicate, but a bare coordinated status does
            # not become current merely by following one.
            current_context = False
            continue

        found_status, status_start = _status_only_predicate_start(
            text, start, end
        )
        if found_status:
            if status_start is None:
                # Adjectival status plus an ordinary noun is a new nominal
                # phrase, not a predicate about the current subject.
                return regions, True
            if not current_context:
                # ``was accepted and superseded`` is historical coordination,
                # not a current lifecycle assertion.
                continue
            region_end, boundary = _coreferential_region_end(
                text, status_start, end
            )
            if region_end > status_start:
                regions.append((status_start, region_end))
            if boundary:
                return regions, True
            continue

        if first_word in MID_SENTENCE_STATUS_PREPOSITIONS:
            if MID_SENTENCE_STATUS_FINITE_VERB_RE.search(segment_text):
                return regions, True
            if SELF_COREFERENTIAL_REGION_BOUNDARY_RE.search(segment_text):
                return regions, True
            words = set(
                re.findall(r"[^\W_]+", segment_text.casefold(), re.UNICODE)
            )
            if words & MID_SENTENCE_STATUS_DETERMINERS:
                return regions, True
            # Verbless prepositional predicates (``under review``) keep the
            # same subject; a later coordinated predicate may still apply.
            continue

        # A new noun subject or other non-predicate material ends this
        # subject's region.  The caller may still inspect a later
        # semicolon/sentence clause that reintroduces a coreferential pronoun.
        return regions, True

    return regions, False


def _coreferential_predicate_regions(clause_text: str, subject_match):
    """Return subject-owned predicate regions for one coreferential clause."""
    return _predicate_regions_from_segments(
        clause_text, subject_match.end(), subject_match
    )


def _self_subject_asserted_statuses(text: str):
    """Return lifecycle words asserted about a self/subject in current prose.

    The first clause after an explicit ``this``/``the`` subject is analyzed as
    before.  Later semicolon/sentence/newline clauses are analyzed only while
    they begin with an optional discourse/conjunction marker and a
    coreferential ``it``/``this``/``that``/``which`` subject, including the
    implicit-copula clitic ``it's``/``it’s``.  The first independent noun
    phrase ends that coreferential chain; arbitrary later noun phrases,
    determiner uses such as ``this state``, and pronouns referring to them do
    not inherit the self subject.

    Only lifecycle words in predicate position are returned: coordinated
    states (``is accepted and superseded``), state-noun complements
    (``remains in draft state``), and relation predicates (``is superseded by
    ADR-0002``) count, while later adjectival nouns (``proposed changes``,
    ``superseded ADR-0002``) do not.  Historical ``was``/``were``/``had``
    segments are transparent but do not themselves assert a current state.

    Coordinated predicates are analyzed as subject-owned regions.  A
    historical/auxiliary or lexical progressive prefix does not hide a later
    current predicate (``was reviewed and is now rejected``, ``is under
    review and remains draft``).  A new noun subject or a relative/subordinate
    clause ends that region; a later semicolon/sentence clause may still
    reintroduce the original subject with a coreferential pronoun.

    Results are ``(absolute_start, lifecycle_word)`` tuples.  Keeping the
    offset in the original ``text`` is required for negation checks: a match
    offset into the predicate substring would inspect the wrong prefix.
    """
    asserted = []
    for subject in re.finditer(SELF_SUBJECT_PATTERN, text, re.IGNORECASE):
        remainder = text[subject.end() :]
        first_clause_end = re.search(r"[.!?;\n]", remainder)
        first_clause = (
            remainder[: first_clause_end.start()]
            if first_clause_end
            else remainder
        )
        first_regions, _ = _predicate_regions_from_segments(
            first_clause, 0, None
        )
        for content_start, content_end in first_regions:
            asserted.extend(
                _self_subject_predicate_statuses(
                    first_clause,
                    content_start,
                    subject.end(),
                    content_end,
                )
            )

        for clause_match in re.finditer(r"[^.!?;\n]+", remainder):
            if clause_match.start() == 0:
                # The first clause was handled above with the explicit
                # subject's own predicate search.
                continue
            clause_text = clause_match.group(0)
            coreferential = SELF_COREFERENTIAL_SUBJECT_RE.match(clause_text)
            if not coreferential:
                # An independent subject breaks the coreferential chain.  A
                # later pronoun is then more naturally about that nearer
                # subject than about the original self/subject.
                break
            result = _coreferential_predicate_regions(
                clause_text, coreferential
            )
            if result is False:
                # ``this``/``that``/``which`` used as a determiner introduces
                # a new subject rather than referring back to this one.
                break
            regions, _ = result
            for content_start, content_end in regions:
                asserted.extend(
                    _self_subject_predicate_statuses(
                        clause_text,
                        content_start,
                        subject.end() + clause_match.start(),
                        content_end,
                    )
                )
    return asserted


def _reject_conflicting_self_lifecycle_prose(
    text: str, raw_status: str, context: str
) -> None:
    """Reject current self/subject lifecycle prose that conflicts.

    ``This ADR is Proposed`` and ``This specification is accepted
    architecture`` remain valid when they agree with the declared Status.
    Current assertions such as ``This decision is now superseded by
    ADR-0002``, ``The decision remains in draft state``, and ``This
    specification has draft lifecycle status`` may not contradict canonical
    metadata.  Every asserted state is checked, not just the first one.
    Historical ``was``/``were`` prose is intentionally outside this check.
    """
    declared = _first_status_word(raw_status)
    for status_start, asserted in _self_subject_asserted_statuses(text):
        if _is_active_supersession_status(text, status_start):
            continue
        if _has_negated_lifecycle_prefix(text, status_start):
            continue
        if declared == "normative":
            conflict = asserted in NORMATIVE_DENIED_LIFECYCLES
        else:
            conflict = asserted != declared
        if conflict:
            raise ValueError(
                f"{context}: self-referential lifecycle prose declares "
                f"{asserted!r} but Status metadata declares "
                f"{declared!r}"
            )


def _reject_conflicting_bare_relation_declarations(
    text: str, rec: dict, records: dict, context: str
) -> None:
    """Validate live relation declarations that omit the metadata colon.

    Canonical ``Supersedes:``/``Superseded-by:`` fields are handled by the
    metadata parser.  This pass covers headings, task/list items, decorated
    lines, and ordinary self/subject prose such as ``The decision is
    superseded by ADR-0002``.  Quoted/fenced/code examples are absent from the
    declaration view, and historical ``was``/``were`` prose is not a current
    declaration.  A bare relation must agree with canonical metadata; a
    ``superseded by`` declaration also asserts the Superseded lifecycle state.
    """
    declaration_text = _markdown_declaration_view(text)
    for line in declaration_text.splitlines():
        if not line.strip():
            continue
        normalized = _inline_views(line, {})["lifecycle"]
        probe = _strip_declaration_wrappers(normalized).strip()
        if not probe:
            continue
        canonical_metadata = RELATION_METADATA_LINE_RE.match(line)
        if canonical_metadata and not canonical_metadata.group(1):
            continue
        bare_relation = BARE_RELATION_START_RE.match(probe)
        self_relation = SELF_RELATION_ASSERTION_RE.search(probe)
        if not bare_relation and not self_relation:
            continue
        _validate_status_and_relation_claims(
            probe,
            rec,
            records,
            context,
            rec["id"],
            (
                "bare relation declaration"
                if bare_relation
                else "self-referential relation declaration"
            ),
            allow_negated=True,
        )


def _parse_status_declaration(text: str, context: str):
    """Return the single declared Status value or ``None``.

    Both ``Status:`` headers and ``## Status`` sections are recognized. Empty
    headings, duplicate forms, unsupported heading levels/variants, repeated
    labels, and additional lifecycle declarations anywhere in the governed
    Status section fail closed instead of silently using the first match.
    HTML character references are decoded before the safe-subset checks, and
    the declaration view keeps live list items while excluding
    fenced/quoted examples.
    """
    text = html.unescape(text)
    _reject_unicode_format_characters(text, context)
    _scan_reference_definitions(text)
    # Build the structural declaration view before compatibility normalization
    # so tab-indented code cannot turn into a four-space code block (or vice
    # versa) and change which lines are live declarations.
    declaration_source = text
    text = _markdown_declaration_view(text)
    _reject_code_span_declaration_keys(declaration_source, text, context)
    text = _normalize_metadata_text(text)
    headers = list(STATUS_HEADER_RE.finditer(text))
    headings = list(STATUS_HEADING_RE.finditer(text))
    other_headings = _status_heading_candidates(text)
    if other_headings:
        raise ValueError(
            f"{context}: Unsupported or repeated Status metadata section: "
            f"{other_headings[0]!r}"
        )
    if len(headers) + len(headings) > 1:
        raise ValueError(f"{context}: Repeated Status metadata header/section")

    if headers:
        match = headers[0]
        if match.group(1):
            raise ValueError(
                f"{context}: Indented Status metadata header is not allowed"
            )
        raw_status = match.group(2).strip()
        if not raw_status:
            raise ValueError(f"{context}: Empty Status metadata header")
        _validate_single_line_status(raw_status, context)
        section = _status_section_lines(text, match.end())
        _reject_additional_status_lines(section, context, raw_status)
        header_line = text[: match.start()].count("\n")
        _reject_document_wide_status_declarations(
            text,
            context,
            header_line,
            header_line + 1 + len(section),
            raw_status,
        )
        _reject_conflicting_self_lifecycle_prose(text, raw_status, context)
        return raw_status

    if headings:
        match = headings[0]
        section = _status_section_lines(text, match.end())
        status_index = None
        for index, line in enumerate(section):
            if line.strip():
                status_index = index
                break
        if status_index is None:
            raise ValueError(f"{context}: Empty Status metadata section")
        raw_status = section[status_index].strip()
        if not raw_status:
            raise ValueError(f"{context}: Empty Status metadata section")
        _validate_single_line_status(raw_status, context)
        _reject_additional_status_lines(
            section[status_index + 1 :], context, raw_status
        )
        heading_line = text[: match.start()].count("\n")
        _reject_document_wide_status_declarations(
            text,
            context,
            heading_line,
            heading_line + 1 + len(section),
            raw_status,
        )
        _reject_conflicting_self_lifecycle_prose(text, raw_status, context)
        return raw_status

    return None


def _reject_decorated_relation_metadata(text: str, context: str) -> None:
    """Reject relation metadata hidden by decoration or container syntax.

    Canonical relation fields are plain, top-level ``Supersedes:`` and
    ``Superseded-by:`` lines.  A decorated or list-contained field is not an
    alternative spelling: accepting it would create a parser differential
    between the visible metadata and the supersession graph.
    """
    for line in text.splitlines():
        if not line.strip():
            continue
        normalized = _inline_views(line, {})["lifecycle"]
        probe = _strip_declaration_wrappers(normalized)
        if not re.search(
            rf"{STATUS_TOKEN_START}(?:Supersedes|"
            rf"Superseded(?:[ \t_\-\u2010-\u2015]+)by)"
            rf"{STATUS_TOKEN_END}[ \t]*:",
            probe,
            re.IGNORECASE,
        ):
            continue
        canonical = RELATION_METADATA_LINE_RE.match(line)
        if canonical and not canonical.group(1):
            continue
        raise ValueError(
            f"{context}: decorated or noncanonical supersession metadata "
            f"is not allowed: {line.strip()!r}"
        )


RELATION_SCOPE_NEGATION_RE = re.compile(
    r"(?<![^\W_])(?:not|no|none|never|without|non|cannot|"
    r"can['’]t|couldn['’]t|won['’]t|wouldn['’]t|isn['’]t|aren['’]t|"
    r"wasn['’]t|weren['’]t|don['’]t|doesn['’]t|didn['’]t|"
    r"hasn['’]t|haven['’]t|hadn['’]t|mustn['’]t|shouldn['’]t|"
    r"shan['’]t)(?![^\W_])",
    re.IGNORECASE,
)
RELATION_SCOPE_STOPWORDS = frozenset(
    {
        "the", "a", "an", "this", "that", "these", "those",
        "and", "or", "of", "to", "in", "on", "for", "by", "with",
    }
)


def _normalize_partial_relation_scope(
    raw_scope: str, context: str, field: str, *, location: str = "metadata"
):
    """Return a normalized recognized partial-supersession scope or ``None``.

    A partial relation qualifier must be an explicit ``for <scope>`` phrase
    with substantive content and no negation. Arbitrary trailing words (for
    example ``pending``), negated scopes, and empty/skeleton phrases are not
    scope qualifiers and fail closed.
    """
    scope = re.sub(r"^[\s,.;:]+|[\s,.;:]+$", "", raw_scope).strip()
    if not scope:
        return None
    if RELATION_SCOPE_NEGATION_RE.search(scope):
        raise ValueError(
            f"{context}: {field} {location} has a negated or contradictory "
            f"relation scope qualifier: {raw_scope.strip()!r}"
        )
    collapsed = " ".join(scope.split())
    match = re.match(r"^for\s+(.+)$", collapsed, re.IGNORECASE)
    if not match:
        raise ValueError(
            f"{context}: {field} {location} has an unrecognized relation scope "
            f"qualifier (expected 'for <scope>'): {raw_scope.strip()!r}"
        )
    detail = match.group(1).strip()
    words = re.findall(r"[^\W_]+", detail, re.UNICODE)
    if not any(word.casefold() not in RELATION_SCOPE_STOPWORDS for word in words):
        raise ValueError(
            f"{context}: {field} {location} has a meaningless relation scope "
            f"qualifier: {raw_scope.strip()!r}"
        )
    return " ".join(collapsed.casefold().split())


def _strip_relation_target_joins(residual: str) -> str:
    """Strip join words between ADR targets without rewriting scope prose.

    ``ADR-0001 and ADR-0002 for the test boundary`` still has an ``and``
    joining the target list before the scope phrase. Words inside the
    ``for <scope>`` phrase are substantive scope content and must remain
    significant for conflict detection.
    """
    first_for = re.search(r"\bfor\b", residual, re.IGNORECASE)
    boundary = first_for.start() if first_for else len(residual)
    prefix = re.sub(
        r"(?<![^\W_])(?:and|or|then|also|plus)(?![^\W_])",
        " ",
        residual[:boundary],
        flags=re.IGNORECASE,
    )
    return prefix + residual[boundary:]


def _parse_relation_metadata(text: str, context: str):
    """Parse Supersedes/Superseded-by metadata with normalized aliases.

    Explicit opposite-relation clauses (for example ``Supersedes: none;
    superseded-by ADR-0191``) are routed to the relation they name so the
    supersession graph reflects the declared direction; they do not count as
    combining ``none`` with targets for the named field. Declaring ``none``
    for a relation anywhere in the metadata headers forbids naming any ADR
    target for that same relation anywhere else, including routed
    opposite-relation clauses. Partial-supersession qualifiers must be
    recognized ``for <scope>`` phrases and are stored normalized for
    reciprocal comparison. Unicode format characters and compatibility/escape
    variants fail closed. HTML character references are decoded before the
    safe-subset checks, and the declaration view keeps live list-item
    relations while excluding fenced/quoted examples.
    """
    text = html.unescape(text)
    _reject_unicode_format_characters(text, context)
    declaration_source = text
    text = _markdown_declaration_view(text)
    _reject_code_span_declaration_keys(declaration_source, text, context)
    _reject_decorated_relation_metadata(text, context)
    text = _normalize_metadata_text(text)
    values = {"supersedes": [], "superseded_by": []}
    qualifiers = {"supersedes": {}, "superseded_by": {}}
    counts = {"supersedes": 0, "superseded_by": 0}
    declared_none = {"supersedes": False, "superseded_by": False}
    for match in RELATION_METADATA_LINE_RE.finditer(text):
        indent, raw_key, raw_value = match.groups()
        key = (
            "supersedes"
            if raw_key.lower() == "supersedes"
            else "superseded_by"
        )
        counts[key] += 1
        if counts[key] > 1:
            raise ValueError(
                f"{context}: Repeated {raw_key} metadata header"
            )
        if indent:
            raise ValueError(
                f"{context}: Indented {raw_key} metadata header is not allowed"
            )
        value = raw_value.strip()
        if not value:
            raise ValueError(f"{context}: Empty {raw_key} metadata header")

        field_has_none = False
        field_targets = []
        for clause in value.split(";"):
            clause = clause.strip()
            if not clause:
                continue
            if re.match(
                r"^superseded(?:[ \t_\-\u2010-\u2015]+)by\b",
                clause,
                re.IGNORECASE,
            ):
                clause_relation = "superseded_by"
            elif re.match(r"^supersedes\b", clause, re.IGNORECASE):
                clause_relation = "supersedes"
            else:
                clause_relation = key
            clause_targets = [
                target.upper()
                for target in re.findall(r"ADR-\d{4}", clause, re.IGNORECASE)
            ]
            clause_has_none = bool(
                re.search(r"\bnone\b", clause, re.IGNORECASE)
            )
            if clause_has_none and clause_targets:
                raise ValueError(
                    f"{context}: {raw_key} metadata relation clause combines "
                    f"'none' with ADR targets: {clause!r}"
                )
            if clause_has_none:
                declared_none[clause_relation] = True
            if clause_relation == key:
                if clause_has_none:
                    field_has_none = True
                field_targets.extend(clause_targets)
            residual = re.sub(
                r"^(?:superseded(?:[ \t_\-\u2010-\u2015]+)by|supersedes)\b",
                " ",
                clause,
                flags=re.IGNORECASE,
            )
            residual = re.sub(
                r"ADR-\d{4}", " ", residual, flags=re.IGNORECASE
            )
            residual = re.sub(r"\bnone\b", " ", residual, flags=re.IGNORECASE)
            residual = _strip_relation_target_joins(residual)
            if clause_targets:
                scope = _normalize_partial_relation_scope(
                    residual, context, raw_key
                )
                for target in clause_targets:
                    existing = qualifiers[clause_relation].get(target)
                    if target in qualifiers[clause_relation] and existing != scope:
                        raise ValueError(
                            f"{context}: {raw_key} metadata gives conflicting "
                            f"scope qualifiers for {target}"
                        )
                    qualifiers[clause_relation][target] = scope
            values[clause_relation].extend(clause_targets)
        if field_has_none and field_targets:
            raise ValueError(
                f"{context}: {raw_key} metadata combines 'none' with ADR "
                f"targets: {value!r}"
            )
    for relation, relation_label in (
        ("supersedes", "Supersedes"),
        ("superseded_by", "Superseded-by"),
    ):
        if declared_none[relation] and values[relation]:
            raise ValueError(
                f"{context}: {relation_label} metadata declares 'none' but "
                "also names ADR targets across metadata headers: "
                f"{sorted(set(values[relation]))}"
            )
    values["qualifiers"] = qualifiers
    return values


def _indent_columns(whitespace: str) -> int:
    return len(whitespace.expandtabs(4))


def _leading_whitespace(line: str) -> str:
    return line[: len(line) - len(line.lstrip(" \t"))]


def _mask_line(raw: str) -> str:
    return "".join(
        char if char in "\r\n" else " " for char in raw
    )


def _split_line_ending(raw: str):
    body = raw.rstrip("\r\n")
    return body, raw[len(body) :]


def _split_blockquote(line: str):
    match = re.match(
        r"^(?P<prefix>(?:[ ]{0,3}>[ \t]?)+)(?P<rest>.*)$", line
    )
    if not match:
        return 0, line
    return match.group("prefix").count(">"), match.group("rest")


def _fence_opening(text: str):
    match = re.match(
        r"^(?P<indent>[ \t]*)(?P<marker>`{3,}|~{3,})(?P<info>.*)$",
        text,
    )
    if not match:
        return None
    indent = _indent_columns(match.group("indent"))
    marker = match.group("marker")
    info = match.group("info")
    if marker[0] == "`" and "`" in info:
        return None
    return marker[0], len(marker), indent


def _is_fence_closing(text: str, char: str, length: int, max_indent=3) -> bool:
    match = re.match(
        r"^(?P<indent>[ \t]*)(?P<marker>`{3,}|~{3,})(?P<info>.*)$",
        text,
    )
    if not match:
        return False
    if _indent_columns(match.group("indent")) > max_indent:
        return False
    marker = match.group("marker")
    return (
        marker[0] == char
        and len(marker) >= length
        and not match.group("info").strip()
    )


def _list_marker(line: str):
    match = re.match(
        r"^(?P<indent>[ \t]*)(?P<marker>[-+*]|\d+[.)])"
        r"(?P<space>[ \t]+)(?P<rest>.*)$",
        line,
    )
    if not match:
        return None
    indent = _indent_columns(match.group("indent"))
    marker_width = _indent_columns(match.group("marker"))
    space_width = _indent_columns(match.group("space"))
    return {
        "indent": indent,
        "content_indent": indent + marker_width + space_width,
        "marker_width": marker_width,
        "space_width": space_width,
        "rest": match.group("rest"),
    }


def _is_lazy_paragraph_text(content: str) -> bool:
    """Return whether a line continues an open paragraph.

    Custom/type-7 HTML tags and inline HTML cannot interrupt a paragraph, so
    they are paragraph text in this context even though ``_is_block_start``
    conservatively treats them as block-like for other safe-subset decisions.
    """
    if not content.strip():
        return False
    if _html_tag_like_line(content) and _html_block_start(content) is None:
        return True
    return not _is_block_start(content)


def _is_block_start(line: str) -> bool:
    if re.match(r"^[ ]{0,3}#{1,6}(?:[ \t]|$)", line):
        return True
    if re.match(r"^[ ]{0,3}(?:>[ \t]?)", line):
        return True
    if re.match(r"^[ ]{0,3}(?:`{3,}|~{3,})", line):
        return True
    if re.match(r"^[ ]{0,3}(?:[-+*]|\d+[.)])[ \t]+", line):
        return True
    if re.match(
        r"^[ ]{0,3}(?:(?:\*[ \t]*){3,}|(?:-[ \t]*){3,}|(?:_[ \t]*){3,})$",
        line,
    ):
        return True
    if _html_block_start(line) is not None:
        return True
    return _html_tag_like_line(line)


def _html_state_placeholder(body: str, *, is_start: bool, lists) -> str:
    """Return a neutral block-start line for an exact HTML-block line.

    The replacement preserves only real container structure.  HTML text that
    happens to look like a list marker, blockquote, or fence must not change
    the surrounding Markdown state.  On the opening line, container markers
    before the HTML are real; on continuation lines they are not, so only the
    already-open list indentation is retained.
    """
    prefix = ""
    if is_start:
        rest = body
        while True:
            depth, inner = _split_blockquote(rest)
            if depth:
                prefix += rest[: len(rest) - len(inner)]
                rest = inner
                continue
            marker = _list_marker(rest)
            if marker:
                prefix += rest[: len(rest) - len(marker["rest"])]
                rest = marker["rest"]
                continue
            break
        prefix += _leading_whitespace(rest)
    elif lists:
        indent = _indent_columns(_leading_whitespace(body))
        top = lists[-1]
        if indent >= top["content_indent"]:
            prefix = " " * top["content_indent"]
    return prefix + "***"


def _markdown_views(
    text: str,
    *,
    with_definition_continuations: bool = False,
    opaque_html: bool = True,
):
    """Return ``(syntax_text, claim_text)`` for Markdown governance parsing.

    ``syntax_text`` preserves only top-level Markdown structure: fenced code,
    blockquotes, indented code, and list-item contents are blanked while byte
    offsets and line endings are preserved. ``claim_text`` additionally keeps
    top-level prose and list-item content so lifecycle claims outside canonical
    entries can be rejected. Quoted material is masked in both views: a
    blockquote is not a declaration by the document being validated. Unquoted
    lines after a blockquote fence remain live and are checked normally.
    """
    syntax_lines = []
    claim_lines = []
    definition_continuations = set()
    fence = None
    lists = []
    lazy = False
    after_blank = False
    top_quote_lazy = False
    top_paragraph_open = False
    quote_paragraph_open = False
    quote_list_content_indent = None
    html_exact_lines = set()
    html_exact_starts = set()
    html_state_only_lines = set()
    if opaque_html:
        _, _, html_exact_lines, html_exact_starts, html_state_only_lines = (
            _html_ambiguous_definition_lines(
                text, with_fence_opaque=True, with_exact=True
            )
        )

    def starts_paragraph_block(content: str) -> bool:
        if not content.strip():
            return False
        if _fence_opening(content):
            return False
        if _html_tag_like_line(content) and _html_block_start(content) is None:
            if _html_type7_block_start(content):
                return False
        elif _is_block_start(content):
            return False
        if re.match(
            r"^[ ]{0,3}\[((?:\\.|[^\]\\])*)\]:", content
        ):
            return False
        return True

    def is_setext_underline(content: str) -> bool:
        return bool(
            re.match(r"^[ ]{0,3}(?:=+|-+)[ \t]*$", content)
        )

    def is_reference_definition_start(content: str) -> bool:
        return bool(
            re.match(r"^[ ]{0,3}\[((?:\\.|[^\]\\])*)\]:", content)
        )

    def starts_list_item_paragraph(content: str) -> bool:
        while True:
            marker = _list_marker(content)
            if not marker:
                return starts_paragraph_block(content)
            content = marker["rest"]

    def opens_lazy_paragraph(content: str) -> bool:
        content = _strip_blockquote_marker(content)
        while True:
            marker = _list_marker(content)
            if not marker:
                break
            content = marker["rest"]
        if _indent_columns(_leading_whitespace(content)) >= 4:
            return False
        if not content.strip():
            return False
        if _fence_opening(content):
            return False
        if not _is_lazy_paragraph_text(content):
            return False
        if is_reference_definition_start(content):
            return False
        return True

    for line_index, raw in enumerate(text.splitlines(keepends=True)):
        body, ending = _split_line_ending(raw)
        original_body = body

        if line_index in html_exact_lines or line_index in html_state_only_lines:
            # HTML blocks are opaque leaf blocks.  Replace their text with a
            # neutral block start for state-machine purposes, preserving only
            # real container markers.  Exact type-1..6 blocks are masked; the
            # safe subset leaves custom/type-7 contents visible so ambiguous
            # lifecycle text fails closed.
            body = _html_state_placeholder(
                body,
                is_start=line_index in html_exact_starts,
                lists=lists,
            )
            if line_index in html_exact_lines:
                raw = _mask_line(raw)

        if fence is not None:
            scope = fence["scope"]
            if scope == "top":
                syntax_lines.append(_mask_line(raw))
                claim_lines.append(_mask_line(raw))
                if _is_fence_closing(
                    body, fence["char"], fence["length"], max_indent=3
                ):
                    fence = None
                    top_paragraph_open = False
                continue
            if scope == "list":
                if not body.strip():
                    syntax_lines.append(_mask_line(raw))
                    claim_lines.append(_mask_line(raw))
                    continue
                indent = _indent_columns(_leading_whitespace(body))
                if indent < fence["content_indent"]:
                    fence = None
                else:
                    syntax_lines.append(_mask_line(raw))
                    claim_lines.append(_mask_line(raw))
                    if (
                        indent <= fence["content_indent"] + 3
                        and _is_fence_closing(
                            body,
                            fence["char"],
                            fence["length"],
                            max_indent=fence["content_indent"] + 3,
                        )
                    ):
                        fence = None
                    continue
            if scope == "quote":
                depth, inner = _split_blockquote(body)
                if depth >= fence["depth"]:
                    syntax_lines.append(_mask_line(raw))
                    claim_lines.append(_mask_line(raw))
                    if depth == fence["depth"] and _is_fence_closing(
                        inner, fence["char"], fence["length"], max_indent=3
                    ):
                        fence = None
                        quote_paragraph_open = False
                    continue
                fence = None
                quote_paragraph_open = False

        depth, inner = _split_blockquote(body)
        if depth:
            indent = _indent_columns(_leading_whitespace(body))
            while lists and indent < lists[-1]["content_indent"]:
                lists.pop()
            syntax_lines.append(_mask_line(raw))
            claim_lines.append(_mask_line(raw))
            inner_indent = _indent_columns(_leading_whitespace(inner))
            opening = _fence_opening(inner)
            if opening and inner_indent < 4:
                char, length, _ = opening
                fence = {"scope": "quote", "depth": depth, "char": char, "length": length}
                top_quote_lazy = False
                quote_paragraph_open = False
                quote_list_content_indent = None
            else:
                inner_marker = _list_marker(inner)
                if inner_marker:
                    quote_list_content_indent = inner_marker["content_indent"]
                elif (
                    quote_list_content_indent is not None
                    and inner_indent < quote_list_content_indent
                ):
                    quote_list_content_indent = None
                if not inner.strip():
                    quote_paragraph_open = False
                    quote_list_content_indent = None
                elif quote_paragraph_open and is_setext_underline(inner):
                    # The underline closes the paragraph it turns into a
                    # heading; following unquoted/quoted lines are new blocks.
                    quote_paragraph_open = False
                elif quote_paragraph_open:
                    if is_reference_definition_start(inner):
                        # A definition cannot interrupt a quoted paragraph.
                        # Keep it visible to the candidate audit, which will
                        # reject it, instead of resolving it as document-wide
                        # metadata while its title hides a claim.
                        definition_continuations.add(line_index)
                        quote_paragraph_open = True
                    elif _is_lazy_paragraph_text(inner):
                        # Indented code cannot interrupt a paragraph either;
                        # it is a lazy paragraph continuation.
                        quote_paragraph_open = True
                    else:
                        quote_paragraph_open = opens_lazy_paragraph(inner)
                elif is_reference_definition_start(inner):
                    quote_paragraph_open = False
                elif (
                    quote_list_content_indent is not None
                    and quote_list_content_indent
                    <= inner_indent
                    < quote_list_content_indent + 4
                    and _is_lazy_paragraph_text(inner)
                ):
                    # Inside a list item, up to three spaces beyond the
                    # content indent are paragraph text, not indented code.
                    quote_paragraph_open = True
                else:
                    quote_paragraph_open = opens_lazy_paragraph(inner)
                top_quote_lazy = quote_paragraph_open
            lazy = False
            after_blank = False
            top_paragraph_open = False
            continue

        if not body.strip():
            syntax_lines.append(raw)
            claim_lines.append(raw)
            lazy = False
            after_blank = True
            top_quote_lazy = False
            top_paragraph_open = False
            quote_paragraph_open = False
            quote_list_content_indent = None
            if lists:
                lists[-1]["paragraph"] = False
            continue

        indent = _indent_columns(_leading_whitespace(body))
        marker = _list_marker(body)

        if top_quote_lazy:
            if _is_lazy_paragraph_text(original_body):
                syntax_lines.append(_mask_line(raw))
                claim_lines.append(_mask_line(raw))
                definition_continuations.add(line_index)
                lazy = True
                after_blank = False
                top_paragraph_open = False
                continue
            top_quote_lazy = False
            quote_paragraph_open = False
            quote_list_content_indent = None

        if lists:
            top = lists[-1]
            if indent >= top["content_indent"] + 4:
                syntax_lines.append(_mask_line(raw))
                if top.get("paragraph") and not after_blank:
                    # Indented code cannot interrupt a paragraph.  The line
                    # is a lazy paragraph continuation and remains visible to
                    # lifecycle-claim scanning.
                    claim_lines.append(raw)
                    definition_continuations.add(line_index)
                    lazy = True
                else:
                    claim_lines.append(_mask_line(raw))
                    lazy = False
                    top["paragraph"] = False
                after_blank = False
                continue
            if indent < top["content_indent"]:
                if lazy and not after_blank and _is_lazy_paragraph_text(body):
                    syntax_lines.append(_mask_line(raw))
                    claim_lines.append(raw)
                    definition_continuations.add(line_index)
                    lazy = True
                    after_blank = False
                    top_paragraph_open = False
                    continue
                while lists and indent < lists[-1]["content_indent"]:
                    lists.pop()
        elif indent >= 4:
            syntax_lines.append(_mask_line(raw))
            if top_paragraph_open:
                # Indented code cannot interrupt a top-level paragraph.
                claim_lines.append(raw)
                definition_continuations.add(line_index)
            else:
                claim_lines.append(_mask_line(raw))
                top_paragraph_open = False
            lazy = False
            after_blank = False
            continue

        marker = _list_marker(body)
        if marker and (
            (not lists and marker["indent"] <= 3)
            or (lists and marker["indent"] >= lists[-1]["content_indent"])
        ):
            while lists and marker["indent"] < lists[-1]["content_indent"]:
                lists.pop()
            marker["paragraph"] = starts_list_item_paragraph(marker["rest"])
            lists.append(marker)
            syntax_lines.append(_mask_line(raw))
            claim_lines.append(raw)
            lazy = marker["paragraph"]
            after_blank = False
            top_paragraph_open = False
            continue

        if lists:
            top = lists[-1]
            if indent >= top["content_indent"] + 4:
                syntax_lines.append(_mask_line(raw))
                if top.get("paragraph") and not after_blank:
                    claim_lines.append(raw)
                    lazy = True
                else:
                    claim_lines.append(_mask_line(raw))
                    lazy = False
                    top["paragraph"] = False
                after_blank = False
                continue
            if indent >= top["content_indent"]:
                opening = _fence_opening(body)
                if opening:
                    char, length, _ = opening
                    fence = {
                        "scope": "list",
                        "content_indent": top["content_indent"],
                        "char": char,
                        "length": length,
                    }
                    syntax_lines.append(_mask_line(raw))
                    claim_lines.append(_mask_line(raw))
                    lazy = False
                    after_blank = False
                    top["paragraph"] = False
                    continue
                content = body[len(_leading_whitespace(body)) :]
                syntax_lines.append(_mask_line(raw))
                claim_lines.append(raw)
                if top.get("paragraph") and is_setext_underline(content):
                    # A Setext underline turns the open item paragraph into
                    # a heading; following indented lines are real code.
                    top["paragraph"] = False
                    lazy = False
                else:
                    if top.get("paragraph") and _is_lazy_paragraph_text(content):
                        definition_continuations.add(line_index)
                    top["paragraph"] = starts_paragraph_block(content)
                    lazy = top["paragraph"]
                after_blank = False
                continue

        opening = _fence_opening(body)
        if opening and indent <= 3:
            char, length, _ = opening
            fence = {"scope": "top", "char": char, "length": length}
            syntax_lines.append(_mask_line(raw))
            claim_lines.append(_mask_line(raw))
            lazy = False
            after_blank = False
            top_quote_lazy = False
            top_paragraph_open = False
            continue

        syntax_lines.append(raw)
        claim_lines.append(raw)
        lazy = False
        after_blank = False
        top_quote_lazy = False
        quote_paragraph_open = False
        quote_list_content_indent = None
        if top_paragraph_open and is_setext_underline(body):
            top_paragraph_open = False
        elif top_paragraph_open and _is_lazy_paragraph_text(body):
            # A link reference definition cannot interrupt a paragraph; it
            # is lazy paragraph text even though its label looks structural.
            definition_continuations.add(line_index)
            top_paragraph_open = True
        else:
            top_paragraph_open = starts_paragraph_block(body)

    if with_definition_continuations:
        return (
            "".join(syntax_lines),
            "".join(claim_lines),
            definition_continuations,
        )
    return "".join(syntax_lines), "".join(claim_lines)


def _is_backslash_escaped(text: str, index: int) -> bool:
    """Return whether ``text[index]`` has an odd-length backslash prefix."""
    backslashes = 0
    position = index - 1
    while position >= 0 and text[position] == "\\":
        backslashes += 1
        position -= 1
    return backslashes % 2 == 1


def _effective_backtick_run_start(text: str, start: int) -> int:
    """Return the first unescaped backtick in the run beginning at ``start``.

    A backslash escapes the first backtick of a run only when its preceding
    backslash count is odd, matching ``_mask_inline_code_spans_in_block``.
    """
    return start + 1 if _is_backslash_escaped(text, start) else start


def _code_span_closing_run_end(text: str, start: int) -> int:
    """Return the end of a closing code-span delimiter run.

    Backslash escapes are not processed inside code spans.  Normalization has
    already replaced each source backslash-plus-escaped-backtick pair with one
    ``ESCAPED_BACKTICK_MARK``.  The marker therefore represents a literal
    backslash *before* its backtick: its backtick is adjacent only to real
    backticks on its right, and a following marker starts a new run after
    another literal backslash.  Conversely, a real backtick run stops before a
    marker.  Callers compare the complete source-boundary-aware run length
    with the opener and consume wrong-length runs as a whole.

    The marker is meaningful only inside a span: opening scans still start at
    real backticks and never at a marker.
    """
    end = start
    if end < len(text) and text[end] == ESCAPED_BACKTICK_MARK:
        end += 1
        while end < len(text) and text[end] == "`":
            end += 1
        return end
    while end < len(text) and text[end] == "`":
        end += 1
    return end


def _mask_gfm_table_row_code_spans(raw: str) -> str:
    """Mask code spans independently in each GFM table cell of one row.

    GFM splits table rows into cells before inline parsing, so a code span
    cannot cross an unescaped pipe or continue into the next row.  Escaped
    pipes are cell content and remain in the same inline-parsing region.
    """
    body, ending = _split_line_ending(raw)
    chars = list(body)
    boundaries = [
        index
        for index, char in enumerate(body)
        if char == "|" and not _is_backslash_escaped(body, index)
    ]
    start = 0
    for end in [*boundaries, len(body)]:
        segment = body[start:end]
        masked = _mask_inline_code_spans_in_block(segment)
        chars[start:end] = masked
        start = end + 1
    return "".join(chars) + ending


def _mask_inline_code_spans(text: str) -> str:
    """Mask CommonMark code spans within, but never across, block boundaries.

    Code spans are examples, not live governance declarations.  A backtick
    run closes only on a run of the same length; unmatched backticks remain
    literal text and stay visible to the declaration grammar.  A backslash
    escapes the first backtick of a run only when the preceding backslash
    count is odd, so an escaped single backtick cannot hide a declaration.

    Blank lines are not the only block boundaries.  ATX headings, Setext
    headings, list items, thematic breaks, and other block starts close the
    inline-parsing region, so an unmatched backtick in a heading or list item
    cannot mask a declaration on the following line.  Lazy paragraph
    continuations stay in the same region and remain valid multiline spans.

    GFM table rows are split into cells before inline parsing.  Each table
    cell is therefore an independent code-span region; ordinary prose that
    merely contains a pipe is not treated as a table.
    """
    chunks = []
    block = []
    original_lines = text.splitlines(keepends=True)
    # The structural view identifies regions that are not live document
    # content at all (fences, block quotes, indented code, HTML blocks).
    # Treat those lines as hard inline-code boundaries so an unmatched or
    # closing backtick inside an opaque example cannot mask a live declaration
    # after the region.  Lazy/live paragraph lines remain in the same region.
    _, claim_text = _markdown_views(text)
    claim_lines = claim_text.splitlines(keepends=True)
    if len(claim_lines) != len(original_lines):
        claim_lines = original_lines
    _, _, html_exact_lines, html_exact_starts, html_state_only_lines = (
        _html_ambiguous_definition_lines(
            text, with_fence_opaque=True, with_exact=True
        )
    )
    table_lines = set()
    for start, end in _index_table_blocks(original_lines).items():
        table_lines.update(range(start, end))

    def flush_block():
        if block:
            chunks.append(_mask_inline_code_spans_in_block("".join(block)))
            block.clear()

    for line_index, (raw, claim) in enumerate(
        zip(original_lines, claim_lines)
    ):
        body, _ = _split_line_ending(raw)
        claim_body, _ = _split_line_ending(claim)
        if (
            line_index in html_exact_lines
            or line_index in html_state_only_lines
        ):
            # Exact HTML blocks end at their own terminator, not at a blank
            # line.  Keep the line as an isolated inline-parsing region so an
            # unmatched/closing backtick in the HTML cannot mask a live
            # declaration on the following line.  Custom/type-7 contents stay
            # visible but are isolated for the same reason.
            flush_block()
            chunks.append(_mask_inline_code_spans_in_block(raw))
            continue
        if not body.strip():
            flush_block()
            chunks.append(raw)
            continue
        if not claim_body.strip():
            # Opaque Markdown region (code fence/block, block quote, HTML,
            # indented code).  Its bytes are still copied for callers that
            # need structure, but no inline span may cross its boundary.
            flush_block()
            chunks.append(raw)
            continue
        if line_index in table_lines:
            # GFM parses cells before inline content.  A backtick in one cell
            # cannot pair with a backtick in another cell or row.
            flush_block()
            chunks.append(_mask_gfm_table_row_code_spans(raw))
            continue
        indent = _indent_columns(_leading_whitespace(body))
        atx = bool(
            indent <= 3
            and re.match(r"^[ ]{0,3}#{1,6}(?:[ \t]|$)", body)
        )
        setext = bool(
            indent <= 3 and re.match(r"^[ ]{0,3}(?:=+|-+)[ \t]*$", body)
        )
        thematic = bool(
            indent <= 3
            and re.match(
                r"^[ ]{0,3}(?:(?:\*[ \t]*){3,}|(?:-[ \t]*){3,}|"
                r"(?:_[ \t]*){3,})$",
                body,
            )
        )
        block_start = _is_block_start(body)
        if block and (atx or setext or thematic or block_start):
            flush_block()
        block.append(raw)
        if atx or thematic:
            flush_block()
        elif setext and len(block) > 1:
            # The title lines and their Setext underline form one heading.
            # Keep them together for inline parsing, then close the heading.
            flush_block()
    flush_block()
    return "".join(chunks)


def _mask_inline_code_spans_in_block(text: str) -> str:
    chars = list(text)
    length = len(text)

    index = 0
    while index < length:
        if text[index] != "`":
            index += 1
            continue
        run_end = index + 1
        while run_end < length and text[run_end] == "`":
            run_end += 1
        opening_start = _effective_backtick_run_start(text, index)
        if opening_start >= run_end:
            index = run_end
            continue
        delimiter = run_end - opening_start
        # The declaration view has one established escaped-example form:
        # ``\``Status: Superseded\``` is a literal backtick followed by a
        # real delimiter at each end.  Preserve that governed example shape
        # here.  Link-label scanning in ``_code_span_end`` deliberately uses
        # strict CommonMark runs, where the adjacent escaped marker makes the
        # closing run longer and therefore non-matching.
        escaped_example_opener = (
            opening_start > index
            or (
                opening_start > 0
                and text[opening_start - 1] == ESCAPED_BACKTICK_MARK
            )
        )
        search = run_end
        closing = None
        while search < length:
            if text[search] not in {"`", ESCAPED_BACKTICK_MARK}:
                search += 1
                continue
            if escaped_example_opener:
                # Raw declaration text still contains the backslash; the
                # normalized link-scanning view uses the private marker.
                raw_escaped = (
                    text[search] == "`"
                    and _is_backslash_escaped(text, search)
                )
                if text[search] == ESCAPED_BACKTICK_MARK or raw_escaped:
                    real_start = search + 1
                    real_end = real_start
                    while real_end < length and text[real_end] == "`":
                        real_end += 1
                    if (
                        real_end > real_start
                        and real_end - real_start == delimiter
                    ):
                        closing = (search, real_end)
                        break
            close_end = _code_span_closing_run_end(text, search)
            if close_end - search == delimiter:
                closing = (search, close_end)
                break
            search = close_end
        if closing is None:
            index = run_end
            continue
        for position in range(opening_start, closing[1]):
            if chars[position] not in "\r\n":
                chars[position] = " "
        index = closing[1]
    return "".join(chars)


def _markdown_declaration_view(text: str) -> str:
    """Return the live-declaration view of Markdown text.

    Unlike ``syntax_text`` this view keeps list-item content, because a
    lifecycle declaration in a live list item is still a declaration.  Unlike
    ``claim_text`` it replaces list markers with equivalent spaces so the
    metadata grammars see the item content as an indented declaration, and it
    masks fenced code, blockquotes, and indented code inside list items.
    Fenced/quoted examples therefore remain non-declarations while live list
    items, prose, and decorated Status/relation forms stay visible.
    """
    _, claim_text = _markdown_views(text)
    original_lines = text.splitlines(keepends=True)
    claim_lines = claim_text.splitlines(keepends=True)
    if len(original_lines) != len(claim_lines):
        # The views preserve line structure by construction; fail safe if a
        # future change breaks that invariant.
        return claim_text
    # Mask inline code before list markers are replaced with spaces.  Once
    # ``- item`` has become ``  item``, a code span could otherwise continue
    # into the next list item and hide its declaration.  The original text
    # still determines list structure; the masked text supplies output of
    # identical width and line structure.
    masked_lines = _mask_inline_code_spans(text).splitlines(keepends=True)
    if len(masked_lines) != len(original_lines):
        return claim_text
    _, _, html_exact_lines, html_exact_starts, html_state_only_lines = (
        _html_ambiguous_definition_lines(
            text, with_fence_opaque=True, with_exact=True
        )
    )

    output = []
    lists = []
    top_quote_lazy = False
    top_quote_fence = None

    def fence_opening(content):
        if _indent_columns(_leading_whitespace(content)) >= 4:
            return None
        return _fence_opening(content)

    def update_top_quote_state(body):
        """Consume a top-level blockquote line into the lazy/fence state."""
        nonlocal top_quote_lazy, top_quote_fence
        depth, inner = _split_blockquote(body)
        if not depth:
            return False
        if top_quote_fence is not None:
            if depth < top_quote_fence["depth"]:
                top_quote_fence = None
            else:
                if (
                    depth == top_quote_fence["depth"]
                    and _is_fence_closing(
                        inner,
                        top_quote_fence["char"],
                        top_quote_fence["length"],
                        max_indent=3,
                    )
                ):
                    top_quote_fence = None
                top_quote_lazy = False
                return True
        opening = fence_opening(inner)
        if opening:
            char, length, _ = opening
            top_quote_fence = {
                "depth": depth,
                "char": char,
                "length": length,
            }
            top_quote_lazy = False
            return True
        content = _strip_blockquote_marker(inner)
        marker = _list_marker(content)
        if marker:
            content = marker["rest"]
        if (
            not content.strip()
            or not _is_lazy_paragraph_text(content)
            or _indent_columns(_leading_whitespace(content)) >= 4
        ):
            top_quote_lazy = False
        else:
            # A lazy blockquote continuation is possible for paragraph text,
            # including a paragraph inside a quoted list item.  Fences,
            # headings, blank lines, and other block starts end it.
            top_quote_lazy = True
        return True

    def update_list_quote_state(state, inner):
        state["quote"] = True
        opening = fence_opening(inner)
        if opening:
            char, length, _ = opening
            state["quote_fence"] = {
                "char": char,
                "length": length,
            }
            state["quote_lazy"] = False
        else:
            state["quote_fence"] = None
            state["quote_lazy"] = bool(inner.strip()) and _is_lazy_paragraph_text(
                inner
            )

    def emit_list_item(
        masked, body, ending, marker, state, *, force_mask=False
    ):
        rest = marker["rest"]
        prefix_len = len(body) - len(rest)
        depth, inner = _split_blockquote(rest)
        if depth:
            update_list_quote_state(state, inner)
            output.append(_mask_line(original))
            return
        opening = fence_opening(rest)
        if opening:
            char, length, _ = opening
            state["fence"] = {
                "char": char,
                "length": length,
                "content_indent": state["content_indent"],
            }
            output.append(_mask_line(original))
            return
        if force_mask:
            output.append(masked)
            return
        output.append(" " * prefix_len + rest + ending)

    for line_index, (original, claim, masked) in enumerate(
        zip(original_lines, claim_lines, masked_lines)
    ):
        body, ending = _split_line_ending(original)
        claim_body, _ = _split_line_ending(claim)
        opaque_html_line = (
            line_index in html_exact_lines
            or line_index in html_state_only_lines
        )
        if opaque_html_line:
            body = _html_state_placeholder(
                body,
                is_start=line_index in html_exact_starts,
                lists=lists,
            )
            if line_index in html_exact_lines:
                masked = _mask_line(original)
            # Force the structural state machine to consume the neutral
            # placeholder.  Exact HTML is emitted masked; ambiguous
            # custom/type-7 content remains visible to fail closed.
            claim_body = "x"
            top_quote_lazy = False
            top_quote_fence = None
            if lists:
                lists[-1]["fence"] = None
                lists[-1]["quote"] = False
                lists[-1]["quote_lazy"] = False
                lists[-1]["quote_fence"] = None

        if not body.strip():
            output.append(masked)
            top_quote_lazy = False
            top_quote_fence = None
            if lists:
                lists[-1]["quote_lazy"] = False
                lists[-1]["quote_fence"] = None
            continue

        claim_is_masked = not claim_body.strip()
        indent = _indent_columns(_leading_whitespace(body))
        marker = _list_marker(body)

        # List-item fenced code and blockquote fences are masked even when the
        # underlying claim view exposed their opening/closing lines.
        if lists and lists[-1].get("fence"):
            top = lists[-1]
            fence = top["fence"]
            if indent < top["content_indent"]:
                top["fence"] = None
            else:
                if _is_fence_closing(
                    body,
                    fence["char"],
                    fence["length"],
                    max_indent=top["content_indent"] + 3,
                ):
                    top["fence"] = None
                output.append(_mask_line(original))
                continue

        if lists and lists[-1].get("quote_fence"):
            top = lists[-1]
            if indent < top["content_indent"]:
                top["quote_fence"] = None
                top["quote"] = False
                top["quote_lazy"] = False
            else:
                content = body[len(_leading_whitespace(body)):]
                depth, inner = _split_blockquote(content)
                if depth:
                    if _is_fence_closing(
                        inner,
                        top["quote_fence"]["char"],
                        top["quote_fence"]["length"],
                        max_indent=3,
                    ):
                        top["quote_fence"] = None
                        top["quote"] = True
                        top["quote_lazy"] = False
                    output.append(_mask_line(original))
                    continue
                top["quote_fence"] = None
                top["quote"] = False
                top["quote_lazy"] = False

        if claim_is_masked:
            if not lists:
                if not update_top_quote_state(body):
                    top_quote_lazy = False
                    top_quote_fence = None
            output.append(_mask_line(original))
            continue

        while lists and indent < lists[-1]["content_indent"]:
            lists.pop()

        if lists:
            top = lists[-1]
            if indent >= top["content_indent"]:
                if marker and marker["indent"] >= top["content_indent"]:
                    if marker["space_width"] >= 5:
                        output.append(_mask_line(original))
                        continue
                    nested = {
                        "content_indent": marker["content_indent"],
                        "fence": None,
                        "quote": False,
                        "quote_lazy": False,
                        "quote_fence": None,
                    }
                    lists.append(nested)
                    emit_list_item(
                        masked,
                        body,
                        ending,
                        marker,
                        nested,
                        force_mask=opaque_html_line,
                    )
                    continue
                if indent >= top["content_indent"] + 4:
                    if claim_is_masked:
                        output.append(_mask_line(original))
                    else:
                        # Indented code cannot interrupt an open paragraph;
                        # the claim view exposed this as lazy continuation.
                        output.append(masked)
                    continue
                content = body[len(_leading_whitespace(body)):]
                if top.get("quote"):
                    depth, inner = _split_blockquote(content)
                    if depth:
                        update_list_quote_state(top, inner)
                        output.append(_mask_line(original))
                        continue
                    if top.get("quote_lazy") and _is_lazy_paragraph_text(content):
                        output.append(_mask_line(original))
                        continue
                    top["quote"] = False
                    top["quote_lazy"] = False
                    top["quote_fence"] = None
                depth, inner = _split_blockquote(content)
                if depth:
                    update_list_quote_state(top, inner)
                    output.append(_mask_line(original))
                    continue
                opening = fence_opening(content)
                if opening:
                    char, length, _ = opening
                    top["fence"] = {
                        "char": char,
                        "length": length,
                        "content_indent": top["content_indent"],
                    }
                    output.append(_mask_line(original))
                    continue
                output.append(masked)
                continue

        if not lists and top_quote_lazy:
            if indent <= 3 and _is_lazy_paragraph_text(body):
                output.append(_mask_line(original))
                continue
            top_quote_lazy = False

        if marker and marker["indent"] <= 3:
            if marker["space_width"] >= 5:
                output.append(_mask_line(original))
                continue
            state = {
                "content_indent": marker["content_indent"],
                "fence": None,
                "quote": False,
                "quote_lazy": False,
                "quote_fence": None,
            }
            lists.append(state)
            emit_list_item(
                masked,
                body,
                ending,
                marker,
                state,
                force_mask=opaque_html_line,
            )
            continue

        output.append(masked)

    return "".join(output)


HTML_BLOCK_TAGS = frozenset(
    {
        "address", "article", "aside", "base", "basefont", "blockquote",
        "body", "caption", "center", "col", "colgroup", "dd", "details",
        "dialog", "dir", "div", "dl", "dt", "fieldset", "figcaption",
        "figure", "footer", "form", "frame", "frameset", "h1", "h2",
        "h3", "h4", "h5", "h6", "head", "header", "hr", "html",
        "iframe", "legend", "li", "link", "main", "menu", "menuitem",
        "nav", "noframes", "ol", "optgroup", "option", "p", "param",
        "section", "source", "summary", "table", "tbody", "td",
        "tfoot", "th", "thead", "title", "tr", "track", "ul",
    }
)
HTML_RAW_TEXT_TAGS = frozenset({"script", "pre", "style", "textarea"})
HTML_RAW_TEXT_END_RE = re.compile(
    r"</(?:script|pre|style|textarea)>", re.IGNORECASE
)


def _html_block_start(content: str):
    """Return ``(end_kind, terminator, closing_tag)`` for an HTML opener.

    ``end_kind`` is ``blank`` for type-6 HTML, ``until`` for comment,
    declaration, processing, CDATA, and raw-text HTML, and ``closed`` when
    the opener and its terminator are on the same line.  ``None`` means the
    line does not open a CommonMark HTML block.
    """
    if _indent_columns(_leading_whitespace(content)) > 3:
        return None
    stripped = content.lstrip(" ")
    if stripped.startswith("<!--"):
        # ``<!-->`` and ``<!--->`` are abruptly closed comments: the
        # terminator overlaps the opening dashes in CommonMark.
        return ("closed", None, None) if "-->" in stripped else (
            "until", "-->", None
        )
    if stripped.startswith("<?"):
        return ("closed", None, None) if "?>" in stripped else (
            "until", "?>", None
        )
    if stripped.startswith("<![CDATA["):
        return ("closed", None, None) if "]]>" in stripped else (
            "until", "]]>", None
        )
    if re.match(r"^<![A-Z]", stripped):
        return ("closed", None, None) if ">" in stripped[2:] else (
            "until", ">", None
        )
    raw_names = "|".join(
        re.escape(name) for name in sorted(HTML_RAW_TEXT_TAGS)
    )
    raw_tag = re.match(
        rf"^<({raw_names})(?=\s|>|$)", stripped, re.IGNORECASE
    )
    if raw_tag:
        tag = raw_tag.group(1)
        if HTML_RAW_TEXT_END_RE.search(stripped):
            return ("closed", None, None)
        return ("until", None, tag)
    block_tag = re.match(r"^</?([A-Za-z][A-Za-z0-9-]*)(?:[ \t]|/?>|$)", stripped)
    if block_tag and block_tag.group(1).lower() in HTML_BLOCK_TAGS:
        return ("blank", None, None)
    return None


def _html_tag_like_line(content: str) -> bool:
    """Return whether a line starts with an HTML-looking tag.

    Custom/type-7 tags and inline HTML are not CommonMark type-6 block starts,
    but treating them as an ambiguous blank-terminated region is conservative:
    definitions cannot interrupt the resulting block/paragraph and remain
    masked until a blank line.
    """
    if _indent_columns(_leading_whitespace(content)) > 3:
        return False
    return bool(
        re.match(r"^[ ]{0,3}</?[A-Za-z][^>]*>", content)
    )


HTML_ATTRIBUTE_PATTERN = (
    r"""[ \t]+[A-Za-z_:][A-Za-z0-9:._-]*"""
    r"""(?:[ \t]*=[ \t]*(?:[^"'=<>`\x00-\x20]+|'[^']*'|"[^"]*"))?"""
)
HTML_TYPE7_BLOCK_RE = re.compile(
    rf"^[ ]{{0,3}}(?:<[A-Za-z][A-Za-z0-9-]*(?:{HTML_ATTRIBUTE_PATTERN})*"
    rf"[ \t]*/?>|</[A-Za-z][A-Za-z0-9-]*[ \t]*>)[ \t]*$"
)


def _html_type7_block_start(content: str) -> bool:
    """Return whether ``content`` is a complete CommonMark type-7 tag line."""
    return bool(HTML_TYPE7_BLOCK_RE.match(content))


def _paragraph_interrupting_block(
    content: str, *, paragraph_open: bool = False
) -> bool:
    """Return whether a line can interrupt an open Markdown paragraph.

    Setext underlines only have block meaning when a paragraph is open;
    otherwise they are ordinary paragraph text.  Thematic breaks and the
    other block starts can interrupt regardless.
    """
    if re.match(r"^[ ]{0,3}#{1,6}(?:[ \t]|$)", content):
        return True
    if re.match(r"^[ ]{0,3}>", content):
        return True
    if _fence_opening(content) and _indent_columns(
        _leading_whitespace(content)
    ) < 4:
        return True
    if re.match(
        r"^[ ]{0,3}(?:(?:\*[ \t]*){3,}|(?:-[ \t]*){3,}|(?:_[ \t]*){3,})$",
        content,
    ):
        return True
    if re.match(r"^[ ]{0,3}(?:[-+*]|\d+[.)])[ \t]+", content):
        return True
    if re.match(r"^[ ]{0,3}(?:=+|-+)[ \t]*$", content):
        return paragraph_open
    return _html_block_start(content) is not None


def _container_definition_candidate(body: str) -> bool:
    content = _strip_blockquote_marker(body)
    while True:
        marker = _list_marker(content)
        if not marker:
            break
        content = marker["rest"]
    return bool(re.match(r"^[ \t]*\[((?:\\.|[^\]\\])*)\]:", content))


def _html_terminator_present(html_scope, content: str) -> bool:
    if html_scope["closing_tag"]:
        # CommonMark type-1 HTML blocks end at the first line containing
        # any raw-text end tag, not only the tag that opened the block.
        return bool(HTML_RAW_TEXT_END_RE.search(content))
    return html_scope["terminator"] in content


def _html_ambiguous_definition_lines(
    text: str, *, with_fence_opaque: bool = False, with_exact: bool = False
):
    """Return lines that cannot contain live reference definitions.

    Exact CommonMark HTML blocks are masked according to their terminator.
    Custom/type-7/inline-tag regions are treated as ambiguous blank-terminated
    blocks, while a later exact type-6 or terminator-delimited HTML opener
    supersedes that conservative region.  Fenced and indented code do not open
    HTML.  Masking a definition candidate makes the candidate audit reject it
    rather than allowing its title or destination to become document-wide
    metadata.
    """
    ambiguous = set()
    fence_opaque = set()
    exact = set()
    exact_start = set()
    state_only = set()
    html_scope = None
    fence = None
    list_containers = []
    last_paragraph_key = None

    def scope_for(
        container, depth, content_indent, html_start, *, parent_pseudo=False
    ):
        end_kind, terminator, closing_tag = html_start
        return {
            "container": container,
            "depth": depth,
            "content_indent": content_indent,
            "end_kind": end_kind,
            "terminator": terminator,
            "closing_tag": closing_tag,
            "pseudo": False,
            "parent_pseudo": parent_pseudo,
        }

    def pseudo_scope(container, depth, content_indent, *, block=False):
        return {
            "container": container,
            "depth": depth,
            "content_indent": content_indent,
            "end_kind": "blank",
            "terminator": None,
            "closing_tag": None,
            "pseudo": True,
            "pseudo_block": block,
            "parent_pseudo": False,
        }

    def marker_chain(marker, line_index):
        """Return all nested list markers on one physical line.

        A line such as ``- - item`` opens two list containers.  Tracking only
        the outer marker makes an HTML block in the inner item appear to
        survive after the inner list has ended.
        """
        chain = []
        base = 0
        current = marker
        level = 0
        while current is not None:
            absolute = dict(current)
            absolute["indent"] = base + current["indent"]
            absolute["content_indent"] = base + current["content_indent"]
            absolute["item_id"] = (line_index, level)
            chain.append(absolute)
            base = absolute["content_indent"]
            current = _list_marker(current["rest"])
            level += 1
        return chain

    for line_index, raw in enumerate(text.splitlines(keepends=True)):
        body, _ = _split_line_ending(raw)
        if not body.strip():
            last_paragraph_key = None
            if html_scope is not None:
                if html_scope["end_kind"] in {"blank", "closed"}:
                    html_scope = None
                elif html_scope["container"] == "quote":
                    html_scope = None
                else:
                    if html_scope.get("parent_pseudo"):
                        html_scope["parent_pseudo"] = False
                    ambiguous.add(line_index)
                    fence_opaque.add(line_index)
                    continue
            continue

        if html_scope is not None:
            container = html_scope["container"]
            belongs = False
            content = body
            inner = body
            marker = None
            if container == "top":
                belongs = True
            elif container == "quote":
                depth, inner = _split_blockquote(body)
                if depth >= html_scope["depth"]:
                    content = inner
                    if not inner.strip():
                        if html_scope["end_kind"] != "until":
                            ambiguous.add(line_index)
                            if not html_scope.get("pseudo"):
                                fence_opaque.add(line_index)
                            html_scope = None
                            continue
                        if html_scope.get("parent_pseudo"):
                            html_scope["parent_pseudo"] = False
                    belongs = True
                else:
                    html_scope = None
            else:
                indent = _indent_columns(_leading_whitespace(body))
                if indent >= html_scope["content_indent"]:
                    marker = _list_marker(body)
                    content = marker["rest"] if marker else body
                    belongs = True
                else:
                    html_scope = None
            if (
                belongs
                and html_scope.get("pseudo")
                and not html_scope.get("pseudo_block")
            ):
                # A custom/inline-tag region that began in paragraph text is
                # still a paragraph: real block starts can interrupt it.  End
                # the conservative region and reprocess this line normally so
                # its list/quote/HTML structure is not lost.
                probe = marker["rest"] if marker else content
                if _paragraph_interrupting_block(
                    content, paragraph_open=True
                ) or (
                    marker
                    and _paragraph_interrupting_block(
                        probe, paragraph_open=True
                    )
                ):
                    html_scope = None
                    belongs = False
            if belongs:
                if not (
                    html_scope.get("pseudo")
                    and not html_scope.get("pseudo_block")
                ):
                    last_paragraph_key = None
                # A custom/inline-tag region that began in paragraph text
                # remains a paragraph; preserve its lazy-continuation key.
                ambiguous.add(line_index)
                if not html_scope.get("pseudo"):
                    fence_opaque.add(line_index)
                    exact.add(line_index)
                elif html_scope.get("pseudo_block"):
                    # A complete type-7 tag at a block boundary starts a real
                    # CommonMark HTML block.  Its structure is opaque to the
                    # safe subset, but lifecycle text inside remains visible
                    # so an ambiguous custom/type-7 region fails closed.
                    state_only.add(line_index)
                if html_scope["end_kind"] == "until":
                    if _html_terminator_present(html_scope, content):
                        restore_pseudo = html_scope.get("parent_pseudo")
                        container_state = (
                            html_scope["container"],
                            html_scope["depth"],
                            html_scope["content_indent"],
                        )
                        html_scope = None
                        if restore_pseudo:
                            html_scope = pseudo_scope(*container_state)
                    continue
                if html_scope["end_kind"] == "closed":
                    html_scope = None
                    continue

                # A conservative custom/type-7 region can still be
                # interrupted by an exact HTML block start.  Type-6 blocks
                # end at the same blank line; terminator-delimited blocks may
                # legitimately outlive it and must stay masked.
                if html_scope.get("pseudo"):
                    if html_scope.get("pseudo_block"):
                        # A real type-7 block owns its nonblank contents;
                        # tag-looking lines inside it are text, not new
                        # HTML block starts.
                        continue
                    nested = _html_block_start(content)
                    if nested is None and leaf_marker:
                        nested = _html_block_start(leaf_marker["rest"])
                    if nested is not None:
                        if nested[0] == "closed":
                            # Keep the ambiguous region: an exact one-line
                            # block may end a paragraph, but it may also be
                            # content of a real type-7 HTML block.
                            continue
                        html_scope = scope_for(
                            container,
                            html_scope["depth"],
                            html_scope["content_indent"],
                            nested,
                            parent_pseudo=nested[0] == "until",
                        )
                        continue
                continue

        depth, inner = _split_blockquote(body)
        content = inner if depth else body
        indent = _indent_columns(_leading_whitespace(body))
        marker = _list_marker(content)
        fence_probe = marker["rest"] if marker else content
        if fence is not None:
            # A fenced block belongs to the blockquote/list container in
            # which it opened.  A line outside that container ends the fence
            # before it is interpreted; it must not leave the scanner blind
            # to live HTML/definitions after the container.
            leaves_quote = depth < fence.get("quote_depth", 0)
            leaves_list = (
                fence.get("list_indent") is not None
                and indent < fence["list_indent"]
            )
            if leaves_quote or leaves_list:
                fence = None
                last_paragraph_key = None
            else:
                last_paragraph_key = None
                closes = depth == fence.get("quote_depth", 0)
                candidate = inner if depth else body
                if closes and fence.get("list_indent") is not None:
                    closes = indent >= fence["list_indent"]
                if closes and _is_fence_closing(
                    candidate,
                    fence["char"],
                    fence["length"],
                    max_indent=(
                        fence["list_indent"] + 3
                        if fence.get("list_indent") is not None
                        else 3
                    ),
                ):
                    fence = None
                continue

        if (
            not depth
            and last_paragraph_key is not None
            and last_paragraph_key[0] == "quote"
            and _is_lazy_paragraph_text(body)
        ):
            # An unquoted line can lazily continue a blockquote paragraph.
            # It is not a type-7/HTML block start; keep the quote paragraph
            # open so a following real HTML block is recognized at top level.
            ambiguous.add(line_index)
            continue

        # A line indented under an open list belongs to that list even when
        # it has no new marker.  A less-indented line can still be a lazy
        # paragraph continuation of the open item; CommonMark only ends the
        # item when a real block start interrupts that paragraph.  Remember
        # the container so an HTML block that starts on such a line ends when
        # the list ends; otherwise a top-level declaration after the list
        # could be mistaken for HTML content and hidden from governance
        # checks.
        lazy_list_continuation = False
        leaf_marker = marker
        if (
            list_containers
            and not depth
            and indent < list_containers[-1]["content_indent"]
        ):
            top_item = list_containers[-1]
            top_key = ("list-item", top_item.get("item_id", line_index))
            if (
                last_paragraph_key == top_key
                and not _paragraph_interrupting_block(
                    content, paragraph_open=True
                )
            ):
                lazy_list_continuation = True
        if not lazy_list_continuation:
            while (
                list_containers
                and indent < list_containers[-1]["content_indent"]
            ):
                list_containers.pop()
        if depth:
            container = "quote"
            container_indent = 0
        elif lazy_list_continuation:
            container = "list"
            container_indent = list_containers[-1]["content_indent"]
        else:
            if marker and (
                (not list_containers and marker["indent"] <= 3)
                or (
                    list_containers
                    and marker["indent"]
                    >= list_containers[-1]["content_indent"]
                )
            ):
                while (
                    list_containers
                    and marker["indent"]
                    < list_containers[-1]["content_indent"]
                ):
                    list_containers.pop()
                chain = marker_chain(marker, line_index)
                while (
                    list_containers
                    and chain[0]["indent"]
                    < list_containers[-1]["content_indent"]
                ):
                    list_containers.pop()
                list_containers.extend(chain)
                leaf_marker = chain[-1]
                container = "list"
                container_indent = leaf_marker["content_indent"]
            elif (
                list_containers
                and indent >= list_containers[-1]["content_indent"]
            ):
                container = "list"
                container_indent = list_containers[-1]["content_indent"]
            else:
                container = "top"
                container_indent = 0

        if container == "quote":
            container_key = ("quote", depth)
        elif container == "list" and list_containers:
            container_key = (
                "list-item",
                list_containers[-1].get("item_id", line_index),
            )
        else:
            container_key = ("top",)
        continues_paragraph = last_paragraph_key == container_key

        if leaf_marker is not None:
            fence_probe = leaf_marker["rest"]
        opening = _fence_opening(fence_probe)
        if opening and _indent_columns(_leading_whitespace(fence_probe)) < 4:
            char, length, _ = opening
            fence = {
                "char": char,
                "length": length,
                "quote_depth": depth,
                "list_indent": (
                    container_indent if container == "list" else None
                ),
            }
            last_paragraph_key = None
            continue
        if container == "top" and _indent_columns(
            _leading_whitespace(content)
        ) >= 4:
            if not continues_paragraph:
                last_paragraph_key = None
            continue
        if container == "list" and indent >= container_indent + 4:
            if not continues_paragraph:
                last_paragraph_key = None
            continue

        block_probe = content
        if (
            container == "list"
            and marker is None
            and indent >= container_indent
        ):
            # HTML/indented-code decisions inside a list item are relative to
            # the item's content indent, not to the document margin.
            block_probe = content[len(_leading_whitespace(content)) :]
        tag_probe = leaf_marker["rest"] if leaf_marker else block_probe
        html_start = _html_block_start(block_probe)
        if html_start is None and leaf_marker:
            html_start = _html_block_start(leaf_marker["rest"])
        if html_start is not None:
            last_paragraph_key = None
            if html_start[0] == "closed":
                ambiguous.add(line_index)
                exact.add(line_index)
                exact_start.add(line_index)
                continue
            fence_opaque.add(line_index)
            exact.add(line_index)
            exact_start.add(line_index)
            html_scope = scope_for(
                container,
                depth,
                container_indent,
                html_start,
            )
        elif _html_tag_like_line(tag_probe):
            is_type7_block = (
                (marker is not None or not continues_paragraph)
                and _html_type7_block_start(tag_probe)
            )
            html_scope = pseudo_scope(
                container,
                depth,
                container_indent,
                block=is_type7_block,
            )
            if is_type7_block:
                last_paragraph_key = None
                state_only.add(line_index)
                exact_start.add(line_index)
            else:
                last_paragraph_key = container_key
        else:
            child = tag_probe
            if marker is not None:
                # A new list item starts a fresh block even when its content
                # looks like a continuation of the previous item.
                if not child.strip():
                    last_paragraph_key = None
                elif (
                    _paragraph_interrupting_block(child)
                    or re.match(r"^[ ]{0,3}\[[^\]]+\]:", child)
                    or _html_type7_block_start(child)
                ):
                    last_paragraph_key = None
                else:
                    last_paragraph_key = container_key
            elif (
                container == "quote"
                and _indent_columns(_leading_whitespace(inner)) >= 4
                and not continues_paragraph
            ):
                # Indented code in a quote is not a paragraph and cannot
                # support an unquoted lazy continuation.
                last_paragraph_key = None
            elif not child.strip():
                last_paragraph_key = None
            elif _paragraph_interrupting_block(
                child, paragraph_open=continues_paragraph
            ):
                last_paragraph_key = None
            elif (
                not continues_paragraph
                and re.match(r"^[ ]{0,3}\[[^\]]+\]:", child)
            ):
                # A link reference definition is a leaf block, not paragraph
                # text, so a following type-7/custom tag starts a new block.
                last_paragraph_key = None
            else:
                last_paragraph_key = container_key
            continue
        ambiguous.add(line_index)
    if with_exact:
        return ambiguous, fence_opaque, exact, exact_start, state_only
    if with_fence_opaque:
        return ambiguous, fence_opaque
    return ambiguous


def _reference_definition_view(text: str) -> str:
    """Return text with container markers removed and code masked.

    Link reference definitions are document-wide in CommonMark, including when
    they appear inside blockquotes or list items. Fenced and indented code are
    not definitions and remain masked. A definition-looking line that is a
    lazy paragraph continuation is not a CommonMark definition and is masked
    here too; the candidate audit then rejects it as unsupported rather than
    allowing it to hide a lifecycle claim or resolve a link.
    """
    _, _, definition_continuations = _markdown_views(
        text, with_definition_continuations=True
    )
    html_ambiguous, html_fence_opaque = _html_ambiguous_definition_lines(
        text, with_fence_opaque=True
    )
    definition_continuations = definition_continuations | html_ambiguous
    lines = []
    fence = None
    for line_index, raw in enumerate(text.splitlines(keepends=True)):
        body, ending = _split_line_ending(raw)
        depth, inner = _split_blockquote(body)
        candidate = inner if depth else body
        marker = _list_marker(candidate)
        fence_probe = marker["rest"] if marker else candidate
        masked = line_index in definition_continuations

        if fence is not None:
            # Update fence state even when the line is otherwise masked; an
            # HTML/lazy mask must not make a later fenced definition visible.
            lines.append(_mask_line(raw))
            if fence.get("broken"):
                continue
            if depth < fence["quote_depth"]:
                fence["broken"] = True
                continue
            closes = depth == fence["quote_depth"]
            if closes and fence["list_indent"] is not None:
                closes = _indent_columns(_leading_whitespace(candidate)) >= fence[
                    "list_indent"
                ]
                if not closes:
                    fence["broken"] = True
                    continue
            if closes:
                closes = _is_fence_closing(
                    candidate,
                    fence["char"],
                    fence["length"],
                    max_indent=(
                        fence["list_indent"] + 3
                        if fence["list_indent"] is not None
                        else 3
                    ),
                )
            if closes:
                fence = None
            continue

        if masked:
            opening = (
                None
                if line_index in html_fence_opaque
                else _fence_opening(fence_probe)
            )
            if opening:
                char, length, _ = opening
                fence = {
                    "char": char,
                    "length": length,
                    "quote_depth": depth,
                    "list_indent": (
                        marker["content_indent"] if marker else None
                    ),
                }
            lines.append(_mask_line(raw))
            continue

        opening = _fence_opening(fence_probe)
        if opening:
            char, length, _ = opening
            fence = {
                "char": char,
                "length": length,
                "quote_depth": depth,
                "list_indent": marker["content_indent"] if marker else None,
            }
            lines.append(_mask_line(raw))
            continue
        content = marker["rest"] if marker else candidate
        if _indent_columns(_leading_whitespace(content)) >= 4:
            lines.append(_mask_line(raw))
            continue
        lines.append(content + ending)
    return "".join(lines)


def parse_adr_file(path: pathlib.Path):
    text = path.read_text(encoding="utf-8")
    filename = path.name
    syntax_text, _ = _markdown_views(text)

    # Check filename format: ADR-XXXX-description.md
    fn_match = re.fullmatch(r"ADR-(\d{4})-(.+)\.md", filename)
    if not fn_match:
        raise ValueError(f"Invalid ADR filename format: {filename} (expected ADR-XXXX-description.md)")

    number = fn_match.group(1)
    adr_id = f"ADR-{number}"

    # Heading check
    heading_m = re.search(r"^#\s+(ADR-\d{4})\b(?:[:\s—-]+(.*))?$", syntax_text, re.MULTILINE)
    if not heading_m:
        raise ValueError(f"{filename}: Top heading must start with '# ADR-XXXX'")
    heading_id = heading_m.group(1)
    if heading_id != adr_id:
        raise ValueError(f"{filename}: Heading ID {heading_id} does not match filename ID {adr_id}")
    heading_title = heading_m.group(2).strip() if heading_m.group(2) else ""

    # Status check. Collect header and section forms (including indented,
    # empty, and duplicate headings) so mixed or repeated metadata cannot hide
    # a conflicting declaration.
    raw_status = _parse_status_declaration(text, filename)
    if raw_status is None:
        raise ValueError(f"{filename}: Missing Status metadata header")

    first_word = _first_status_word(raw_status)
    if first_word not in ALLOWED_STATUSES:
        raise ValueError(f"{filename}: Invalid status '{raw_status}' (must begin with one of {ALLOWED_STATUSES})")

    # Date check
    date_m = re.search(r"^Date:\s*(.+)$", syntax_text, re.MULTILINE | re.IGNORECASE)
    date = date_m.group(1).strip() if date_m else ""

    # Supersession metadata. Hyphen, underscore, and space aliases normalize to
    # the same key so a duplicate declaration cannot hide behind a spelling
    # variant. Relation values may contain prose and explicit opposite-relation
    # clauses, but `none` cannot be combined with real targets for the field.
    relation_values = _parse_relation_metadata(text, filename)
    supersedes = relation_values["supersedes"]
    superseded_by = relation_values["superseded_by"]
    relation_qualifiers = relation_values["qualifiers"]

    # Affected services check
    aff_m = re.search(r"^(Affected services?|Affected-services?|Services?|Components?|Scope):\s*(.+)$", syntax_text, re.MULTILINE | re.IGNORECASE)
    if not aff_m or not aff_m.group(2).strip():
        raise ValueError(f"{filename}: Missing or empty Affected-services metadata")
    affected_services = [s.strip() for s in aff_m.group(2).split(",") if s.strip()]

    return {
        "id": adr_id,
        "number": number,
        "filename": filename,
        "path": path,
        "title": heading_title,
        "status_raw": raw_status,
        "status": first_word.capitalize(),
        "date": date,
        "supersedes": supersedes,
        "superseded_by": superseded_by,
        "relation_qualifiers": relation_qualifiers,
        "affected_services": affected_services,
        "text": text,
    }


STATUS_PARTIAL_FOR_BY_RE = re.compile(
    r"superseded\s+for\s+(?P<scope>[^;,\n]+?)\s+by\s+"
    r"(?P<target>ADR-\d{4})\b",
    re.IGNORECASE,
)
STATUS_SUPERSESSION_WORD_RE = re.compile(
    r"\bsupersed(?:ed|es|ing)\b", re.IGNORECASE
)
ALTERNATE_RELATION_VERB_RE = re.compile(
    r"\b(?:clarif(?:y|ies|ied|ying)|amend(?:s|ed|ing)?)\b",
    re.IGNORECASE,
)


def _parse_status_partial_supersession(status_text: str, context: str):
    """Parse accepted-partial supersession wording from Status metadata.

    Accepted partial supersession prose must assert non-negated partial
    supersession with a recognized scope phrase and explicit successor using
    the supported ``superseded for <scope> by ADR-xxxx`` form, for example
    ``Accepted historical ...; superseded for Early Access governance by
    ADR-0191``. The ``superseded by`` status form is rejected earlier by the
    status grammar, which requires relation metadata in the
    Supersedes/Superseded-by fields. A bare ``superseded`` word, a negated
    occurrence, or a successor without recognized scope wording fails closed.
    Returns a map of successor ADR id to normalized scope.
    """
    normalized = _inline_views(status_text, {})["lifecycle"]
    scopes = {}
    for word_match in STATUS_SUPERSESSION_WORD_RE.finditer(normalized):
        if word_match.group(0).casefold() != "superseded":
            raise ValueError(
                f"{context}: Status metadata uses unsupported supersession "
                f"wording {word_match.group(0)!r} on a partially superseded "
                "record"
            )
        if _has_negated_lifecycle_prefix(normalized, word_match.start()):
            raise ValueError(
                f"{context}: Status metadata contradicts Superseded-by "
                "metadata with negated or uncertain supersession wording"
            )
        matched = STATUS_PARTIAL_FOR_BY_RE.match(
            normalized, word_match.start()
        )
        if matched is None:
            raise ValueError(
                f"{context}: Status metadata supersession wording requires "
                "recognized partial scope "
                "('superseded for <scope> by ADR-xxxx')"
            )
        target = matched.group("target").upper()
        tail_start = matched.end()
        next_semicolon = normalized.find(";", tail_start)
        tail_end = next_semicolon if next_semicolon != -1 else len(normalized)
        trailing = normalized[tail_start:tail_end]
        if re.search(r"[^\W_]", trailing, re.UNICODE):
            raise ValueError(
                f"{context}: Status metadata has unrecognized trailing "
                "qualifier after partial-supersession target: "
                f"{trailing.strip()!r}"
            )
        raw_scope = matched.group("scope")
        if "by" in raw_scope.casefold().split():
            raise ValueError(
                f"{context}: Status metadata has ambiguous partial "
                "supersession scope wording"
            )
        scope = _normalize_partial_relation_scope(
            "for " + raw_scope.strip(),
            context,
            "Status",
        )
        if not scope:
            raise ValueError(
                f"{context}: Status metadata supersession requires a "
                "non-empty recognized partial scope"
            )
        existing = scopes.get(target)
        if existing is not None and existing != scope:
            raise ValueError(
                f"{context}: Status metadata gives conflicting partial "
                f"supersession scopes for {target}"
            )
        scopes[target] = scope
    return scopes


def _reject_contradictory_alternate_relation_verbs(
    text: str, rec: dict, context: str, label: str
) -> None:
    """Reject clarifies/amends phrasing that contradicts declared supersession.

    Existing non-superseding amendment prose remains valid. The check fails
    closed only when a live alternate relation verb in the same clause names
    an ADR that this record declares as Supersedes or Superseded-by, such as
    ``clarifies ADR-0057`` on a record whose metadata says it supersedes
    ADR-0057.
    """
    supersession_targets = set(rec.get("supersedes", [])) | set(
        rec.get("superseded_by", [])
    )
    if not supersession_targets:
        return
    _, claim_text = _markdown_views(text)
    for line in claim_text.splitlines():
        if not line.strip():
            continue
        normalized = _inline_views(line, {})["lifecycle"]
        for match in ALTERNATE_RELATION_VERB_RE.finditer(normalized):
            if _has_negated_lifecycle_prefix(normalized, match.start()):
                continue
            clause_start = (
                max(
                    normalized.rfind(mark, 0, match.start())
                    for mark in ".!?;\n"
                )
                + 1
            )
            endings = [
                index
                for mark in ".!?;\n"
                if (index := normalized.find(mark, match.end())) != -1
            ]
            clause_end = min(endings) if endings else len(normalized)
            clause = normalized[clause_start:clause_end]
            for target in re.findall(
                r"ADR-\d{4}", clause, re.IGNORECASE
            ):
                target = target.upper()
                if target in supersession_targets:
                    raise ValueError(
                        f"{context}: {label} uses alternate relation verb "
                        f"{match.group(0)!r} for {target}, contradicting "
                        "declared supersession metadata"
                    )


def validate_adr_dir(adr_dir: pathlib.Path):
    adr_files = sorted(list(adr_dir.glob("ADR-*.md")))
    if not adr_files:
        raise ValueError(f"No ADR files found in {adr_dir}")

    records = {}

    for path in adr_files:
        if path.is_symlink() or not path.is_file():
            raise ValueError(
                f"ADR path must be a canonical regular file, not a symlink or "
                f"non-file: {path.name}"
            )
        rec = parse_adr_file(path)
        adr_id = rec["id"]
        if adr_id in records:
            raise ValueError(f"Duplicate ADR number detected: {adr_id} ({path.name} and {records[adr_id]['filename']})")
        records[adr_id] = rec

    # Validate supersession links and cycles
    for adr_id, rec in records.items():
        _reject_conflicting_bare_relation_declarations(
            rec["text"], rec, records, rec["path"]
        )
        _reject_contradictory_alternate_relation_verbs(
            rec["text"], rec, rec["filename"], "ADR body"
        )
        for target in rec["supersedes"]:
            if target not in records:
                raise ValueError(f"{rec['filename']}: Supersedes link points to non-existent ADR '{target}'")
        for target in rec["superseded_by"]:
            if target not in records:
                raise ValueError(f"{rec['filename']}: Superseded-by link points to non-existent ADR '{target}'")

        if rec["status"] == "Superseded" and not rec["superseded_by"]:
            raise ValueError(f"{rec['filename']}: Status is Superseded but Superseded-by metadata is empty")

        if rec["status"] == "Superseded":
            # A fully Superseded record cannot simultaneously carry qualified
            # partial-supersession scope metadata in either relation direction:
            # its primary lifecycle already states full supersession rather
            # than a scoped partial supersession.
            scoped_relations = {
                relation: {
                    target: scope
                    for target, scope in rec["relation_qualifiers"][
                        relation
                    ].items()
                    if scope is not None
                }
                for relation in ("supersedes", "superseded_by")
            }
            scoped_relations = {
                relation: scopes
                for relation, scopes in scoped_relations.items()
                if scopes
            }
            if scoped_relations:
                raise ValueError(
                    f"{rec['filename']}: Status Superseded cannot declare "
                    "qualified partial-supersession metadata: "
                    f"{scoped_relations}"
                )

        if rec["superseded_by"] and rec["status"] != "Superseded":
            # A qualified partial supersession may retain Accepted status, but
            # each Superseded-by target must carry a recognized non-negated
            # ``for <scope>`` qualifier. If Status prose also asserts
            # supersession, it must use the same recognized partial scope and
            # name exactly the declared successor(s) rather than negated or
            # meaningless wording.
            metadata_scopes = rec["relation_qualifiers"]["superseded_by"]
            if not all(metadata_scopes.get(target) for target in rec["superseded_by"]):
                raise ValueError(
                    f"{rec['filename']}: Superseded-by metadata declares "
                    f"{rec['superseded_by']} on an accepted record without "
                    "recognized partial-supersession scope qualifiers"
                )
            status_scopes = _parse_status_partial_supersession(
                rec["status_raw"], rec["filename"]
            )
            if status_scopes:
                if set(status_scopes) != set(rec["superseded_by"]):
                    raise ValueError(
                        f"{rec['filename']}: Status metadata partial-"
                        f"supersession targets {sorted(status_scopes)} do not "
                        f"match Superseded-by metadata {rec['superseded_by']}"
                    )
                for target, status_scope in status_scopes.items():
                    if metadata_scopes.get(target) != status_scope:
                        raise ValueError(
                            f"{rec['filename']}: Status metadata partial-"
                            f"supersession scope {status_scope!r} for {target} "
                            f"does not match Superseded-by metadata scope "
                            f"{metadata_scopes.get(target)!r}"
                        )

    # Supersession declarations are reciprocal: a successor's Supersedes
    # target must point back through the predecessor's Superseded-by field,
    # and every Superseded-by target must declare the forward Supersedes edge.
    # Fail closed instead of allowing either side to silently drift.
    for adr_id, rec in records.items():
        for target in rec["supersedes"]:
            target_rec = records[target]
            if adr_id not in target_rec["superseded_by"]:
                raise ValueError(
                    f"{rec['filename']}: Supersedes {target} but "
                    f"{target_rec['filename']} Superseded-by metadata is "
                    f"{target_rec['superseded_by'] or 'none'}"
                )
            source_scope = rec["relation_qualifiers"]["supersedes"].get(target)
            target_scope = target_rec["relation_qualifiers"][
                "superseded_by"
            ].get(adr_id)
            if source_scope != target_scope:
                raise ValueError(
                    f"{rec['filename']}: Supersedes {target} scope qualifier "
                    f"{source_scope!r} conflicts with "
                    f"{target_rec['filename']} Superseded-by scope qualifier "
                    f"{target_scope!r}"
                )
        for target in rec["superseded_by"]:
            target_rec = records[target]
            if adr_id not in target_rec["supersedes"]:
                raise ValueError(
                    f"{rec['filename']}: Superseded-by {target} but "
                    f"{target_rec['filename']} Supersedes metadata is "
                    f"{target_rec['supersedes'] or 'none'}"
                )

    # Cycle detection follows the canonical forward relation only.  The
    # metadata is reciprocal: a successor declares ``Supersedes: ADR-xxxx``
    # while the predecessor records ``Superseded-by: ADR-yyyy``.  Traversing
    # both fields treats every valid reciprocal pair as a false cycle.
    visited = set()

    def visit(adr_id, stack):
        if adr_id in stack:
            cycle = " -> ".join(stack[stack.index(adr_id) :] + [adr_id])
            raise ValueError(f"ADR supersession cycle detected: {cycle}")
        if adr_id in visited:
            return
        stack.append(adr_id)
        for target in records[adr_id]["supersedes"]:
            visit(target, stack)
        stack.pop()
        visited.add(adr_id)

    for adr_id in records:
        visit(adr_id, [])

    return records


def generate_adr_index_table(records: dict) -> str:
    lines = [
        "## ADR index",
        "",
        "| ADR | Subject | Status | Affected Services |",
        "| --- | --- | --- | --- |",
    ]
    for adr_id, rec in sorted(records.items()):
        title = rec["title"].replace("|", "\\|")
        status = rec["status"]
        services = ", ".join(rec["affected_services"])
        link = f"[{rec['id']}]({rec['filename']})"
        lines.append(f"| {link} | {title} | {status} | {services} |")
    return "\n".join(lines)


STATUS_WORD_RE = re.compile(
    rf"{STATUS_TOKEN_START}({STATUS_WORD_PATTERN}){STATUS_TOKEN_END}",
    re.IGNORECASE,
)
RELATION_RE = re.compile(
    rf"{STATUS_TOKEN_START}(?:"
    rf"(?P<keyword>superseded(?:[\s_\-\u2010-\u2015]+)by|supersedes)"
    rf"|(?P<active_supersede>(?:do|does)[\s_\-\u2010-\u2015]+"
    rf"(?:[^\W_]+[\s_\-\u2010-\u2015]+){{0,3}}?supersede)"
    rf"|(?P<active_superseded>(?:has|have)[\s_\-\u2010-\u2015]+"
    rf"(?:(?!(?:been|being)(?![^\W_]))[^\W_]+[\s_\-\u2010-\u2015]+)"
    rf"{{0,3}}?superseded(?![\s_\-\u2010-\u2015]+by\b))"
    rf"|(?P<active_superseding>(?:is|are|remains?|becomes?|has|have)"
    rf"[\s_\-\u2010-\u2015]+(?:[^\W_]+[\s_\-\u2010-\u2015]+){{0,4}}?"
    rf"superseding)"
    rf"){STATUS_TOKEN_END}",
    re.IGNORECASE,
)


def _relation_match_parts(match):
    """Return ``(keyword, is_superseded_by, word_start)`` for a relation.

    Passive ``superseded by`` means this record was superseded.  Active
    ``does supersede`` / ``has superseded`` / ``is superseding`` means this
    record supersedes the named target.  ``word_start`` points at the
    lifecycle/relation word inside an active auxiliary phrase so negation
    checks see ``does not supersede`` / ``has not superseded``.
    """
    keyword = match.group("keyword")
    if keyword is not None:
        return (
            keyword.lower(),
            keyword.lower().startswith("superseded"),
            match.start(),
        )
    if match.group("active_supersede") is not None:
        word = "supersede"
    elif match.group("active_superseded") is not None:
        word = "superseded"
    else:
        word = "superseding"
    return (
        "supersedes",
        False,
        match.start() + match.group(0).lower().rfind(word),
    )


def _parse_index_claim_relation_scope(
    clause: str,
    context: str,
    keyword: str,
    has_declared_scope: bool,
):
    """Extract a normalized ``for <scope>`` qualifier from an index claim.

    Target lifecycle qualifiers such as ``accepted ADR-0186`` describe the
    target and are ignored here, while any scope qualifier is validated with
    the same recognized/non-negated grammar as metadata.
    """
    residual = re.sub(
        r"(?:(?:currently|formerly|previously)[ \t]+)?"
        r"(?:(?:accepted|proposed|draft|rejected|superseded)[ \t]+)?"
        r"ADR-\d{4}",
        " ",
        clause,
        flags=re.IGNORECASE,
    )
    residual = re.sub(r"\bnone\b", " ", residual, flags=re.IGNORECASE)
    residual = _strip_relation_target_joins(residual)
    residual = residual.strip(" \t,.;:()[]{}")
    if not residual:
        return None
    if not has_declared_scope and not re.match(r"^for\b", residual, re.I):
        return None
    field = "Superseded-by" if keyword.startswith("superseded") else "Supersedes"
    return _normalize_partial_relation_scope(
        residual, context, field, location="index claim"
    )


def _partial_scope_comparison_key(scope):
    """Normalize rendered underscore emphasis while comparing scopes."""
    if scope is None:
        return None
    return " ".join(scope.replace("_", " ").casefold().split())


NEGATED_LIFECYCLE_PREFIX_RE = re.compile(
    r"(?:"
    r"\bnot\b(?![\s_-]+only\b)|\bnon\b|\bno\b|\bnever\b|"
    r"\bwithout\b|\bformerly\b|\bpreviously\b|"
    r"\bcannot\b|\bcan['’]t\b|\bcouldn['’]t\b|"
    r"\bwon['’]t\b|\bwouldn['’]t\b|"
    r"\bisn['’]t\b|\baren['’]t\b|\bwasn['’]t\b|\bweren['’]t\b|"
    r"\bdon['’]t\b|\bdoesn['’]t\b|\bdidn['’]t\b|"
    r"\b(?:has|have|had)n['’]t\b|"
    r"\bmustn['’]t\b|\bshouldn['’]t\b|\bshan['’]t\b"
    r")[^.!?\n;]*$",
    re.IGNORECASE,
)
NEGATED_ABILITY_PREFIX_RE = re.compile(
    r"(?:"
    r"\b(?:fail(?:s|ed|ing)?|refus(?:e|es|ed|ing)|"
    r"declin(?:e|es|ed|ing))\b[^.!?\n;]*"
    r"\bto[\s_-]+(?:be|being|become|becoming)\b"
    r"|\b(?:unable|unlikely|impossible)\b[^.!?\n;]*"
    r"\bto[\s_-]+(?:be|being|become|becoming)\b"
    r"|\bincapable\b[^.!?\n;]*"
    r"\bof[\s_-]+(?:be|being|become|becoming)\b"
    r"|\b(?:has|have|had)[\s_-]+yet[\s_-]+to[\s_-]+"
    r"(?:be|being|become|becoming)\b"
    r"|\byet[\s_-]+to[\s_-]+(?:be|being|become|becoming)\b"
    r")[^.!?\n;]*$",
    re.IGNORECASE,
)
# Contrastive conjunctions/adverbs and concessive subordinators end the scope
# of an earlier negator.  ``not X or Y`` has no such boundary and remains a
# safe negated control; ``not X yet Y`` asserts Y.  A fresh negator after the
# boundary still applies to its own following clause.
NEGATION_SCOPE_BOUNDARY_RE = re.compile(
    r"\b(?:but|yet|however|instead|whereas|while|although|though|"
    r"despite(?:[\s_-]+being)?|notwithstanding|"
    r"in[\s_-]+spite[\s_-]+of)\b",
    re.IGNORECASE,
)
INDEX_HEADING_RE = re.compile(
    r"^[ ]{0,3}##[ \t]+ADR index[ \t]*(?:[ \t]+#+[ \t]*)?\r?$",
    re.MULTILINE,
)
INDEX_HEADING_ANY_RE = re.compile(
    r"^[ ]{0,3}##[ \t]+ADR index[ \t]*(?:[ \t]+#+[ \t]*)?\r?$",
    re.MULTILINE | re.IGNORECASE,
)
INDEX_SETEXT_HEADING_RE = re.compile(
    r"^[ ]{0,3}ADR index[ \t]*\n[ ]{0,3}-+[ \t]*\r?$",
    re.MULTILINE | re.IGNORECASE,
)
NEXT_H2_RE = re.compile(
    r"^[ ]{0,3}##[ \t]+\S", re.MULTILINE
)
NEXT_SETEXT_H2_RE = re.compile(
    r"^[ ]{0,3}(?!ADR index[ \t]*\r?$)[^\n#][^\n]*\n[ ]{0,3}-+[ \t]*\r?$",
    re.MULTILINE | re.IGNORECASE,
)
DASH_ONLY_CELLS = {"\u2014", "\u2013", "-"}
KNOWN_REPO_PATH_PREFIXES = (
    "docs/",
    "contracts/",
    "compatibility/",
    "crates/",
    "scripts/",
    "packaging/",
    "tests/",
    "proto/",
    ".github/",
    "target/",
)
KNOWN_REPO_FILE_EXTENSIONS = (
    ".md",
    ".markdown",
    ".yaml",
    ".yml",
    ".json",
    ".toml",
    ".rs",
    ".sh",
    ".py",
    ".txt",
    ".proto",
    ".adoc",
    ".rst",
)
KNOWN_EXTENSIONLESS_REPO_FILES = {
    "readme",
    "agents",
    "license",
    "licence",
    "notice",
    "changelog",
    "authors",
    "contributors",
    "maintainers",
}
PATH_TOKEN_STRIP = "'\"()[]{}<>,;:"


def _split_gfm_table_row(line: str):
    """Split a GFM table row into stripped cells, or return ``None``.

    GFM makes the leading and trailing pipe optional. A row is only a table
    row when it contains at least one unescaped pipe; escaped pipes remain
    cell content.
    """
    stripped = line.strip()
    if not stripped or not any(
        char == "|" and not _is_backslash_escaped(stripped, index)
        for index, char in enumerate(stripped)
    ):
        return None
    cells = []
    start = 0
    for index, char in enumerate(stripped):
        if char == "|" and not _is_backslash_escaped(stripped, index):
            cells.append(stripped[start:index])
            start = index + 1
    cells.append(stripped[start:])
    if cells and cells[0].strip() == "":
        cells = cells[1:]
    if cells and cells[-1].strip() == "":
        cells = cells[:-1]
    return [cell.strip() for cell in cells]


def _table_blocks(lines):
    """Return contiguous GFM table blocks as lists of ``(index, line)``."""
    blocks = []
    current = []
    for index, line in enumerate(lines):
        if _split_gfm_table_row(line) is not None:
            current.append((index, line))
        elif current:
            blocks.append(current)
            current = []
    if current:
        blocks.append(current)
    return blocks


def _normalize_repo_path(raw: str, context: str) -> str:
    """Return a canonical repository-relative POSIX path or fail closed."""
    if not raw or raw != raw.strip():
        raise ValueError(f"{context}: path is empty or has surrounding whitespace: {raw!r}")
    if "\\" in raw or "\x00" in raw:
        raise ValueError(f"{context}: path contains forbidden characters: {raw!r}")
    if (
        "://" in raw
        or URI_SCHEME_RE.match(raw)
        or raw.startswith(("#", "~", "/"))
    ):
        raise ValueError(f"{context}: path must be repository-relative: {raw!r}")
    pure = pathlib.PurePosixPath(raw)
    if pure.is_absolute():
        raise ValueError(f"{context}: path must be repository-relative: {raw!r}")
    if any(part == ".." for part in pure.parts):
        raise ValueError(f"{context}: path must not contain '..': {raw!r}")
    parts = [part for part in pure.parts if part not in ("", ".")]
    if not parts:
        raise ValueError(f"{context}: path does not name a file: {raw!r}")
    return "/".join(parts)


def _resolve_repo_file(repo_root: pathlib.Path, raw: str, context: str):
    """Resolve a canonical regular file contained by ``repo_root``.

    Symlinked path components (including the final file) are rejected rather
    than allowed to alias another governed document. The returned normalized
    path is suitable for cross-row disjointness and coverage comparisons.
    """
    normalized = _normalize_repo_path(raw, context)
    candidate = repo_root.joinpath(*pathlib.PurePosixPath(normalized).parts)
    try:
        resolved = candidate.resolve(strict=True)
    except (OSError, RuntimeError):
        raise ValueError(f"{context}: file not found: '{raw}'")
    try:
        resolved.relative_to(repo_root)
    except ValueError:
        raise ValueError(f"{context}: path escapes the repository root: '{raw}'")
    if resolved != candidate:
        raise ValueError(
            f"{context}: path must be a canonical regular file, not a symlink: '{raw}'"
        )
    if not resolved.is_file():
        raise ValueError(f"{context}: not a regular file: '{raw}'")
    return normalized, resolved


def _looks_like_repo_path_token(token: str) -> bool:
    # Strip Markdown emphasis and punctuation that can decorate an otherwise
    # bare repository path. Extension checks happen after stripping so
    # ``README.md.`` and ``**README.md**`` cannot evade governance coverage.
    token = token.strip(PATH_TOKEN_STRIP + "`*_~.,;:!?")
    token = token.split("#", 1)[0]
    token = token.split("?", 1)[0]
    if not token:
        return False
    lowered = token.lower()
    if lowered in KNOWN_EXTENSIONLESS_REPO_FILES:
        return True
    if lowered.startswith(KNOWN_REPO_PATH_PREFIXES):
        return True
    if lowered.startswith(("./", "../", "/", "~", "\\")):
        return True
    return any(lowered.endswith(ext) for ext in KNOWN_REPO_FILE_EXTENSIONS)


INLINE_LINK_RE = re.compile(
    r"!?\[(?P<label>[^\]]*)\]\(\s*(?P<dest><[^>\n]*>|[^)\s]+)(?:\s+[^)]*)?\)"
)
FULL_REFERENCE_LINK_RE = re.compile(
    r"!?\[(?P<label>[^\]]*)\][ \t]*\[(?P<ref>[^\]]*)\]"
)
SHORTCUT_REFERENCE_RE = re.compile(r"!?\[(?P<label>[^\]]+)\]")
HTML_ATTR_NAME_PATTERN = r"[A-Za-z_:][A-Za-z0-9_.:-]*"
HTML_ATTR_VALUE_PATTERN = (
    r'"[^"]*"'
    r"|'[^']*'"
    r"|[^ \t\r\n\f\"'=<>`]+"
)
HTML_ATTRS_PATTERN = (
    rf"(?:[ \t\r\n\f]+{HTML_ATTR_NAME_PATTERN}"
    rf"(?:[ \t\r\n\f]*=[ \t\r\n\f]*"
    rf"(?:{HTML_ATTR_VALUE_PATTERN}))?"
    rf")*"
    rf"[ \t\r\n\f]*/?"
)
HTML_ANCHOR_RE = re.compile(
    rf"<a\b(?P<attrs>{HTML_ATTRS_PATTERN})>(?P<label>.*?)</a[ \t]*>",
    re.IGNORECASE | re.DOTALL,
)
HTML_TAG_RE = re.compile(
    rf'<(?:[^>"\']|"[^"]*"|\'[^\']*\')+>',
    re.DOTALL,
)
HTML_LINK_ATTR_RE = re.compile(
    r"\b(?:href|src)\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))",
    re.IGNORECASE,
)
# CommonMark raw-HTML token shapes.  The inline scanners must recognize real
# tags/autolinks/comments/declarations, not arbitrary ``<letter...>`` spans.
HTML_TAG_NAME_RE = re.compile(r"[A-Za-z][A-Za-z0-9-]*")
HTML_ATTRIBUTE_NAME_RE = re.compile(r"[A-Za-z_:][A-Za-z0-9_.:-]*")
HTML_UNQUOTED_ATTR_VALUE_RE = re.compile(r"""[^ \t\r\n\f\"'=<>`]+""")
HTML_AUTOLINK_URI_RE = re.compile(
    r"<[A-Za-z][A-Za-z0-9+.-]{1,31}:[^ <>\\\x00-\x20]*>"
)
HTML_AUTOLINK_EMAIL_RE = re.compile(
    r"<[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*>"
)
HTML_DECLARATION_RE = re.compile(r"<![A-Z]+[^>]*>")
HTML_WHITESPACE = " \t\r\n\f"
BARE_EXTERNAL_RE = re.compile(
    r"\b(?:https?|ftp)://[^\s)]+|\bmailto:[^\s)]+",
    re.IGNORECASE,
)
CONTROL_ESCAPE_RE = re.compile(
    r"\\(?:U[0-9a-f]{8}|u[0-9a-f]{4}|x[0-9a-f]{2}|[0-7]{1,3}|n|r|t|f|v)",
    re.IGNORECASE,
)
CSS_ESCAPE_RE = re.compile(r"\\[0-9a-fA-F]{1,6}[ \t]?")
ESCAPED_PUNCTUATION_RE = re.compile(
    r"\\([!\"#$%&'()*+,\-./:;<=>?@\[\\\]^_`{|}~])"
)
ADR_LINK_START = "\u0001"
ADR_LINK_END = "\u0002"
EXTERNAL_LINK_START = "\u0003"
EXTERNAL_LINK_END = "\u0004"


def _normalize_unicode(text: str) -> str:
    """Normalize compatibility, format, dash, and whitespace characters.

    Governed cells use a strict safe subset. NFKC folds full-width and
    compatibility forms, Unicode format characters (zero-width/BOM/soft-hyphen)
    are removed, Unicode dashes become ASCII ``-``, and every Unicode
    whitespace character becomes an ASCII space. This prevents visually hidden
    duplicate declarations from evading the ASCII-oriented grammar.
    """
    text = unicodedata.normalize("NFKC", text)
    # Do not delete format/default-ignorable characters: deletion can join two
    # tokens into a declaration that was never written. Governed parsers reject
    # them; using a separator here keeps any other caller fail-closed as well.
    text = "".join(
        " "
        if unicodedata.category(char) == "Cf"
        or _is_default_ignorable_code_point(char)
        else char
        for char in text
    )
    text = "".join(
        "-" if unicodedata.category(char) == "Pd" else char for char in text
    )
    return "".join(" " if char.isspace() else char for char in text)


def _normalize_escapes(text: str, *, protect_parentheses: bool = False) -> str:
    """Normalize Markdown/backslash escapes without joining hidden tokens.

    When ``protect_parentheses`` is true, escaped literal parentheses,
    brackets, backticks, and backslashes are replaced by private one-character
    markers before the inline-link scanner balances structural punctuation.
    This preserves CommonMark's distinction between ``\\\\)`` (a literal
    destination character) and ``)`` (the end of the link), and keeps an
    escaped backtick from becoming a code-span delimiter after normalization.
    Literal backslashes are marked too, so a backtick following an escaped
    backslash pair is not mistaken for an escaped code-span delimiter.
    """
    text = CONTROL_ESCAPE_RE.sub(" ", text)
    text = CSS_ESCAPE_RE.sub(" ", text)
    pieces = []
    index = 0
    while index < len(text):
        if text[index] != "\\":
            pieces.append(text[index])
            index += 1
            continue
        end = index
        while end < len(text) and text[end] == "\\":
            end += 1
        run_length = end - index
        literal_backslashes = run_length // 2
        if protect_parentheses:
            pieces.append(ESCAPED_BACKSLASH_MARK * literal_backslashes)
        else:
            pieces.append("\\" * literal_backslashes)
        if run_length % 2:
            if end < len(text) and text[end] in ESCAPABLE_PUNCTUATION:
                escaped = text[end]
                if protect_parentheses and escaped == "(":
                    pieces.append(ESCAPED_LPAREN_MARK)
                elif protect_parentheses and escaped == ")":
                    pieces.append(ESCAPED_RPAREN_MARK)
                elif protect_parentheses and escaped == "[":
                    pieces.append(ESCAPED_LBRACKET_MARK)
                elif protect_parentheses and escaped == "]":
                    pieces.append(ESCAPED_RBRACKET_MARK)
                elif protect_parentheses and escaped == "`":
                    pieces.append(ESCAPED_BACKTICK_MARK)
                else:
                    pieces.append(escaped)
                end += 1
            else:
                # A backslash before a non-punctuation character is literal in
                # CommonMark. Treat it as a separator rather than joining
                # tokens on either side.
                pieces.append(" ")
        index = end
    return "".join(pieces)


def _decode_destination(raw: str) -> str:
    """Decode a Markdown link destination into its governed local form.

    Callers decode HTML character references exactly once before scanning.
    Backslash escapes and percent-encoding are then normalized so escaped
    reference destinations and encoded local paths cannot hide an ADR
    lifecycle claim or a repository path.  Unsafe decoded characters fail
    closed rather than being silently deleted.
    """
    raw = _restore_escaped_parentheses(raw.strip())
    if raw.startswith("<") and raw.endswith(">"):
        raw = raw[1:-1].strip()
    for _ in range(3):
        decoded = _normalize_escapes(urllib.parse.unquote(raw))
        if decoded == raw:
            break
        raw = decoded
    _reject_unicode_format_characters(raw, "Markdown link destination")
    return raw


def _normalize_reference_label(label: str) -> str:
    return re.sub(r"\s+", " ", _normalize_unicode(label).strip()).casefold()


def _parse_reference_destination(raw: str):
    """Return a reference destination only for a valid definition tail.

    A destination may be followed by a quoted/parenthesized title. Arbitrary
    trailing prose is not a title: treating it as one would let a line such as
    ``[note]: ADR-0001 is superseded`` disappear as a supposed reference
    definition while hiding a lifecycle claim. Malformed definitions are left
    visible to the claim scanners instead.
    """
    raw = raw.strip()
    if not raw:
        return None
    if raw.startswith("<"):
        end = raw.find(">")
        if end == -1:
            return None
        destination = raw[: end + 1]
        remainder = raw[end + 1 :].strip()
    else:
        match = re.match(r"^(\S+)(?:[ \t]+(.*))?$", raw, re.DOTALL)
        if not match:
            return None
        destination = match.group(1)
        remainder = (match.group(2) or "").strip()
    if remainder and not re.fullmatch(
        r'"(?:\\.|[^"\\])*"|'
        r"'(?:\\.|[^'\\])*'|"
        r"\((?:\\.|[^()\\])*\)",
        remainder,
        re.DOTALL,
    ):
        return None
    return destination


def _reference_candidate_view(text: str) -> str:
    """Return a live-structure view for reference-definition validation.

    Blockquote markers are removed so quoted definitions remain visible,
    then the normal Markdown structural view masks fenced/indented code.
    Inline code spans are masked as well: a reference-looking string inside
    a code span is an example, not a definition.
    """
    dequoted = "".join(
        _strip_blockquote_marker(line)
        for line in text.splitlines(keepends=True)
    )
    # Keep exact HTML-block lines visible to the candidate audit.  The
    # definition view masks them separately; hiding the candidate here would
    # let an unsupported definition inside HTML disappear instead of failing
    # closed.
    _, claim_text = _markdown_views(dequoted, opaque_html=False)
    return _mask_inline_code_spans(claim_text)


def _reference_definition_candidates(text: str):
    """Return safe-subset candidate definition lines.

    Each item is ``(line_index, list_marker_count, leading_space_columns,
    label, line)``.  Multiline labels are represented by a sentinel label so
    they can be rejected as unsupported rather than ignored.
    """
    view = _reference_candidate_view(text)
    lines = view.splitlines()
    candidates = []
    list_indents = []
    continuation = set()

    for index, line in enumerate(lines):
        if not line.strip():
            continue
        indent = _indent_columns(_leading_whitespace(line))
        while list_indents and indent < list_indents[-1]:
            list_indents.pop()
        marker = _list_marker(line)
        if list_indents and indent >= list_indents[-1] and not marker:
            continuation.add(index)
        if marker:
            while list_indents and marker["indent"] < list_indents[-1]:
                list_indents.pop()
            list_indents.append(marker["content_indent"])

        rest = line
        marker_count = 0
        while True:
            marker = _list_marker(rest)
            if not marker:
                break
            marker_count += 1
            rest = marker["rest"]
        task = re.match(r"^[ \t]*\[[ xX]\][ \t]+(.*)$", rest)
        if task:
            rest = task.group(1)
        leading = _indent_columns(_leading_whitespace(rest))
        label_match = re.match(
            r"^[ \t]*\[((?:\\.|[^\]\\])*)\]:", rest
        )
        if label_match:
            candidates.append(
                (index, marker_count, leading, label_match.group(1), line)
            )
            continue
        if re.match(r"^[ \t]*\[", rest):
            # No unescaped closing bracket on this line: a following ``]:``
            # makes this a multiline-label candidate.  Escaped brackets do
            # not close the label and therefore remain in this branch.
            escaped = False
            closed = False
            for char in rest[1:]:
                if escaped:
                    escaped = False
                    continue
                if char == "\\":
                    escaped = True
                    continue
                if char == "]":
                    closed = True
                    break
            if not closed:
                # A multiline label may span any number of lines within the
                # same paragraph; CommonMark does not impose the old
                # three-line lookahead limit.  Scan to the next blank line and
                # fail closed on a definition-looking candidate instead of
                # silently treating it as ordinary text.  The audit rejects
                # the sentinel label, so the safe subset does not need to
                # reproduce CommonMark's full label grammar.
                for following in lines[index + 1 :]:
                    if not following.strip():
                        break
                    if "]:" in following:
                        candidates.append(
                            (index, marker_count, leading, None, line)
                        )
                        break
    return candidates, continuation


def _reject_unsupported_reference_definitions(
    text: str, consumed_line_indexes: set, context: str
) -> None:
    """Reject reference definitions outside the explicit safe subset.

    Simple top-level definitions (including a destination on the following
    line), simple blockquote definitions, and a single-line definition in a
    non-nested list item are supported.  Escaped/multiline labels, nested-list
    definitions, list-continuation definitions, and definitions the scanner
    cannot consume fail closed instead of being silently ignored.
    """
    candidates, continuation = _reference_definition_candidates(text)
    for index, marker_count, leading, label, line in candidates:
        unsupported = False
        if label is None or "\\" in label or not label.strip():
            unsupported = True
        if label is not None and len(label) > 999:
            unsupported = True
        if marker_count > 1 or index in continuation:
            unsupported = True
        if marker_count == 1 and leading > 3:
            unsupported = True
        if index not in consumed_line_indexes:
            unsupported = True
        if unsupported:
            raise ValueError(
                f"{context}: unsupported or ambiguous Markdown reference "
                f"definition; use a simple top-level, blockquote, or "
                f"single-line list definition: {line.strip()!r}"
            )


def _scan_reference_definitions(text: str):
    """Return ``(references, consumed_line_indexes)`` for Markdown text.

    Link reference definitions are document-wide in CommonMark. The
    destination may be on the line after the label, indented by up to three
    spaces; both lines belong to the definition and must be masked from
    lifecycle-claim scanning. Definitions inside blockquotes and list items
    resolve, while fenced/indented code remains masked by
    ``_reference_definition_view``.
    """
    text = html.unescape(text)
    _reject_unicode_format_characters(
        text, "Markdown reference definitions"
    )
    view = _reference_definition_view(text)
    lines = view.splitlines()
    references = {}
    consumed = set()
    index = 0
    while index < len(lines):
        line = lines[index]
        match = re.match(
            r"^[ ]{0,3}\[([^\]]+)\]:[ \t]*(.*)$",
            line,
        )
        if not match:
            index += 1
            continue
        label = _normalize_reference_label(match.group(1))
        remainder = match.group(2)
        destination = None
        consumed_indexes = {index}
        if remainder.strip():
            destination = _parse_reference_destination(remainder)
        elif index + 1 < len(lines):
            continuation = lines[index + 1]
            if continuation.strip():
                continuation_is_angle = bool(
                    re.match(r"^[ ]{0,3}<[^>\s]+>", continuation)
                )
                if continuation_is_angle or not _is_block_start(continuation):
                    candidate = _parse_reference_destination(continuation)
                    if candidate is not None:
                        destination = candidate
                        consumed_indexes.add(index + 1)
        if destination is not None:
            destination = _decode_destination(destination)
            references.setdefault(label, [])
            if destination not in references[label]:
                references[label].append(destination)
            consumed.update(consumed_indexes)
        index += 1
    _reject_unsupported_reference_definitions(
        text, consumed, "Markdown reference definitions"
    )
    return references, consumed


def _extract_reference_definitions(text: str) -> dict:
    """Return reference-label -> destination list from ``text``.

    Definitions inside blockquotes and list items are document-wide in
    CommonMark and are resolved. Fenced/indented code is masked by
    ``_reference_definition_view`` and therefore cannot create a definition.
    Unicode format/combining/unsafe control characters are rejected rather
    than being allowed to hide or manufacture a label.
    """
    references, _ = _scan_reference_definitions(text)
    return references


SAFE_EXTERNAL_SCHEMES = frozenset({"http", "https", "ftp", "mailto"})
URI_SCHEME_RE = re.compile(r"^([a-z][a-z0-9+.-]*):", re.IGNORECASE)


def _uri_scheme(destination: str):
    match = URI_SCHEME_RE.match(destination)
    return match.group(1).lower() if match else None


def _is_external_destination(destination: str) -> bool:
    """Return whether a destination is an allowed external reference.

    Only explicit network/mail schemes are external. Local paths, fragments,
    protocol-relative URLs, and non-network schemes such as ``file:`` or
    editor-specific URIs must not be treated as safe external destinations.
    """
    if destination.startswith("#"):
        return True
    if destination.startswith("//"):
        return False
    scheme = _uri_scheme(destination)
    return scheme in SAFE_EXTERNAL_SCHEMES if scheme else False


def _has_disallowed_uri_scheme(
    destination: str, *, allow_bare_scheme_word: bool = False
) -> bool:
    match = URI_SCHEME_RE.match(destination)
    if not match:
        return False
    scheme = match.group(1).lower()
    if scheme in SAFE_EXTERNAL_SCHEMES:
        return False
    # A bare prose token ending in ':' (for example ``authority:``) is not a
    # URI. Link destinations are unambiguous and fail closed even for a bare
    # scheme; plain prose tokens use the payload-aware mode.
    if allow_bare_scheme_word:
        return bool(destination[match.end() :])
    return True


def _code_span_end(text: str, start: int):
    """Return the end of the code span opened at ``start``, if closed.

    Only the opening delimiter uses backslash-escape state to determine its
    effective run.  Once the span is open, escapes are literal content: a
    closing run is the complete adjacent sequence of real backticks and
    ``ESCAPED_BACKTICK_MARK`` units, and it closes only at the exact effective
    length of the opener.  A wrong-length run is consumed as a whole rather
    than reinterpreting a suffix as a shorter delimiter.  The caller uses this
    to keep brackets inside code spans from terminating a link label.
    """
    if start >= len(text) or text[start] != "`":
        return None
    run_end = start + 1
    while run_end < len(text) and text[run_end] == "`":
        run_end += 1
    opening_start = _effective_backtick_run_start(text, start)
    if opening_start >= run_end:
        return None
    delimiter = run_end - opening_start
    search = run_end
    while search < len(text):
        if text[search] not in {"`", ESCAPED_BACKTICK_MARK}:
            search += 1
            continue
        close_end = _code_span_closing_run_end(text, search)
        if close_end - search == delimiter:
            return close_end
        search = close_end
    return None


def _html_tag_end(text: str, start: int):
    """Return the end of a CommonMark raw-HTML/autolink span at ``start``.

    Only real raw-HTML syntax is recognized: a tag name followed by valid
    attribute syntax, a closing tag, a comment, a processing instruction, a
    declaration, CDATA, or a URI/email autolink.  ``>`` characters inside
    quoted attribute values are content, not the end of the tag.  Invalid
    HTML-looking text such as ``<b invalid ]`` returns ``None`` so it remains
    ordinary label text instead of hiding a real link close.
    """
    if start >= len(text) or text[start] != "<":
        return None
    if text.startswith("<!--", start):
        # CommonMark also admits the two empty-comment spellings.
        if text.startswith("<!-->", start):
            return start + 5
        if text.startswith("<!--->", start):
            return start + 6
        end = text.find("-->", start + 4)
        return None if end == -1 else end + 3
    if text.startswith("<?", start):
        end = text.find("?>", start + 2)
        return None if end == -1 else end + 2
    if text.startswith("<![CDATA[", start):
        end = text.find("]]>", start + 9)
        return None if end == -1 else end + 3
    if text.startswith("<!", start):
        declaration = HTML_DECLARATION_RE.match(text, start)
        return declaration.end() if declaration else None
    if text.startswith("</", start):
        name = HTML_TAG_NAME_RE.match(text, start + 2)
        if not name:
            return None
        cursor = name.end()
        while cursor < len(text) and text[cursor] in HTML_WHITESPACE:
            cursor += 1
        if cursor < len(text) and text[cursor] == ">":
            return cursor + 1
        return None
    autolink = HTML_AUTOLINK_URI_RE.match(text, start)
    if autolink:
        return autolink.end()
    autolink = HTML_AUTOLINK_EMAIL_RE.match(text, start)
    if autolink:
        return autolink.end()
    name = HTML_TAG_NAME_RE.match(text, start + 1)
    if not name:
        return None
    cursor = name.end()
    while True:
        whitespace_start = cursor
        while cursor < len(text) and text[cursor] in HTML_WHITESPACE:
            cursor += 1
        if cursor < len(text) and text[cursor] == ">":
            return cursor + 1
        if (
            cursor + 1 < len(text)
            and text[cursor] == "/"
            and text[cursor + 1] == ">"
        ):
            return cursor + 2
        if cursor == whitespace_start:
            # Attributes require separating whitespace.
            return None
        attribute = HTML_ATTRIBUTE_NAME_RE.match(text, cursor)
        if not attribute:
            return None
        cursor = attribute.end()
        after_name = cursor
        while cursor < len(text) and text[cursor] in HTML_WHITESPACE:
            cursor += 1
        if cursor >= len(text) or text[cursor] != "=":
            cursor = after_name
            continue
        cursor += 1
        while cursor < len(text) and text[cursor] in HTML_WHITESPACE:
            cursor += 1
        if cursor >= len(text):
            return None
        if text[cursor] == '"':
            value_end = text.find('"', cursor + 1)
            if value_end == -1:
                return None
            cursor = value_end + 1
        elif text[cursor] == "'":
            value_end = text.find("'", cursor + 1)
            if value_end == -1:
                return None
            cursor = value_end + 1
        else:
            value = HTML_UNQUOTED_ATTR_VALUE_RE.match(text, cursor)
            if not value:
                return None
            cursor = value.end()


def _scan_html_tags(text: str):
    """Yield ``(start, end)`` spans for quote-aware HTML-looking tags."""
    index = 0
    while index < len(text):
        if text[index] != "<":
            index += 1
            continue
        end = _html_tag_end(text, index)
        if end is None:
            index += 1
            continue
        yield index, end
        index = end


def _replace_html_tags(text: str, replacement) -> str:
    """Replace recognized raw-HTML/autolink spans, leaving invalid spans visible."""
    pieces = []
    last = 0
    for start, end in _scan_html_tags(text):
        pieces.append(text[last:start])
        pieces.append(replacement(text[start:end]))
        last = end
    pieces.append(text[last:])
    return "".join(pieces)


def _scan_html_link_destinations(text: str):
    """Yield raw ``href``/``src`` values from quote-aware HTML tags."""
    for start, end in _scan_html_tags(text):
        for attr in HTML_LINK_ATTR_RE.finditer(text[start:end]):
            yield next(
                (group for group in attr.groups() if group is not None), ""
            )


def _scan_inline_links(text: str):
    """Yield balanced-parentheses inline links in ``text``.

    The scanner understands nested destination parentheses, angle-bracketed
    destinations, optional titles, images, and escaped literal parentheses
    (already protected by private markers).  Link labels are bracket-balanced
    with code-span and quote-aware raw-HTML awareness, so ``]`` inside either
    construct cannot close the label early.  It deliberately does not use a
    regex that stops at the first ``)``.
    """
    matches = []
    index = 0
    length = len(text)
    while index < length:
        if text[index] == "!" and index + 1 < length and text[index + 1] == "[":
            start = index
            label_open = index + 1
        elif text[index] == "[":
            start = index
            label_open = index
        else:
            index += 1
            continue

        depth = 0
        cursor = label_open
        label_close = None
        while cursor < length:
            char = text[cursor]
            if char == "`":
                run_end = cursor + 1
                while run_end < length and text[run_end] == "`":
                    run_end += 1
                code_end = _code_span_end(text, cursor)
                # An unmatched run is literal in full; do not reinterpret a
                # suffix of it as a shorter code-span delimiter.
                cursor = code_end if code_end is not None else run_end
                continue
            if char == "<":
                html_end = _html_tag_end(text, cursor)
                if html_end is not None:
                    cursor = html_end
                    continue
            if char == "[":
                depth += 1
            elif char == "]":
                depth -= 1
                if depth == 0:
                    label_close = cursor
                    break
            cursor += 1
        if label_close is None:
            index = start + 1
            continue
        if label_close + 1 >= length or text[label_close + 1] != "(":
            index = start + 1
            continue

        cursor = label_close + 2
        paren_depth = 1
        in_angle = False
        close = None
        while cursor < length:
            char = text[cursor]
            if char == "<" and not in_angle:
                in_angle = True
            elif char == ">" and in_angle:
                in_angle = False
            elif not in_angle:
                if char == "(":
                    paren_depth += 1
                elif char == ")":
                    paren_depth -= 1
                    if paren_depth == 0:
                        close = cursor
                        break
            cursor += 1
        if close is None:
            index = label_close + 2
            continue

        inside = text[label_close + 2 : close]
        stripped = inside.lstrip()
        if stripped.startswith("<"):
            angle_end = stripped.find(">")
            if angle_end == -1:
                index = close + 1
                continue
            destination = stripped[: angle_end + 1]
        else:
            dest_chars = []
            dest_depth = 0
            for char in stripped:
                if char == "(":
                    dest_depth += 1
                elif char == ")":
                    dest_depth -= 1
                elif char.isspace() and dest_depth == 0:
                    break
                dest_chars.append(char)
            destination = "".join(dest_chars)
        matches.append(
            {
                "start": start,
                "end": close + 1,
                "label": text[label_open + 1 : label_close],
                "destination": destination,
            }
        )
        index = close + 1
    return matches


def _iter_inline_link_matches(text: str):
    """Yield inline links/images, including those nested in link labels."""
    for match in _scan_inline_links(text):
        yield match
        yield from _iter_inline_link_matches(match["label"])


def _inline_views(text: str, reference_links: dict) -> dict:
    """Parse the governed inline Markdown safe subset.

    The returned views keep visible prose while removing markup that could
    hide lifecycle or path claims. Link destinations, resolved reference
    targets, and HTML ``href``/``src`` values are returned separately. Local
    ADR links are marked so callers can reason about claims attached to them;
    external links are marked so path checks can ignore their labels while
    lifecycle checks still see the visible prose.
    """
    text = html.unescape(text)
    _reject_unicode_format_characters(text, "governed Markdown")
    text = _normalize_escapes(
        _normalize_unicode(text), protect_parentheses=True
    )
    destinations = []
    unresolved_references = []

    def add_destination(raw: str) -> str:
        destination = _decode_destination(raw)
        destinations.append(destination)
        return destination

    def marked_label(label: str, destination: str) -> str:
        if ADR_REFERENCE_RE.search(label) or ADR_REFERENCE_RE.search(destination):
            return f"{ADR_LINK_START}{label}{ADR_LINK_END}"
        return label

    def external_label(label: str) -> str:
        return f"{EXTERNAL_LINK_START}{label}{EXTERNAL_LINK_END}"

    def anchor_sub(match):
        attrs = match.group("attrs")
        label = match.group("label")
        attr = HTML_LINK_ATTR_RE.search(attrs)
        if not attr:
            return f" {label} "
        raw = next((group for group in attr.groups() if group is not None), "")
        destination = add_destination(raw)
        if _is_external_destination(destination):
            return f" {external_label(label)} "
        return f" {marked_label(label, destination)} "

    text = HTML_ANCHOR_RE.sub(anchor_sub, text)

    def html_sub(tag):
        for attr in HTML_LINK_ATTR_RE.finditer(tag):
            raw = next((group for group in attr.groups() if group is not None), "")
            add_destination(raw)
        content = tag[1:-1].strip()
        if content and not re.search(r"\s", content):
            if URI_SCHEME_RE.match(content):
                # CommonMark autolinks such as <file:NOTES.md> carry a URI
                # even though they are not ordinary HTML tags. Safe external
                # schemes are ignored by the caller; non-network schemes must
                # remain visible and fail closed.
                add_destination(content)
            elif _looks_like_repo_path_token(content):
                add_destination(content)
        return " "

    text = _replace_html_tags(text, html_sub)

    def resolve_full_reference(match):
        label = match.group("label")
        reference = match.group("ref").strip() or label
        key = _normalize_reference_label(reference)
        targets = reference_links.get(key, [])
        if not targets:
            unresolved_references.append(reference)
            return f" {label} "
        for destination in targets:
            destinations.append(destination)
        if all(_is_external_destination(destination) for destination in targets):
            return f" {external_label(label)} "
        marked = label
        for destination in targets:
            marked = marked_label(marked, destination)
        return f" {marked} "

    def resolve_shortcut(match):
        label = match.group("label")
        targets = reference_links.get(_normalize_reference_label(label), [])
        if not targets:
            return match.group(0)
        for destination in targets:
            destinations.append(destination)
        if all(_is_external_destination(destination) for destination in targets):
            return f" {external_label(label)} "
        marked = label
        for destination in targets:
            marked = marked_label(marked, destination)
        return f" {marked} "

    def render_nested_label(label: str) -> str:
        """Render links/images nested inside a link label.

        The outer destination must not hide a local image/link destination
        nested in its label.  Visible labels are preserved for lifecycle
        checks while every nested destination is collected for local-path
        governance.
        """
        pieces = []
        last = 0
        for nested in _scan_inline_links(label):
            pieces.append(label[last : nested["start"]])
            destination = add_destination(nested["destination"])
            inner = render_nested_label(nested["label"])
            if _is_external_destination(destination):
                pieces.append(f" {external_label(inner)} ")
            else:
                pieces.append(f" {marked_label(inner, destination)} ")
            last = nested["end"]
        pieces.append(label[last:])
        rendered = "".join(pieces)
        rendered = FULL_REFERENCE_LINK_RE.sub(
            resolve_full_reference, rendered
        )
        rendered = SHORTCUT_REFERENCE_RE.sub(resolve_shortcut, rendered)
        return rendered

    def inline_sub(text_to_scan: str) -> str:
        pieces = []
        last = 0
        for match in _scan_inline_links(text_to_scan):
            pieces.append(text_to_scan[last : match["start"]])
            label = render_nested_label(match["label"])
            destination = add_destination(match["destination"])
            if _is_external_destination(destination):
                pieces.append(f" {external_label(label)} ")
            else:
                pieces.append(f" {marked_label(label, destination)} ")
            last = match["end"]
        pieces.append(text_to_scan[last:])
        return "".join(pieces)

    text = inline_sub(text)
    text = FULL_REFERENCE_LINK_RE.sub(resolve_full_reference, text)
    text = SHORTCUT_REFERENCE_RE.sub(resolve_shortcut, text)
    text = BARE_EXTERNAL_RE.sub(" ", text)

    def finalize(view: str, *, path_view: bool):
        spans = []
        pieces = []
        length = 0
        index = 0
        while index < len(view):
            char = view[index]
            if char == ADR_LINK_START:
                end = view.find(ADR_LINK_END, index + 1)
                if end == -1:
                    index += 1
                    continue
                label = view[index + 1 : end]
                spans.append((length, length + len(label)))
                pieces.append(label)
                length += len(label)
                index = end + 1
                continue
            if char == EXTERNAL_LINK_START:
                end = view.find(EXTERNAL_LINK_END, index + 1)
                if end == -1:
                    index += 1
                    continue
                label = view[index + 1 : end]
                if not path_view:
                    pieces.append(label)
                    length += len(label)
                index = end + 1
                continue
            if char in (ADR_LINK_END, EXTERNAL_LINK_END):
                index += 1
                continue
            pieces.append(char)
            length += 1
            index += 1
        return _restore_escaped_parentheses("".join(pieces)), spans

    lifecycle_marked = re.sub(r"[*_~`]+", " ", text)
    path_marked = re.sub(r"[*~`]+", " ", text)
    lifecycle, adr_links = finalize(lifecycle_marked, path_view=False)
    path, _ = finalize(path_marked, path_view=True)
    return {
        "lifecycle": lifecycle,
        "path": path,
        "destinations": destinations,
        "adr_links": adr_links,
        "unresolved_references": unresolved_references,
    }


def _contains_unbackticked_repo_path(text: str, reference_links: dict = None) -> bool:
    """Return whether prose contains a repository-path-like token.

    External Markdown links, HTML links, and URLs are ignored so references
    such as ``[fabric-provider-v2.md](https://...)`` are not mistaken for local
    paths. Local inline/reference/HTML destinations are decoded (including
    percent-encoding and entities) and inspected. Reference-style links whose
    definitions cannot be resolved fail closed in governed cells.
    """
    views = _inline_views(text, reference_links or {})
    if views["unresolved_references"]:
        return True
    for destination in views["destinations"]:
        if _is_external_destination(destination):
            continue
        if _has_disallowed_uri_scheme(destination):
            return True
        # Governed cells require every local destination to be backticked,
        # including extensionless or unknown-extension files.  A relative
        # destination is a local path even when its filename suffix is not in
        # the known-extension list.
        if destination and not destination.startswith("#"):
            return True
    for token in views["path"].split():
        decoded = _decode_destination(token)
        if _has_disallowed_uri_scheme(
            decoded, allow_bare_scheme_word=True
        ):
            return True
        if _looks_like_repo_path_token(token):
            return True
        if decoded != token and _looks_like_repo_path_token(decoded):
            return True
    return False


def _split_backticked_annotation(token: str):
    """Return ``(path, annotation)`` for a backticked token, or ``None``.

    The annotation may contain balanced or Markdown-link parentheses; path
    detection inside it is handled separately so local links cannot hide a
    governed document while external links remain valid references.
    """
    match = re.fullmatch(r"`([^`]+)`(?:\s*\((.*)\))?", token, re.DOTALL)
    if not match:
        return None
    return match.group(1), match.group(2)


def _matching_parenthesis(text: str, opening: int):
    """Return the index of the parenthesis matching ``text[opening]``."""
    depth = 0
    for index in range(opening, len(text)):
        char = text[index]
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return index
    return None


def _declared_document_status(path: pathlib.Path):
    """Return a document's declared first status word, if present.

    Repeated, mixed, indented, empty, or multi-declaration Status metadata
    fails closed so a proposed-source row cannot rely on a first-match status
    while a conflicting declaration remains in the document.
    """
    text = path.read_text(encoding="utf-8")
    raw_status = _parse_status_declaration(text, str(path))
    if raw_status is None:
        return None
    return _first_status_word(raw_status)


def _has_negated_lifecycle_prefix(text: str, start: int) -> bool:
    """Return whether a lifecycle/relation word is negated or uncertain.

    Negation scope is the current sentence/semicolon clause, not an arbitrary
    character or token window.  This covers long-distance and auxiliary forms
    such as ``hasn't been accepted``, ``unable to be accepted``, ``failed
    repeatedly to be accepted``, and ``cannot under any circumstances ever be
    accepted`` while leaving later independent clauses untouched.

    Contrast/subordinator boundaries end the scope of an earlier negator:
    ``not accepted but superseded`` and ``not accepted yet superseded`` assert
    the second state, whereas ``not accepted or superseded`` negates both.  A
    fresh negator after a boundary still applies to its own following words.
    """
    prefix = text[:start]
    clause_start = max(prefix.rfind(mark) for mark in ".!?\n;") + 1
    clause = prefix[clause_start:]
    # Only the last boundary before the lifecycle word can change its negation
    # scope.  A later boundary belongs to the following clause and must not
    # make an already-negated word look asserted (``not accepted or rejected
    # but superseded`` still negates both earlier states).
    boundary = None
    for match in NEGATION_SCOPE_BOUNDARY_RE.finditer(clause):
        if match.group(0).lower() == "yet":
            before_yet = clause[: match.start()]
            after_yet = clause[match.end() :]
            # ``yet`` is not a clause boundary when it belongs to a negation
            # expression: ``not yet accepted``, ``hasn't yet accepted``, and
            # the idiomatic ``(has) yet to be accepted`` all keep the earlier
            # negator/uncertainty in scope.
            if re.search(
                r"(?:\bnot|\bnever|n['’]t)[\s_\-]*$",
                before_yet,
                re.IGNORECASE,
            ):
                continue
            if re.match(
                r"[\s_\-]+to[\s_\-]+(?:be|being|become|becoming)\b",
                after_yet,
                re.IGNORECASE,
            ):
                continue
        boundary = match
    if boundary is not None:
        scoped = clause[boundary.end() :]
        return bool(
            NEGATED_LIFECYCLE_PREFIX_RE.search(scoped)
            or NEGATED_ABILITY_PREFIX_RE.search(scoped)
        )
    return bool(
        NEGATED_LIFECYCLE_PREFIX_RE.search(prefix)
        or NEGATED_ABILITY_PREFIX_RE.search(prefix)
    )


def _adr_index_section(text: str, readme_path: pathlib.Path):
    """Return the required ``## ADR index`` heading, body, and section end.

    A renamed or missing heading must fail closed: silently skipping the
    section would disable every index annotation check while the filename
    presence check could still be satisfied elsewhere in the document.
    Fenced/quoted/indented examples are not structural headings. Case variants
    and setext forms are recognized as competing declarations so they cannot
    hide a second index outside the canonical section.
    """
    syntax_text, _ = _markdown_views(text)
    headings = list(INDEX_HEADING_RE.finditer(syntax_text))
    if not headings:
        raise ValueError(
            f"{readme_path}: missing required '## ADR index' section heading"
        )
    any_headings = list(INDEX_HEADING_ANY_RE.finditer(syntax_text))
    setext_headings = list(INDEX_SETEXT_HEADING_RE.finditer(syntax_text))
    if len(headings) > 1 or len(any_headings) > 1 or setext_headings:
        raise ValueError(
            f"{readme_path}: multiple '## ADR index' section headings"
        )
    heading = headings[0]
    next_heading = NEXT_H2_RE.search(syntax_text, heading.end())
    next_setext = NEXT_SETEXT_H2_RE.search(syntax_text, heading.end())
    candidates = [
        match.start() for match in (next_heading, next_setext) if match
    ]
    section_end = min(candidates) if candidates else len(text)
    return heading, text[heading.end() : section_end], section_end


def _validate_status_and_relation_claims(
    claim_text: str,
    rec: dict,
    records: dict,
    readme_path: pathlib.Path,
    adr_id: str,
    label: str,
    reference_links: dict = None,
    *,
    allow_negated: bool = False,
):
    """Validate lifecycle and supersession claims across a full index field.

    Literal backslash escapes for line/control separators are normalized before
    scanning. Otherwise an annotation such as ``accepted\\nsuperseded`` would
    hide the second lifecycle word behind the word character ``n`` and evade
    the word-boundary status scan.

    Status words are recognized anywhere outside relation expressions, so
    prefixes such as ``Status:`` or ``Currently`` cannot hide a contradictory
    lifecycle claim. Relation keywords are scanned across the entire field so
    all named targets are checked (not only the first target or first clause),
    including qualifier words, comma/``and`` target lists, underscore/dash
    ``superseded_by``/``superseded - by`` variants, and hyphenated
    ``superseded-by`` metadata style.

    Every named relation target must match both this record's declared
    metadata and the referenced record's reciprocal relation metadata.

    ``allow_negated`` is used for self/subject prose in ADR bodies.  Index
    annotations reject negated wording as ambiguous; ordinary prose may deny a
    state or relation (``This decision is not superseded by ADR-0002``), so
    negated states/relations are ignored there while positive assertions are
    still checked against canonical metadata.
    """
    # Normalize the governed inline safe subset before scanning so emphasis,
    # code spans, escapes, Unicode compatibility forms, and reference links
    # cannot hide a lifecycle or relation claim.
    claim_text = _inline_views(claim_text, reference_links or {})["lifecycle"]
    _reject_contradictory_alternate_relation_verbs(
        claim_text,
        rec,
        f"{readme_path}: index {label} for {adr_id}",
        "annotation",
    )
    relation_matches = list(RELATION_RE.finditer(claim_text))
    relation_spans = []
    for idx, relation_match in enumerate(relation_matches):
        next_relation_start = (
            relation_matches[idx + 1].start()
            if idx + 1 < len(relation_matches)
            else len(claim_text)
        )
        semicolon = claim_text.find(";", relation_match.end())
        clause_end = next_relation_start
        if semicolon != -1:
            clause_end = min(clause_end, semicolon)
        keyword, is_superseded_by, relation_word_start = _relation_match_parts(
            relation_match
        )
        relation_spans.append(
            {
                "match": relation_match,
                "clause_end": clause_end,
                "target_span_end": next_relation_start,
                "keyword": keyword,
                "is_superseded_by": is_superseded_by,
                "relation_word_start": relation_word_start,
            }
        )

    # Mask relation keywords, status qualifiers on relation targets, and
    # qualified partial-supersession scope prose before scanning lifecycle
    # words. A qualifier before a target (``superseded by accepted ADR-0186``)
    # describes that target, and a scope phrase after the target (``for
    # accepted changes``) describes the scope; neither is a lifecycle claim
    # about the record being validated. Status text elsewhere in the clause
    # remains a lifecycle claim, so ``superseded by ADR-0002, proposed`` cannot
    # hide a contradictory status behind the relation expression.
    masked = list(claim_text)
    for span in relation_spans:
        relation_match = span["match"]
        for pos in range(relation_match.start(), relation_match.end()):
            masked[pos] = " "
        clause = claim_text[relation_match.end() : span["clause_end"]]
        clause_targets = list(re.finditer(r"ADR-\d{4}", clause, re.IGNORECASE))
        if not clause_targets:
            continue
        last_target_end = relation_match.end() + clause_targets[-1].end()
        for status_match in STATUS_WORD_RE.finditer(
            claim_text, relation_match.end(), last_target_end
        ):
            for pos in range(status_match.start(), status_match.end()):
                masked[pos] = " "
        scope_tail = claim_text[last_target_end : span["clause_end"]]
        scope_match = re.search(r"\bfor\b", scope_tail, re.IGNORECASE)
        if scope_match is not None:
            scope_start = last_target_end + scope_match.start()
            for pos in range(scope_start, span["clause_end"]):
                masked[pos] = " "
    status_text = "".join(masked)
    expected_statuses = set()
    for status_match in STATUS_WORD_RE.finditer(status_text):
        if _has_negated_lifecycle_prefix(status_text, status_match.start()):
            if allow_negated:
                continue
            raise ValueError(
                f"{readme_path}: index {label} for {adr_id} uses negated "
                f"lifecycle wording: {status_match.group(0)!r}"
            )
        expected_statuses.add(status_match.group(1).capitalize())

    partial_relation_claimed = False
    for span in relation_spans:
        relation_match = span["match"]
        if _has_negated_lifecycle_prefix(
            claim_text, span["relation_word_start"]
        ):
            if allow_negated:
                continue
            raise ValueError(
                f"{readme_path}: index {label} for {adr_id} uses a negated "
                "supersession relation"
            )
        keyword = span["keyword"]
        is_superseded_by = span["is_superseded_by"]
        remainder = claim_text[relation_match.end() : span["target_span_end"]]
        remainder_stripped = remainder.lstrip().lower()
        targets = [
            target.upper()
            for target in re.findall(r"ADR-\d{4}", remainder, re.IGNORECASE)
        ]
        declared_targets = rec["superseded_by"] if is_superseded_by else rec["supersedes"]
        relation_scope_key = (
            "superseded_by" if is_superseded_by else "supersedes"
        )
        metadata_scopes = rec.get("relation_qualifiers", {}).get(
            relation_scope_key, {}
        )
        if is_superseded_by:
            partial_qualified = (
                bool(targets)
                and rec["status"] != "Superseded"
                and all(metadata_scopes.get(target) for target in targets)
            )
            if not partial_qualified:
                expected_statuses.add("Superseded")

        if targets and re.search(r"\bnone\b", remainder, re.IGNORECASE):
            raise ValueError(
                f"{readme_path}: index {label} for {adr_id} combines 'none' "
                f"with ADR targets in a {keyword} claim: {remainder.strip()!r}"
            )

        if not targets:
            if re.match(r"^none\b", remainder_stripped):
                if declared_targets:
                    raise ValueError(
                        f"{readme_path}: index {label} for {adr_id} declares {keyword} none but metadata declares {declared_targets}"
                    )
                continue
            raise ValueError(
                f"{readme_path}: index {label} for {adr_id} declares {keyword} without an ADR target"
            )

        missing_targets = [target for target in targets if target not in declared_targets]
        if missing_targets:
            if is_superseded_by:
                raise ValueError(
                    f"{readme_path}: index {label} for {adr_id} declares supersession by {targets} but Superseded-by metadata is {rec['superseded_by'] or 'empty'}"
                )
            raise ValueError(
                f"{readme_path}: index {label} for {adr_id} declares Supersedes {targets} but metadata declares {rec['supersedes'] or 'none'}"
            )

        any_partial_scope = any(
            metadata_scopes.get(target) is not None for target in targets
        )
        if not allow_negated and (
            any_partial_scope
            or re.search(
                r"\bfor\b",
                claim_text[relation_match.end() : span["clause_end"]],
                re.IGNORECASE,
            )
        ):
            claimed_scope = _parse_index_claim_relation_scope(
                claim_text[relation_match.end() : span["clause_end"]],
                f"{readme_path}: index {label} for {adr_id}",
                keyword,
                any_partial_scope,
            )
            if claimed_scope is not None or any_partial_scope:
                for target in targets:
                    declared_scope = metadata_scopes.get(target)
                    claimed_key = _partial_scope_comparison_key(claimed_scope)
                    declared_key = _partial_scope_comparison_key(declared_scope)
                    if declared_scope is not None:
                        if claimed_scope is None:
                            raise ValueError(
                                f"{readme_path}: index {label} for {adr_id} "
                                f"declares {keyword} {target} without the "
                                "declared partial-supersession scope qualifier "
                                f"{declared_scope!r}"
                            )
                        if claimed_key != declared_key:
                            raise ValueError(
                                f"{readme_path}: index {label} for {adr_id} "
                                f"declares {keyword} {target} scope qualifier "
                                f"{claimed_scope!r} but metadata declares "
                                f"{declared_scope!r}"
                            )
                    elif claimed_scope is not None:
                        raise ValueError(
                            f"{readme_path}: index {label} for {adr_id} "
                            f"declares {keyword} {target} scope qualifier "
                            f"{claimed_scope!r} but metadata has no "
                            "partial-supersession scope for that target"
                        )
            if any_partial_scope:
                partial_relation_claimed = True
        for target in targets:
            target_rec = records.get(target)
            if target_rec is None:
                raise ValueError(
                    f"{readme_path}: index {label} for {adr_id} names "
                    f"missing reciprocal ADR target {target}"
                )
            if is_superseded_by:
                if adr_id not in target_rec["supersedes"]:
                    raise ValueError(
                        f"{readme_path}: index {label} for {adr_id} declares "
                        f"supersession by {target} but {target} Supersedes "
                        f"metadata is "
                        f"{target_rec['supersedes'] or 'none'}"
                    )
            elif adr_id not in target_rec["superseded_by"]:
                raise ValueError(
                    f"{readme_path}: index {label} for {adr_id} declares "
                    f"Supersedes {target} but {target} Superseded-by "
                    f"metadata is {target_rec['superseded_by'] or 'none'}"
                )

    if (
        partial_relation_claimed
        and rec["status"] != "Superseded"
        and rec["status"] not in expected_statuses
    ):
        raise ValueError(
            f"{readme_path}: index {label} for {adr_id} claims qualified "
            f"partial supersession but must retain declared lifecycle "
            f"{rec['status']!r}"
        )

    for expected_status in sorted(expected_statuses):
        if rec["status"] != expected_status:
            raise ValueError(
                f"{readme_path}: index {label} for {adr_id} declares {expected_status!r} but metadata declares {rec['status']!r}"
            )


INDEX_LIST_MARKER_RE = re.compile(
    r"^(?P<indent>[ \t]*)(?:[-+*]|\d+[.)])[ \t]+(?P<content>.*)$"
)
INDEX_ANY_HEADING_RE = re.compile(r"^[ \t]{0,3}#{1,6}[ \t]+\S")
INDEX_TABLE_SEPARATOR_RE = re.compile(r":?-{3,}:?")


def _index_table_blocks(lines):
    """Return ``{start: end}`` for valid GFM table blocks.

    A table block is a contiguous run of pipe-bearing rows whose second row
    is a delimiter row. Isolated pipe-bearing lines are lazy text, not a
    table, and must remain available to list-item continuation parsing.
    """
    blocks = {}
    index = 0
    while index < len(lines):
        if _split_gfm_table_row(lines[index]) is None:
            index += 1
            continue
        end = index
        while end < len(lines) and _split_gfm_table_row(lines[end]) is not None:
            end += 1
        if end - index >= 2:
            header = _split_gfm_table_row(lines[index])
            separator = _split_gfm_table_row(lines[index + 1])
            if (
                header
                and separator
                and len(header) == len(separator)
                and all(
                    INDEX_TABLE_SEPARATOR_RE.fullmatch(cell)
                    for cell in separator
                )
            ):
                blocks[index] = end
        index = end
    return blocks


def _contains_broad_lifecycle_assertion(text: str) -> bool:
    """Return whether normalized prose asserts lifecycle state.

    This is intentionally stricter than ordinary prose parsing and is used in
    governed index positions. Adjectival uses followed by a noun (``accepted
    decision history``) remain ordinary prose; terminal, standalone, negated,
    copular, labelled, parenthesized, and relation forms are claims.
    """
    if RELATION_RE.search(text):
        return True
    if STATUS_LABEL_RE.search(text) or STATUS_LABEL_CLAIM_RE.search(text):
        return True
    for status_match in STATUS_WORD_RE.finditer(text):
        if _has_negated_lifecycle_prefix(text, status_match.start()):
            return True
    stripped = text.strip()
    structural = re.sub(
        r"^(?:[ \t]{0,3}#{1,6}[ \t]+|(?:[-+*]|\d+[.)])[ \t]+)",
        "",
        stripped,
    )
    wrapped_status = (
        rf"[\s\(\[{{]*(?:currently[ \t]+)?{STATUS_WORD_PATTERN}"
        + STATUS_WRAPPED_TRAILING
    )
    if re.fullmatch(wrapped_status, structural, re.IGNORECASE):
        return True
    if re.fullmatch(
        rf"[^:\n]{{1,40}}:[ \t]*(?:currently[ \t]+)?"
        rf"{STATUS_WORD_PATTERN}[ \t]*[.!]?",
        structural,
        re.IGNORECASE,
    ):
        return True
    if re.search(
        rf"\b(?:is|are|was|were|be|been|being|remains?|currently|now)"
        rf"\s+(?:not\s+)?(?:now\s+)?{STATUS_WORD_PATTERN}{STATUS_TOKEN_END}",
        structural,
        re.IGNORECASE,
    ):
        return True
    # Predicate forms need not put the lifecycle word immediately after the
    # copula: ``remains in draft state``, ``is currently in proposed state``,
    # and ``has draft lifecycle status`` are all assertions about the ADR.
    if re.search(
        rf"\b(?:is|are|was|were|be|been|being|remains?|has|have|had)\b"
        rf"[^.\n]{{0,60}}?\b{STATUS_WORD_PATTERN}{STATUS_TOKEN_END}"
        rf"[^.\n]{{0,30}}?\b(?:state|status|lifecycle)\b",
        structural,
        re.IGNORECASE,
    ):
        return True
    if re.search(
        rf"\b(?:is|are|was|were|be|been|being|remains?)\b"
        rf"[^.\n]{{0,60}}?\b{STATUS_WORD_PATTERN}{STATUS_TOKEN_END}"
        rf"(?=[ \t]+(?:today|currently|now|still|presently|pending|"
        rf"at[ \t]+present)\b)",
        structural,
        re.IGNORECASE,
    ):
        return True
    # A parenthesized status is a declaration wherever it appears in the
    # governed field, not only when it is the entire value.
    if re.search(
        rf"[\(\[]\s*(?:currently[ \t]+)?{STATUS_WORD_PATTERN}"
        rf"{STATUS_TOKEN_END}",
        structural,
        re.IGNORECASE,
    ):
        return True
    # Terminal status words are claims in governed positions. A status used
    # adjectivally before a noun does not match.
    if re.search(
        rf"{STATUS_WORD_PATTERN}{STATUS_TOKEN_END}"
        + STATUS_WRAPPED_TRAILING + r"$",
        structural,
        re.IGNORECASE,
    ):
        return True
    return False


def _contains_lifecycle_claim(text: str, reference_links: dict = None) -> bool:
    """Return whether noncanonical index content asserts lifecycle state.

    The governed inline safe subset is normalized first, so emphasis, code
    spans, literal escapes, Unicode compatibility forms, and reference links
    cannot hide a claim. Legitimate index prose may use words such as
    ``accepted`` adjectivally.
    """
    normalized = _inline_views(text, reference_links or {})["lifecycle"]
    if ADR_REFERENCE_RE.search(normalized):
        return True
    return _contains_broad_lifecycle_assertion(normalized)


MID_SENTENCE_STATUS_QUALIFIER_WORDS = frozenset(
    """
    aboard about above across after afterward against again ahead along
    alongside although amid amidst among amongst apart around as aside
    astray at atop barring because before behind below beneath besides
    between beyond but by concerning considering despite down due during
    except excepting failing following for from given in including inside
    into like minus near notwithstanding of off on once onto opposite out
    outside over past pending per plus regarding respecting round save
    since subject than though through throughout till to touching toward
    towards under underneath unless until up upon via when whenever where
    whereas whether while with within without worth
    """.split()
)

# Adverbial/participial qualifiers are an open class.  These sets cover the
# productive forms (reporting participles, -ly adverbs, and multiword
# prepositions) instead of enumerating only the qualifiers that happened to
# appear in a review example.
MID_SENTENCE_STATUS_QUALIFIER_PARTICIPLES = frozenset(
    """
    acknowledging admitting allowing assuming barring based citing conceding
    concerning considering declaring excepting excluding failing following
    given granting including noting notwithstanding observing owing pending
    providing regarding remembering respecting saving seeing supposing
    touching
    """.split()
)
MID_SENTENCE_STATUS_QUALIFIER_PHRASES = frozenset(
    """
    according contrary due irrespective owing preliminary prior pursuant
    regardless subject subsequent thanks
    """.split()
)
MID_SENTENCE_STATUS_ADVERBS = frozenset(
    """
    absolutely allegedly apparently clearly completely conditionally definitely
    duly effectively especially eventually explicitly expressly finally
    formally fully generally historically implicitly initially internally
    largely mainly merely mostly officially originally partially permanently
    particularly precisely predominantly previously privately provisionally
    publicly recently reportedly seemingly seemingly simply specifically
    subsequently supposedly tacitly temporarily totally ultimately
    unanimously unconditionally wholly
    """.split()
)
MID_SENTENCE_STATUS_DETERMINERS = frozenset(
    """
    a an the this that these those my our your his her its their some any
    no every each either neither another other
    """.split()
)
MID_SENTENCE_STATUS_PREPOSITIONS = frozenset(
    """
    aboard about above across after against along alongside amid amidst among
    amongst around as at atop before behind below beneath beside besides
    between beyond by concerning considering despite down during except
    excepting failing following for from given in including inside into like
    near notwithstanding of off on onto out outside over past pending per
    regarding respecting round since through throughout till to touching
    toward towards under underneath until up upon via with within without
    """.split()
)
MID_SENTENCE_STATUS_FINITE_VERB_RE = re.compile(
    r"\b(?:am|is|are|was|were|be|been|being|has|have|had|do|does|did|"
    r"can|could|may|might|must|shall|should|will|would)\b",
    re.IGNORECASE,
)


def _has_mid_sentence_status_predicate(sentence_before: str) -> bool:
    """Return whether a mid-sentence lifecycle word is a predicate about an ADR.

    ``The board accepted despite review objections ADR-0001`` and ``The board
    accepted, citing unresolved risks, [ADR-0001]`` use the lifecycle word as
    a verb before an adverbial qualifier.  In contrast, ``The accepted design
    is recorded in ADR-0001`` uses it adjectivally, ``The board accepted the
    design recorded in ADR-0001`` has a direct object before a prepositional
    phrase, and ``rules are proposed by [ADR-0154]`` is a passive clause whose
    agent is the ADR.  The analysis is based on predicate/qualifier structure
    rather than a fixed list of review-example words.
    """
    status_matches = list(STATUS_WORD_RE.finditer(sentence_before))
    for status_index, status_match in enumerate(status_matches):
        before = sentence_before[: status_match.start()]
        if not re.search(r"[^\W_][\w'’-]*", before, re.UNICODE):
            # Sentence-initial adjectival/participial forms are handled by the
            # dedicated status-led analysis below.
            continue
        if _has_negated_lifecycle_prefix(sentence_before, status_match.start()):
            continue
        after = sentence_before[status_match.end() :]
        stripped = after.lstrip(" \t,;:-–—")
        if not stripped:
            return True
        words = re.findall(r"[^\W\d_]+", stripped, re.UNICODE)
        if not words:
            continue
        word = words[0].casefold()
        second = words[1].casefold() if len(words) > 1 else ""
        if status_index and word in MID_SENTENCE_STATUS_PREPOSITIONS:
            # A lifecycle word can be a participial/relative modifier of a
            # direct object rather than the main predicate: ``accepted the
            # design proposed by ADR-0001``.  Require the earlier lifecycle
            # verb and a simple object NP so a bare status before an ADR
            # remains a claim (``The decision is superseded in ADR-0002``).
            previous = status_matches[status_index - 1]
            between = sentence_before[previous.end() : status_match.start()]
            determiner = (
                r"(?:the|a|an|this|that|these|those|my|our|your|his|her|"
                r"its|their)"
            )
            noun = r"[^\W\d_]+"
            direct_object = re.fullmatch(
                rf"[\s,;:_\-–—]*{determiner}\s+{noun}"
                rf"(?:\s+{noun})?[\s,;:]*",
                between,
                re.IGNORECASE,
            )
            relative_clause = re.fullmatch(
                rf"[\s,;:_\-–—]*{determiner}\s+{noun}"
                rf"(?:\s+{noun})?\s+(?:that|which)\s+"
                rf"(?:(?:is|are|was|were|be|been|being)|"
                rf"(?:has|have|had)\s+been)"
                rf"(?:\s+{noun}ly)*[\s,;:]*",
                between,
                re.IGNORECASE,
            )
            if direct_object or relative_clause:
                continue
        if word == "by":
            # ``rules are proposed by ADR`` is passive, not a lifecycle
            # assertion about the ADR.  A non-passive subject + lifecycle verb
            # + ``by`` phrase remains a claim.
            if re.search(
                r"\b(?:am|is|are|was|were|be|been|being)\s+"
                r"(?:[^\W_]+ly\s+)*$",
                before,
                re.IGNORECASE,
            ):
                continue
            return True
        if word in MID_SENTENCE_STATUS_QUALIFIER_WORDS:
            return True
        if word in MID_SENTENCE_STATUS_QUALIFIER_PARTICIPLES:
            return True
        if (
            word in MID_SENTENCE_STATUS_QUALIFIER_PHRASES
            and second in {"of", "to"}
        ):
            return True
        if second in {"of", "to"}:
            # Productive adjective + preposition qualifiers are an open
            # class (``mindful of``, ``conscious of``, ``attentive to``).
            # Treat the structural phrase as a predicate qualifier rather
            # than enumerating only adjectives seen in review examples.
            return True
        if word in MID_SENTENCE_STATUS_ADVERBS:
            return True
        if word.endswith("ly") and (
            len(words) == 1
            or second in MID_SENTENCE_STATUS_PREPOSITIONS
            or second in MID_SENTENCE_STATUS_DETERMINERS
            or second in MID_SENTENCE_STATUS_QUALIFIER_PARTICIPLES
        ):
            # Productive -ly adverbs (``conditionally``) are adverbial, while
            # an -ly adjective before a noun (``silly designs``) is not.
            return True
        if after.lstrip().startswith(",") and after.count(",") >= 2:
            # A parenthetical between the predicate and its ADR object is
            # still an assertion about that ADR.
            return True
        if word in MID_SENTENCE_STATUS_DETERMINERS and "," not in after:
            # A determiner-led direct object can itself be the ADR
            # (``accepted the ADR``).  If a preposition, participle, or finite
            # verb follows, the ADR is instead inside an adjunct/clause and is
            # not the object of the lifecycle verb.
            remainder = words[1:]
            if (
                not any(
                    item.casefold() in MID_SENTENCE_STATUS_PREPOSITIONS
                    or item.casefold()
                    in MID_SENTENCE_STATUS_QUALIFIER_PARTICIPLES
                    or item.casefold() in MID_SENTENCE_STATUS_ADVERBS
                    for item in remainder
                )
                and not MID_SENTENCE_STATUS_FINITE_VERB_RE.search(stripped)
            ):
                return True
    return False


def _contains_outside_adr_lifecycle_claim(views: dict) -> bool:
    """Return whether ADR references carry a lifecycle assertion.

    Both linked and bare ADR identifiers are claims in prose outside the
    canonical index. Ordinary prose links remain valid. In particular,
    ``rules are proposed by [ADR-0154]`` is not a lifecycle declaration about
    ADR-0154, and ``see [ADR-0001] for the accepted decision history`` uses
    ``accepted`` adjectivally. Explicit relation/label forms are assertions
    wherever they appear in a block that references an ADR; lifecycle state
    attached directly to a linked or bare ADR is also rejected.
    """
    text = views["lifecycle"]
    # A structural Status declaration outside the canonical index is a
    # competing declaration even when the block contains no ADR reference
    # (for example a decorated annotation or a non-index table cell).
    if STATUS_LABEL_RE.search(text) or STATUS_LABEL_CLAIM_RE.search(text):
        return True
    spans = list(views["adr_links"])
    spans.extend(
        (match.start(), match.end())
        for match in ADR_REFERENCE_RE.finditer(text)
    )
    if not spans:
        return False
    spans = sorted(set(spans))

    if RELATION_RE.search(text):
        return True

    first_link_start, first_link_end = spans[0]
    after_first_link = text[first_link_end:]
    # Claims after the reference are evaluated as prose as well as through
    # the attachment forms below. This catches later sentences without
    # treating lifecycle wording before the reference (for example ``rules
    # are proposed by [ADR-0154]``) as a declaration about the ADR.
    if _contains_broad_lifecycle_assertion(after_first_link):
        return True
    if STATUS_LABEL_RE.search(after_first_link) or STATUS_LABEL_CLAIM_RE.search(
        after_first_link
    ):
        return True
    for status_match in STATUS_WORD_RE.finditer(after_first_link):
        if _has_negated_lifecycle_prefix(
            after_first_link, status_match.start()
        ):
            return True

    direct_status = (
        rf"^(?:currently[ \t]+)?(?:formerly[ \t]+|previously[ \t]+)?"
        rf"{STATUS_WORD_PATTERN}{STATUS_TOKEN_END}"
    )
    copular_status = (
        rf"^(?:which[ \t]+|that[ \t]+)?"
        rf"(?:is|are|was|were|be|been|being|remains?|currently|now)"
        rf"[ \t]+(?:not[ \t]+)?(?:now[ \t]+)?"
        rf"{STATUS_WORD_PATTERN}{STATUS_TOKEN_END}"
    )
    parenthesized_status = (
        rf"^[\(\[]\s*(?:currently[ \t]+)?{STATUS_WORD_PATTERN}"
        rf"{STATUS_TOKEN_END}"
    )
    terminal_status = re.compile(
        rf"{STATUS_WORD_PATTERN}{STATUS_TOKEN_END}" + STATUS_WRAPPED_TRAILING + r"$",
        re.IGNORECASE,
    )
    status_before_link = re.compile(
        rf"{STATUS_WORD_PATTERN}{STATUS_TOKEN_END}[\s:;,\-–—]*$",
        re.IGNORECASE,
    )
    qualified_status_before_link_anywhere = re.compile(
        rf"{STATUS_WORD_PATTERN}{STATUS_TOKEN_END}[ \t]+"
        rf"(?:for|as|in|on|at|from|with|without|under|after|before|"
        rf"during|through|via|per|because|since|until|unless|if|when|"
        rf"while|though|although|following|pending|subject|based|"
        rf"approved|unanimously|historical|now)\b[^.\n]{{0,120}}$",
        re.IGNORECASE,
    )
    qualified_status_before_link = re.compile(
        rf"^(?:currently[ \t]+)?(?:formerly[ \t]+|previously[ \t]+)?"
        rf"{STATUS_WORD_PATTERN}{STATUS_TOKEN_END}(?![-\s]*by\b)"
        rf"[ \t]+(?:for|as|in|on|at|from|with|without|under|after|before|"
        rf"during|through|via|per|because|since|until|unless|if|when|while|"
        rf"though|although|historical|now)\b[^.\n]{{0,120}}$",
        re.IGNORECASE,
    )

    for start, end in spans:
        before = text[:start]
        after = text[end:]
        after_stripped = after.lstrip(" \t,;:-–—")
        if re.match(direct_status, after_stripped, re.IGNORECASE):
            return True
        if re.match(copular_status, after_stripped, re.IGNORECASE):
            return True
        if re.match(parenthesized_status, after_stripped, re.IGNORECASE):
            return True
        if terminal_status.search(after):
            return True
        if status_before_link.search(before):
            return True
        before_line = before.rsplit("\n", 1)[-1]
        structural_before = re.sub(
            r"^[ \t]{0,3}(?:#{1,6}[ \t]+|(?:[-+*]|\d+[.)])[ \t]+)?",
            "",
            before_line,
        )
        sentence_before = re.split(
            r"(?<=[.!?])\s+", structural_before
        )[-1]
        if _has_mid_sentence_status_predicate(sentence_before):
            return True
        if qualified_status_before_link.match(sentence_before):
            return True
        if qualified_status_before_link_anywhere.search(sentence_before):
            return True
        status_led_sentence = re.match(
            rf"^(?:currently[ \t]+)?(?:formerly[ \t]+|previously[ \t]+)?"
            rf"{STATUS_WORD_PATTERN}{STATUS_TOKEN_END}"
            rf"(?P<middle>[^.\n]{{0,120}})$",
            sentence_before,
            re.IGNORECASE,
        )
        if status_led_sentence:
            middle = status_led_sentence.group("middle")
            middle_stripped = middle.lstrip(" \t,;:-–—")
            # Sentence-initial adjectival prose has a finite verb or a
            # participial reduced relative before the ADR (``Accepted design
            # decisions are recorded in ADR-0001`` or ``Accepted practices
            # documented in ADR-0001``). A status-led qualifier without one
            # (``Accepted following review ADR-0001``) is a lifecycle
            # assertion about that ADR. Qualifier-led forms stay claims even
            # if a later participial phrase is present.
            if re.match(
                r"(?:for|as|in|on|at|from|with|without|under|after|before|"
                r"during|through|via|per|because|since|until|unless|if|"
                r"when|while|though|although|following|by|pending|subject|"
                r"historical|now)\b",
                middle_stripped,
                re.IGNORECASE,
            ):
                return True
            if re.search(
                rf"{STATUS_TOKEN_START}{STATUS_WORD_PATTERN}{STATUS_TOKEN_END}",
                middle,
                re.IGNORECASE,
            ):
                return True
            finite_verb = re.search(
                r"\b(?:am|is|are|was|were|be|been|being|has|have|had|"
                r"do|does|did|can|could|may|might|must|shall|should|"
                r"will|would)\b",
                middle,
                re.IGNORECASE,
            )
            participle = re.search(
                r"\b[^\W\d_][\w'’-]*ed\b", middle, re.IGNORECASE
            )
            if not finite_verb:
                if participle is None:
                    return True
                # A reduced relative needs a noun before the participle
                # (``Accepted practices documented in ADR-0001``).  A bare
                # participle or adverb + participle directly after the
                # status is a claim (``Accepted based on review ADR-0001``,
                # ``Accepted unanimously approved ADR-0001``).
                prefix_tokens = re.findall(
                    r"[^\W\d_][\w'’-]*",
                    middle[: participle.start()],
                    re.UNICODE,
                )
                adverbs = {
                    "currently", "formerly", "previously", "now",
                    "formally", "officially", "duly", "fully",
                    "unanimously", "conditionally", "provisionally",
                    "historically", "generally", "broadly",
                }
                if all(
                    token.casefold() in adverbs for token in prefix_tokens
                ):
                    return True
    return False


def _strip_blockquote_marker(line: str) -> str:
    return re.sub(r"^(?:[ ]{0,3}>[ \t]?)*", "", line)


def _contains_entry_lifecycle_claim(text: str) -> bool:
    """Return whether an ADR-like entry asserts lifecycle/relation state."""
    normalized = _inline_views(text, {})["lifecycle"]
    return bool(
        STATUS_WORD_RE.search(normalized)
        or RELATION_RE.search(normalized)
        or STATUS_LABEL_RE.search(normalized)
    )


def _claim_blocks(text: str):
    """Yield contiguous nonblank Markdown blocks for claim analysis."""
    current = []
    for line in text.splitlines():
        if line.strip():
            current.append(line)
            continue
        if current:
            yield "\n".join(current)
            current = []
    if current:
        yield "\n".join(current)


def _mask_reference_definition_lines(text: str) -> str:
    """Mask document-wide reference definitions from claim scanning.

    The indexes come from the same container-aware scanner used for link
    resolution, so a multiline definition cannot leave its destination behind
    as an apparent lifecycle/path claim.
    """
    _, consumed = _scan_reference_definitions(text)
    lines = []
    for index, line in enumerate(text.splitlines(keepends=True)):
        if index in consumed:
            body, ending = _split_line_ending(line)
            lines.append(_mask_line(body) + ending)
        else:
            lines.append(line)
    return "".join(lines)


def _validate_no_adr_entries_outside_index(
    text: str, readme_path: pathlib.Path
):
    """Reject lifecycle claims attached to ADR links outside the index.

    Prose links to ADRs remain valid, including qualified prose such as
    ``rules are proposed by [ADR-0154]`` and ``see [ADR-0001] for the accepted
    decision history``. A lifecycle/relation assertion in prose, a list item,
    or any table cell is not valid outside the canonical section. Reference
    definitions resolve document-wide, while fenced/quoted/indented examples
    remain non-declarations.
    """
    reference_links = _extract_reference_definitions(text)
    heading, _, section_end = _adr_index_section(text, readme_path)
    _, claim_text = _markdown_views(text)
    outside = claim_text[: heading.start()] + "\n" + claim_text[section_end:]
    outside = _mask_reference_definition_lines(outside)

    for block in _claim_blocks(outside):
        views = _inline_views(block, reference_links)
        if _contains_outside_adr_lifecycle_claim(views):
            raise ValueError(
                f"{readme_path}: ADR lifecycle claim outside the canonical "
                f"## ADR index section: {block.strip()!r}"
            )

    for line in outside.splitlines():
        content = _strip_blockquote_marker(line)
        cells = _split_gfm_table_row(content)
        if cells:
            cell_views = [_inline_views(cell, reference_links) for cell in cells]
            if any(view["adr_links"] for view in cell_views) and any(
                _contains_broad_lifecycle_assertion(view["lifecycle"])
                for view in cell_views
            ):
                raise ValueError(
                    f"{readme_path}: ADR lifecycle claim outside the canonical "
                    f"## ADR index section: {line.strip()!r}"
                )
        marker = INDEX_LIST_MARKER_RE.match(content)
        candidate = marker.group("content") if marker else content.lstrip()
        if re.match(
            r"^\[(?:ADR-\d{4})\]\([^)]+\)",
            candidate,
            re.IGNORECASE,
        ) and _contains_entry_lifecycle_claim(candidate):
            raise ValueError(
                f"{readme_path}: ADR index entry outside the canonical "
                f"## ADR index section: {line.strip()!r}"
            )
        if (
            cells
            and re.fullmatch(
                r"\[ADR-\d{4}\]\([^)]+\)",
                cells[0],
                re.IGNORECASE,
            )
            and _contains_entry_lifecycle_claim(" ".join(cells))
        ):
            raise ValueError(
                f"{readme_path}: ADR index table row outside the canonical "
                f"## ADR index section: {line.strip()!r}"
            )


def _parse_index_blocks(index_body: str):
    """Parse the index section into table, list-item, and other blocks.

    List-item blocks include GFM lazy continuation lines, pipe-bearing text,
    and indented paragraphs after blank lines. Only a new root-level list
    marker, heading, or valid table block terminates an item.
    """
    lines = index_body.splitlines()
    table_blocks = _index_table_blocks(lines)
    table_owner = {}
    for start, end in table_blocks.items():
        for index in range(start, end):
            table_owner[index] = start

    entries = []
    index = 0
    while index < len(lines):
        if index in table_owner:
            start = index
            end = table_blocks[start]
            entries.append(("table", list(range(start, end))))
            index = end
            continue
        line = lines[index]
        if not line.strip():
            index += 1
            continue
        marker = INDEX_LIST_MARKER_RE.match(line)
        if marker:
            content_indent = marker.start("content")
            item = [index]
            index += 1
            pending_blank = False
            while index < len(lines):
                if index in table_owner:
                    break
                following = lines[index]
                if not following.strip():
                    item.append(index)
                    pending_blank = True
                    index += 1
                    continue
                following_marker = INDEX_LIST_MARKER_RE.match(following)
                following_indent = len(following) - len(
                    following.lstrip(" \t")
                )
                if pending_blank:
                    if following_indent >= content_indent:
                        item.append(index)
                        pending_blank = False
                        index += 1
                        continue
                    break
                if (
                    following_marker
                    and following_indent < content_indent
                ):
                    break
                if (
                    INDEX_ANY_HEADING_RE.match(following)
                    and following_indent < content_indent
                ):
                    break
                item.append(index)
                index += 1
            entries.append(("list", item))
            continue

        block = [index]
        index += 1
        while (
            index < len(lines)
            and lines[index].strip()
            and index not in table_owner
        ):
            if INDEX_LIST_MARKER_RE.match(
                lines[index]
            ) or INDEX_ANY_HEADING_RE.match(lines[index]):
                break
            block.append(index)
            index += 1
        entries.append(("other", block))
    return entries, lines


def validate_index_metadata_annotations(text: str, records: dict, readme_path: pathlib.Path):
    """Validate the required ADR index entries and their annotations.

    Every ADR must have a canonical index entry inside the ``## ADR index``
    section. A filename mention in another section (or in index prose) is not
    an index entry and must not satisfy coverage. GFM tables with optional
    outer pipes, all GFM list markers (``-``, ``*``, ``+``, and ordered
    lists), complete list-item continuation blocks, and every table cell that
    can carry a lifecycle/supersession claim are validated so no alternate
    form can bypass the checks.
    """
    _validate_no_adr_entries_outside_index(text, readme_path)
    reference_links = _extract_reference_definitions(text)
    heading, _, section_end = _adr_index_section(text, readme_path)
    _, claim_text = _markdown_views(text)
    index_body = claim_text[heading.end() : section_end]
    # Reference definitions are document-wide metadata, not index entries or
    # lifecycle claims, even when they occur inside the index section.
    index_body = _mask_reference_definition_lines(index_body)
    entries, lines = _parse_index_blocks(index_body)

    indexed_entries = {}
    for kind, indices in entries:
        if kind == "table":
            for index in indices:
                line = lines[index]
                cells = _split_gfm_table_row(line)
                if cells is None:
                    continue
                if not cells:
                    raise ValueError(
                        f"{readme_path}: empty ADR index table row: "
                        f"{line.strip()!r}"
                    )
                first_cell = cells[0]
                table_m = re.fullmatch(
                    r"\[(ADR-\d{4})\]\(([^)]+)\)",
                    first_cell,
                    re.IGNORECASE,
                )
                if not table_m:
                    if re.search(r"ADR-\d{4}", first_cell, re.IGNORECASE):
                        raise ValueError(
                            f"{readme_path}: index table row must use the "
                            "canonical [ADR-XXXX](filename) link in its first "
                            f"cell: {first_cell!r}"
                        )
                    if any(
                        _contains_lifecycle_claim(cell, reference_links)
                        for cell in cells
                    ):
                        raise ValueError(
                            f"{readme_path}: noncanonical ADR index table row "
                            f"contains a lifecycle/supersession claim: "
                            f"{line.strip()!r}"
                        )
                    continue
                adr_id = table_m.group(1).upper()
                filename = table_m.group(2).strip()
                if len(cells) != 4:
                    raise ValueError(
                        f"{readme_path}: index table row for {adr_id} has "
                        f"{len(cells)} columns, expected 4"
                    )
                rec = records.get(adr_id)
                if rec is None:
                    continue
                if filename != rec["filename"]:
                    raise ValueError(
                        f"{readme_path}: index link for {adr_id} targets "
                        f"{filename}, expected {rec['filename']}"
                    )
                if not cells[1] or not cells[2] or not cells[3]:
                    raise ValueError(
                        f"{readme_path}: index table row for {adr_id} has an "
                        "empty Subject, Status, or Affected Services cell"
                    )
                indexed_entries.setdefault(adr_id, []).append(filename)
                for label, claim_text in (
                    ("subject cell", cells[1]),
                    ("status cell", cells[2]),
                    ("affected-services cell", cells[3]),
                ):
                    _validate_status_and_relation_claims(
                        claim_text,
                        rec,
                        records,
                        readme_path,
                        adr_id,
                        label,
                        reference_links,
                    )
            continue

        if kind == "list":
            first_line = lines[indices[0]]
            marker = INDEX_LIST_MARKER_RE.match(first_line)
            content = marker.group("content")
            bullet_m = re.match(
                r"^\[(ADR-\d{4})\]\(([^)]+)\)(.*)$",
                content,
                re.IGNORECASE,
            )
            full_text = "\n".join(lines[index] for index in indices)
            if not bullet_m:
                if re.search(r"ADR-\d{4}", content, re.IGNORECASE):
                    raise ValueError(
                        f"{readme_path}: malformed ADR index list entry: "
                        f"{first_line.strip()!r}"
                    )
                if _contains_lifecycle_claim(full_text, reference_links):
                    raise ValueError(
                        f"{readme_path}: noncanonical ADR index list content "
                        f"contains a lifecycle/supersession claim: "
                        f"{full_text.strip()!r}"
                    )
                continue
            adr_id = bullet_m.group(1).upper()
            filename = bullet_m.group(2).strip()
            annotation = "\n".join(
                [bullet_m.group(3)] + [lines[index] for index in indices[1:]]
            ).strip()
            annotation = re.sub(
                r"^(?:[—–-]\s*|:\s*)", "", annotation
            ).strip()
            if annotation.startswith("(") and annotation.endswith(")"):
                annotation = annotation[1:-1].strip()
            rec = records.get(adr_id)
            if rec is None:
                continue
            if filename != rec["filename"]:
                raise ValueError(
                    f"{readme_path}: index link for {adr_id} targets "
                    f"{filename}, expected {rec['filename']}"
                )
            indexed_entries.setdefault(adr_id, []).append(filename)
            if not annotation:
                continue
            _validate_status_and_relation_claims(
                annotation,
                rec,
                records,
                readme_path,
                adr_id,
                "annotation",
                reference_links,
            )
            continue

        full_text = "\n".join(lines[index] for index in indices)
        if _contains_lifecycle_claim(full_text, reference_links):
            raise ValueError(
                f"{readme_path}: ADR-like index content outside a canonical "
                f"table/list entry: {full_text.strip()!r}"
            )

    for adr_id, rec in records.items():
        if rec["filename"] not in indexed_entries.get(adr_id, []):
            raise ValueError(
                f"{readme_path}: ADR file '{rec['filename']}' ({adr_id}) has no "
                "canonical entry in the ## ADR index section"
            )


def validate_or_update_index_file(repo_root: pathlib.Path, records: dict, update: bool = False):
    readme_path = repo_root / "docs" / "adr" / "README.md"
    if not readme_path.exists():
        raise ValueError(f"ADR index document missing: {readme_path}")
    if readme_path.is_symlink() or not readme_path.is_file():
        raise ValueError(
            f"ADR index document must be a canonical regular file: {readme_path}"
        )

    text = readme_path.read_text(encoding="utf-8")
    new_table = generate_adr_index_table(records)

    # Require the canonical heading in both modes. In update mode a renamed or
    # missing heading must fail rather than append a second table and leave a
    # contradictory section that validation would otherwise ignore.
    heading, _, section_end = _adr_index_section(text, readme_path)
    if update:
        _validate_no_adr_entries_outside_index(text, readme_path)
        prefix = text[: heading.start()].rstrip()
        suffix = text[section_end:].lstrip()
        sections = [section for section in (prefix, new_table, suffix) if section]
        updated_text = "\n\n".join(sections) + "\n"
        readme_path.write_text(updated_text, encoding="utf-8")
        print(f"Updated ADR index table in {readme_path}")
    else:
        validate_index_metadata_annotations(text, records, readme_path)


def validate_broken_links(repo_root: pathlib.Path):
    search_dirs = [repo_root / "docs" / "adr", repo_root / "docs" / "specs"]
    md_files = []
    for d in search_dirs:
        if d.exists():
            md_files.extend(d.glob("*.md"))

    broken = []

    def check_link(md_file, link: str) -> None:
        link = _restore_escaped_parentheses(link.strip())
        if link.startswith("<") and link.endswith(">"):
            link = link[1:-1].strip()
        if _is_external_destination(_decode_destination(link)):
            return
        parts = link.split("#", 1)
        path_part = parts[0]
        anchor_part = parts[1] if len(parts) > 1 else None

        if path_part == "":
            target_path = md_file
        else:
            path_unquoted = _decode_destination(path_part)
            target_path = (md_file.parent / path_unquoted).resolve()

        if not target_path.exists():
            broken.append(
                f"{md_file.relative_to(repo_root)}: broken link '{link}' "
                f"-> {target_path}"
            )
            return

        if anchor_part and target_path.suffix == ".md":
            target_text = target_path.read_text(encoding="utf-8")
            headings = re.findall(r"^#+\s+(.+)$", target_text, re.MULTILINE)
            slugs = [slugify(h) for h in headings]
            decoded_anchor = _decode_destination(anchor_part)
            if (
                slugify(decoded_anchor) not in slugs
                and decoded_anchor.lower()
                not in [h.lower() for h in headings]
            ):
                broken.append(
                    f"{md_file.relative_to(repo_root)}: broken anchor "
                    f"'{link}' -> anchor '{decoded_anchor}' not found in "
                    f"{target_path.name}"
                )

    for md_file in md_files:
        text = md_file.read_text(encoding="utf-8")
        scan_text = _normalize_escapes(
            html.unescape(text), protect_parentheses=True
        )
        for match in _iter_inline_link_matches(scan_text):
            check_link(md_file, match["destination"])
        for destination in _scan_html_link_destinations(scan_text):
            check_link(md_file, destination)

    if broken:
        raise ValueError("Broken markdown links detected:\n" + "\n".join(broken))


def _parse_normative_source_cell(
    cell: str,
    subject: str,
    ns_file: pathlib.Path,
    reference_links: dict = None,
):
    context = f"{ns_file}: authority-map row '{subject}'"
    if not cell:
        raise ValueError(f"{context} has an empty normative-source cell")
    if cell.count("`") % 2:
        raise ValueError(f"{context} has an unmatched backtick in its normative source")
    raw_files = re.findall(r"`([^`]+)`", cell)
    if not raw_files:
        raise ValueError(f"{context} has no backticked normative source file")
    outside_code = re.sub(r"`[^`]*`", " ", cell)
    if _contains_unbackticked_repo_path(outside_code, reference_links):
        raise ValueError(
            f"{context} contains an unbackticked repository path in its "
            "normative source cell"
        )
    return raw_files


def _split_governed_cell_tokens(cell: str):
    """Split a governed cell on commas outside links and code spans.

    A comma inside ``[label](destination)``, an autolink, or a backticked
    path is content, not a separator.  Unbalanced markup is left in one
    token so the downstream strict parsers fail closed.
    """
    tokens = []
    current = []
    stack = []
    in_backticks = False
    escaped = False
    pairs = {")": "(", "]": "[", ">": "<"}
    for char in cell:
        if escaped:
            current.append(char)
            escaped = False
            continue
        if char == "\\":
            current.append(char)
            escaped = True
            continue
        if char == "`":
            in_backticks = not in_backticks
            current.append(char)
            continue
        if in_backticks:
            current.append(char)
            continue
        if char in "([<":
            stack.append(char)
            current.append(char)
            continue
        if char in ")]>":
            if stack and stack[-1] == pairs[char]:
                stack.pop()
            current.append(char)
            continue
        if char == "," and not stack:
            tokens.append("".join(current).strip())
            current = []
            continue
        current.append(char)
    tokens.append("".join(current).strip())
    return tokens


def _parse_authority_summary_cell(
    cell: str,
    subject: str,
    ns_file: pathlib.Path,
    reference_links: dict = None,
):
    """Parse an authority-map summary cell without dropping local paths.

    Backticked paths are governed summary documents. Descriptive prose is
    tolerated, but any path-like token must be backticked so it cannot be
    silently omitted from contradictory-claim coverage.
    """
    context = f"{ns_file}: authority-map row '{subject}'"
    if cell in DASH_ONLY_CELLS:
        return []
    if not cell:
        raise ValueError(
            f"{context} has an empty summary cell; use — for none"
        )
    summary_files = []
    for token in _split_governed_cell_tokens(cell):
        if not token:
            raise ValueError(f"{context} has an empty summary-cell token")
        parsed = _split_backticked_annotation(token)
        if parsed and "`" not in parsed[0]:
            path, annotation = parsed
            if annotation is not None:
                if "`" in annotation or _contains_unbackticked_repo_path(
                    annotation, reference_links
                ):
                    raise ValueError(
                        f"{context} hides a repository path inside a "
                        f"summary-cell annotation: {token!r}"
                    )
            summary_files.append(path)
            continue
        if "`" in token:
            raise ValueError(
                f"{context} has a malformed summary-cell token {token!r} "
                "(expected a backticked path or —)"
            )
        if _contains_unbackticked_repo_path(token, reference_links):
            raise ValueError(
                f"{context} contains an unbackticked repository path in its "
                f"summary cell: {token!r}"
            )
        # Non-path descriptive prose is allowed but is not a governed source.
    return summary_files


def _parse_related_summary_cell(cell: str, subject: str, ns_file: pathlib.Path):
    context = f"{ns_file}: Proposed source row '{subject}'"
    if cell in DASH_ONLY_CELLS:
        return []
    if not cell:
        raise ValueError(
            f"{context} has an empty related-summary cell; use — for none"
        )
    summary_files = []
    for token in _split_governed_cell_tokens(cell):
        token_m = re.fullmatch(r"`([^`]+)`", token)
        if not token_m:
            raise ValueError(
                f"{context} has malformed related-summary token {token!r} "
                "(expected a backticked path or —)"
            )
        summary_files.append(token_m.group(1))
    return summary_files


def _parse_proposed_source_cell(
    cell: str,
    subject: str,
    ns_file: pathlib.Path,
    reference_links: dict = None,
):
    """Parse the strict proposed-source grammar.

    A source cell is one or more backticked paths joined only by ``and``,
    optionally followed by parenthesized annotations. Bare adjacent paths,
    comma/semicolon/``or`` separators, arbitrary prose, and paths inside
    annotations are rejected so a summary document cannot be moved into the
    source column to escape claim coverage.
    """
    context = f"{ns_file}: Proposed source row '{subject}'"
    if not cell:
        raise ValueError(f"{context} has an empty source cell")
    paths = []
    pos = 0
    length = len(cell)
    while pos < length:
        while pos < length and cell[pos].isspace():
            pos += 1
        if pos >= length:
            break
        if cell[pos] != "`":
            raise ValueError(
                f"{context} has malformed source-cell text at position {pos}; "
                "expected a backticked path"
            )
        end = cell.find("`", pos + 1)
        if end == -1:
            raise ValueError(f"{context} has an unterminated backticked path")
        raw = cell[pos + 1 : end]
        if not raw.strip():
            raise ValueError(f"{context} has an empty backticked path")
        paths.append(raw)
        pos = end + 1
        separator_consumed = False
        while pos < length:
            while pos < length and cell[pos].isspace():
                pos += 1
            if pos < length and cell[pos] == "(":
                close = _matching_parenthesis(cell, pos)
                if close is None:
                    raise ValueError(
                        f"{context} has an unterminated parenthesized annotation"
                    )
                annotation = cell[pos + 1 : close]
                if "`" in annotation or _contains_unbackticked_repo_path(
                    annotation, reference_links
                ):
                    raise ValueError(
                        f"{context} hides a path or nested annotation inside "
                        f"parentheses: {annotation!r}"
                    )
                pos = close + 1
                continue
            separator = re.match(r"\band\b", cell[pos:], re.IGNORECASE)
            if separator:
                pos += separator.end()
                if not re.match(r"\s*`", cell[pos:]):
                    raise ValueError(
                        f"{context} has a source-path separator without a "
                        "following backticked path"
                    )
                separator_consumed = True
                break
            if pos != length:
                if cell[pos:].strip():
                    raise ValueError(
                        f"{context} has unexpected source-cell text: "
                        f"{cell[pos:].strip()!r}"
                    )
                pos = length
            break
        if pos >= length:
            break
        if not separator_consumed:
            break
    if not paths:
        raise ValueError(f"{context} has no source file")
    return paths


def _normative_authority_kind(normalized: str):
    """Return the approved authority class for a repository path.

    Arbitrary documentation files are not normative authorities merely
    because a table names them. Approved classes are the ADR/SPEC families,
    architecture/contract data, compatibility data, protocol/workflow
    contracts, and the two explicitly governed policy/roadmap documents.
    """
    if re.fullmatch(r"docs/adr/ADR-\d{4}-[^/]+\.md", normalized):
        return "adr"
    if re.fullmatch(r"docs/specs/SPEC-\d{4}-[^/]+\.md", normalized):
        return "spec"
    if normalized in NORMATIVE_EXACT_AUTHORITIES:
        return NORMATIVE_EXACT_AUTHORITIES[normalized]
    for prefix in ("contracts", "compatibility", "proto", "workflows"):
        if normalized.startswith(prefix + "/"):
            extension = pathlib.PurePosixPath(normalized).suffix.lower()
            if extension in NORMATIVE_DATA_EXTENSIONS[prefix]:
                return "contract-data" if prefix == "contracts" else prefix
    if normalized.startswith(".github/workflows/"):
        extension = pathlib.PurePosixPath(normalized).suffix.lower()
        if extension in NORMATIVE_DATA_EXTENSIONS["workflows"]:
            return "workflows"
    return None


class _JsonObjectPairs(list):
    """JSON object pairs retained so duplicate keys stay visible."""


def _json_object_pairs(pairs):
    return _JsonObjectPairs(pairs)


def _check_json_duplicate_keys(node) -> None:
    """Reject duplicate keys at every JSON object depth."""
    if isinstance(node, _JsonObjectPairs):
        seen = set()
        for key, value in node:
            if key in seen:
                raise ValueError(f"duplicate JSON object key {key!r}")
            seen.add(key)
            _check_json_duplicate_keys(value)
    elif isinstance(node, list):
        for item in node:
            _check_json_duplicate_keys(item)


def _json_data_status_values(document):
    if not isinstance(document, _JsonObjectPairs):
        return []
    return [
        value
        for key, value in document
        if isinstance(key, str) and key.lower() == "status"
    ]


def _load_yaml_authority(text: str, path: pathlib.Path):
    """Parse YAML with a SafeLoader that rejects duplicate mapping keys."""
    try:
        import yaml
    except ImportError as exc:
        raise ValueError(
            f"{path}: PyYAML is required to validate YAML normative data"
        ) from exc

    class UniqueKeyLoader(yaml.SafeLoader):
        pass

    def construct_mapping(loader, node, deep=False):
        if not isinstance(node, yaml.MappingNode):
            return yaml.SafeLoader.construct_mapping(loader, node, deep)
        loader.flatten_mapping(node)
        mapping = {}
        for key_node, value_node in node.value:
            key = loader.construct_object(key_node, deep=deep)
            try:
                hash(key)
            except TypeError as exc:
                raise ValueError(
                    f"{path}: unhashable YAML mapping key {key!r}"
                ) from exc
            if key in mapping:
                raise ValueError(
                    f"{path}: duplicate YAML mapping key {key!r}"
                )
            mapping[key] = loader.construct_object(value_node, deep=deep)
        return mapping

    UniqueKeyLoader.construct_mapping = construct_mapping
    try:
        return yaml.load(text, Loader=UniqueKeyLoader)
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError(f"{path}: invalid YAML: {exc}") from exc


def _load_toml_authority(text: str, path: pathlib.Path):
    """Parse TOML with the standard-library parser."""
    try:
        import tomllib
    except ImportError as exc:
        raise ValueError(
            f"{path}: Python 3.11+ tomllib is required to validate TOML "
            "normative data"
        ) from exc
    try:
        return tomllib.loads(text)
    except Exception as exc:
        raise ValueError(f"{path}: invalid TOML: {exc}") from exc


def _mapping_data_status_values(document):
    if not isinstance(document, dict):
        return []
    return [
        value
        for key, value in document.items()
        if isinstance(key, str) and key.lower() == "status"
    ]


def _data_status_values(path: pathlib.Path):
    """Return ``(values, duplicate)`` for top-level data status keys.

    JSON, YAML, and TOML authorities are decoded by their real parsers with
    duplicate-key rejection.  YAML uses a SafeLoader variant that checks every
    mapping, and TOML uses ``tomllib``.  Parse failures and unavailable
    parsers fail closed.  Nested schema/status properties are intentionally
    not lifecycle declarations; ``proto`` retains the conservative
    top-level line scan because it has no standard-library parser here.
    """
    text = path.read_text(encoding="utf-8")
    suffix = path.suffix.lower()
    if suffix == ".json":
        try:
            document = json.loads(text, object_pairs_hook=_json_object_pairs)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"{path}: invalid JSON: {exc}") from exc
        _check_json_duplicate_keys(document)
        values = _json_data_status_values(document)
        return values, len(values) > 1
    if suffix in {".yaml", ".yml"}:
        document = _load_yaml_authority(text, path)
        values = _mapping_data_status_values(document)
        return values, len(values) > 1
    if suffix == ".toml":
        document = _load_toml_authority(text, path)
        values = _mapping_data_status_values(document)
        return values, len(values) > 1

    values = []
    for line in text.splitlines():
        if not line.strip() or line[:1].isspace():
            continue
        match = re.match(
            r"^['\"]?status['\"]?[ \t]*[:=][ \t]*(.*?)"
            r"(?:[ \t]+#.*)?$",
            line,
            re.IGNORECASE,
        )
        if match:
            values.append(match.group(1).strip().strip("['\"]").strip())
    return values, len(values) > 1


def _validate_data_authority_status(path: pathlib.Path, context: str) -> None:
    """Reject top-level denied or ambiguous lifecycle markers in data.

    YAML/TOML/proto authorities are not required to carry an ADR-style
    lifecycle header. If a top-level ``status`` key is present, however, a
    Proposed/Superseded/etc. value cannot be presented as normative, including
    when it is hidden after an accepted value (``accepted and superseded``).
    Duplicate top-level status keys are ambiguous.
    """
    values, duplicate = _data_status_values(path)
    if duplicate:
        raise ValueError(
            f"{context}: ambiguous duplicate top-level status declarations "
            f"in normative data authority '{path.name}'"
        )
    if not values:
        return
    value = values[0]
    if not isinstance(value, str):
        raise ValueError(
            f"{context}: normative authority '{path.name}' has a non-scalar "
            "top-level status value"
        )
    _reject_unicode_format_characters(
        value, f"{context}: normative data status"
    )
    lifecycles = {
        match.group(1).lower()
        for match in STATUS_WORD_RE.finditer(
            _normalize_unicode(value)
        )
    }
    denied = sorted(lifecycles.intersection(NORMATIVE_DENIED_LIFECYCLES))
    if denied:
        raise ValueError(
            f"{context}: normative authority '{path.name}' declares "
            f"non-normative or ambiguous lifecycle '{denied[0]}'"
        )


def _validate_normative_authority(
    repo_root: pathlib.Path,
    normalized: str,
    resolved: pathlib.Path,
    context: str,
) -> None:
    """Validate path class and lifecycle authority for a normative source."""
    kind = _normative_authority_kind(normalized)
    if kind is None:
        raise ValueError(
            f"{context}: '{normalized}' is outside the approved normative "
            "authority path classes"
        )

    if kind in {"adr", "spec"}:
        status = _declared_document_status(resolved)
        allowed = {"accepted"} if kind == "adr" else {"accepted", "normative"}
        if status not in allowed:
            raise ValueError(
                f"{context}: normative {kind.upper()} authority "
                f"'{normalized}' must declare an accepted"
                f"{' or normative' if kind == 'spec' else ''} lifecycle "
                f"(found {status or 'no status'})"
            )
        return

    if kind == "policy":
        status = _declared_document_status(resolved)
        if status in NORMATIVE_DENIED_LIFECYCLES:
            raise ValueError(
                f"{context}: normative authority '{normalized}' declares "
                f"non-normative lifecycle '{status}'"
            )
        return

    if kind == "contract-data" and normalized.lower().endswith(".md"):
        status = _declared_document_status(resolved)
        if status not in {"accepted", "normative"}:
            raise ValueError(
                f"{context}: normative contract '{normalized}' must declare "
                f"an accepted or normative lifecycle "
                f"(found {status or 'no status'})"
            )
        return

    _validate_data_authority_status(resolved, context)


def validate_normative_sources(repo_root: pathlib.Path):
    ns_file = repo_root / "docs" / "NORMATIVE_SOURCES.md"
    if not ns_file.exists():
        raise ValueError(f"Missing normative sources authority file: {ns_file}")
    if ns_file.is_symlink() or not ns_file.is_file():
        raise ValueError(
            f"Normative sources authority file must be a canonical regular "
            f"file: {ns_file}"
        )

    raw_text = ns_file.read_text(encoding="utf-8")
    reference_links = _extract_reference_definitions(raw_text)
    text, _ = _markdown_views(raw_text)

    authority_headings = list(
        re.finditer(
            r"^[ ]{0,3}##[ \t]+Authority map[ \t]*"
            r"(?:[ \t]+#+[ \t]*)?\r?$",
            text,
            re.MULTILINE | re.IGNORECASE,
        )
    )
    authority_heading_variants = list(
        re.finditer(
            r"^[ ]{0,3}##[ \t]+Authority map\b[^\n]*$",
            text,
            re.MULTILINE | re.IGNORECASE,
        )
    )
    authority_setext = [
        match
        for match in SETEXT_HEADING_RE.finditer(text)
        if match.group("title").strip().lower() == "authority map"
    ]
    if not authority_headings:
        raise ValueError(f"{ns_file}: Missing ## Authority map section")
    if (
        len(authority_headings) > 1
        or len(authority_heading_variants) > 1
        or authority_setext
    ):
        raise ValueError(f"{ns_file}: Multiple ## Authority map sections")
    authority_heading = authority_headings[0]
    next_heading = NEXT_H2_RE.search(text, authority_heading.end())
    authority_end = next_heading.start() if next_heading else len(text)
    authority_lines = text[authority_heading.end() : authority_end].splitlines()
    authority_blocks = _table_blocks(authority_lines)
    if not authority_blocks:
        raise ValueError(f"{ns_file}: Failed to parse ## Authority map table")
    covered_lines = {
        index for block in authority_blocks for index, _ in block
    }
    for index, line in enumerate(authority_lines):
        if line.strip() and index not in covered_lines:
            raise ValueError(
                f"{ns_file}: Malformed authority-map content outside a GFM "
                f"table row: {line!r}"
            )

    expected_authority_header = [
        "Subject",
        "Normative source",
        "Summary-only documents",
    ]
    subjects_seen = set()
    summary_docs_found = set()
    normative_files_found = set()

    for table_number, block in enumerate(authority_blocks, start=1):
        if len(block) < 2:
            raise ValueError(
                f"{ns_file}: Authority map table {table_number} is missing its "
                "separator row"
            )
        header = _split_gfm_table_row(block[0][1])
        separator = _split_gfm_table_row(block[1][1])
        if header != expected_authority_header:
            raise ValueError(
                f"{ns_file}: Authority map table {table_number} header must "
                f"be {expected_authority_header}, got {header}"
            )
        if len(separator) != len(expected_authority_header) or any(
            not re.fullmatch(r":?-{3,}:?", cell) for cell in separator
        ):
            raise ValueError(
                f"{ns_file}: Authority map table {table_number} separator row "
                "is malformed"
            )
        rows = block[2:]
        if not rows:
            raise ValueError(
                f"{ns_file}: Authority map table {table_number} has no rows"
            )
        for _, row in rows:
            parts = _split_gfm_table_row(row)
            if len(parts) != len(expected_authority_header):
                raise ValueError(
                    f"{ns_file}: Authority map row has {len(parts)} columns, "
                    f"expected {len(expected_authority_header)}: {row!r}"
                )
            subject, normative_srcs, summary_docs = parts
            if not subject:
                raise ValueError(
                    f"{ns_file}: Authority map row has an empty Subject cell"
                )
            if subject in subjects_seen:
                raise ValueError(
                    f"{ns_file}: Duplicate subject in authority map: '{subject}'"
                )
            subjects_seen.add(subject)

            raw_norm_files = _parse_normative_source_cell(
                normative_srcs, subject, ns_file, reference_links
            )
            raw_sum_files = _parse_authority_summary_cell(
                summary_docs, subject, ns_file, reference_links
            )
            norm_files = []
            for raw in raw_norm_files:
                normalized, resolved = _resolve_repo_file(
                    repo_root, raw, f"{ns_file}: normative source"
                )
                _validate_normative_authority(
                    repo_root,
                    normalized,
                    resolved,
                    f"{ns_file}: normative source '{raw}'",
                )
                norm_files.append(normalized)
                normative_files_found.add(normalized)
            sum_files = []
            for raw in raw_sum_files:
                normalized, _ = _resolve_repo_file(
                    repo_root, raw, f"{ns_file}: summary document"
                )
                sum_files.append(normalized)
                summary_docs_found.add(normalized)

            overlap = set(norm_files).intersection(sum_files)
            if overlap:
                raise ValueError(
                    f"{ns_file}: File(s) listed as both normative and summary "
                    f"for subject '{subject}': {sorted(overlap)}"
                )

    # Proposed sources are non-normative, but their related summary-only
    # documents remain subject to the same contradictory-claim checks. Parse
    # every table in the section so a later table cannot silently drop
    # coverage.
    proposed_heading_re = re.compile(
        r"^[ ]{0,3}##[ \t]+Proposed sources\b[^\n]*$",
        re.MULTILINE | re.IGNORECASE,
    )
    proposed_headings = list(proposed_heading_re.finditer(text))
    if not proposed_headings:
        raise ValueError(f"{ns_file}: Missing ## Proposed sources section")
    if len(proposed_headings) > 1:
        raise ValueError(f"{ns_file}: Multiple ## Proposed sources sections")
    proposed_heading = proposed_headings[0]
    next_heading = NEXT_H2_RE.search(text, proposed_heading.end())
    proposed_end = next_heading.start() if next_heading else len(text)
    proposed_section = text[proposed_heading.end() : proposed_end]

    proposed_blocks = _table_blocks(proposed_section.splitlines())
    if not proposed_blocks:
        raise ValueError(f"{ns_file}: Failed to parse ## Proposed sources table")

    expected_proposed_header = [
        "Subject",
        "Proposed source",
        "Related summary-only documents",
    ]
    proposed_subjects_seen = set()
    proposed_row_count = 0
    proposed_files_found = set()

    for table_number, block in enumerate(proposed_blocks, start=1):
        if len(block) < 2:
            raise ValueError(
                f"{ns_file}: Proposed sources table {table_number} is missing "
                "its separator row"
            )
        proposed_header = _split_gfm_table_row(block[0][1])
        separator = _split_gfm_table_row(block[1][1])
        if proposed_header != expected_proposed_header:
            raise ValueError(
                f"{ns_file}: Proposed sources table {table_number} header must "
                f"be {expected_proposed_header}, got {proposed_header}"
            )
        if len(separator) != len(proposed_header) or any(
            not re.fullmatch(r":?-{3,}:?", cell) for cell in separator
        ):
            raise ValueError(
                f"{ns_file}: Proposed sources table {table_number} separator "
                "row is malformed"
            )
        proposed_rows = block[2:]
        if not proposed_rows:
            raise ValueError(
                f"{ns_file}: Proposed sources table {table_number} has no rows"
            )

        for _, row in proposed_rows:
            proposed_row_count += 1
            parts = _split_gfm_table_row(row)
            if len(parts) != len(proposed_header):
                raise ValueError(
                    f"{ns_file}: Proposed sources table {table_number} row has "
                    f"{len(parts)} columns, expected {len(proposed_header)}: {row!r}"
                )
            subject, proposed_srcs, summary_docs = parts
            if not subject:
                raise ValueError(
                    f"{ns_file}: Proposed sources table {table_number} row has "
                    "an empty Subject cell"
                )
            if subject in proposed_subjects_seen:
                raise ValueError(
                    f"{ns_file}: Duplicate subject in proposed sources table: "
                    f"'{subject}'"
                )
            proposed_subjects_seen.add(subject)

            raw_proposed_files = _parse_proposed_source_cell(
                proposed_srcs, subject, ns_file, reference_links
            )
            raw_sum_files = _parse_related_summary_cell(
                summary_docs, subject, ns_file
            )
            proposed_files = []
            for raw in raw_proposed_files:
                normalized, resolved = _resolve_repo_file(
                    repo_root, raw, f"{ns_file}: proposed source"
                )
                if not normalized.startswith(PROPOSED_SOURCE_ALLOWED_PREFIXES):
                    raise ValueError(
                        f"{ns_file}: Proposed source '{raw}' is outside the "
                        "architecture/contract domains "
                        f"{PROPOSED_SOURCE_ALLOWED_PREFIXES}; a summary "
                        "authority cannot become a proposed source by adding "
                        "a mutable Status header"
                    )
                declared_status = _declared_document_status(resolved)
                if declared_status != "proposed":
                    raise ValueError(
                        f"{ns_file}: Proposed source '{raw}' must declare "
                        f"'Status: Proposed' (found {declared_status or 'no status'})"
                    )
                proposed_files.append(normalized)
                proposed_files_found.add(normalized)
            sum_files = []
            for raw in raw_sum_files:
                normalized, _ = _resolve_repo_file(
                    repo_root, raw, f"{ns_file}: related summary document"
                )
                sum_files.append(normalized)
                summary_docs_found.add(normalized)

            overlap = set(proposed_files).intersection(sum_files)
            if overlap:
                raise ValueError(
                    f"{ns_file}: File(s) listed as both proposed source and "
                    f"related summary for subject '{subject}': {sorted(overlap)}"
                )

    if proposed_row_count == 0:
        raise ValueError(f"{ns_file}: Proposed sources table has no rows")

    # Effective summary authority is role-based, not column-based: inherent
    # summary authorities plus every current summary-only/related-summary
    # cell. Cross-row normative citation is valid, but a proposed source may
    # not silently replace any effective summary authority.
    effective_summary_docs = summary_docs_found.union(
        INHERENT_SUMMARY_AUTHORITIES
    )
    summary_overlap = proposed_files_found.intersection(effective_summary_docs)
    if summary_overlap:
        raise ValueError(
            f"{ns_file}: File(s) listed as both proposed source and summary "
            f"document: {sorted(summary_overlap)}"
        )
    normative_overlap = proposed_files_found.intersection(normative_files_found)
    if normative_overlap:
        raise ValueError(
            f"{ns_file}: File(s) listed as both normative and proposed: "
            f"{sorted(normative_overlap)}"
        )

    # Role coverage is independent of column placement: a canonical summary
    # authority cannot escape contradictory-claim checks by being moved into
    # (or removed from) a normative/proposed-source cell.
    return effective_summary_docs


def validate_summary_documents(repo_root: pathlib.Path, summary_docs: set):
    errors = []
    for doc_name in summary_docs:
        p = repo_root / doc_name
        if not p.exists():
            continue
        text = p.read_text(encoding="utf-8")

        # Rule A: Unqualified PostgreSQL support claim
        pg_unqualified = re.findall(r"(?i)\bpostgresql\s+(?:is\s+)?supported\b", text)
        for match in pg_unqualified:
            snippet_idx = text.lower().find(match.lower())
            if snippet_idx != -1:
                ctx = text[max(0, snippet_idx - 60) : min(len(text), snippet_idx + 60)].lower()
                if not any(k in ctx for k in ["not", "planned", "target", "unsupported", "future", "until"]):
                    errors.append(f"{doc_name}: Unqualified claim of PostgreSQL support: '{match}'")

        # Rule B: Unqualified 50 MB footprint claim
        fp_matches = re.finditer(r"(?i)\b50\s*mb\b", text)
        for m in fp_matches:
            ctx = text[max(0, m.start() - 50) : min(len(text), m.end() + 50)].lower()
            if not any(k in ctx for k in ["target", "approx", "goal", "aim", "estimate", "profile"]):
                errors.append(f"{doc_name}: 50 MB footprint claim missing target qualifier: '{ctx.strip()}'")

    if errors:
        raise ValueError("Contradictory summary document claims detected:\n" + "\n".join(errors))


def main():
    parser = argparse.ArgumentParser(description="Validate ADR index and normative governance")
    parser.add_argument("--root", type=str, default=".", help="Path to repository root")
    parser.add_argument("--update-index", action="store_true", help="Update ADR index table in docs/adr/README.md")
    args = parser.parse_args()

    repo_root = pathlib.Path(args.root).resolve()
    adr_dir = repo_root / "docs" / "adr"

    print("Validating ADR directory metadata...")
    records = validate_adr_dir(adr_dir)

    print(f"Validating ADR index document ({len(records)} ADR records)...")
    validate_or_update_index_file(repo_root, records, update=args.update_index)

    print("Validating markdown links in docs/adr and docs/specs...")
    validate_broken_links(repo_root)

    print("Validating normative sources authority map...")
    summary_docs = validate_normative_sources(repo_root)

    print("Checking summary documents for contradictory claims...")
    validate_summary_documents(repo_root, summary_docs)

    print(f"Clean validation: {len(records)} ADRs verified, acyclic supersession links, valid metadata, 0 broken links, normative authority verified.")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print(f"Validation failed: {e}", file=sys.stderr)
        sys.exit(1)

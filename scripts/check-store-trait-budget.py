#!/usr/bin/env python3
"""Mechanical direct/effective method budget check for store repository traits.

The issue #1356 port split keeps leaf repository traits within a ~30-method
budget.  Counting only methods declared directly in a trait body understates
the real surface of aggregate traits that inherit several ports, so this check
measures both:

* direct methods declared in each trait body;
* effective methods: the sum of direct methods across the trait and every
  transitive supertrait (each reachable trait counted once).

Every trait declared anywhere under the store source root (regardless of
visibility or name) must keep both direct and effective counts at or below the
fixed budget of 30.  Broad compatibility aggregates may exceed the effective
budget only through the explicit allow-list, which pins their exact direct and
effective method counts, rejects unknown fields, and requires a non-empty
justification.  Self-test mode runs fail-closed parser and budget fixtures
without touching the repository.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
DEFAULT_SOURCE_ROOT = REPO_ROOT / "crates" / "o3k-store" / "src"
DEFAULT_ALLOWLIST = SCRIPT_DIR / "store-trait-budget-allowlist.json"
DEFAULT_BUDGET = 30

sys.path.insert(0, str(SCRIPT_DIR))
from rust_source_scope import RustLexState  # noqa: E402

MARKER_SUPERTRAITS = {"Send", "Sync", "Sized", "?Sized"}
FUNCTION_SUPER_TRAITS = {"Fn", "FnMut", "FnOnce"}
IDENT_RE = r"(?:r#)?[A-Za-z_][A-Za-z0-9_]*"
METHOD_DECL_RE = re.compile(
    rf"(?:async\s+)?fn\s+({IDENT_RE})\b"
)
TRAIT_KEYWORD_RE = re.compile(r"\btrait\b")
TRAIT_DECL_RE = re.compile(rf"trait\s+({IDENT_RE})\b")
MACRO_INVOCATION_RE = re.compile(
    rf"{IDENT_RE}(?:\s*::\s*{IDENT_RE})*\s*!(?!\s*=)"
)
FUNCTION_SUPER_TRAIT_RE = re.compile(
    rf"(?:::\s*)?(?:{IDENT_RE}\s*::\s*)*"
    rf"(?:{'|'.join(sorted(FUNCTION_SUPER_TRAITS))})\s*\("
)
TRAIT_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
ALLOWLIST_TOP_LEVEL_KEYS = frozenset({"budget", "aggregate_exceptions"})
ALLOWLIST_ENTRY_KEYS = frozenset({"direct_methods", "effective_methods", "reason"})


class TraitBudgetError(RuntimeError):
    """Raised when source or allow-list input cannot be analyzed."""


@dataclass(frozen=True)
class TraitInfo:
    name: str
    path: str
    line: int
    direct_methods: tuple[str, ...]
    supertraits: tuple[str, ...]


@dataclass
class BudgetReport:
    rows: list[tuple[TraitInfo, int, int]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def _strip_rust(lines: list[str]) -> str:
    """Replace comments/string contents with spaces while preserving braces."""
    lexer = RustLexState()
    return "\n".join(lexer.code(line) for line in lines)


_OPEN_DELIMITERS = {"<": ">", "(": ")", "[": "]", "{": "}"}
_CLOSE_DELIMITERS = {">": "<", ")": "(", "]": "[", "}": "{"}


def _is_ident_char(char: str) -> bool:
    return char.isalnum() or char == "_"


def _keyword_at(text: str, index: int, keyword: str) -> bool:
    if not text.startswith(keyword, index):
        return False
    if index > 0 and _is_ident_char(text[index - 1]):
        return False
    # Keywords inside raw identifiers such as `r#trait` are identifiers, not
    # keywords.
    if (
        index >= 2
        and text[index - 2 : index] == "r#"
        and (index == 2 or not _is_ident_char(text[index - 3]))
    ):
        return False
    end = index + len(keyword)
    return end >= len(text) or not _is_ident_char(text[end])


def _normalize_identifier(identifier: str) -> str:
    return identifier[2:] if identifier.startswith("r#") else identifier


def _is_arrow_angle(text: str, index: int) -> bool:
    return text[index] == ">" and index > 0 and text[index - 1] in "-="


def _split_top_level(value: str, separator: str) -> list[str]:
    parts: list[str] = []
    stack: list[str] = []
    start = 0
    index = 0
    while index < len(value):
        char = value[index]
        if char in "<>" and "{" in stack:
            index += 1
            continue
        if char in _OPEN_DELIMITERS:
            stack.append(char)
        elif char in _CLOSE_DELIMITERS:
            if _is_arrow_angle(value, index):
                index += 1
                continue
            if stack:
                expected = _OPEN_DELIMITERS[stack[-1]]
                if char == expected:
                    stack.pop()
                elif not (char == ">" and stack[-1] in "([{"):
                    raise TraitBudgetError(
                        f"mismatched delimiter {char!r} in supertrait bounds"
                    )
            elif char != ">":
                raise TraitBudgetError(
                    f"unexpected closing delimiter {char!r} in supertrait bounds"
                )
        elif char == separator and not stack:
            parts.append(value[start:index])
            start = index + 1
        index += 1
    if stack:
        raise TraitBudgetError("unbalanced delimiters in supertrait bounds")
    parts.append(value[start:])
    return [part.strip() for part in parts if part.strip()]


def _find_trait_body_start(
    code: str, start: int, name: str, path: Path
) -> tuple[int, str]:
    """Find the trait body opening brace after its full balanced header."""
    stack: list[str] = []
    index = start
    while index < len(code):
        char = code[index]
        if not stack:
            if char == "{":
                return index, code[start:index]
            if char == ";":
                raise TraitBudgetError(
                    f"trait {name} in {path} is not a braced definition"
                )
            if _keyword_at(code, index, "trait"):
                raise TraitBudgetError(
                    f"trait {name} in {path} has no body before next trait declaration"
                )
        if char in "<>" and "{" in stack:
            index += 1
            continue
        if char in _OPEN_DELIMITERS:
            stack.append(char)
        elif char in _CLOSE_DELIMITERS:
            if _is_arrow_angle(code, index):
                index += 1
                continue
            if stack:
                expected = _OPEN_DELIMITERS[stack[-1]]
                if char == expected:
                    stack.pop()
                elif not (char == ">" and stack[-1] in "([{"):
                    raise TraitBudgetError(
                        f"mismatched delimiter {char!r} in header of trait "
                        f"{name} in {path}"
                    )
            elif char != ">":
                raise TraitBudgetError(
                    f"unexpected closing delimiter {char!r} in header of trait "
                    f"{name} in {path}"
                )
        index += 1
    raise TraitBudgetError(f"trait {name} in {path} has no body")


def _find_top_level_char(
    text: str, target: str, name: str, path: Path, *, skip_arrows: bool = True
) -> int:
    stack: list[str] = []
    index = 0
    while index < len(text):
        char = text[index]
        if char in "<>" and "{" in stack:
            index += 1
            continue
        if char in _OPEN_DELIMITERS:
            stack.append(char)
        elif char in _CLOSE_DELIMITERS:
            if skip_arrows and _is_arrow_angle(text, index):
                index += 1
                continue
            if stack:
                expected = _OPEN_DELIMITERS[stack[-1]]
                if char == expected:
                    stack.pop()
                elif not (char == ">" and stack[-1] in "([{"):
                    raise TraitBudgetError(
                        f"mismatched delimiter {char!r} in header of trait "
                        f"{name} in {path}"
                    )
            elif char != ">":
                raise TraitBudgetError(
                    f"unexpected closing delimiter {char!r} in header of trait "
                    f"{name} in {path}"
                )
        elif (
            not stack
            and char == ":"
            and target == ":"
            and text.startswith("::", index)
        ):
            index += 2
            continue
        elif not stack and char == target:
            return index
        index += 1
    if stack:
        raise TraitBudgetError(
            f"unbalanced delimiters in header of trait {name} in {path}"
        )
    return -1


def _find_top_level_keyword(
    text: str, keyword: str, name: str, path: Path
) -> int:
    stack: list[str] = []
    index = 0
    while index < len(text):
        char = text[index]
        if char in "<>" and "{" in stack:
            index += 1
            continue
        if char in _OPEN_DELIMITERS:
            stack.append(char)
        elif char in _CLOSE_DELIMITERS:
            if _is_arrow_angle(text, index):
                index += 1
                continue
            if stack:
                expected = _OPEN_DELIMITERS[stack[-1]]
                if char == expected:
                    stack.pop()
                elif not (char == ">" and stack[-1] in "([{"):
                    raise TraitBudgetError(
                        f"mismatched delimiter {char!r} in header of trait "
                        f"{name} in {path}"
                    )
            elif char != ">":
                raise TraitBudgetError(
                    f"unexpected closing delimiter {char!r} in header of trait "
                    f"{name} in {path}"
                )
        elif not stack and _keyword_at(text, index, keyword):
            return index
        index += 1
    if stack:
        raise TraitBudgetError(
            f"unbalanced delimiters in header of trait {name} in {path}"
        )
    return -1


def _strip_hrtb_prefix(bound: str, owner: str, path: Path) -> str:
    value = bound.strip()
    while _keyword_at(value, 0, "for"):
        index = len("for")
        while index < len(value) and value[index].isspace():
            index += 1
        if index >= len(value) or value[index] != "<":
            break
        depth = 1
        cursor = index + 1
        while cursor < len(value) and depth:
            char = value[cursor]
            if char == "<":
                depth += 1
            elif char == ">":
                if not _is_arrow_angle(value, cursor):
                    depth -= 1
            cursor += 1
        if depth != 0:
            raise TraitBudgetError(
                f"cannot parse higher-ranked bound {bound!r} on {owner} in {path}"
            )
        value = value[cursor:].strip()
    return value


def _reject_macro_invocation(
    text: str, context: str, owner: str, path: Path
) -> None:
    for index in range(len(text)):
        if index > 0 and _is_ident_char(text[index - 1]):
            continue
        macro_match = MACRO_INVOCATION_RE.match(text, index)
        if macro_match:
            raise TraitBudgetError(
                "cannot analyze macro invocation "
                f"{macro_match.group(0).strip()!r} in {context} of trait "
                f"{owner} in {path}"
            )


def _strip_outer_parentheses(value: str, owner: str, path: Path) -> str:
    text = value.strip()
    while text.startswith("(") and text.endswith(")"):
        stack: list[str] = []
        matching_close = -1
        index = 0
        while index < len(text):
            char = text[index]
            if char in "<>" and "{" in stack:
                index += 1
                continue
            if char in _OPEN_DELIMITERS:
                stack.append(char)
            elif char in _CLOSE_DELIMITERS:
                if _is_arrow_angle(text, index):
                    index += 1
                    continue
                if stack:
                    expected = _OPEN_DELIMITERS[stack[-1]]
                    if char == expected:
                        stack.pop()
                        if not stack:
                            matching_close = index
                            break
                    elif not (char == ">" and stack[-1] in "([{"):
                        raise TraitBudgetError(
                            f"mismatched delimiter {char!r} in bound on {owner} "
                            f"in {path}"
                        )
                elif char != ">":
                    raise TraitBudgetError(
                        f"unexpected closing delimiter {char!r} in bound on "
                        f"{owner} in {path}"
                    )
            index += 1
        if matching_close != len(text) - 1:
            break
        text = text[1:-1].strip()
    return text


def _normalize_bound_wrappers(value: str, owner: str, path: Path) -> str:
    current = value.strip()
    while True:
        updated = _strip_hrtb_prefix(current, owner, path)
        updated = _strip_outer_parentheses(updated, owner, path)
        if updated == current:
            return current
        current = updated


def _parse_trait_bound(bound: str, owner: str, path: Path) -> str | None:
    raw = bound.strip()
    if not raw or raw.startswith("'"):
        return None
    _reject_macro_invocation(raw, "supertrait bound", owner, path)
    value = _normalize_bound_wrappers(raw, owner, path)
    if not value:
        raise TraitBudgetError(
            f"cannot parse empty supertrait bound on {owner} in {path}"
        )
    if FUNCTION_SUPER_TRAIT_RE.match(value):
        return None
    base = value.split("<", 1)[0].strip()
    segments = [segment.strip() for segment in base.split("::")]
    raw_name = segments[-1]
    trait_name = _normalize_identifier(raw_name)
    if trait_name in MARKER_SUPERTRAITS:
        return None
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", trait_name):
        raise TraitBudgetError(
            f"cannot parse supertrait bound {raw!r} on {owner} in {path}"
        )
    return trait_name


def _parse_trait_bounds(raw_bounds: str, owner: str, path: Path) -> list[str]:
    supertraits: list[str] = []

    def visit(bound: str) -> None:
        raw = bound.strip()
        if not raw:
            return
        _reject_macro_invocation(raw, "supertrait bound", owner, path)
        value = _normalize_bound_wrappers(raw, owner, path)
        if not value:
            raise TraitBudgetError(
                f"cannot parse empty supertrait bound on {owner} in {path}"
            )
        parts = _split_top_level(value, "+")
        if len(parts) != 1:
            if not parts:
                raise TraitBudgetError(
                    f"cannot parse supertrait bound {raw!r} on {owner} in {path}"
                )
            for part in parts:
                visit(part)
            return
        trait_name = _parse_trait_bound(value, owner, path)
        if trait_name is not None and trait_name not in supertraits:
            supertraits.append(trait_name)

    for bound in _split_top_level(raw_bounds, "+"):
        visit(bound)
    return supertraits


def _parse_where_self_supertraits(
    where_clause: str, owner: str, path: Path
) -> list[str]:
    supertraits: list[str] = []
    for predicate in _split_top_level(where_clause, ","):
        predicate = predicate.strip()
        if not predicate:
            continue
        colon = _find_top_level_char(predicate, ":", owner, path)
        if colon == -1:
            raise TraitBudgetError(
                f"cannot parse where predicate {predicate!r} on {owner} in {path}"
            )
        raw_left = predicate[:colon].strip()
        _reject_macro_invocation(raw_left, "where-predicate left side", owner, path)
        left = _normalize_bound_wrappers(raw_left, owner, path)
        if left != "Self":
            continue
        for trait_name in _parse_trait_bounds(predicate[colon + 1 :], owner, path):
            if trait_name not in supertraits:
                supertraits.append(trait_name)
    return supertraits


def _find_matching_brace(source: str, open_index: int) -> int:
    depth = 0
    for index in range(open_index, len(source)):
        char = source[index]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return index
    raise TraitBudgetError("unterminated trait body")


def _skip_attribute(body: str, index: int) -> int:
    """Return the index after an outer/inner attribute starting at `#`."""
    cursor = index + 1
    if cursor < len(body) and body[cursor] == "!":
        cursor += 1
    if cursor >= len(body) or body[cursor] != "[":
        return index + 1
    depth = 0
    while cursor < len(body):
        char = body[cursor]
        if char == "[":
            depth += 1
        elif char == "]":
            depth -= 1
            if depth == 0:
                return cursor + 1
        cursor += 1
    raise TraitBudgetError("unterminated attribute in trait body")


def _direct_methods(body: str) -> tuple[str, ...]:
    methods: list[str] = []
    depth = 0
    index = 0
    while index < len(body):
        char = body[index]
        if char == "{":
            depth += 1
            index += 1
            continue
        if char == "}":
            depth -= 1
            if depth < 0:
                raise TraitBudgetError("unbalanced trait body")
            index += 1
            continue
        if depth == 0:
            if char == "#" and (
                (index + 1 < len(body) and body[index + 1] in "[!")
            ):
                index = _skip_attribute(body, index)
                continue
            if index == 0 or not _is_ident_char(body[index - 1]):
                macro_match = MACRO_INVOCATION_RE.match(body, index)
                if macro_match:
                    raise TraitBudgetError(
                        "cannot analyze macro invocation "
                        f"{macro_match.group(0).strip()!r} in trait body"
                    )
            match = METHOD_DECL_RE.match(body, index)
            if match and (
                index == 0 or not (body[index - 1].isalnum() or body[index - 1] == "_")
            ):
                methods.append(_normalize_identifier(match.group(1)))
                index = match.end()
                continue
        index += 1
    if depth != 0:
        raise TraitBudgetError("unbalanced trait body")
    return tuple(methods)


def parse_traits_from_sources(
    sources: dict[Path, str],
) -> dict[str, TraitInfo]:
    """Parse every trait declaration from a mapping of path -> source.

    All trait declarations under the store source root are counted regardless
    of visibility (`pub`, `pub(crate)`, `pub(super)`, `pub(in ...)`, or private)
    or name, so new broad traits cannot bypass the budget by using a different
    name or visibility.  Unparseable trait keywords fail closed.
    """
    traits: dict[str, TraitInfo] = {}
    for path, source in sorted(sources.items(), key=lambda pair: str(pair[0])):
        code = _strip_rust(source.splitlines())
        for keyword in TRAIT_KEYWORD_RE.finditer(code):
            if not _keyword_at(code, keyword.start(), "trait"):
                continue
            match = TRAIT_DECL_RE.match(code, keyword.start())
            if match is None:
                raise TraitBudgetError(
                    f"unparseable trait declaration in {path} at line "
                    f"{code.count(chr(10), 0, keyword.start()) + 1}"
                )
            name = _normalize_identifier(match.group(1))
            if name in traits:
                raise TraitBudgetError(
                    f"duplicate trait {name} in {traits[name].path} and {path}"
                )
            brace, header_tail = _find_trait_body_start(
                code, match.end(), name, path
            )
            where_index = _find_top_level_keyword(header_tail, "where", name, path)
            declaration_header = (
                header_tail[:where_index] if where_index != -1 else header_tail
            )
            colon = _find_top_level_char(declaration_header, ":", name, path)
            supertraits: list[str] = []
            if colon != -1:
                raw_bounds = declaration_header[colon + 1 :]
                for trait_name in _parse_trait_bounds(raw_bounds, name, path):
                    if trait_name not in supertraits:
                        supertraits.append(trait_name)
            if where_index != -1:
                where_clause = header_tail[where_index + len("where") :]
                for trait_name in _parse_where_self_supertraits(
                    where_clause, name, path
                ):
                    if trait_name not in supertraits:
                        supertraits.append(trait_name)
            close = _find_matching_brace(code, brace)
            body = code[brace + 1 : close]
            line = code.count("\n", 0, keyword.start()) + 1
            traits[name] = TraitInfo(
                name=name,
                path=str(path),
                line=line,
                direct_methods=_direct_methods(body),
                supertraits=tuple(supertraits),
            )
    if not traits:
        raise TraitBudgetError("no store repository traits found")
    return traits


def parse_traits(source_root: Path) -> dict[str, TraitInfo]:
    if not source_root.is_dir():
        raise TraitBudgetError(f"source root not found: {source_root}")
    sources: dict[Path, str] = {}
    for path in sorted(source_root.rglob("*.rs")):
        sources[path] = path.read_text(encoding="utf-8")
    return parse_traits_from_sources(sources)


def _reachable_traits(
    name: str,
    traits: dict[str, TraitInfo],
    stack: tuple[str, ...] = (),
) -> set[str]:
    if name in stack:
        cycle = " -> ".join((*stack, name))
        raise TraitBudgetError(f"supertrait cycle detected: {cycle}")
    info = traits[name]
    reachable = {name}
    for supertrait in info.supertraits:
        if supertrait not in traits:
            raise TraitBudgetError(
                f"trait {name} references unknown supertrait {supertrait}"
            )
        reachable |= _reachable_traits(supertrait, traits, (*stack, name))
    return reachable


def _effective_method_count(name: str, traits: dict[str, TraitInfo]) -> int:
    return sum(
        len(traits[member].direct_methods)
        for member in _reachable_traits(name, traits)
    )


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    document: dict[str, object] = {}
    for key, value in pairs:
        if key in document:
            raise TraitBudgetError(f"duplicate allow-list JSON key: {key!r}")
        document[key] = value
    return document


def _strict_int(value: object) -> bool:
    return type(value) is int


def load_allowlist(path: Path) -> tuple[int, dict[str, dict[str, object]]]:
    document = json.loads(
        path.read_text(encoding="utf-8"),
        object_pairs_hook=_reject_duplicate_json_keys,
    )
    if not isinstance(document, dict):
        raise TraitBudgetError("allow-list must be a JSON object")
    unknown_top_level = sorted(set(document) - ALLOWLIST_TOP_LEVEL_KEYS)
    if unknown_top_level:
        raise TraitBudgetError(
            f"allow-list has unknown top-level field(s): {', '.join(unknown_top_level)}"
        )
    if "budget" not in document:
        raise TraitBudgetError("allow-list requires an explicit budget field")
    budget = document["budget"]
    if not _strict_int(budget) or budget != DEFAULT_BUDGET:
        raise TraitBudgetError(
            f"allow-list budget must be the fixed integer {DEFAULT_BUDGET}"
        )
    if "aggregate_exceptions" not in document:
        raise TraitBudgetError("allow-list requires aggregate_exceptions")
    raw_exceptions = document["aggregate_exceptions"]
    if not isinstance(raw_exceptions, dict):
        raise TraitBudgetError("allow-list aggregate_exceptions must be an object")
    exceptions: dict[str, dict[str, object]] = {}
    for name, entry in raw_exceptions.items():
        if not isinstance(name, str) or not TRAIT_NAME_RE.fullmatch(name):
            raise TraitBudgetError(
                f"invalid aggregate exception trait name: {name!r}"
            )
        if not isinstance(entry, dict):
            raise TraitBudgetError(f"invalid aggregate_exceptions entry: {name!r}")
        unknown_fields = sorted(set(entry) - ALLOWLIST_ENTRY_KEYS)
        if unknown_fields:
            raise TraitBudgetError(
                f"aggregate exception {name} has unknown field(s): "
                f"{', '.join(unknown_fields)}"
            )
        missing_fields = sorted(ALLOWLIST_ENTRY_KEYS - set(entry))
        if missing_fields:
            raise TraitBudgetError(
                f"aggregate exception {name} is missing required field(s): "
                f"{', '.join(missing_fields)}"
            )
        direct = entry["direct_methods"]
        effective = entry["effective_methods"]
        reason = entry["reason"]
        if not _strict_int(direct) or direct < 0:
            raise TraitBudgetError(
                f"aggregate exception {name} direct_methods must be a non-negative integer"
            )
        if not _strict_int(effective) or effective <= 0:
            raise TraitBudgetError(
                f"aggregate exception {name} effective_methods must be a positive integer"
            )
        if not isinstance(reason, str) or not reason.strip():
            raise TraitBudgetError(
                f"aggregate exception {name} requires a non-empty reason"
            )
        exceptions[name] = {
            "direct_methods": direct,
            "effective_methods": effective,
            "reason": reason,
        }
    return budget, exceptions


def evaluate_budget(
    traits: dict[str, TraitInfo],
    budget: int,
    exceptions: dict[str, dict[str, object]],
) -> BudgetReport:
    report = BudgetReport()
    involved = sorted(traits)
    for name, exception in sorted(exceptions.items()):
        if name not in traits:
            report.errors.append(
                f"allow-list aggregate exception {name} does not exist in source"
            )
            continue
        expected = exception["effective_methods"]
        actual = _effective_method_count(name, traits)
        if actual != expected:
            report.errors.append(
                f"allow-list stale count for {name}: listed {expected}, actual {actual}"
            )
        declared_direct = exception["direct_methods"]
        if declared_direct != len(traits[name].direct_methods):
            report.errors.append(
                f"allow-list stale direct_methods for {name}: listed "
                f"{declared_direct}, actual {len(traits[name].direct_methods)}"
            )
        if actual <= budget:
            report.errors.append(
                f"allow-list exception {name} is stale: effective {actual} is within "
                f"budget {budget}"
            )
        if not traits[name].supertraits:
            report.errors.append(
                f"allow-list exception {name} is not an aggregate (no supertraits)"
            )

    for name in involved:
        info = traits[name]
        direct = len(info.direct_methods)
        try:
            effective = _effective_method_count(name, traits)
        except TraitBudgetError as error:
            report.errors.append(str(error))
            continue
        report.rows.append((info, direct, effective))
        if direct > budget:
            report.errors.append(
                f"{name} has {direct} direct methods, exceeding budget {budget}"
            )
        if name in exceptions:
            continue
        if effective > budget:
            report.errors.append(
                f"{name} has {effective} effective methods, exceeding budget {budget}; "
                "split the trait or add a documented aggregate exception"
            )
    report.rows.sort(key=lambda row: (-row[2], row[0].name))
    return report


def _run_self_test() -> None:
    def analyze(
        source: str,
        *,
        budget: int = DEFAULT_BUDGET,
        exceptions: dict[str, dict[str, object]] | None = None,
    ) -> BudgetReport:
        traits = parse_traits_from_sources({Path("fixture.rs"): source})
        return evaluate_budget(traits, budget, exceptions or {})

    def methods(count: int, prefix: str = "m") -> str:
        return "\n".join(f"    async fn {prefix}{index}(&self);" for index in range(count))

    clean_source = f"""
pub trait LeafRepository: Send + Sync {{
{methods(30)}
}}
"""
    report = analyze(clean_source)
    assert not report.errors, report.errors

    over_direct = f"""
pub trait TooLargeRepository: Send + Sync {{
{methods(31)}
}}
"""
    report = analyze(over_direct)
    assert any("direct methods, exceeding budget" in error for error in report.errors), (
        report.errors
    )

    inherited = f"""
pub trait LeafRepository: Send + Sync {{
{methods(20)}
}}
pub trait ChildRepository: LeafRepository {{
{methods(11, "extra")}
}}
"""
    report = analyze(inherited)
    assert any(
        "ChildRepository has 31 effective methods" in error for error in report.errors
    ), report.errors

    aggregate = f"""
pub trait LeftRepository: Send + Sync {{
{methods(20, "left")}
}}
pub trait RightRepository: Send + Sync {{
{methods(20, "right")}
}}
pub trait BroadRepository: Send + Sync + LeftRepository + RightRepository {{
}}
"""
    report = analyze(aggregate)
    assert any(
        "BroadRepository has 40 effective methods" in error for error in report.errors
    ), report.errors
    report = analyze(
        aggregate,
        exceptions={
            "BroadRepository": {
                "effective_methods": 40,
                "direct_methods": 0,
                "reason": "compatibility aggregate",
            }
        },
    )
    assert not report.errors, report.errors

    report = analyze(
        aggregate,
        exceptions={
            "BroadRepository": {
                "direct_methods": 0,
                "effective_methods": 41,
                "reason": "compatibility aggregate",
            }
        },
    )
    assert any("stale count for BroadRepository" in error for error in report.errors), (
        report.errors
    )

    # Every trait declaration is counted regardless of visibility or name.
    for declaration, trait_name in (
        ("pub trait GiantThing", "GiantThing"),
        ("pub(crate) trait HiddenRepository", "HiddenRepository"),
        ("trait PrivateRepository", "PrivateRepository"),
        ("pub(super) trait SuperRepository", "SuperRepository"),
        ("pub(in crate::port) trait ScopedRepository", "ScopedRepository"),
    ):
        oversized = f"""
{declaration} {{
{methods(31)}
}}
"""
        report = analyze(oversized)
        assert any(
            f"{trait_name} has 31 direct methods, exceeding budget" in error
            for error in report.errors
        ), (declaration, report.errors)

    private_leaf = """
trait PrivateLeaf {
    fn one(&self);
}
"""
    report = analyze(private_leaf)
    assert not report.errors, report.errors
    assert {info.name for info, _, _ in report.rows} == {"PrivateLeaf"}, report.rows

    malformed_trait = """
trait Semicolon;
"""
    try:
        parse_traits_from_sources({Path("fixture.rs"): malformed_trait})
    except TraitBudgetError as error:
        assert "not a braced definition" in str(error), error
    else:
        raise AssertionError("semicolon trait definition unexpectedly passed parser")

    const_generic_brace = f"""
struct Foo<const N: usize>;
trait Hidden<T = Foo<{{ 1 }}>> {{
{methods(100)}
}}
"""
    parsed_const_generic = parse_traits_from_sources(
        {Path("fixture.rs"): const_generic_brace}
    )
    assert set(parsed_const_generic) == {"Hidden"}, parsed_const_generic
    assert len(parsed_const_generic["Hidden"].direct_methods) == 100, (
        parsed_const_generic["Hidden"].direct_methods
    )
    report = analyze(const_generic_brace)
    assert any(
        "Hidden has 100 direct methods, exceeding budget" in error
        for error in report.errors
    ), report.errors

    missing_body_before_next_trait = """
trait Broken
trait Good { fn a(&self); }
"""
    try:
        parse_traits_from_sources(
            {Path("fixture.rs"): missing_body_before_next_trait}
        )
    except TraitBudgetError as error:
        assert "no body before next trait declaration" in str(error), error
    else:
        raise AssertionError(
            "trait missing body before next trait declaration unexpectedly passed"
        )

    missing_body_at_eof = """
trait Broken
"""
    try:
        parse_traits_from_sources({Path("fixture.rs"): missing_body_at_eof})
    except TraitBudgetError as error:
        assert "has no body" in str(error), error
    else:
        raise AssertionError("trait missing body at EOF unexpectedly passed")

    macro_fixtures = (
        (
            "direct trait body macro",
            "macro_rules! many { () => { fn m0(&self); fn m1(&self); }; }\n"
            "trait MacroMethods { many!(); }",
            "cannot analyze macro invocation",
        ),
        (
            "path trait body macro with brace delimiter",
            "trait MacroPathMethods { foo::bar! { fn hidden(&self); } }",
            "cannot analyze macro invocation",
        ),
        (
            "bracket trait body macro",
            "trait MacroBracketMethods { foo![fn hidden(&self)]; }",
            "cannot analyze macro invocation",
        ),
        (
            "macro_rules item in trait body",
            "trait MacroRulesMethods { macro_rules! inner { () => {}; } }",
            "cannot analyze macro invocation",
        ),
    )
    for label, source, expected_error in macro_fixtures:
        try:
            parse_traits_from_sources({Path("fixture.rs"): source})
        except TraitBudgetError as error:
            assert expected_error in str(error), (label, error)
        else:
            raise AssertionError(f"{label} unexpectedly passed parser")

    non_macro_tokens = f"""
trait NeverReturnRepository: Send {{
    #[cfg(test)]
    fn never(&self) -> !;
}}
"""
    report = analyze(non_macro_tokens)
    assert not report.errors, report.errors
    assert report.rows[0][1] == 1, report.rows

    # Residual documented limitation: the checker analyzes literal trait
    # declarations and predicate/bound syntax present in scanned source. An
    # item-level macro/proc macro whose definition is outside the scanned
    # source can generate a whole trait; outer macros can also expand trait
    # predicates/bounds; and attribute proc macros can generate trait-body
    # methods. Those cases remain manual-review concerns, while literal
    # trait-body macro invocations and macro invocations in where-predicate
    # left sides or supertrait bounds fail closed.
    whole_trait_macro_residual = """
trait VisibleRepository { fn visible(&self); }
generate_hidden_trait!();
"""
    residual_traits = parse_traits_from_sources(
        {Path("fixture.rs"): whole_trait_macro_residual}
    )
    assert set(residual_traits) == {"VisibleRepository"}, residual_traits

    where_self_source = f"""
trait LeftRepository {{
{methods(20, "left")}
}}
trait RightRepository {{
{methods(20, "right")}
}}
trait OtherRepository {{
{methods(1, "other")}
}}
trait GiantRepository<'a> where
    Self: LeftRepository + RightRepository,
    'a: 'static,
    Other: OtherRepository
{{
{methods(1, "own")}
}}
"""
    parsed_where_self = parse_traits_from_sources(
        {Path("fixture.rs"): where_self_source}
    )
    assert parsed_where_self["GiantRepository"].supertraits == (
        "LeftRepository",
        "RightRepository",
    ), parsed_where_self["GiantRepository"]
    report = analyze(where_self_source)
    rows_by_name = {info.name: (direct, effective) for info, direct, effective in report.rows}
    assert rows_by_name["GiantRepository"] == (1, 41), rows_by_name
    assert any(
        "GiantRepository has 41 effective methods, exceeding budget" in error
        for error in report.errors
    ), report.errors

    where_self_multi_predicate = f"""
trait LeftRepository {{
{methods(20, "left")}
}}
trait RightRepository {{
{methods(20, "right")}
}}
trait GiantRepository where Self: LeftRepository, Self: RightRepository {{
}}
"""
    report = analyze(where_self_multi_predicate)
    rows_by_name = {info.name: (direct, effective) for info, direct, effective in report.rows}
    assert rows_by_name["GiantRepository"] == (0, 40), rows_by_name

    where_self_hrtb = f"""
trait BaseRepository<'a> {{
{methods(1, "base")}
}}
trait HrtbWhereRepository where for<'a> Self: BaseRepository<'a> {{
{methods(1, "own")}
}}
"""
    parsed_hrtb_where = parse_traits_from_sources(
        {Path("fixture.rs"): where_self_hrtb}
    )
    assert parsed_hrtb_where["HrtbWhereRepository"].supertraits == (
        "BaseRepository",
    ), parsed_hrtb_where["HrtbWhereRepository"]
    report = analyze(where_self_hrtb)
    rows_by_name = {info.name: (direct, effective) for info, direct, effective in report.rows}
    assert rows_by_name["HrtbWhereRepository"] == (1, 2), rows_by_name

    where_self_unknown = """
trait UnknownWhereRepository where Self: MissingRepository {}
"""
    report = analyze(where_self_unknown)
    assert any(
        "unknown supertrait MissingRepository" in error for error in report.errors
    ), report.errors

    parenthesized_where_self = f"""
trait LeftRepository {{
{methods(20, "left")}
}}
trait RightRepository {{
{methods(20, "right")}
}}
trait SingleParenWhereRepository where (Self): LeftRepository + RightRepository {{
}}
trait DoubleParenWhereRepository where ((Self)): LeftRepository + RightRepository {{
}}
trait ParenthesizedBoundsRepository where Self: (LeftRepository) + (RightRepository) {{
}}
trait GroupedBoundsRepository where Self: (RightRepository + LeftRepository) {{
}}
trait NonSelfWhereRepository<T> where
    T: LeftRepository,
    [(); 1]: Sized,
    'static: 'static,
    (T): RightRepository
{{
}}
"""
    parsed_paren_where = parse_traits_from_sources(
        {Path("fixture.rs"): parenthesized_where_self}
    )
    assert parsed_paren_where["SingleParenWhereRepository"].supertraits == (
        "LeftRepository",
        "RightRepository",
    ), parsed_paren_where["SingleParenWhereRepository"]
    assert parsed_paren_where["DoubleParenWhereRepository"].supertraits == (
        "LeftRepository",
        "RightRepository",
    ), parsed_paren_where["DoubleParenWhereRepository"]
    assert parsed_paren_where["ParenthesizedBoundsRepository"].supertraits == (
        "LeftRepository",
        "RightRepository",
    ), parsed_paren_where["ParenthesizedBoundsRepository"]
    assert parsed_paren_where["GroupedBoundsRepository"].supertraits == (
        "RightRepository",
        "LeftRepository",
    ), parsed_paren_where["GroupedBoundsRepository"]
    assert parsed_paren_where["NonSelfWhereRepository"].supertraits == (), (
        parsed_paren_where["NonSelfWhereRepository"]
    )
    report = analyze(parenthesized_where_self)
    rows_by_name = {info.name: (direct, effective) for info, direct, effective in report.rows}
    for trait_name in (
        "SingleParenWhereRepository",
        "DoubleParenWhereRepository",
        "ParenthesizedBoundsRepository",
        "GroupedBoundsRepository",
    ):
        assert rows_by_name[trait_name] == (0, 40), (trait_name, rows_by_name)
        assert any(
            f"{trait_name} has 40 effective methods, exceeding budget" in error
            for error in report.errors
        ), (trait_name, report.errors)
    assert rows_by_name["NonSelfWhereRepository"] == (0, 0), rows_by_name

    type_macro_where_fixtures = (
        (
            "direct where-left type macro",
            "macro_rules! ty { () => { Self }; }\n"
            "trait LeftRepository { fn left(&self); }\n"
            "trait MacroWhereRepository where ty!(): LeftRepository {}",
        ),
        (
            "parenthesized where-left type macro",
            "trait LeftRepository { fn left(&self); }\n"
            "trait MacroParenWhereRepository where (ty!()): LeftRepository {}",
        ),
        (
            "path where-left type macro",
            "trait LeftRepository { fn left(&self); }\n"
            "trait MacroPathWhereRepository where foo::ty!(): LeftRepository {}",
        ),
        (
            "where-right macro bound",
            "trait MacroBoundRepository where Self: ty!() {}",
        ),
    )
    for label, source in type_macro_where_fixtures:
        try:
            parse_traits_from_sources({Path("fixture.rs"): source})
        except TraitBudgetError as error:
            text = str(error)
            assert "cannot analyze macro invocation" in text, (label, error)
            if "bound" not in label:
                assert "where-predicate left side" in text, (label, error)
        else:
            raise AssertionError(f"{label} unexpectedly passed parser")

    leading_function_and_marker_forms = f"""
trait LeadingFunctionRepository: ::std::ops::Fn() -> u32 {{
{methods(1, "leading")}
}}
trait LeadingFunctionMutRepository: ::std::ops::FnMut() -> u32 {{
{methods(1, "mut")}
}}
trait QualifiedMarkerRepository:
    std::marker::Send + ::std::marker::Sync + core::marker::Sized
{{
{methods(1, "marker")}
}}
trait QualifiedWhereMarkerRepository where
    Self: ::std::marker::Send + std::marker::Sync
{{
{methods(1, "where_marker")}
}}
"""
    parsed_leading = parse_traits_from_sources(
        {Path("fixture.rs"): leading_function_and_marker_forms}
    )
    for trait_name in (
        "LeadingFunctionRepository",
        "LeadingFunctionMutRepository",
        "QualifiedMarkerRepository",
        "QualifiedWhereMarkerRepository",
    ):
        assert parsed_leading[trait_name].supertraits == (), (
            trait_name,
            parsed_leading[trait_name],
        )
    report = analyze(leading_function_and_marker_forms)
    assert not report.errors, report.errors
    rows_by_name = {info.name: (direct, effective) for info, direct, effective in report.rows}
    for trait_name in parsed_leading:
        assert rows_by_name[trait_name] == (1, 1), (trait_name, rows_by_name)

    shift_and_other_header_forms = f"""
trait ShiftRepository<const N: usize = {{ 1 << 2 }}> {{
{methods(1, "shift")}
}}
trait NestedShiftRepository<const N: usize = {{ (1 << 2) + (8 >> 1) }}> {{
{methods(1, "nested")}
}}
trait CallableRepository: Fn() -> u32 + Send {{
{methods(1, "callable")}
}}
trait HrtbRepository: for<'a> BaseRepository<'a> {{
{methods(1, "hrtb")}
}}
trait BaseRepository<'a> {{
{methods(1, "base")}
}}
trait r#HiddenRepository {{
{methods(1, "raw")}
}}
trait RawKeywordRepository: r#trait {{
{methods(1, "child")}
}}
trait r#trait {{
{methods(1, "parent")}
}}
"""
    parsed_low_headers = parse_traits_from_sources(
        {Path("fixture.rs"): shift_and_other_header_forms}
    )
    assert "HiddenRepository" in parsed_low_headers, parsed_low_headers
    assert "trait" in parsed_low_headers, parsed_low_headers
    assert parsed_low_headers["RawKeywordRepository"].supertraits == ("trait",), (
        parsed_low_headers["RawKeywordRepository"]
    )
    assert parsed_low_headers["HrtbRepository"].supertraits == ("BaseRepository",), (
        parsed_low_headers["HrtbRepository"]
    )
    assert parsed_low_headers["CallableRepository"].supertraits == (), (
        parsed_low_headers["CallableRepository"]
    )
    report = analyze(shift_and_other_header_forms)
    assert not report.errors, report.errors
    rows_by_name = {info.name: (direct, effective) for info, direct, effective in report.rows}
    assert rows_by_name["RawKeywordRepository"] == (1, 2), rows_by_name
    assert rows_by_name["HrtbRepository"] == (1, 2), rows_by_name

    header_forms = f"""
trait BaseRepository {{
{methods(1, "base")}
}}
trait WhereRepository<const N: usize> where [(); N]: Sized {{
{methods(1, "where")}
}}
trait LifetimeRepository<'a>: 'a + Send {{
{methods(1, "life")}
}}
trait DefaultRepository<T = Foo<{{ 1 }}>>: Send {{
{methods(1, "default")}
}}
trait ArrayRepository<const N: usize, T = [(); N]> {{
{methods(1, "array")}
}}
trait PathRepository<T = Foo<{{ 1 }}>>:
    crate::BaseRepository + Send
where
    [(); 1]: Sized
{{
{methods(1, "path")}
}}
"""
    parsed_headers = parse_traits_from_sources({Path("fixture.rs"): header_forms})
    assert parsed_headers["PathRepository"].supertraits == ("BaseRepository",), (
        parsed_headers["PathRepository"]
    )
    assert len(parsed_headers["PathRepository"].direct_methods) == 1
    report = analyze(header_forms)
    assert not report.errors, report.errors
    rows_by_name = {info.name: (direct, effective) for info, direct, effective in report.rows}
    assert rows_by_name["PathRepository"] == (1, 2), rows_by_name

    comments_and_strings = """
// pub trait IgnoredRepository: Send + Sync { fn fake(&self); }
pub trait StableRepository: Send + Sync {
    const TEXT: &str = "fn fake(&self);";
    async fn real(&self);
}
"""
    report = analyze(comments_and_strings)
    assert not report.errors, report.errors
    assert report.rows[0][1] == 1, report.rows

    unknown = """
pub trait BrokenRepository: MissingRepository {
    fn real(&self);
}
"""
    report = analyze(unknown)
    assert any(
        "unknown supertrait MissingRepository" in error for error in report.errors
    ), report.errors

    cycle = """
pub trait ARepository: BRepository {
    fn a(&self);
}
pub trait BRepository: ARepository {
    fn b(&self);
}
"""
    report = analyze(cycle)
    assert any("supertrait cycle detected" in error for error in report.errors), (
        report.errors
    )

    # Allow-list schema is strict: fixed budget, required exact fields, strict
    # integer types (rejecting bool), unknown-field rejection, and duplicates.
    valid_entry = {
        "direct_methods": 0,
        "effective_methods": 40,
        "reason": "compatibility aggregate",
    }
    with tempfile.TemporaryDirectory() as directory:
        allowlist_path = Path(directory) / "allowlist.json"

        def load_text(text: str) -> tuple[int, dict[str, dict[str, object]]]:
            allowlist_path.write_text(text, encoding="utf-8")
            return load_allowlist(allowlist_path)

        budget, exceptions = load_text(
            json.dumps({"budget": 30, "aggregate_exceptions": {}})
        )
        assert budget == 30 and exceptions == {}, (budget, exceptions)
        budget, exceptions = load_text(
            json.dumps(
                {
                    "budget": 30,
                    "aggregate_exceptions": {"BroadRepository": valid_entry},
                }
            )
        )
        assert budget == 30 and exceptions == {"BroadRepository": valid_entry}

        rejected_allowlists = (
            ("budget above fixed cap", {"budget": 31, "aggregate_exceptions": {}}),
            ("budget far above fixed cap", {"budget": 500, "aggregate_exceptions": {}}),
            ("missing budget", {"aggregate_exceptions": {}}),
            ("bool budget", {"budget": True, "aggregate_exceptions": {}}),
            ("string budget", {"budget": "30", "aggregate_exceptions": {}}),
            ("zero budget", {"budget": 0, "aggregate_exceptions": {}}),
            ("missing aggregate_exceptions", {"budget": 30}),
            ("non-object aggregate_exceptions", {"budget": 30, "aggregate_exceptions": []}),
            (
                "unknown top-level field",
                {"budget": 30, "aggregate_exceptions": {}, "extra": 1},
            ),
            (
                "unknown per-entry field",
                {
                    "budget": 30,
                    "aggregate_exceptions": {
                        "BroadRepository": {**valid_entry, "extra": 1}
                    },
                },
            ),
            (
                "missing direct_methods",
                {
                    "budget": 30,
                    "aggregate_exceptions": {
                        "BroadRepository": {
                            "effective_methods": 40,
                            "reason": "compatibility aggregate",
                        }
                    },
                },
            ),
            (
                "bool direct_methods",
                {
                    "budget": 30,
                    "aggregate_exceptions": {
                        "BroadRepository": {
                            "direct_methods": True,
                            "effective_methods": 40,
                            "reason": "compatibility aggregate",
                        }
                    },
                },
            ),
            (
                "bool effective_methods",
                {
                    "budget": 30,
                    "aggregate_exceptions": {
                        "BroadRepository": {
                            "direct_methods": 0,
                            "effective_methods": True,
                            "reason": "compatibility aggregate",
                        }
                    },
                },
            ),
            (
                "negative direct_methods",
                {
                    "budget": 30,
                    "aggregate_exceptions": {
                        "BroadRepository": {
                            "direct_methods": -1,
                            "effective_methods": 40,
                            "reason": "compatibility aggregate",
                        }
                    },
                },
            ),
            (
                "zero effective_methods",
                {
                    "budget": 30,
                    "aggregate_exceptions": {
                        "BroadRepository": {
                            "direct_methods": 0,
                            "effective_methods": 0,
                            "reason": "compatibility aggregate",
                        }
                    },
                },
            ),
            (
                "empty reason",
                {
                    "budget": 30,
                    "aggregate_exceptions": {
                        "BroadRepository": {
                            "direct_methods": 0,
                            "effective_methods": 40,
                            "reason": "  ",
                        }
                    },
                },
            ),
            (
                "invalid trait name",
                {
                    "budget": 30,
                    "aggregate_exceptions": {"Bad Name": valid_entry},
                },
            ),
            (
                "non-object entry",
                {
                    "budget": 30,
                    "aggregate_exceptions": {"BroadRepository": []},
                },
            ),
        )
        for label, document in rejected_allowlists:
            try:
                load_text(json.dumps(document))
            except TraitBudgetError:
                pass
            else:
                raise AssertionError(f"{label} allow-list unexpectedly passed")

        duplicate_json = '{"budget": 30, "budget": 30, "aggregate_exceptions": {}}'
        try:
            load_text(duplicate_json)
        except TraitBudgetError as error:
            assert "duplicate allow-list JSON key" in str(error), error
        else:
            raise AssertionError("duplicate allow-list JSON key unexpectedly passed")

        stale_report = evaluate_budget(
            parse_traits_from_sources(
                {
                    Path("fixture.rs"): """
pub trait MissingExceptionRepository: Send + Sync {
    fn one(&self);
}
"""
                }
            ),
            30,
            {
                "MissingExceptionRepository": {
                    "direct_methods": 0,
                    "effective_methods": 40,
                    "reason": "stale entry",
                }
            },
        )
        assert any(
            "is not an aggregate" in error for error in stale_report.errors
        ), stale_report.errors
        nonexistent_report = evaluate_budget(
            parse_traits_from_sources(
                {
                    Path("fixture.rs"): """
pub trait ExistingRepository: Send + Sync {
    fn one(&self);
}
"""
                }
            ),
            30,
            {
                "MissingExceptionRepository": {
                    "direct_methods": 0,
                    "effective_methods": 40,
                    "reason": "stale entry",
                }
            },
        )
        assert any(
            "does not exist in source" in error
            for error in nonexistent_report.errors
        ), nonexistent_report.errors

    print("store repository trait budget self-test: PASS")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--self-test", action="store_true", help="run fail-closed parser fixtures"
    )
    parser.add_argument(
        "--source-root",
        type=Path,
        default=DEFAULT_SOURCE_ROOT,
        help="store source root containing all trait declarations",
    )
    parser.add_argument(
        "--allowlist",
        type=Path,
        default=DEFAULT_ALLOWLIST,
        help="JSON aggregate exception allow-list",
    )
    args = parser.parse_args(argv)
    if args.self_test:
        _run_self_test()
        return 0
    try:
        budget, exceptions = load_allowlist(args.allowlist)
        traits = parse_traits(args.source_root)
        report = evaluate_budget(traits, budget, exceptions)
    except (OSError, json.JSONDecodeError, TraitBudgetError) as error:
        print(f"STORE TRAIT BUDGET CHECK FAILED: {error}", file=sys.stderr)
        return 1
    if report.errors:
        print("STORE TRAIT BUDGET CHECK FAILED:")
        for error in report.errors:
            print(f"  - {error}")
        return 1
    print(
        f"Store repository trait budget: PASS "
        f"({len(report.rows)} traits, {len(exceptions)} allow-listed aggregates, "
        f"budget {budget})"
    )
    for info, direct, effective in report.rows:
        suffix = " [allow-listed aggregate]" if info.name in exceptions else ""
        print(
            f"  {info.name}: direct={direct} effective={effective}{suffix} "
            f"({info.path}:{info.line})"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

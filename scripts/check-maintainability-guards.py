#!/usr/bin/env python3
"""Permanent maintainability guardrails for O3K Rust.

Guard 1: SQL architecture boundary
Guard 2: Host-execution architecture boundary
Guard 3: Dependency regression against the immutable P13.4 baseline
Guard 4: Safety policy — workspace Cargo.toml policy not weakened
Guard 5: Module-size budget — production-line budget with a frozen,
         shrinking baseline allow-list

The immutable dependency baseline lives under docs/maintainability/baselines/p13-4/ and
was generated from edb464ec43b1d12207faae903ea14b7824123f39 (P13.4).  It is
never regenerated from the current HEAD.  A new baseline commit must be
reviewed separately before the guard can be pointed at it.
"""

from __future__ import annotations

import functools
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from collections import defaultdict

sys.path.insert(0, str(Path(__file__).resolve().parent))

from rust_source_scope import (
    RustLexState,
    classify_rust_lines,
    is_non_production_path,
    rust_comments,
)

REPO_ROOT = Path(__file__).resolve().parents[1]

# Immutable baseline directory — reviewed, committed, never regenerated
# from current HEAD.
BASELINE_DIR = REPO_ROOT / "docs" / "maintainability" / "baselines" / "p13-4"
BASELINE_SHA = "edb464ec43b1d12207faae903ea14b7824123f39"
MODULE_LINE_BASELINE_REL = Path(
    "docs/maintainability/baselines/module-production-lines.json"
)
MODULE_LINE_BASELINE = REPO_ROOT / MODULE_LINE_BASELINE_REL
MODULE_LINE_BASELINE_BASE_ENV = "O3K_MAINTAINABILITY_BASELINE_BASE"

# ─── Helpers ───


def is_test_or_example(path: str) -> bool:
    """Return the shared non-production Rust path classification."""
    return is_non_production_path(path)


class GuardInputError(RuntimeError):
    """Raised when repository source discovery encounters unsafe input."""


def rust_source_files() -> list[Path]:
    """All .rs files under the repo excluding .git, target, and node_modules.

    Symlinked source directories are rejected instead of silently skipped or
    followed, because either behavior could hide production Rust modules from
    the architecture guards.
    """
    files = []
    for root, dirs, fnames in os.walk(REPO_ROOT):
        rel = Path(root).relative_to(REPO_ROOT)
        parts = rel.parts
        if any(p in (".git", "target", "node_modules") for p in parts):
            dirs[:] = []
            continue
        for dirname in list(dirs):
            if dirname in (".git", "target", "node_modules"):
                dirs.remove(dirname)
                continue
            candidate = Path(root) / dirname
            if candidate.is_symlink():
                raise GuardInputError(
                    "SYMLINKED SOURCE DIRECTORY: "
                    f"{candidate.relative_to(REPO_ROOT)} is not allowed"
                )
        dirs.sort()
        for fname in sorted(fnames):
            if fname.endswith(".rs"):
                files.append(Path(root) / fname)
    return files


@functools.cache
def _production_source(path: Path) -> tuple[tuple[str, ...], str, str]:
    """Return (lines, source, code) with test-only lines blanked, once per run.

    `code` is `source` with comments and string-literal contents removed, one
    output line per input line, so declaration patterns can neither match
    text inside a comment or string nor shift line numbers. The result is
    cached and shared by every guard, so the lines are an immutable tuple.
    """
    rel = str(path.relative_to(REPO_ROOT))
    lines = path.read_text(encoding="utf-8").splitlines()
    test_lines = classify_rust_lines(lines, dedicated_test=is_non_production_path(rel))
    lexer = RustLexState()
    code_lines = [lexer.code(line) for line in lines]
    production_lines = tuple("" if is_test else line for line, is_test in zip(lines, test_lines))
    production_code = ("" if is_test else code for code, is_test in zip(code_lines, test_lines))
    return production_lines, "\n".join(production_lines), "\n".join(production_code)


def _match_lines(source: str, match: re.Match[str]) -> range:
    """1-based line numbers covered by a regex match in `source`."""
    first = source.count("\n", 0, match.start()) + 1
    return range(first, first + match.group(0).count("\n") + 1)


def _load_baseline(name: str) -> dict | None:
    """Load a baseline JSON file from the immutable baseline directory."""
    path = BASELINE_DIR / name
    if not path.is_file():
        return None
    return json.loads(path.read_text())


# ─── Guard 1: SQL architecture boundary ───

SQL_API_NAMES = (
    r"(?:"
    r"query(?:_as|_scalar)?(?:_with|_unchecked)?"
    r"|query_file(?:_(?:as|scalar))?(?:_unchecked)?"
    r"|raw_sql"
    r"|QueryBuilder"
    r")"
)
SQL_CAPABILITY_NAMES = r"(?:Executor|Execute|AnyExecutor)"

# Start of a `use` declaration: at line start or after `;`, `{`, `}` or an
# attribute's `]` on the same line, with optional `pub`/`pub(...)` visibility
# and an optional leading `::` on the path.
USE_DECLARATION = r"(?:^|(?<=[;{}\]]))[ \t]*(?:pub(?:\s*\([^)]*\))?\s+)?use\s+(?:::)?"

SQL_PATTERNS = [
    rf"sqlx::{SQL_API_NAMES}(?:!|\b)",
    r"sqlx::query_builder::QueryBuilder\b",
    rf"sqlx::(?:prelude::)?{SQL_CAPABILITY_NAMES}\b",
]


def requires_literal_prefix(pattern: str, prefix: str) -> bool:
    """Whether every match of `pattern` must start with the literal `prefix`.

    Conservative: the pattern must begin with `prefix`, the prefix must not be
    followed by a quantifier, and the pattern must have no top-level
    alternation (which would let a branch match without the prefix).
    """
    if not pattern.startswith(prefix):
        return False
    if pattern[len(prefix):len(prefix) + 1] in ("?", "*", "+", "{"):
        return False
    depth = 0
    escaped = False
    in_class = False
    for char in pattern:
        if escaped:
            escaped = False
        elif char == "\\":
            escaped = True
        elif in_class:
            in_class = char != "]"
        elif char == "[":
            in_class = True
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        elif char == "|" and depth == 0:
            return False
    return True


# check_sql_boundary skips lines without "sqlx::" before running these
# patterns, so every match of each pattern must contain that literal.
if not all(requires_literal_prefix(pat, "sqlx::") for pat in SQL_PATTERNS):
    raise RuntimeError('every SQL_PATTERNS match must begin with the literal "sqlx::"')
SQL_PATTERNS_COMPILED = [re.compile(pat) for pat in SQL_PATTERNS]

SQL_IMPORT_PATTERN = re.compile(
    USE_DECLARATION + r"sqlx::(?:"
    + rf"(?:{SQL_API_NAMES}|{SQL_CAPABILITY_NAMES})"
    + r"(?:\s+as\s+[A-Za-z_][A-Za-z0-9_]*)?"
    + r"|\{[^;]*\b"
    + rf"(?:{SQL_API_NAMES}|{SQL_CAPABILITY_NAMES})"
    + r"\b[^;]*\})\s*;",
    re.MULTILINE | re.DOTALL,
)

SQL_NESTED_IMPORT_PATTERN = re.compile(
    USE_DECLARATION + r"sqlx::(?:"
    r"query_builder::QueryBuilder"
    r"|prelude::(?:Executor|Execute|AnyExecutor)"
    r")(?:\s+as\s+[A-Za-z_][A-Za-z0-9_]*)?\s*;"
    r"|" + USE_DECLARATION + r"sqlx::prelude::\*\s*;"
    r"|" + USE_DECLARATION + r"sqlx::\*\s*;",
    re.MULTILINE | re.DOTALL,
)

# SQL-owning implementation boundaries.  Keep this list path-aware: a path
# such as `src/postgres-extra.rs` must not inherit `src/postgres` approval.
APPROVED_SQL_PATHS = {
    "crates/o3k-store/src/sqlite",
    "crates/o3k-store/src/postgres",
    "crates/o3k-store/src/coordination.rs",
    "crates/o3k-store/src/storage.rs",
    "crates/o3k-store/src/quota.rs",
    "crates/o3k-store/src/governance.rs",
    "crates/o3k-store/src/reusable_policy.rs",
    "crates/o3k-store/src/artifact_transfer.rs",
    "crates/o3k-store/src/server_state.rs",
    "crates/o3k-store/src/conformance.rs",
    "crates/o3k-migration/src/acceptance_process.rs",
    "bins/o3k/src/db.rs",
    "bins/o3k/src/upgrade/runner.rs",
}

def _path_is_or_below(path: str, approved: str) -> bool:
    """Return whether *path* is exactly *approved* or below its directory."""
    return path == approved or path.startswith(approved.rstrip("/") + "/")


def check_sql_boundary(files: list[Path]) -> list[str]:
    """Reject production SQL outside explicit persistence/tooling boundaries."""
    errors: list[str] = []

    for path in files:
        rel = str(path.relative_to(REPO_ROOT))
        if is_test_or_example(rel):
            continue

        approved = any(_path_is_or_below(rel, p) for p in APPROVED_SQL_PATHS)
        if approved:
            continue

        production_lines, _source, code = _production_source(path)

        # Import patterns anchor with `^[ \t]*`, not `^\s*`: `\s*` would cross
        # newlines, backtrack quadratically over blanked test lines, and report
        # the first preceding blank line instead of the `use` line. They run on
        # comment- and string-free code so commented examples do not match.
        import_lines: set[int] = set()
        for import_pattern in (SQL_IMPORT_PATTERN, SQL_NESTED_IMPORT_PATTERN):
            for match in import_pattern.finditer(code):
                covered = _match_lines(code, match)
                import_lines.update(covered)
                line_number = covered.start
                errors.append(
                    f"SQL ARCHITECTURE VIOLATION: {rel}:{line_number}\n"
                    "  pattern: raw sqlx query/execution capability import\n"
                    f"  code: {match.group(0).strip()[:100]}\n"
                    "  SQL belongs in an explicit persistence, database diagnostic, "
                    "or upgrade boundary."
                )

        for i, line in enumerate(production_lines, 1):
            # Every SQL_PATTERNS entry begins with the literal "sqlx::".
            if "sqlx::" not in line:
                continue
            for compiled in SQL_PATTERNS_COMPILED:
                if compiled.search(line):
                    stripped = line.strip()
                    if stripped.startswith("//") or stripped.startswith("/*"):
                        continue
                    # Already reported once by an import pattern above.
                    if i in import_lines:
                        continue
                    errors.append(
                        f"SQL ARCHITECTURE VIOLATION: {rel}:{i}\n"
                        f"  pattern: {compiled.pattern}\n"
                        f"  code: {stripped[:100]}\n"
                        "  SQL belongs in an explicit persistence, database diagnostic, "
                        "or upgrade boundary."
                    )
                    break
    return errors


# ─── Guard 2: Host-execution architecture boundary ───

# Patterns that detect host-execution intent.
# The bare Command::new pattern catches imported usage:
#   use std::process::Command;
#   Command::new("...")
# as well as inline use.
HOST_CMD_PATTERNS = [
    (r'Command::new\(\s*["\'](?:sh|bash)["\']', "shell command (forbidden)"),
    (r'["\'](?:sh|bash)["\']\s*,\s*["\']-c["\']', "shell -c (forbidden)"),
    (r'\b(?:run|output)\(\s*["\'](?:ip|nft)["\']', "raw Linux command wrapper"),
    (r'\bspawn_host_command\s*\(', "host command wrapper"),
    (r"(?<![A-Za-z0-9_])Command::new\(", "std::process::Command / tokio::process::Command"),
]
HOST_CMD_PATTERNS_COMPILED = [(re.compile(pat), name) for pat, name in HOST_CMD_PATTERNS]

HOST_IMPORT_PATTERNS = [
    (re.compile(
        USE_DECLARATION + r"(?:std|tokio)::process::Command"
        r"(?:\s+as\s+[A-Za-z_][A-Za-z0-9_]*)?\s*;",
        re.MULTILINE | re.DOTALL,
    ), "process Command import"),
    (re.compile(
        USE_DECLARATION + r"(?:std|tokio)::process::\{[^;]*\bCommand\b[^;]*\}\s*;",
        re.MULTILINE | re.DOTALL,
    ), "process Command grouped import"),
    (re.compile(
        r"(?:^|(?<=[;{}\]]))[ \t]*(?:pub(?:\s*\([^)]*\))?\s+)?type\s+[A-Za-z_][A-Za-z0-9_]*\s*=\s*"
        r"(?:::)?(?:std|tokio)::process::Command\s*;",
        re.MULTILINE | re.DOTALL,
    ), "process Command type alias"),
]

def _split_use_items(body: str) -> list[str]:
    items: list[str] = []
    depth = 0
    start = 0
    for index, character in enumerate(body):
        if character == "{":
            depth += 1
        elif character == "}":
            depth -= 1
        elif character == "," and depth == 0:
            items.append(body[start:index])
            start = index + 1
    items.append(body[start:])
    return [item.strip() for item in items if item.strip()]


def _expand_use_tree(tree: str, prefix: list[str]) -> list[tuple[list[str], str]]:
    tree = tree.strip()
    if not tree:
        return []
    if "{" in tree:
        head, rest = tree.split("{", 1)
        body = rest.rsplit("}", 1)[0]
        base = prefix + [part for part in head.split("::") if part.strip()]
        base = [part.strip() for part in base]
        result: list[tuple[list[str], str]] = []
        for item in _split_use_items(body):
            result.extend(_expand_use_tree(item, base))
        return result
    alias = None
    if " as " in tree:
        tree, alias = tree.rsplit(" as ", 1)
        alias = alias.strip()
    segments = prefix + [part.strip() for part in tree.split("::") if part.strip()]
    if not segments:
        return []
    return [(segments, alias or segments[-1])]


def _rust_use_bindings(source: str) -> list[tuple[list[str], str]]:
    bindings: list[tuple[list[str], str]] = []
    for match in re.finditer(r"\buse\s+(?P<body>[^;]+);", source):
        for segments, alias in _expand_use_tree(match.group("body"), []):
            if segments and segments[-1] == "self":
                segments = segments[:-1]
                if alias == "self" and segments:
                    alias = segments[-1]
            if alias == "_" or not segments:
                continue
            bindings.append((segments, alias))
    return bindings


def _resolve_symbol_paths(
    paths: dict[str, list[str]], max_length: int = 16
) -> dict[str, list[str]]:
    resolved = {name: list(segments) for name, segments in paths.items()}
    for _ in range(len(resolved) + 2):
        changed = False
        for name, segments in resolved.items():
            if not segments:
                continue
            first = segments[0]
            if first == name or first not in resolved or not resolved[first]:
                continue
            candidate = resolved[first] + segments[1:]
            if candidate != segments and len(candidate) <= max_length:
                resolved[name] = candidate
                changed = True
        if not changed:
            break
    return resolved


def _resolve_symbol_path_bindings(
    paths: dict[str, set[tuple[str, ...]]], max_length: int = 16
) -> dict[str, set[tuple[str, ...]]]:
    """Expand every same-named path binding through aliases to a fixpoint.

    A name may be bound in multiple modules or blocks, so all candidate paths
    are retained rather than letting a later unrelated binding hide an earlier
    process alias.
    """
    resolved = {name: set(bindings) for name, bindings in paths.items()}
    max_passes = len(resolved) * max_length + 2
    for _ in range(max_passes):
        updates: dict[str, set[tuple[str, ...]]] = {}
        for name, bindings in resolved.items():
            additions: set[tuple[str, ...]] = set()
            for segments in bindings:
                if not segments:
                    continue
                first = segments[0]
                if first == name or first not in resolved:
                    continue
                for replacement in resolved[first]:
                    candidate = replacement + segments[1:]
                    if candidate != segments and len(candidate) <= max_length:
                        additions.add(candidate)
            expanded = bindings | additions
            if expanded != bindings:
                updates[name] = expanded
        if not updates:
            break
        resolved.update(updates)
    return resolved


def _process_alias_sets(source: str) -> dict[str, set[str]]:
    """Resolve use/type aliases to Command, Child, and CommandExt names."""
    aliases: dict[str, set[str]] = {
        "Command": set(),
        "Child": set(),
        "CommandExt": set(),
    }
    symbol_paths: dict[str, set[tuple[str, ...]]] = defaultdict(set)
    for segments, alias in _rust_use_bindings(source):
        symbol_paths[alias].add(tuple(segments))
    type_pattern = re.compile(
        r"\btype\s+(?P<alias>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*"
        r"(?P<path>(?:::)?[A-Za-z_][A-Za-z0-9_]*"
        r"(?:\s*::\s*[A-Za-z_][A-Za-z0-9_]*)*)\s*;"
    )
    for match in type_pattern.finditer(source):
        segments = [
            part.strip()
            for part in match.group("path").split("::")
            if part.strip()
        ]
        symbol_paths[match.group("alias")].add(tuple(segments))
    resolved = _resolve_symbol_path_bindings(symbol_paths)

    def classify(segments: tuple[str, ...]) -> str | None:
        if not segments or segments[0] not in ("std", "tokio"):
            return None
        path = segments[1:]
        if path in (("process", "Command"), ("process", "Child")):
            return path[-1]
        if path == ("process", "CommandExt") or (
            len(path) >= 3
            and path[0] == "os"
            and path[-2:] == ("process", "CommandExt")
        ):
            return "CommandExt"
        return None

    for alias, paths in resolved.items():
        for segments in paths:
            leaf = classify(segments)
            if leaf is not None:
                aliases[leaf].add(alias)
    return aliases


def _rust_use_aliases(source: str) -> dict[str, set[str]]:
    return _process_alias_sets(source)


def _process_type_aliases(source: str, leaf: str) -> set[str]:
    return set(_process_alias_sets(source)[leaf])


def _host_command_aliases(source: str) -> set[str]:
    return _process_alias_sets(source)["Command"]


def _process_child_aliases(source: str) -> set[str]:
    return _process_alias_sets(source)["Child"]


def _command_ext_aliases(source: str) -> set[str]:
    return _process_alias_sets(source)["CommandExt"]

# Explicit execution boundaries.  Mixed application crates are narrowed to
# the files that currently own host-tool invocation.
APPROVED_HOST_EXECUTION_PATHS = {
    "bins/o3k/src/sys.rs",
    "bins/o3k/src/upgrade/runner.rs",
    # PP.6 D10 PostgreSQL dump boundary: argv-only pg_dump/pg_restore --list.
    # Shell execution remains forbidden even inside this path.
    "bins/o3k/src/backup_pg_dump.rs",
    "bins/o3k-compute/src/iscsi.rs",
    "crates/o3k-config-drive/src/lib.rs",
    "crates/o3k-dhcp/src",
    "crates/o3k-host-command/src",
    "crates/o3k-image/src/execution.rs",
    "crates/o3k-network/src/linux_fabric",
    "crates/o3k-storage/src/ceph.rs",
    "crates/o3k-storage/src/lib.rs",
    "crates/o3k-migration/src/tofu.rs",
    "crates/o3k-migration/src/acceptance_process.rs",
    # These crates are themselves explicit provider/host-execution adapters.
    "crates/o3k-cellhv/src",
    "crates/o3k-libvirt/src",
    "crates/o3k-compute-agent/src",
    "crates/o3k-console/src",
}

# The helper crate is the only place allowed to own raw process lifecycle
# calls. Every other approved adapter must route command execution through it
# (or through the approved sys wrapper that delegates to it).
BOUNDED_HOST_COMMAND_PATH = "crates/o3k-host-command/src"

# Long-lived daemons are not request/response commands and cannot be bounded by
# an output-capturing deadline. The dnsmasq supervisor owns the child lifecycle
# explicitly; the exception is narrowed to its exact file and lifecycle-owning
# functions and each direct lifecycle call must carry the marker nearby.
LONG_LIVED_PROCESS_EXCEPTIONS = {
    "crates/o3k-dhcp/src/lib.rs": frozenset({"is_running", "stop", "launch"}),
}
LONG_LIVED_PROCESS_MARKER = "// o3k-host-command: long-lived process exception"
LONG_LIVED_PROCESS_MARKER_WINDOW_LINES = 20

DIRECT_PROCESS_TERMINAL_METHOD_PATTERN = re.compile(
    r"\.\s*(?:output|status|spawn|wait|wait_with_output|try_wait|kill)\s*\(\s*\)"
    r"|\.\s*exec\s*\("
)
FUNCTION_HEADER_PATTERN = re.compile(
    r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>{}]*>)?\s*\("
)


def _alias_alternation(aliases: set[str]) -> str:
    return "|".join(
        re.escape(alias) for alias in sorted(aliases, key=len, reverse=True)
    )


def _host_command_construction_pattern(code: str) -> re.Pattern[str]:
    alias_alt = _alias_alternation(_host_command_aliases(code) | {"Command"})
    return re.compile(
        rf"(?<![A-Za-z0-9_])(?:(?:::)?(?:std|tokio)\s*::\s*process\s*::\s*)?"
        rf"(?:{alias_alt})\s*::\s*new\s*\("
    )


def _direct_process_lifecycle_matches(code: str) -> list[re.Match[str]]:
    command_alt = _alias_alternation(_host_command_aliases(code) | {"Command"})
    child_alt = _alias_alternation(_process_child_aliases(code) | {"Child"})
    command_ext_alt = _alias_alternation(_command_ext_aliases(code) | {"CommandExt"})
    ufcs = re.compile(
        rf"(?<![A-Za-z0-9_])(?:"
        rf"(?:{child_alt})\s*::\s*(?:wait|wait_with_output|try_wait|kill)"
        rf"|(?:{command_alt})\s*::\s*(?:spawn|output|status|exec)"
        rf"|(?:{command_ext_alt})\s*::\s*exec"
        rf")\s*\("
    )
    matches = list(DIRECT_PROCESS_TERMINAL_METHOD_PATTERN.finditer(code))
    matches.extend(ufcs.finditer(code))
    matches.sort(key=lambda match: match.start())
    return matches


def _rust_function_spans(code: str) -> list[dict]:
    """Parse production Rust function spans from comment/string-free code."""
    functions: list[dict] = []
    for match in FUNCTION_HEADER_PATTERN.finditer(code):
        name = match.group(1)
        index = match.end()
        depth = 1
        while index < len(code) and depth:
            if code[index] == "(":
                depth += 1
            elif code[index] == ")":
                depth -= 1
            index += 1
        if depth:
            continue
        after_params = index
        body_start = None
        while index < len(code):
            character = code[index]
            if character == "{":
                body_start = index
                break
            if character == ";":
                break
            index += 1
        if body_start is None:
            continue
        brace_depth = 0
        end = body_start
        while end < len(code):
            if code[end] == "{":
                brace_depth += 1
            elif code[end] == "}":
                brace_depth -= 1
                if brace_depth == 0:
                    break
            end += 1
        if brace_depth:
            continue
        functions.append(
            {
                "id": len(functions),
                "name": name,
                "start": match.start(),
                "body_start": body_start,
                "end": end,
                "start_line": code.count("\n", 0, match.start()) + 1,
                "return_text": code[after_params:body_start],
            }
        )
    return functions


def _enclosing_function(functions: list[dict], offset: int) -> dict | None:
    containing = [
        function
        for function in functions
        if function["start"] <= offset <= function["end"]
    ]
    if not containing:
        return None
    return min(containing, key=lambda function: function["end"] - function["start"])


def _bounded_helper_names(code: str) -> set[str]:
    names = {
        "run_bounded",
        "run_bounded_with_timeout",
        "run_bounded_async",
        "run_bounded_with_timeout_async",
    }
    for match in re.finditer(
        r"use\s+(?:::)?o3k_host_command::\{([^}]*)\}\s*;", code, re.DOTALL
    ):
        for item in match.group(1).split(","):
            item = item.strip()
            item_match = re.match(
                r"(run\w*)\s*(?:as\s+([A-Za-z_][A-Za-z0-9_]*))?$", item
            )
            if item_match:
                names.add(item_match.group(2) or item_match.group(1))
    for match in re.finditer(
        r"use\s+(?:::)?o3k_host_command::(run\w*)"
        r"\s*(?:as\s+([A-Za-z_][A-Za-z0-9_]*))?\s*;",
        code,
    ):
        names.add(match.group(2) or match.group(1))
    return names


def _skip_ws(text: str, index: int) -> int:
    while index < len(text) and text[index].isspace():
        index += 1
    return index


def _keyword_at(text: str, index: int, word: str) -> bool:
    if not text.startswith(word, index):
        return False
    before = text[index - 1] if index > 0 else ""
    after_index = index + len(word)
    after = text[after_index] if after_index < len(text) else ""
    return not (before.isalnum() or before == "_") and not (
        after.isalnum() or after == "_"
    )


def _matching_brace_end(text: str, open_index: int) -> int:
    depth = 0
    for index in range(open_index, len(text)):
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            depth -= 1
            if depth == 0:
                return index + 1
    return len(text)


def _constant_bool(expression: str) -> bool | None:
    """Evaluate a pure true/false !/&&/|| expression, else return None."""
    text = expression.strip()
    if not text:
        return None
    tokens: list[object] = []
    index = 0
    while index < len(text):
        character = text[index]
        if character.isspace():
            index += 1
            continue
        if text.startswith("&&", index):
            tokens.append("&&")
            index += 2
            continue
        if text.startswith("||", index):
            tokens.append("||")
            index += 2
            continue
        if character in "!()":
            tokens.append(character)
            index += 1
            continue
        word = re.match(r"[A-Za-z_][A-Za-z0-9_]*", text[index:])
        if word:
            value = word.group(0)
            if value == "true":
                tokens.append(True)
            elif value == "false":
                tokens.append(False)
            else:
                tokens.append(None)
            index += len(value)
            continue
        return None
    position = 0

    def parse_or() -> bool | None:
        nonlocal position
        value = parse_and()
        while position < len(tokens) and tokens[position] == "||":
            position += 1
            right = parse_and()
            if value is True or right is True:
                value = True
            elif value is False and right is False:
                value = False
            else:
                value = None
        return value

    def parse_and() -> bool | None:
        nonlocal position
        value = parse_not()
        while position < len(tokens) and tokens[position] == "&&":
            position += 1
            right = parse_not()
            if value is False or right is False:
                value = False
            elif value is True and right is True:
                value = True
            else:
                value = None
        return value

    def parse_not() -> bool | None:
        nonlocal position
        if position >= len(tokens):
            return None
        token = tokens[position]
        if token == "!":
            position += 1
            value = parse_not()
            return None if value is None else not value
        if token == "(":
            position += 1
            value = parse_or()
            if position >= len(tokens) or tokens[position] != ")":
                return None
            position += 1
            return value
        if token in (True, False, None):
            position += 1
            return token
        return None

    value = parse_or()
    if position != len(tokens):
        return None
    return value


def _if_statement_end(text: str, if_start: int) -> int | None:
    brace = text.find("{", if_start)
    if brace < 0:
        return None
    end = _matching_brace_end(text, brace)
    index = _skip_ws(text, end)
    if _keyword_at(text, index, "else"):
        after_else = _skip_ws(text, index + 4)
        if after_else < len(text) and text[after_else] == "{":
            return _matching_brace_end(text, after_else)
        if _keyword_at(text, after_else, "if"):
            nested = _if_statement_end(text, after_else)
            return nested if nested is not None else end
    return end


def _dead_code_spans(body: str) -> list[tuple[int, int]]:
    """Return ranges statically unreachable by constant if/while conditions."""
    spans: list[tuple[int, int]] = []
    for match in re.finditer(r"\b(if|while)\b", body):
        keyword = match.group(1)
        brace = body.find("{", match.end())
        if brace < 0:
            continue
        value = _constant_bool(body[match.end() : brace])
        if value is None:
            continue
        then_end = _matching_brace_end(body, brace)
        if keyword == "while":
            if value is False:
                spans.append((match.start(), then_end))
            continue
        if value is False:
            spans.append((match.start(), then_end))
            continue
        index = _skip_ws(body, then_end)
        if _keyword_at(body, index, "else"):
            after_else = _skip_ws(body, index + 4)
            if after_else < len(body) and body[after_else] == "{":
                spans.append((index, _matching_brace_end(body, after_else)))
            elif _keyword_at(body, after_else, "if"):
                nested_end = _if_statement_end(body, after_else)
                if nested_end is not None:
                    spans.append((index, nested_end))
            else:
                spans.append((index, len(body)))
    return spans


def _closure_expression_end(body: str, start: int) -> int:
    stack: list[str] = []
    index = start
    while index < len(body):
        character = body[index]
        if character in "([{":
            stack.append(character)
        elif character in ")]}":
            if not stack:
                return index
            stack.pop()
        elif not stack and character in ";,":
            return index
        index += 1
    return len(body)


INVOKED_CLOSURE_CALLEE = re.compile(
    r"(?:^|[^A-Za-z0-9_:.])(?:"
    r"tokio\s*::\s*task\s*::\s*spawn_blocking"
    r"|tokio\s*::\s*spawn"
    r"|spawn_blocking"
    r"|std\s*::\s*thread\s*::\s*spawn"
    r"|thread\s*::\s*spawn"
    r")\s*\(\s*$"
)


def _closure_is_invoked(body: str, start: int, end: int) -> bool:
    """Return True for closures visibly passed to a spawn API or called now."""
    if INVOKED_CLOSURE_CALLEE.search(body[:start]):
        return True
    if not re.search(r"(?:^|[^A-Za-z0-9_)])\s*\(\s*$", body[:start]):
        return False
    index = _skip_ws(body, end)
    if index >= len(body) or body[index] != ")":
        return False
    index = _skip_ws(body, index + 1)
    return index < len(body) and body[index] == "("


def _uninvoked_closure_spans(body: str) -> list[tuple[int, int]]:
    """Return closure ranges not visibly invoked directly or by a spawn API."""
    spans: list[tuple[int, int]] = []
    pattern = re.compile(
        r"(?:(?:async\s+move|async|move)\s+)*(?:\|\||\|[^|;{}]*\|)"
    )
    for match in pattern.finditer(body):
        start = match.start()
        before = body[:start].rstrip()
        if before:
            previous = before[-1]
            if previous.isalnum() or previous in "_)]?.":
                if not re.search(
                    r"(?:^|[^A-Za-z0-9_])(?:return|break|yield)$", before
                ):
                    continue
        after = _skip_ws(body, match.end())
        if after < len(body) and body[after] == "{":
            end = _matching_brace_end(body, after)
        else:
            if re.match(r"[A-Za-z_][A-Za-z0-9_:{}()]*\s*=>", body[after:]):
                continue
            end = _closure_expression_end(body, after)
        if not _closure_is_invoked(body, start, end):
            spans.append((start, end))
    return spans


def _excluded_sink_spans(body: str) -> list[tuple[int, int]]:
    return _dead_code_spans(body) + _uninvoked_closure_spans(body)


def _offset_in_spans(offset: int, spans: list[tuple[int, int]]) -> bool:
    return any(start <= offset < end for start, end in spans)


def _helper_sink_offsets(
    body: str,
    qualified: re.Pattern[str],
    bare: re.Pattern[str],
    excluded: list[tuple[int, int]],
) -> set[int]:
    offsets: set[int] = set()
    for pattern in (qualified, bare):
        for match in pattern.finditer(body):
            open_index = match.end() - 1
            if not _offset_in_spans(open_index, excluded):
                offsets.add(open_index)
    return offsets


def _rust_container_spans(code: str) -> list[dict]:
    """Parse top-level-ish impl/trait containers from string-free code."""
    containers: list[dict] = []
    for match in re.finditer(r"\b(?:impl|trait)\b", code):
        line_start = code.rfind("\n", 0, match.start()) + 1
        prefix = code[line_start:match.start()]
        if "->" in prefix or ":" in prefix or re.search(r"\bfn\b", prefix):
            continue
        brace = match.end()
        while brace < len(code) and code[brace] not in "{;":
            brace += 1
        if brace >= len(code) or code[brace] != "{":
            continue
        depth = 0
        end = brace
        while end < len(code):
            if code[end] == "{":
                depth += 1
            elif code[end] == "}":
                depth -= 1
                if depth == 0:
                    break
            end += 1
        if depth:
            continue
        containers.append(
            {
                "id": len(containers),
                "start": match.start(),
                "body_start": brace,
                "end": end,
                "header": code[match.start():brace],
            }
        )
    return containers


def _function_containers(
    functions: list[dict], containers: list[dict]
) -> dict[int, int | None]:
    result: dict[int, int | None] = {}
    for function in functions:
        enclosing = [
            container
            for container in containers
            if container["start"] < function["start"] <= container["end"]
            and container["body_start"] < function["start"]
        ]
        if enclosing:
            container = min(enclosing, key=lambda item: item["end"] - item["start"])
            result[function["id"]] = container["id"]
        else:
            result[function["id"]] = None
    return result


def _own_body_code(code: str, function: dict, functions: list[dict]) -> str:
    """Return function body with nested function definitions blanked."""
    start = function["body_start"]
    end = function["end"] + 1
    chars = list(code[start:end])
    for other in functions:
        if other is function:
            continue
        if (
            function["start"] < other["start"]
            and other["end"] <= function["end"]
        ):
            rel_start = max(0, other["start"] - start)
            rel_end = min(len(chars), other["end"] + 1 - start)
            for index in range(rel_start, rel_end):
                if chars[index] != "\n":
                    chars[index] = " "
    return "".join(chars)


def _scan_statement_end(code: str, start: int, stop: int) -> int:
    stack: list[str] = []
    index = start
    while index < stop:
        character = code[index]
        if character in "([{":
            stack.append(character)
        elif character in ")]}":
            if stack:
                stack.pop()
        elif character == ";" and not stack:
            return index
        index += 1
    return stop


def _find_binding_equals(code: str, start: int, stop: int) -> int | None:
    stack: list[str] = []
    index = start
    while index < stop:
        character = code[index]
        if character in "([{":
            stack.append(character)
        elif character in ")]}":
            if stack:
                stack.pop()
        elif not stack:
            if character == ";":
                return None
            if (
                character == "="
                and (index + 1 >= len(code) or code[index + 1] != "=")
                and (index == 0 or code[index - 1] not in "=!<>")
            ):
                return index
        index += 1
    return None


def _local_bindings(
    code: str, function: dict, functions: list[dict]
) -> list[tuple[str, int, int]]:
    """Return (name, initializer_start, initializer_end) spans for locals."""
    body = _own_body_code(code, function, functions)
    base = function["body_start"]
    stop = function["end"] + 1
    entries: list[tuple[str, int, int]] = []
    let_pattern = re.compile(
        r"\blet\s+(?:mut\s+)?([A-Za-z_][A-Za-z0-9_]*)(?=\s*(?::|=))"
    )
    for match in let_pattern.finditer(body):
        name = match.group(1)
        equals = _find_binding_equals(
            code, base + match.end(), stop
        )
        if equals is None:
            continue
        init_start = equals + 1
        init_end = _scan_statement_end(code, init_start, stop)
        entries.append((name, init_start, init_end))
    assignment_pattern = re.compile(
        r"(?<![A-Za-z0-9_.])([A-Za-z_][A-Za-z0-9_]*)\s*=(?!=)"
    )
    for match in assignment_pattern.finditer(body):
        name = match.group(1)
        if name in {"if", "while", "match", "return"}:
            continue
        equals = base + match.end() - 1
        # Skip `let` initializers already captured above.
        prefix = code[max(base, equals - 32):equals]
        if re.search(r"\blet\s+(?:mut\s+)?$", prefix):
            continue
        init_start = equals + 1
        init_end = _scan_statement_end(code, init_start, stop)
        entries.append((name, init_start, init_end))
    return entries


def _call_occurrences(
    code: str,
    function: dict,
    functions: list[dict],
    functions_by_name: dict[str, list[dict]],
    function_containers: dict[int, int | None],
    containers_by_id: dict[int, dict],
) -> list[tuple[int, list[int]]]:
    """Resolve same-file function calls in a function body to unique ids."""
    body = _own_body_code(code, function, functions)
    base = function["body_start"]
    excluded = _excluded_sink_spans(body)
    caller_container = function_containers.get(function["id"])
    call_pattern = re.compile(
        r"(?:(?P<recv>self|Self|[A-Za-z_][A-Za-z0-9_]*)\s*\.\s*"
        r"(?P<method>[A-Za-z_][A-Za-z0-9_]*)\s*\()"
        r"|(?:(?P<path>(?:::)?[A-Za-z_][A-Za-z0-9_]*"
        r"(?:\s*::\s*[A-Za-z_][A-Za-z0-9_]*)*)\s*::\s*"
        r"(?P<assoc>[A-Za-z_][A-Za-z0-9_]*)\s*\()"
        r"|(?<![A-Za-z0-9_.:])(?P<bare>[A-Za-z_][A-Za-z0-9_]*)\s*\("
    )
    resolved: list[tuple[int, list[int]]] = []
    for match in call_pattern.finditer(body):
        if match.group("method"):
            name = match.group("method")
        elif match.group("assoc"):
            name = match.group("assoc")
        else:
            name = match.group("bare")
        candidates = functions_by_name.get(name, [])
        open_index = match.end() - 1
        if _offset_in_spans(open_index, excluded):
            continue
        if not candidates:
            continue
        targets: list[int] = []
        if match.group("method"):
            receiver = match.group("recv")
            if receiver in ("self", "Self"):
                if caller_container is not None:
                    targets = [
                        candidate["id"]
                        for candidate in candidates
                        if function_containers.get(candidate["id"])
                        == caller_container
                    ]
            else:
                method_candidates = [
                    candidate
                    for candidate in candidates
                    if function_containers.get(candidate["id"]) is not None
                ]
                if len(method_candidates) == 1:
                    targets = [method_candidates[0]["id"]]
        elif match.group("assoc"):
            path = re.sub(r"\s+", "", match.group("path")).lstrip(":")
            segments = path.split("::") if path else []
            last = segments[-1] if segments else ""
            if last == "Self":
                if caller_container is not None:
                    targets = [
                        candidate["id"]
                        for candidate in candidates
                        if function_containers.get(candidate["id"])
                        == caller_container
                    ]
            elif last == "self":
                free = [
                    candidate["id"]
                    for candidate in candidates
                    if function_containers.get(candidate["id"]) is None
                ]
                if len(free) == 1:
                    targets = free
            elif path != "o3k_host_command":
                matched: list[int] = []
                for candidate in candidates:
                    container_id = function_containers.get(candidate["id"])
                    if container_id is None:
                        continue
                    header = containers_by_id[container_id]["header"]
                    if re.search(rf"\b{re.escape(last)}\b", header):
                        matched.append(candidate["id"])
                targets = matched
        else:
            free = [
                candidate["id"]
                for candidate in candidates
                if function_containers.get(candidate["id"]) is None
            ]
            if len(free) == 1:
                targets = free
        if targets:
            open_paren = base + open_index
            resolved.append((open_paren, targets))
    return resolved


def _direct_helper_patterns(code: str) -> tuple[re.Pattern[str], re.Pattern[str]]:
    helper_names = _bounded_helper_names(code)
    qualified = re.compile(r"o3k_host_command\s*::\s*run\w*\s*\(")
    bare_alt = _alias_alternation(helper_names) if helper_names else "(?!)"
    bare = re.compile(rf"(?<![A-Za-z0-9_.:])(?:{bare_alt})\s*\(")
    return qualified, bare


def _routed_function_ids(
    code: str,
    functions: list[dict],
    calls_by_function: dict[int, list[tuple[int, list[int]]]] | None = None,
) -> set[int]:
    if calls_by_function is None:
        containers = _rust_container_spans(code)
        function_containers = _function_containers(functions, containers)
        containers_by_id = {container["id"]: container for container in containers}
        functions_by_name: dict[str, list[dict]] = defaultdict(list)
        for function in functions:
            functions_by_name[function["name"]].append(function)
        calls_by_function = {}
        for function in functions:
            calls_by_function[function["id"]] = _call_occurrences(
                code,
                function,
                functions,
                functions_by_name,
                function_containers,
                containers_by_id,
            )
    qualified, bare = _direct_helper_patterns(code)
    routed: set[int] = set()
    for function in functions:
        body = _own_body_code(code, function, functions)
        excluded = _excluded_sink_spans(body)
        if _helper_sink_offsets(body, qualified, bare, excluded):
            routed.add(function["id"])
    changed = True
    while changed:
        changed = False
        for function in functions:
            if function["id"] in routed:
                continue
            for _paren, targets in calls_by_function.get(function["id"], []):
                if any(
                    target in routed and target != function["id"]
                    for target in targets
                ):
                    routed.add(function["id"])
                    changed = True
                    break
    return routed


def _first_argument_span(code: str, open_paren: int) -> tuple[int, int]:
    stack = ["("]
    start = open_paren + 1
    index = start
    while index < len(code):
        character = code[index]
        if character in "([{":
            stack.append(character)
        elif character in ")]}":
            if len(stack) == 1:
                return start, index
            stack.pop()
        elif character == "," and len(stack) == 1:
            return start, index
        index += 1
    return start, len(code)


def _identifier_in(text: str, name: str) -> bool:
    pattern = re.compile(
        rf"(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])"
    )
    for match in pattern.finditer(text):
        prefix = text[: match.start()].rstrip()
        if prefix.endswith(".") or prefix.endswith("::"):
            continue
        return True
    return False


def _construction_flows_to_bounded(
    code: str,
    function: dict,
    construction_offset: int,
    functions: list[dict],
    routed_ids: set[int],
    calls_by_function: dict[int, list[tuple[int, list[int]]]],
    bindings: list[tuple[str, int, int]],
) -> bool:
    qualified, bare = _direct_helper_patterns(code)
    body = _own_body_code(code, function, functions)
    base = function["body_start"]
    excluded = _excluded_sink_spans(body)
    if _offset_in_spans(construction_offset - base, excluded):
        return False
    sink_parens = {
        base + open_index
        for open_index in _helper_sink_offsets(body, qualified, bare, excluded)
    }
    for open_paren, targets in calls_by_function.get(function["id"], []):
        if _offset_in_spans(open_paren - base, excluded):
            continue
        if any(
            target in routed_ids and target != function["id"]
            for target in targets
        ):
            sink_parens.add(open_paren)
    for open_paren in sorted(sink_parens):
        arg_start, arg_end = _first_argument_span(code, open_paren)
        if arg_start <= construction_offset < arg_end:
            return True
    variables: set[str] = set()
    for name, init_start, init_end in bindings:
        if init_start <= construction_offset < init_end:
            if not _offset_in_spans(init_start - base, excluded):
                variables.add(name)
    if not variables:
        return False
    changed = True
    while changed:
        changed = False
        for name, init_start, init_end in bindings:
            if name in variables:
                continue
            if _offset_in_spans(init_start - base, excluded):
                continue
            initializer = code[init_start:init_end]
            if any(_identifier_in(initializer, variable) for variable in variables):
                variables.add(name)
                changed = True
    for open_paren in sorted(sink_parens):
        if open_paren <= construction_offset:
            continue
        arg_start, arg_end = _first_argument_span(code, open_paren)
        first_argument = code[arg_start:arg_end]
        if any(_identifier_in(first_argument, variable) for variable in variables):
            return True
    return False


def _bounded_function_names(code: str, functions: list[dict]) -> set[str]:
    """Return unambiguous names of helper-routed functions.

    A name is returned only when every function with that name that constructs
    a Command routes that construction through the bounded helper flow or a
    Command-returning builder. This keeps a bounded method from masking a
    same-named trait/default or free function with a raw construction.
    """
    routed = _routed_function_ids(code, functions)
    containers = _rust_container_spans(code)
    function_containers = _function_containers(functions, containers)
    containers_by_id = {container["id"]: container for container in containers}
    functions_by_name: dict[str, list[dict]] = defaultdict(list)
    for function in functions:
        functions_by_name[function["name"]].append(function)
    calls_by_function = {
        function["id"]: _call_occurrences(
            code,
            function,
            functions,
            functions_by_name,
            function_containers,
            containers_by_id,
        )
        for function in functions
    }
    bindings_by_function = {
        function["id"]: _local_bindings(code, function, functions)
        for function in functions
    }
    aliases = _host_command_aliases(code) | {"Command"}
    alias_alt = _alias_alternation(aliases)
    construction_pattern = _host_command_construction_pattern(code)
    bounded_ids: set[int] = set()
    blocked_names: set[str] = set()
    for function in functions:
        builder = (
            re.search(
                rf"->\s*[^;{{]*\b(?:{alias_alt})\b",
                function["return_text"],
            )
            is not None
        )
        clean = function["id"] in routed
        for match in construction_pattern.finditer(code):
            if _enclosing_function(functions, match.start()) is not function:
                continue
            if builder:
                continue
            if not _construction_flows_to_bounded(
                code,
                function,
                match.start(),
                functions,
                routed,
                calls_by_function,
                bindings_by_function[function["id"]],
            ):
                clean = False
                blocked_names.add(function["name"])
                break
        if clean:
            bounded_ids.add(function["id"])
    return {
        function["name"]
        for function in functions
        if function["id"] in bounded_ids and function["name"] not in blocked_names
    }


def _long_lived_marker_lines(production_lines: tuple[str, ...]) -> list[int]:
    comments = rust_comments(production_lines)
    return sorted(
        line_number
        for line_number, text in comments.items()
        if LONG_LIVED_PROCESS_MARKER in text
    )


def _reserve_long_lived_marker(
    rel: str,
    function: dict | None,
    line_number: int,
    marker_lines: list[int],
    used_markers: set[int],
) -> int | None:
    if function is None:
        return None
    allowed_functions = LONG_LIVED_PROCESS_EXCEPTIONS.get(rel)
    if not allowed_functions or function["name"] not in allowed_functions:
        return None
    candidates = [
        marker_line
        for marker_line in marker_lines
        if marker_line not in used_markers
        and function["start_line"] <= marker_line <= line_number
        and line_number - marker_line <= LONG_LIVED_PROCESS_MARKER_WINDOW_LINES
    ]
    if not candidates:
        return None
    chosen = max(candidates)
    used_markers.add(chosen)
    return chosen


def _long_lived_exception_allowed(
    rel: str,
    function: dict | None,
    line_number: int,
    production_lines: tuple[str, ...],
    used_markers: set[int] | None = None,
) -> bool:
    marker_lines = _long_lived_marker_lines(production_lines)
    if used_markers is None:
        used_markers = set()
    return (
        _reserve_long_lived_marker(
            rel, function, line_number, marker_lines, used_markers
        )
        is not None
    )


def check_host_command_boundary(files: list[Path]) -> list[str]:
    """Reject host execution outside explicit adapter boundaries."""
    errors: list[str] = []

    for path in files:
        rel = str(path.relative_to(REPO_ROOT))
        if is_test_or_example(rel):
            continue

        approved = any(_path_is_or_below(rel, p) for p in APPROVED_HOST_EXECUTION_PATHS)
        # Declarations are matched on comment- and string-free code; the
        # per-line checks below keep the raw lines, since shell detection
        # needs string literals.
        production_lines, _source, code = _production_source(path)
        shell_alias_patterns = [
            re.compile(rf"\b{re.escape(alias)}\s*::new\(\s*[\"'](?:sh|bash)[\"']")
            for alias in _host_command_aliases(code) - {"Command"}
        ]

        if not approved:
            for pattern, name in HOST_IMPORT_PATTERNS:
                for match in pattern.finditer(code):
                    line_number = _match_lines(code, match).start
                    errors.append(
                        f"HOST EXECUTION ARCHITECTURE VIOLATION: {rel}:{line_number}\n"
                        f"  command: {name}\n"
                        f"  code: {match.group(0).strip()[:120]}\n"
                        "  Host execution belongs in an explicit execution adapter."
                    )

        for i, line in enumerate(production_lines, 1):
            stripped = line.strip()
            if not stripped.startswith("//"):
                for shell_alias in shell_alias_patterns:
                    if shell_alias.search(line):
                        errors.append(
                            f"HOST EXECUTION ARCHITECTURE VIOLATION: {rel}:{i}\n"
                            "  command: aliased shell command (forbidden)\n"
                            f"  code: {stripped[:120]}"
                        )
                        break
            for compiled, name in HOST_CMD_PATTERNS_COMPILED:
                if compiled.search(line):
                    stripped = line.strip()
                    if stripped.startswith("//"):
                        continue
                    # Shell execution is forbidden even inside an otherwise
                    # approved adapter; direct argv execution remains the
                    # required boundary.
                    if "shell" in name:
                        errors.append(
                            f"HOST EXECUTION ARCHITECTURE VIOLATION: {rel}:{i}\n"
                            f"  command: {name}\n"
                            f"  code: {stripped[:120]}"
                        )
                        break
                    if not approved:
                        errors.append(
                            f"HOST EXECUTION ARCHITECTURE VIOLATION: {rel}:{i}\n"
                            f"  command: {name}\n"
                            f"  code: {stripped[:120]}\n"
                            "  Host execution belongs in an explicit execution adapter."
                        )
                    break

        if not approved:
            continue
        if _path_is_or_below(rel, BOUNDED_HOST_COMMAND_PATH):
            continue

        aliases = _host_command_aliases(code) | {"Command"}
        alias_alt = _alias_alternation(aliases)
        construction_pattern = _host_command_construction_pattern(code)
        lifecycle_events = [
            (match.start(), 0, "lifecycle", match)
            for match in _direct_process_lifecycle_matches(code)
        ]
        construction_events = [
            (match.start(), 1, "construction", match)
            for match in construction_pattern.finditer(code)
        ]
        events = sorted(
            lifecycle_events + construction_events,
            key=lambda item: (item[0], item[1]),
        )
        if not events:
            continue
        functions = _rust_function_spans(code)
        containers = _rust_container_spans(code)
        function_containers = _function_containers(functions, containers)
        containers_by_id = {container["id"]: container for container in containers}
        functions_by_name: dict[str, list[dict]] = defaultdict(list)
        for function in functions:
            functions_by_name[function["name"]].append(function)
        calls_by_function = {
            function["id"]: _call_occurrences(
                code,
                function,
                functions,
                functions_by_name,
                function_containers,
                containers_by_id,
            )
            for function in functions
        }
        routed_ids = _routed_function_ids(code, functions, calls_by_function)
        bindings_by_function = (
            {
                function["id"]: _local_bindings(code, function, functions)
                for function in functions
            }
            if construction_events
            else {}
        )
        marker_lines = (
            _long_lived_marker_lines(production_lines)
            if rel in LONG_LIVED_PROCESS_EXCEPTIONS
            else []
        )
        used_markers: set[int] = set()

        for offset, _order, kind, match in events:
            line_number = _match_lines(code, match).start
            function = _enclosing_function(functions, offset)
            if kind == "lifecycle":
                if (
                    _reserve_long_lived_marker(
                        rel, function, line_number, marker_lines, used_markers
                    )
                    is not None
                ):
                    continue
                errors.append(
                    f"HOST EXECUTION ARCHITECTURE VIOLATION: {rel}:{line_number}\n"
                    "  command: direct process lifecycle call outside bounded host-command helper\n"
                    f"  code: {match.group(0).strip()}\n"
                    "  Use crates/o3k-host-command (timeout, bounded output, kill/reap, "
                    "redacted errors), or document a long-lived process exception."
                )
                continue

            if function is not None:
                builder = (
                    re.search(
                        rf"->\s*[^;{{]*\b(?:{alias_alt})\b",
                        function["return_text"],
                    )
                    is not None
                )
                if builder or _construction_flows_to_bounded(
                    code,
                    function,
                    offset,
                    functions,
                    routed_ids,
                    calls_by_function,
                    bindings_by_function[function["id"]],
                ):
                    continue
            if (
                _reserve_long_lived_marker(
                    rel, function, line_number, marker_lines, used_markers
                )
                is not None
            ):
                continue
            errors.append(
                f"HOST EXECUTION ARCHITECTURE VIOLATION: {rel}:{line_number}\n"
                "  command: process Command constructed without bounded host-command helper\n"
                "  Route every production command through crates/o3k-host-command "
                "so a timeout and bounded output capture are enforced."
            )
    return errors


# ─── Guard 3: Dependency regression ───

def _canonical_cycle_key(cycle: list[str]) -> tuple:
    """Return a canonical (sorted, hashable) key for a dependency cycle."""
    return tuple(sorted(cycle))


def _load_baseline_cycles() -> set[tuple]:
    """Load known cycles from the immutable P13.4 dependency baseline."""
    bl = _load_baseline("dependencies.json")
    if not bl:
        return set()
    return {_canonical_cycle_key(c) for c in bl.get("cycles", [])}


def check_dependency_regression() -> list[str]:
    """Check cargo metadata for new dependency cycles.

    Compares against the immutable P13.4 dependency baseline.
    """
    errors: list[str] = []
    baseline_cycles = _load_baseline_cycles()

    try:
        result = subprocess.run(
            ["cargo", "metadata", "--format-version", "1"],
            capture_output=True, text=True, timeout=30,
            cwd=REPO_ROOT,
        )
        if result.returncode != 0:
            return [f"cargo metadata failed: {result.stderr[:200]}"]

        meta = json.loads(result.stdout)
        members = set(meta["workspace_members"])
        pkg_map = {p["id"]: p for p in meta["packages"]}

        member_manifest_dirs = {}
        for pid in members:
            pkg = pkg_map.get(pid)
            if pkg:
                member_manifest_dirs[pkg["name"]] = str(Path(pkg["manifest_path"]).parent)

        adj = defaultdict(set)
        for pid in members:
            pkg = pkg_map.get(pid)
            if not pkg:
                continue
            for dep in pkg.get("dependencies", []):
                dep_name = dep.get("name")
                if dep_name == pkg["name"]:
                    continue
                dep_path = dep.get("path")
                if dep_path:
                    dep_dir = str(Path(dep_path).resolve())
                    for mem_name, mem_dir in member_manifest_dirs.items():
                        if mem_name == pkg["name"]:
                            continue
                        if dep_dir == mem_dir:
                            adj[pkg["name"]].add(mem_name)
                            break

        cycles = []
        visited = set()
        path = []

        def dfs(node):
            if node in path:
                idx = path.index(node)
                cycles.append(path[idx:] + [node])
                return
            if node in visited:
                return
            visited.add(node)
            path.append(node)
            for nb in adj.get(node, set()):
                dfs(nb)
            path.pop()

        for node in list(adj.keys()):
            dfs(node)

        seen = set()
        for c in cycles:
            key = _canonical_cycle_key(c)
            if key in seen:
                continue
            seen.add(key)
            if key not in baseline_cycles:
                errors.append(f"NEW dependency cycle detected: {' -> '.join(c)}")

    except subprocess.TimeoutExpired:
        errors.append("cargo metadata timed out (30s)")
    except FileNotFoundError:
        errors.append("cargo not found — dependency check skipped")
    except Exception as e:
        errors.append(f"dependency check error: {e}")

    return errors


# ─── Guard 4: Safety policy ───

def check_safety_policy() -> list[str]:
    """Check that workspace safety policy has not been weakened.

    The workspace already enforces:
      - unsafe_code = forbid
      - -D warnings via Clippy
      - -W clippy::unwrap_used, -W clippy::expect_used

    This guard ensures those policies cannot be silently removed.
    It does NOT duplicate Clippy with a weak parser.
    """
    errors: list[str] = []

    cargo_toml = REPO_ROOT / "Cargo.toml"
    if not cargo_toml.is_file():
        errors.append("WORKSPACE POLICY UNVERIFIABLE: Cargo.toml not found")
        return errors

    content = cargo_toml.read_text()

    if 'unsafe_code = "forbid"' not in content:
        errors.append(
            "WORKSPACE POLICY WEAKENED: `unsafe_code = \"forbid\"` "
            "removed from workspace Cargo.toml"
        )

    return errors


# ─── Guard 5: Module production-line budget ───

# Reviewed production-line budget for a single Rust module. The metric matches
# the inventory's `prod_loc_approx` definition: non-blank lines that do not
# start with `//` after trimming, ignoring test-only lines classified by
# scripts/rust_source_scope.py. Block-comment lines are not stripped and count.
MODULE_PRODUCTION_LINE_BUDGET = 1500
MODULE_LINE_BASELINE_SCHEMA_VERSION = 1
MODULE_LINE_BASELINE_METRIC = (
    "production lines: non-blank, non-// line-comment Rust lines outside "
    "test-only paths, using scripts/rust_source_scope.py classification"
)
MODULE_LINE_BASELINE_FIELDS = frozenset(
    {"schema_version", "budget", "metric", "files"}
)

# Frozen policy ceilings for legacy over-budget modules. These ceilings live in
# reviewed code, independent of the mutable working-tree baseline JSON. The
# working baseline may name a subset of these paths and may only ratchet counts
# downward to exact current values; it can never add a path or raise a ceiling.
MODULE_LINE_BASELINE_CEILINGS = {
    "bins/o3k-compute/src/runtime.rs": 1683,
    "bins/o3k/src/backup.rs": 2011,
    "bins/o3k/src/backup_artifact.rs": 1778,
    "bins/o3k/src/recovery_installation.rs": 2265,
    "bins/o3k/src/recovery_migration_publisher.rs": 2412,
    "bins/o3k/src/recovery_reanchor.rs": 3013,
    "bins/o3k/src/upgrade/runner.rs": 1702,
    "bins/o3kd/src/composition/mod.rs": 2105,
    "bins/o3kd/src/composition/pp4_endpoint_lifecycle.rs": 2200,
    "bins/o3kd/src/native_adapters/remote_enrollment.rs": 2081,
    "bins/o3kd/src/native_adapters/resource.rs": 3403,
    "crates/o3k-api/src/network.rs": 3662,
    "crates/o3k-compute-agent/src/provider.rs": 1825,
    "crates/o3k-identity/src/lib.rs": 2830,
    "crates/o3k-image/src/lib.rs": 2579,
    "crates/o3k-kernel/src/manifest.rs": 1895,
    "crates/o3k-libvirt/src/lib.rs": 2235,
    "crates/o3k-network/src/service/canonical.rs": 2055,
    "crates/o3k-reconciler/src/lib.rs": 2236,
    "crates/o3k-reconciler/src/storage_workflow.rs": 1825,
    "crates/o3k-service-sdk/src/lib.rs": 1871,
    "crates/o3k-storage/src/lib.rs": 2505,
    "crates/o3k-store/src/conformance.rs": 3585,
    "crates/o3k-store/src/lib.rs": 2521,
    "crates/o3k-store/src/postgres/core.rs": 2247,
    "crates/o3k-store/src/postgres/network.rs": 2649,
    "crates/o3k-store/src/postgres/placement.rs": 2096,
    "crates/o3k-store/src/reusable_policy.rs": 2016,
    "crates/o3k-store/src/sqlite/core.rs": 2828,
    "crates/o3k-store/src/sqlite/network.rs": 3034,
    "crates/o3k-store/src/sqlite/placement.rs": 1859,
}


def _display_repo_path(path: Path) -> str:
    try:
        return str(path.relative_to(REPO_ROOT))
    except ValueError:
        return str(path)


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _valid_baseline_rel_path(rel: object) -> bool:
    if not isinstance(rel, str) or not rel:
        return False
    if rel.startswith("/") or "\\" in rel:
        return False
    path = Path(rel)
    if path.is_absolute() or path.as_posix() != rel:
        return False
    if any(part in ("", ".", "..") for part in path.parts):
        return False
    return rel.endswith(".rs")


def production_line_count(path: Path) -> int:
    """Return non-blank, non-`//` line-comment production lines.

    The metric is shared with the inventory: lines are excluded when their
    path or inline `#[cfg(test)]` scope is test-only. Block-comment lines are
    not stripped and count as production lines.
    """
    rel = str(path.relative_to(REPO_ROOT))
    if is_non_production_path(rel):
        return 0
    production_lines, _source, _code = _production_source(path)
    return sum(
        1
        for line in production_lines
        if line.strip() and not line.strip().startswith("//")
    )


def _parse_module_line_baseline(
    raw: str, display: str
) -> tuple[dict[str, int] | None, str | None]:
    try:
        data = json.loads(raw, object_pairs_hook=_reject_duplicate_json_keys)
    except ValueError as error:
        return None, (
            f"MODULE SIZE BASELINE UNVERIFIABLE: cannot read {display}: {error}"
        )
    if not isinstance(data, dict):
        return None, (
            f"MODULE SIZE BASELINE UNVERIFIABLE: {display}: baseline must be a JSON object"
        )
    keys = set(data)
    missing = MODULE_LINE_BASELINE_FIELDS - keys
    unknown = keys - MODULE_LINE_BASELINE_FIELDS
    if missing:
        return None, (
            f"MODULE SIZE BASELINE UNVERIFIABLE: {display}: missing baseline field(s) "
            + ", ".join(sorted(missing))
        )
    if unknown:
        return None, (
            f"MODULE SIZE BASELINE UNVERIFIABLE: {display}: unknown baseline field(s) "
            + ", ".join(sorted(unknown))
        )
    schema_version = data.get("schema_version")
    if type(schema_version) is not int or schema_version != MODULE_LINE_BASELINE_SCHEMA_VERSION:
        return None, (
            f"MODULE SIZE BASELINE UNVERIFIABLE: {display}: unsupported schema_version "
            f"{schema_version!r}"
        )
    budget = data.get("budget")
    if type(budget) is not int or budget != MODULE_PRODUCTION_LINE_BUDGET:
        return None, (
            f"MODULE SIZE BASELINE UNVERIFIABLE: {display}: baseline budget "
            f"{budget!r} does not match enforced budget {MODULE_PRODUCTION_LINE_BUDGET}"
        )
    metric = data.get("metric")
    if metric != MODULE_LINE_BASELINE_METRIC:
        return None, (
            f"MODULE SIZE BASELINE UNVERIFIABLE: {display}: metric "
            f"{metric!r} does not match enforced metric"
        )
    files = data.get("files")
    if not isinstance(files, dict):
        return None, (
            f"MODULE SIZE BASELINE UNVERIFIABLE: {display}: baseline files must be an object"
        )
    entries: dict[str, int] = {}
    for rel, count in files.items():
        if not _valid_baseline_rel_path(rel):
            return None, (
                f"MODULE SIZE BASELINE UNVERIFIABLE: {display}: invalid path entry {rel!r}"
            )
        if type(count) is not int or count <= MODULE_PRODUCTION_LINE_BUDGET:
            return None, (
                "MODULE SIZE BASELINE UNVERIFIABLE: "
                f"{display}: {rel} has invalid over-budget count {count!r}"
            )
        ceiling = MODULE_LINE_BASELINE_CEILINGS.get(rel)
        if ceiling is None:
            return None, (
                "MODULE SIZE BASELINE UNVERIFIABLE: "
                f"{display}: {rel} is not an approved frozen-baseline path"
            )
        if count > ceiling:
            return None, (
                "MODULE SIZE BASELINE UNVERIFIABLE: "
                f"{display}: {rel} count {count} exceeds frozen ceiling {ceiling}"
            )
        entries[rel] = count
    return entries, None


def _load_module_line_baseline(
    baseline_path: Path | None = None,
) -> tuple[dict[str, int] | None, str | None]:
    """Load and validate the reviewed module-size baseline."""
    path = baseline_path or MODULE_LINE_BASELINE
    display = _display_repo_path(path)
    if not path.is_file():
        return None, f"MODULE SIZE BASELINE UNVERIFIABLE: missing {display}"
    try:
        raw = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        return None, (
            f"MODULE SIZE BASELINE UNVERIFIABLE: cannot read {display}: {error}"
        )
    return _parse_module_line_baseline(raw, display)


def _is_default_module_baseline_path(path: Path) -> bool:
    try:
        return path.resolve() == (REPO_ROOT / MODULE_LINE_BASELINE_REL).resolve()
    except OSError:
        return False


def _git_stdout(args: list[str]) -> tuple[str | None, str | None]:
    try:
        result = subprocess.run(
            ["git", *args],
            capture_output=True,
            text=True,
            timeout=30,
            cwd=REPO_ROOT,
        )
    except (OSError, subprocess.TimeoutExpired, UnicodeError) as error:
        return None, str(error)
    if result.returncode != 0:
        detail = result.stderr.strip() or (
            f"git {' '.join(args[:2])} exited {result.returncode}"
        )
        return None, detail
    return result.stdout, None


def _resolve_module_baseline_base_revision() -> tuple[str | None, str | None]:
    """Resolve the base revision used to enforce baseline monotonicity."""
    explicit = os.environ.get(MODULE_LINE_BASELINE_BASE_ENV)
    if explicit is not None:
        revision = explicit.strip()
        if not revision:
            return None, (
                "MODULE SIZE BASELINE BASE UNVERIFIABLE: "
                f"{MODULE_LINE_BASELINE_BASE_ENV} is set but empty"
            )
        if revision.startswith("-") or any(
            character in revision for character in "\0\r\n\t "
        ):
            return None, (
                "MODULE SIZE BASELINE BASE UNVERIFIABLE: invalid base revision "
                f"{explicit!r} in {MODULE_LINE_BASELINE_BASE_ENV}"
            )
        return revision, None

    origin_main, _origin_error = _git_stdout(
        ["rev-parse", "--verify", "origin/main^{commit}"]
    )
    if origin_main is not None:
        merge_base, merge_error = _git_stdout(["merge-base", "HEAD", "origin/main"])
        if merge_base is not None and merge_base.strip():
            return merge_base.strip(), None
        return None, (
            "MODULE SIZE BASELINE BASE UNVERIFIABLE: cannot compute merge-base "
            f"with origin/main: {merge_error}"
        )

    parent, parent_error = _git_stdout(["rev-parse", "--verify", "HEAD^"])
    if parent is not None and parent.strip():
        return parent.strip(), None
    return None, (
        "MODULE SIZE BASELINE BASE UNVERIFIABLE: origin/main is unavailable and "
        f"HEAD^ fallback failed: {parent_error}"
    )


def _load_module_line_baseline_at_revision(
    revision: str,
) -> tuple[dict[str, int] | None, str | None]:
    """Load the baseline from a git revision.

    Returns ``(None, None)`` when the baseline file did not yet exist at the
    base revision, which permits the initial reviewed introduction.
    """
    if not revision or revision.startswith("-") or any(
        character in revision for character in "\0\r\n\t "
    ):
        return None, (
            "MODULE SIZE BASELINE BASE UNVERIFIABLE: invalid base revision "
            f"{revision!r}"
        )
    commit_output, commit_error = _git_stdout(
        ["rev-parse", "--verify", f"{revision}^{{commit}}"]
    )
    if commit_output is None:
        return None, (
            "MODULE SIZE BASELINE BASE UNVERIFIABLE: cannot resolve base revision "
            f"{revision!r}: {commit_error}"
        )
    commit = commit_output.strip()
    rel = MODULE_LINE_BASELINE_REL.as_posix()
    tree_output, tree_error = _git_stdout(
        ["ls-tree", "-r", "--name-only", commit, "--", rel]
    )
    if tree_output is None:
        return None, (
            "MODULE SIZE BASELINE BASE UNVERIFIABLE: cannot inspect base revision "
            f"{commit}: {tree_error}"
        )
    if rel not in {line.strip() for line in tree_output.splitlines()}:
        return None, None
    raw, raw_error = _git_stdout(["show", f"{commit}:{rel}"])
    if raw is None:
        return None, (
            "MODULE SIZE BASELINE BASE UNVERIFIABLE: cannot read "
            f"{rel} at base revision {commit}: {raw_error}"
        )
    return _parse_module_line_baseline(raw, f"{commit}:{rel}")


def _validate_module_baseline_monotonic(
    previous_entries: dict[str, int] | None,
    current_entries: dict[str, int],
) -> list[str]:
    """Reject baseline paths added or counts raised relative to the base."""
    if previous_entries is None:
        return []
    errors: list[str] = []
    for rel, current in sorted(current_entries.items()):
        if rel not in previous_entries:
            errors.append(
                f"MODULE SIZE BASELINE REGRESSION: {rel}: path added to baseline "
                f"with count {current}; baseline edits must not add paths relative "
                "to the base revision"
            )
            continue
        previous = previous_entries[rel]
        if current > previous:
            errors.append(
                f"MODULE SIZE BASELINE REGRESSION: {rel}: count raised from "
                f"{previous} in base revision to {current}; the module-size "
                "baseline may only shrink"
            )
    return errors


def evaluate_module_production_line_budget(
    files: list[Path],
    baseline_entries: dict[str, int],
    budget: int = MODULE_PRODUCTION_LINE_BUDGET,
) -> list[str]:
    """Check production-line counts against the reviewed shrinking baseline."""
    errors: list[str] = []
    counts: dict[str, int] = {}
    for path in files:
        rel = str(path.relative_to(REPO_ROOT))
        if is_test_or_example(rel):
            continue
        counts[rel] = production_line_count(path)

    for rel, count in sorted(counts.items()):
        if count <= budget:
            continue
        if rel not in baseline_entries:
            errors.append(
                f"MODULE SIZE BUDGET VIOLATION: {rel}: {count} production lines "
                f"exceeds budget {budget}\n"
                "  Split the module into cohesive submodules or reduce its production "
                "surface; new over-budget modules are not added to the baseline."
            )
            continue
        approved = baseline_entries[rel]
        if count > approved:
            errors.append(
                f"MODULE SIZE BUDGET REGRESSION: {rel}: production lines grew from "
                f"baseline {approved} to {count} (budget {budget})\n"
                "  The module-size baseline may only shrink. Split or reduce the "
                "module; do not raise its baseline count."
            )
        elif count < approved:
            errors.append(
                f"MODULE SIZE BASELINE STALE: {rel}: production lines decreased from "
                f"{approved} to {count}\n"
                "  Ratchet the frozen baseline down to the current exact count."
            )

    for rel, approved in sorted(baseline_entries.items()):
        if rel not in counts:
            errors.append(
                f"MODULE SIZE BASELINE STALE: {rel}: baseline entry has no production "
                "source file\n"
                "  Remove the stale baseline entry."
            )
            continue
        count = counts[rel]
        if count <= budget:
            errors.append(
                f"MODULE SIZE BASELINE STALE: {rel}: production lines are now {count}, "
                f"within budget {budget}, but baseline still records {approved}\n"
                "  Remove the entry from the frozen baseline allow-list."
            )

    return errors


def check_module_production_lines(
    files: list[Path],
    baseline_path: Path | None = None,
) -> list[str]:
    """Reject new or growing over-budget production modules."""
    path = baseline_path or MODULE_LINE_BASELINE
    baseline_entries, error = _load_module_line_baseline(path)
    if error is not None:
        return [error]
    current_entries = baseline_entries or {}
    errors: list[str] = []
    if _is_default_module_baseline_path(path):
        revision, revision_error = _resolve_module_baseline_base_revision()
        if revision_error is not None:
            return [revision_error]
        previous_entries, previous_error = _load_module_line_baseline_at_revision(
            revision
        )
        if previous_error is not None:
            return [previous_error]
        errors.extend(
            _validate_module_baseline_monotonic(previous_entries, current_entries)
        )
    errors.extend(evaluate_module_production_line_budget(files, current_entries))
    return errors


# ─── Main ───

def main() -> int:
    print("=" * 60)
    print("O3K Maintainability Guardrails")
    print(f"  Baseline: {BASELINE_SHA}")
    print(f"  Baseline dir: {BASELINE_DIR.relative_to(REPO_ROOT)}/")
    print("=" * 60)

    if not BASELINE_DIR.is_dir():
        print(f"\nERROR: Baseline directory not found at {BASELINE_DIR}")
        print("Run: python3 scripts/maintainability-inventory.py at P13.4")
        print("     cp target/generated-maintainability/*.json docs/maintainability/baselines/p13-4/")
        return 1

    errors: list[str] = []
    try:
        files = rust_source_files()
    except GuardInputError as error:
        print(f"\nERROR: {error}")
        return 1
    prod_files = [f for f in files if not is_test_or_example(str(f.relative_to(REPO_ROOT)))]

    # Guard 1: SQL boundary
    print("\n[1/5] SQL boundary guard...")
    sql_errors = check_sql_boundary(prod_files)
    if sql_errors:
        print(f"  FAILED: {len(sql_errors)} SQL architecture violations")
        errors.extend(sql_errors)
    else:
        print("  PASS")

    # Guard 2: Host-command boundary
    print("\n[2/5] Host-command boundary guard...")
    cmd_errors = check_host_command_boundary(prod_files)
    if cmd_errors:
        print(f"  FAILED: {len(cmd_errors)} host-execution architecture violations")
        errors.extend(cmd_errors)
    else:
        print("  PASS")

    # Guard 3: Dependency regression
    print("\n[3/5] Dependency regression guard...")
    dep_errors = check_dependency_regression()
    if dep_errors:
        print(f"  FAILED: {len(dep_errors)} dependency issues")
        errors.extend(dep_errors)
    else:
        print("  PASS")

    # Guard 4: Safety policy
    print("\n[4/5] Safety policy guard...")
    safety_errors = check_safety_policy()
    if safety_errors:
        print(f"  FAILED: {len(safety_errors)} safety policy issues")
        errors.extend(safety_errors)
    else:
        print("  PASS")

    # Guard 5: Module production-line budget
    print("\n[5/5] Module production-line budget guard...")
    module_errors = check_module_production_lines(prod_files)
    if module_errors:
        print(f"  FAILED: {len(module_errors)} module-size budget issues")
        errors.extend(module_errors)
    else:
        print("  PASS")

    print("\n" + "=" * 60)
    if errors:
        print(f"GUARDRAIL CHECK FAILED — {len(errors)} issue(s):")
        for err in errors:
            print(f"\n  ! {err}")
        print("\nArchitecture violations were detected. Do not widen approved boundaries.")
        return 1
    else:
        print("GUARDRAIL CHECK PASSED — permanent architecture policy holds.")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())

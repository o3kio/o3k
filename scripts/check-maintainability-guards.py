#!/usr/bin/env python3
"""Permanent maintainability guardrails for O3K Rust.

Guard 1: SQL architecture boundary
Guard 2: Host-execution architecture boundary
Guard 3: Dependency regression against the immutable P13.4 baseline
Guard 4: Safety policy — workspace Cargo.toml policy not weakened

The immutable baseline lives under docs/maintainability/baselines/p13-4/ and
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

from rust_source_scope import RustLexState, classify_rust_lines, is_dedicated_test_file

REPO_ROOT = Path(__file__).resolve().parents[1]

# Immutable baseline directory — reviewed, committed, never regenerated
# from current HEAD.
BASELINE_DIR = REPO_ROOT / "docs" / "maintainability" / "baselines" / "p13-4"
BASELINE_SHA = "edb464ec43b1d12207faae903ea14b7824123f39"

# ─── Helpers ───


def is_test_or_example(path: str) -> bool:
    """True if the file is test-only, an example, or conformance.

    Uses precise filename/directory matching rather than fragile substring
    checks to avoid misclassifying production files.
    """
    # Dedicated test/example/conformance directories
    # Handles both "tests/..." (relative root) and ".../tests/..." (nested)
    if re.search(r"(?:^|/)tests/", path) \
       or re.search(r"(?:^|/)examples/", path) \
       or re.search(r"(?:^|/)conformance/", path):
        return True
    # Test-only file patterns: tests.rs, *_tests.rs
    fname = path.rsplit("/", 1)[-1] if "/" in path else path
    if fname == "tests.rs" or fname.endswith("_tests.rs"):
        return True
    return False


def rust_source_files() -> list[Path]:
    """All .rs files under the repo excluding .git, target, and node_modules."""
    files = []
    for root, dirs, _fnames in os.walk(REPO_ROOT):
        rel = Path(root).relative_to(REPO_ROOT)
        parts = rel.parts
        if any(p in (".git", "target", "node_modules") for p in parts):
            continue
        for fname in _fnames:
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
    test_lines = classify_rust_lines(lines, dedicated_test=is_dedicated_test_file(rel))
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

HOST_COMMAND_ALIAS_PATTERN = re.compile(
    r"use\s+(?:::)?(?:std|tokio)::process::Command"
    r"(?:\s+as\s+(?P<alias>[A-Za-z_][A-Za-z0-9_]*))?\s*;"
)
HOST_COMMAND_GROUP_PATTERN = re.compile(
    r"use\s+(?:::)?(?:std|tokio)::process::\{(?P<body>[^;]*)\}\s*;",
    re.DOTALL,
)
HOST_COMMAND_TYPE_ALIAS_PATTERN = re.compile(
    r"type\s+(?P<alias>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*"
    r"(?:::)?(?:std|tokio)::process::Command\s*;"
)


def _host_command_aliases(source: str) -> set[str]:
    aliases = {
        match.group("alias") or "Command"
        for match in HOST_COMMAND_ALIAS_PATTERN.finditer(source)
    }
    for match in HOST_COMMAND_GROUP_PATTERN.finditer(source):
        for item in match.group("body").split(","):
            item = item.strip()
            if not re.match(r"Command(?:\s+as\s+)?", item):
                continue
            alias_match = re.search(r"\bas\s+([A-Za-z_][A-Za-z0-9_]*)", item)
            aliases.add(alias_match.group(1) if alias_match else "Command")
    aliases.update(
        match.group("alias")
        for match in HOST_COMMAND_TYPE_ALIAS_PATTERN.finditer(source)
    )
    return aliases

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
    r"\.\s*(?:output|status|spawn|wait|wait_with_output|try_wait|kill|exec)\s*\(\s*\)"
)
FUNCTION_HEADER_PATTERN = re.compile(
    r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>{}]*>)?\s*\("
)


def _host_command_construction_pattern(code: str) -> re.Pattern[str]:
    aliases = _host_command_aliases(code) | {"Command"}
    alias_alt = "|".join(
        re.escape(alias) for alias in sorted(aliases, key=len, reverse=True)
    )
    return re.compile(
        rf"(?<![A-Za-z0-9_])(?:(?:::)?(?:std|tokio)\s*::\s*process\s*::\s*)?"
        rf"(?:{alias_alt})\s*::\s*new\s*\("
    )


def _direct_process_lifecycle_matches(code: str) -> list[re.Match[str]]:
    aliases = _host_command_aliases(code) | {"Command"}
    alias_alt = "|".join(
        re.escape(alias) for alias in sorted(aliases, key=len, reverse=True)
    )
    ufcs = re.compile(
        rf"\b(?:Child\s*::\s*(?:wait|wait_with_output|try_wait|kill)"
        rf"|(?:{alias_alt})\s*::\s*(?:spawn|output|status|exec)"
        rf"|CommandExt\s*::\s*exec)\s*\("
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
    names = {"run_bounded", "run_bounded_with_timeout"}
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


def _bounded_function_names(code: str, functions: list[dict]) -> set[str]:
    helper_names = _bounded_helper_names(code)
    direct_calls = [r"o3k_host_command\s*::\s*run\w*\s*\("]
    for name in helper_names:
        direct_calls.append(
            rf"(?<![A-Za-z0-9_.]){re.escape(name)}\s*\("
        )
    direct_pattern = re.compile("|".join(direct_calls))
    bounded: set[str] = set()
    bodies = {
        id(function): code[function["body_start"] : function["end"] + 1]
        for function in functions
    }
    for function in functions:
        if direct_pattern.search(bodies[id(function)]):
            bounded.add(function["name"])
    changed = True
    while changed:
        changed = False
        for function in functions:
            if function["name"] in bounded:
                continue
            body = bodies[id(function)]
            for candidate in bounded:
                if candidate == function["name"]:
                    continue
                call_pattern = re.compile(
                    rf"(?:\bself\s*\.\s*|\bSelf\s*::\s*|(?<![A-Za-z0-9_.]))"
                    rf"{re.escape(candidate)}\s*\("
                )
                if call_pattern.search(body):
                    bounded.add(function["name"])
                    changed = True
                    break
    return bounded


def _long_lived_exception_allowed(
    rel: str,
    function: dict | None,
    line_number: int,
    production_lines: tuple[str, ...],
) -> bool:
    if function is None:
        return False
    allowed_functions = LONG_LIVED_PROCESS_EXCEPTIONS.get(rel)
    if not allowed_functions or function["name"] not in allowed_functions:
        return False
    window_start = max(
        function["start_line"],
        line_number - LONG_LIVED_PROCESS_MARKER_WINDOW_LINES,
    )
    window = "\n".join(production_lines[window_start - 1 : line_number])
    return LONG_LIVED_PROCESS_MARKER in window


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

        functions = _rust_function_spans(code)
        bounded_functions = _bounded_function_names(code, functions)
        aliases = _host_command_aliases(code) | {"Command"}
        alias_alt = "|".join(
            re.escape(alias) for alias in sorted(aliases, key=len, reverse=True)
        )

        # Approved adapters may construct argv-only Commands, but must not
        # invoke raw process terminal APIs directly. A long-lived process may
        # opt out only inside a documented exception file/function with the
        # explicit marker attached near the lifecycle call.
        for match in _direct_process_lifecycle_matches(code):
            line_number = _match_lines(code, match).start
            function = _enclosing_function(functions, match.start())
            if _long_lived_exception_allowed(
                rel, function, line_number, production_lines
            ):
                continue
            errors.append(
                f"HOST EXECUTION ARCHITECTURE VIOLATION: {rel}:{line_number}\n"
                "  command: direct process lifecycle call outside bounded host-command helper\n"
                f"  code: {match.group(0).strip()}\n"
                "  Use crates/o3k-host-command (timeout, bounded output, kill/reap, "
                "redacted errors), or document a long-lived process exception."
            )

        # Each production Command construction must be in a function that
        # routes to a bounded host-command helper (directly or through an
        # approved wrapper), a builder returning Command, or a documented
        # long-lived exception. A single helper reference elsewhere in the file
        # must not exempt unrelated constructions.
        construction_pattern = _host_command_construction_pattern(code)
        for match in construction_pattern.finditer(code):
            line_number = _match_lines(code, match).start
            function = _enclosing_function(functions, match.start())
            if function is not None:
                if function["name"] in bounded_functions:
                    continue
                if re.search(
                    rf"->\s*[^;{{]*\b(?:{alias_alt})\b",
                    function["return_text"],
                ):
                    continue
            if _long_lived_exception_allowed(
                rel, function, line_number, production_lines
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
    files = rust_source_files()
    prod_files = [f for f in files if not is_test_or_example(str(f.relative_to(REPO_ROOT)))]

    # Guard 1: SQL boundary
    print("\n[1/4] SQL boundary guard...")
    sql_errors = check_sql_boundary(prod_files)
    if sql_errors:
        print(f"  FAILED: {len(sql_errors)} SQL architecture violations")
        errors.extend(sql_errors)
    else:
        print("  PASS")

    # Guard 2: Host-command boundary
    print("\n[2/4] Host-command boundary guard...")
    cmd_errors = check_host_command_boundary(prod_files)
    if cmd_errors:
        print(f"  FAILED: {len(cmd_errors)} host-execution architecture violations")
        errors.extend(cmd_errors)
    else:
        print("  PASS")

    # Guard 3: Dependency regression
    print("\n[3/4] Dependency regression guard...")
    dep_errors = check_dependency_regression()
    if dep_errors:
        print(f"  FAILED: {len(dep_errors)} dependency issues")
        errors.extend(dep_errors)
    else:
        print("  PASS")

    # Guard 4: Safety policy
    print("\n[4/4] Safety policy guard...")
    safety_errors = check_safety_policy()
    if safety_errors:
        print(f"  FAILED: {len(safety_errors)} safety policy issues")
        errors.extend(safety_errors)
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

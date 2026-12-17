#!/usr/bin/env python3
"""Mechanical SQLite/PostgreSQL schema parity gate for the O3K store.

The check applies both committed migration trees to fresh databases, reproduces
the SQLite runtime schema step that the store performs after migrations, reads
the two catalogs, normalizes dialect representation differences, and compares
tables, columns, primary keys, unique constraints/indexes, non-unique indexes,
foreign keys, and CHECK constraints.

Differences that are not intentionally dialect-specific or explicitly recorded
as known schema gaps fail the check.  The self-test mode exercises the normalizer
and comparator fail-closed behavior using fixtures and a fresh SQLite database;
it never needs PostgreSQL.
"""

from __future__ import annotations

import argparse
import copy
import json
from decimal import Decimal, InvalidOperation
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path
from typing import Any, Callable, NamedTuple

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SQLITE_MIGRATIONS = REPO_ROOT / "crates/o3k-store/migrations"
DEFAULT_POSTGRES_MIGRATIONS = REPO_ROOT / "crates/o3k-store/migrations_postgres"
DEFAULT_ALLOWLIST = REPO_ROOT / "scripts/store-schema-parity-allowlist.json"
RUNTIME_SCHEMA_SOURCE = REPO_ROOT / "crates/o3k-store/src/sqlite/core.rs"

CLASS_DIALECT = "intended_dialect_difference"
CLASS_GAP = "known_schema_gap"
VALID_CLASSES = {CLASS_DIALECT, CLASS_GAP}


class SchemaParityError(RuntimeError):
    """Raised when a schema cannot be applied, read, parsed, or normalized."""


def _ordered_sql_files(directory: Path) -> list[Path]:
    if not directory.is_dir():
        raise SchemaParityError(f"migration directory not found: {directory}")
    files = sorted(directory.glob("*.sql"))
    if not files:
        raise SchemaParityError(f"no SQL migrations found in {directory}")
    result: list[Path] = []
    seen_versions: dict[int, Path] = {}
    for path in files:
        match = re.match(r"^(\d+)_", path.name)
        if not match:
            raise SchemaParityError(f"migration filename lacks numeric prefix: {path}")
        version = int(match.group(1))
        if version in seen_versions:
            raise SchemaParityError(
                f"duplicate migration version {version}: {seen_versions[version]} and {path}"
            )
        seen_versions[version] = path
        result.append(path)
    return sorted(result, key=lambda p: int(p.name.split("_", 1)[0]))


# ---------------------------------------------------------------------------
# SQLite application and catalog extraction


SQLITE_OPERATIONS_REBUILD_TABLE_SQL = """CREATE TABLE operations_without_resource_fk (
    id TEXT PRIMARY KEY NOT NULL,
    resource_id TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'create',
    state TEXT NOT NULL,
    provider_operation_id TEXT,
    error_category TEXT,
    error_message TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
)"""

SQLITE_OPERATIONS_RESOURCE_INDEX_SQL = (
    "CREATE INDEX operations_resource_idx ON operations(resource_id)"
)

SQLITE_TRIGGER_RESOURCES_DELETE_SQL = """CREATE TRIGGER resources_delete_generic_operations
AFTER DELETE ON resources
BEGIN
    DELETE FROM operations
    WHERE resource_id = OLD.id
      AND NOT EXISTS (
          SELECT 1 FROM canonical_operation_metadata metadata
          WHERE metadata.operation_id = operations.id
            AND metadata.resource_type IN ('network:network', 'network:address_realm')
      );
END"""

SQLITE_TRIGGER_OPERATIONS_VALIDATE_SQL = """CREATE TRIGGER operations_validate_resource_reference
BEFORE INSERT ON operations
BEGIN
    SELECT RAISE(ABORT, 'operation resource not found')
    WHERE NOT EXISTS (SELECT 1 FROM resources WHERE id = NEW.resource_id)
      AND NOT EXISTS (SELECT 1 FROM canonical_networks WHERE id = NEW.resource_id)
      AND NOT EXISTS (SELECT 1 FROM canonical_address_realms WHERE id = NEW.resource_id)
      AND NOT EXISTS (SELECT 1 FROM native_volumes WHERE id = NEW.resource_id);
END"""

SQLITE_TRIGGER_AGENT_COMMANDS_INSERT_SQL = """CREATE TRIGGER agent_commands_validate_operation_resource
BEFORE INSERT ON agent_commands
BEGIN
    SELECT RAISE(ABORT, 'agent command operation resource mismatch')
    WHERE NOT EXISTS (
        SELECT 1 FROM operations
        WHERE id = NEW.operation_id AND resource_id = NEW.resource_id
    );
END"""

SQLITE_TRIGGER_AGENT_COMMANDS_UPDATE_SQL = """CREATE TRIGGER agent_commands_update_validate_operation_resource
BEFORE UPDATE OF operation_id, resource_id ON agent_commands
BEGIN
    SELECT RAISE(ABORT, 'agent command operation resource mismatch')
    WHERE NOT EXISTS (
        SELECT 1 FROM operations
        WHERE id = NEW.operation_id AND resource_id = NEW.resource_id
    );
END"""

SQLITE_RUNTIME_SCHEMA_STATEMENTS = (
    SQLITE_OPERATIONS_REBUILD_TABLE_SQL,
    SQLITE_OPERATIONS_RESOURCE_INDEX_SQL,
    SQLITE_TRIGGER_RESOURCES_DELETE_SQL,
    SQLITE_TRIGGER_OPERATIONS_VALIDATE_SQL,
    SQLITE_TRIGGER_AGENT_COMMANDS_INSERT_SQL,
    SQLITE_TRIGGER_AGENT_COMMANDS_UPDATE_SQL,
)


def _sqlite_trigger_if_not_exists(statement: str) -> str:
    prefix = "CREATE TRIGGER "
    if not statement.startswith(prefix):
        raise SchemaParityError(f"expected CREATE TRIGGER statement: {statement!r}")
    return "CREATE TRIGGER IF NOT EXISTS " + statement[len(prefix) :]


def _apply_sqlite_runtime_schema(conn: sqlite3.Connection) -> None:
    """Mirror crates/o3k-store/src/sqlite/core.rs migrate_operation_resource_scope.

    SQLite cannot disable foreign_keys inside the transaction SQLx uses for
    migrations, so the store rebuilds `operations` after migrations.  That
    rebuild and its triggers are part of the runtime schema and must be part of
    parity comparison rather than being mistaken for raw migration drift.
    """
    row = conn.execute(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'operations'"
    ).fetchone()
    if row[0] == 0:
        return
    fk = conn.execute(
        "SELECT COUNT(*) FROM pragma_foreign_key_list('operations') "
        "WHERE \"table\" = 'resources' AND \"from\" = 'resource_id'"
    ).fetchone()[0]
    if fk == 0:
        conn.executescript(
            _sqlite_trigger_if_not_exists(SQLITE_TRIGGER_RESOURCES_DELETE_SQL)
            + ";\n"
            + _sqlite_trigger_if_not_exists(SQLITE_TRIGGER_OPERATIONS_VALIDATE_SQL)
            + ";\n"
        )
        return

    conn.execute("DROP TRIGGER IF EXISTS agent_commands_validate_operation_resource")
    conn.execute("DROP TRIGGER IF EXISTS agent_commands_update_validate_operation_resource")
    conn.execute("PRAGMA foreign_keys = OFF")
    if conn.execute("PRAGMA foreign_keys").fetchone()[0] != 0:
        raise SchemaParityError("could not disable SQLite foreign keys for operations rebuild")
    try:
        conn.executescript(
            SQLITE_OPERATIONS_REBUILD_TABLE_SQL
            + ";\n"
            + """
            INSERT INTO operations_without_resource_fk
                (id, resource_id, kind, state, provider_operation_id, error_category, error_message, created_at)
                SELECT id, resource_id, kind, state, provider_operation_id, error_category, error_message, created_at
                FROM operations;
            DROP TABLE operations;
            ALTER TABLE operations_without_resource_fk RENAME TO operations;
            """
            + SQLITE_OPERATIONS_RESOURCE_INDEX_SQL
            + ";\n"
            + SQLITE_TRIGGER_RESOURCES_DELETE_SQL
            + ";\n"
            + SQLITE_TRIGGER_OPERATIONS_VALIDATE_SQL
            + ";\n"
            + SQLITE_TRIGGER_AGENT_COMMANDS_INSERT_SQL
            + ";\n"
            + SQLITE_TRIGGER_AGENT_COMMANDS_UPDATE_SQL
            + ";\n"
        )
    finally:
        conn.execute("PRAGMA foreign_keys = ON")


def apply_sqlite_migrations(db_path: Path, migrations_dir: Path) -> None:
    conn = sqlite3.connect(str(db_path))
    try:
        conn.isolation_level = None
        conn.execute("PRAGMA foreign_keys = ON")
        for migration in _ordered_sql_files(migrations_dir):
            try:
                conn.executescript(migration.read_text(encoding="utf-8"))
            except sqlite3.Error as error:
                raise SchemaParityError(
                    f"SQLite migration {migration.name} failed: {error}"
                ) from error
        _apply_sqlite_runtime_schema(conn)
    finally:
        conn.close()


class _SqlToken(NamedTuple):
    kind: str
    text: str
    start: int
    end: int


SQL_LITERAL_TOKEN_KINDS = {"str", "qident", "bqident"}
SQL_TRIVIA_TOKEN_KINDS = {"ws", "comment"}
SQL_DIALECT_POSTGRES = "postgresql"
SQL_DIALECT_SQLITE = "sqlite"
SQL_DIALECTS = {SQL_DIALECT_POSTGRES, SQL_DIALECT_SQLITE}


def _require_dialect(dialect: str) -> None:
    if dialect not in SQL_DIALECTS:
        raise SchemaParityError(f"unsupported SQL lexer dialect: {dialect!r}")


def _scan_quoted_text(
    sql: str,
    quote_index: int,
    quote: str,
    *,
    escape_backslash: bool,
) -> int:
    j = quote_index + 1
    length = len(sql)
    while j < length:
        if escape_backslash and sql[j] == "\\":
            j += 2
            continue
        if sql[j] == quote:
            if j + 1 < length and sql[j + 1] == quote:
                j += 2
                continue
            return j + 1
        j += 1
    raise SchemaParityError(f"unterminated SQL {quote} quote")


def _sql_lex(sql: str, dialect: str) -> list[_SqlToken]:
    """Lex SQL while preserving quoted literals/identifiers and comments."""
    _require_dialect(dialect)
    tokens: list[_SqlToken] = []
    length = len(sql)
    i = 0

    def add(kind: str, start: int, end: int) -> None:
        tokens.append(_SqlToken(kind, sql[start:end], start, end))

    while i < length:
        ch = sql[i]
        if ch.isspace():
            j = i + 1
            while j < length and sql[j].isspace():
                j += 1
            add("ws", i, j)
            i = j
            continue
        if ch == "-" and i + 1 < length and sql[i + 1] == "-":
            j = i + 2
            while j < length and sql[j] not in "\r\n":
                j += 1
            add("comment", i, j)
            i = j
            continue
        if ch == "/" and i + 1 < length and sql[i + 1] == "*":
            if dialect == SQL_DIALECT_SQLITE:
                # SQLite block comments do not nest; an unterminated comment
                # is rejected fail-closed rather than silently running to EOF.
                close = sql.find("*/", i + 2)
                if close == -1:
                    raise SchemaParityError("unterminated SQL block comment")
                j = close + 2
            else:
                depth = 1
                j = i + 2
                while j < length and depth:
                    if sql[j] == "/" and j + 1 < length and sql[j + 1] == "*":
                        depth += 1
                        j += 2
                    elif sql[j] == "*" and j + 1 < length and sql[j + 1] == "/":
                        depth -= 1
                        j += 2
                    else:
                        j += 1
                if depth:
                    raise SchemaParityError("unterminated SQL block comment")
            add("comment", i, j)
            i = j
            continue
        if ch in "eEbBxX" and i + 1 < length and sql[i + 1] == "'":
            prefix = ch.upper()
            if dialect == SQL_DIALECT_SQLITE and prefix != "X":
                raise SchemaParityError(
                    f"unsupported prefixed SQLite string literal: {prefix}'...'"
                )
            j = _scan_quoted_text(
                sql,
                i + 1,
                "'",
                escape_backslash=(prefix == "E" and dialect == SQL_DIALECT_POSTGRES),
            )
            add("str", i, j)
            i = j
            continue
        if (
            ch in "uU"
            and i + 2 < length
            and sql[i + 1] == "&"
            and sql[i + 2] in ("'", '"')
        ):
            if dialect != SQL_DIALECT_POSTGRES:
                raise SchemaParityError(
                    f"unsupported prefixed {dialect} SQL literal: U&{sql[i + 2]}..."
                )
            quote = sql[i + 2]
            j = _scan_quoted_text(sql, i + 2, quote, escape_backslash=False)
            add("str" if quote == "'" else "qident", i, j)
            i = j
            continue
        if ch in ("'", '"', "`"):
            j = _scan_quoted_text(sql, i, "'" if ch == "'" else ch, escape_backslash=False)
            kind = "str" if ch == "'" else ("qident" if ch == '"' else "bqident")
            add(kind, i, j)
            i = j
            continue
        if ch == "[":
            if dialect == SQL_DIALECT_SQLITE:
                close = sql.find("]", i + 1)
                if close == -1:
                    raise SchemaParityError("unterminated SQLite bracket identifier")
                add("qident", i, close + 1)
                i = close + 1
                continue
            add("punct", i, i + 1)
            i += 1
            continue
        if ch == "$" and dialect == SQL_DIALECT_POSTGRES:
            delimiter_match = re.match(r"\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$", sql[i:])
            if delimiter_match:
                delimiter = delimiter_match.group(0)
                close = sql.find(delimiter, i + len(delimiter))
                if close == -1:
                    raise SchemaParityError("unterminated SQL dollar-quoted string")
                j = close + len(delimiter)
                add("str", i, j)
                i = j
                continue
        if (
            ch.isalpha()
            or ch == "_"
            or (dialect == SQL_DIALECT_SQLITE and ch == "$")
        ):
            j = i + 1
            while j < length and (sql[j].isalnum() or sql[j] in "_$"):
                j += 1
            if j < length and sql[j] == "'":
                prefix = sql[i:j]
                raise SchemaParityError(
                    f"unsupported SQL string-literal prefix {prefix!r} in {dialect} SQL"
                )
            add("word", i, j)
            i = j
            continue
        if ch.isdigit() or (ch == "." and i + 1 < length and sql[i + 1].isdigit()):
            if ch == ".":
                j = i + 1
                while j < length and sql[j].isdigit():
                    j += 1
            else:
                j = i + 1
                while j < length and sql[j].isdigit():
                    j += 1
                if j < length and sql[j] == ".":
                    j += 1
                    while j < length and sql[j].isdigit():
                        j += 1
            if j < length and sql[j] in "eE":
                exponent_end = j + 1
                if exponent_end < length and sql[exponent_end] in "+-":
                    exponent_end += 1
                if exponent_end < length and sql[exponent_end].isdigit():
                    j = exponent_end + 1
                    while j < length and sql[j].isdigit():
                        j += 1
            add("number", i, j)
            i = j
            continue
        if sql.startswith("::", i):
            add("op", i, i + 2)
            i += 2
            continue
        if sql.startswith(("<=", ">=", "<>", "!=", "==", "||"), i):
            add("op", i, i + 2)
            i += 2
            continue
        add("punct", i, i + 1)
        i += 1
    return tokens


def _strip_sql_comments(sql: str, dialect: str) -> str:
    return "".join(
        " " if token.kind == "comment" else token.text
        for token in _sql_lex(sql, dialect)
    )


def _collapse_sql_whitespace(sql: str, dialect: str) -> str:
    out: list[str] = []
    pending_space = False
    for token in _sql_lex(sql, dialect):
        if token.kind in SQL_TRIVIA_TOKEN_KINDS:
            pending_space = True
            continue
        if pending_space and out:
            out.append(" ")
        pending_space = False
        out.append(token.text)
    return "".join(out)


def _rewrite_sql_outside_literals(
    sql: str,
    pattern: re.Pattern[str],
    replacement: Any,
    dialect: str,
) -> str:
    pieces: list[str] = []
    chunk: list[str] = []

    def flush() -> None:
        if chunk:
            pieces.append(pattern.sub(replacement, "".join(chunk)))
            chunk.clear()

    for token in _sql_lex(sql, dialect):
        if token.kind in SQL_LITERAL_TOKEN_KINDS:
            flush()
            pieces.append(token.text)
        else:
            chunk.append(token.text)
    flush()
    return "".join(pieces)


def _find_regex_outside_literals(
    sql: str, pattern: re.Pattern[str], dialect: str
) -> re.Match[str] | None:
    literal_spans = [
        (token.start, token.end)
        for token in _sql_lex(sql, dialect)
        if token.kind in SQL_LITERAL_TOKEN_KINDS
    ]
    for match in pattern.finditer(sql):
        if any(
            not (match.end() <= start or match.start() >= end)
            for start, end in literal_spans
        ):
            continue
        return match
    return None


def _significant_sql_tokens(sql: str, dialect: str) -> list[_SqlToken]:
    return [
        token
        for token in _sql_lex(sql, dialect)
        if token.kind not in SQL_TRIVIA_TOKEN_KINDS
    ]


def _matching_paren_index(sql: str, open_index: int, dialect: str) -> int:
    depth = 0
    seen_open = False
    for token in _sql_lex(sql, dialect):
        if token.end <= open_index:
            continue
        if token.kind in SQL_TRIVIA_TOKEN_KINDS:
            continue
        if token.text == "(":
            depth += 1
            seen_open = True
        elif token.text == ")":
            depth -= 1
            if seen_open and depth == 0:
                return token.start
    raise SchemaParityError(f"unterminated parenthesis in SQL expression: {sql!r}")


def _extract_sqlite_checks(create_sql: str) -> list[str]:
    stripped = _strip_sql_comments(create_sql, SQL_DIALECT_SQLITE)
    if not re.match(r"\s*CREATE\s+TABLE\b", stripped, re.I):
        return []
    tokens = _significant_sql_tokens(stripped, SQL_DIALECT_SQLITE)
    items, _ = _sqlite_table_body_items(tokens, "<sqlite>")
    checks: list[str] = []
    for item in items:
        depth = 0
        pos = 0
        while pos < len(item):
            token = item[pos]
            if token.text == "(":
                depth += 1
            elif token.text == ")":
                if depth == 0:
                    raise SchemaParityError(
                        f"unbalanced SQLite CHECK parentheses in table SQL: {create_sql}"
                    )
                depth -= 1
            elif (
                depth == 0
                and token.kind == "word"
                and token.text.lower() == "check"
                and pos + 1 < len(item)
                and item[pos + 1].text == "("
            ):
                inner_depth = 0
                close_pos: int | None = None
                for cursor in range(pos + 1, len(item)):
                    if item[cursor].text == "(":
                        inner_depth += 1
                    elif item[cursor].text == ")":
                        inner_depth -= 1
                        if inner_depth == 0:
                            close_pos = cursor
                            break
                if close_pos is None:
                    raise SchemaParityError(
                        f"unterminated CHECK in SQLite table SQL: {create_sql}"
                    )
                open_token = item[pos + 1]
                close_token = item[close_pos]
                inner = stripped[open_token.end : close_token.start]
                checks.append(" ".join(inner.split()))
                pos = close_pos
            pos += 1
        if depth != 0:
            raise SchemaParityError(
                f"unbalanced SQLite CHECK parentheses in table SQL: {create_sql}"
            )
    return checks


def _sqlite_index_predicate(index_sql: str | None) -> str | None:
    if not index_sql:
        return None
    stripped = _strip_sql_comments(index_sql, SQL_DIALECT_SQLITE)
    # Index predicates in this schema are simple expressions; find WHERE outside
    # quotes and parentheses.
    depth = 0
    quote: str | None = None
    i = 0
    while i < len(stripped):
        ch = stripped[i]
        if quote is not None:
            if ch == quote:
                if i + 1 < len(stripped) and stripped[i + 1] == quote:
                    i += 2
                    continue
                quote = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            quote = ch
            i += 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif depth == 0 and stripped[i : i + 5].lower() == "where":
            before_ok = i == 0 or not (stripped[i - 1].isalnum() or stripped[i - 1] == "_")
            after_ok = i + 5 >= len(stripped) or not (
                stripped[i + 5].isalnum() or stripped[i + 5] == "_"
            )
            if before_ok and after_ok:
                return stripped[i + 5 :].strip()
        i += 1
    return None


SQLITE_TYPES = {
    "text": "text",
    "clob": "text",
    "varchar": "text",
    "char": "text",
    "character varying": "text",
    "timestamp": "text",
    "datetime": "text",
    "integer": "integer",
    "int": "integer",
    "bigint": "integer",
    "smallint": "integer",
    "tinyint": "integer",
    "boolean": "integer",
    "bool": "integer",
    "real": "real",
    "double": "real",
    "double precision": "real",
    "float": "real",
    "numeric": "real",
    "decimal": "real",
    "blob": "blob",
    "bytea": "blob",
}

POSTGRES_TYPES = {
    "text": "text",
    "uuid": "text",
    "inet": "text",
    "cidr": "text",
    "timestamp with time zone": "text",
    "timestamp without time zone": "text",
    "timestamp": "text",
    "smallint": "integer",
    "integer": "integer",
    "bigint": "integer",
    "boolean": "integer",
    "real": "real",
    "double precision": "real",
    "numeric": "real",
    "bytea": "blob",
}


def canonical_sqlite_type(raw: str) -> str:
    normalized = re.sub(r"\([^)]*\)", "", raw.strip().lower())
    normalized = " ".join(normalized.split())
    if normalized not in SQLITE_TYPES:
        raise SchemaParityError(f"unrecognized SQLite column type: {raw!r}")
    return SQLITE_TYPES[normalized]


def canonical_postgres_type(raw: str) -> str:
    normalized = re.sub(r"\([^)]*\)", "", raw.strip().lower())
    normalized = " ".join(normalized.split())
    if normalized.startswith("character varying"):
        normalized = "character varying"
    if normalized.startswith("varchar"):
        normalized = "character varying"
    if normalized in POSTGRES_TYPES:
        return POSTGRES_TYPES[normalized]
    if normalized == "character varying":
        return "text"
    raise SchemaParityError(f"unrecognized PostgreSQL column type: {raw!r}")


NUMERIC_CAST_TYPES = {
    "bigint",
    "integer",
    "int",
    "int2",
    "int4",
    "int8",
    "smallint",
    "numeric",
    "real",
    "double precision",
}
CAST_FOLLOW_WORD_KEYWORDS = {
    "and",
    "or",
    "not",
    "is",
    "in",
    "between",
    "like",
    "ilike",
    "similar",
    "escape",
    "at",
    "collate",
    "when",
    "then",
    "else",
    "end",
}
INTERVAL_FIELD_SEQUENCES = {
    ("year",): "year",
    ("month",): "month",
    ("day",): "day",
    ("hour",): "hour",
    ("minute",): "minute",
    ("second",): "second",
    ("year", "month"): "year to month",
    ("day", "hour"): "day to hour",
    ("day", "minute"): "day to minute",
    ("day", "second"): "day to second",
    ("hour", "minute"): "hour to minute",
    ("hour", "second"): "hour to second",
    ("minute", "second"): "minute to second",
}
NUMBER_LITERAL_RE = re.compile(
    r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?"
)


def _normalize_numeric_literal(value: str) -> str:
    if not NUMBER_LITERAL_RE.fullmatch(value):
        raise SchemaParityError(f"malformed numeric literal: {value!r}")
    try:
        number = Decimal(value)
    except InvalidOperation as error:
        raise SchemaParityError(f"malformed numeric literal: {value!r}") from error
    if not number.is_finite():
        raise SchemaParityError(f"non-finite numeric literal: {value!r}")
    if number != 0 and abs(number.adjusted()) > 1000:
        raise SchemaParityError(f"numeric literal out of supported range: {value!r}")
    sign, digits, exponent = number.as_tuple()
    if not any(digits):
        return "0"
    digits_text = "".join(str(digit) for digit in digits)
    if exponent >= 0:
        rendered = digits_text + "0" * exponent
    else:
        point = len(digits_text) + exponent
        if point > 0:
            rendered = digits_text[:point] + "." + digits_text[point:]
        else:
            rendered = "0." + "0" * (-point) + digits_text
    if "." in rendered:
        whole, fractional = rendered.split(".", 1)
        whole = whole.lstrip("0") or "0"
        fractional = fractional.rstrip("0")
        rendered = f"{whole}.{fractional}" if fractional else whole
    else:
        rendered = rendered.lstrip("0") or "0"
    if sign and rendered != "0":
        rendered = "-" + rendered
    return rendered


def _strip_outer_parens(value: str, dialect: str) -> str:
    value = value.strip()
    while value.startswith("(") and value.endswith(")"):
        significant = _significant_sql_tokens(value, dialect)
        if (
            len(significant) < 2
            or significant[0].text != "("
            or significant[-1].text != ")"
        ):
            break
        depth = 0
        balanced_whole = False
        for position, token in enumerate(significant):
            if token.kind in SQL_LITERAL_TOKEN_KINDS:
                continue
            if token.text == "(":
                depth += 1
            elif token.text == ")":
                depth -= 1
                if depth == 0:
                    balanced_whole = position == len(significant) - 1
                    break
        if not balanced_whole or depth != 0:
            break
        value = value[1:-1].strip()
    return value


def _next_significant_token_index(tokens: list[_SqlToken], start: int) -> int:
    index = start
    while index < len(tokens) and tokens[index].kind in SQL_TRIVIA_TOKEN_KINDS:
        index += 1
    return index


def _validate_pg_cast_typmod(
    cast_type: str, modifiers: list[int] | None, value: str
) -> None:
    if modifiers is None:
        return
    if cast_type in (
        "timestamp",
        "timestamp with time zone",
        "timestamp without time zone",
        "time",
        "time with time zone",
        "time without time zone",
        "interval",
    ):
        if (
            len(modifiers) != 1
            or modifiers[0] < 0
            or modifiers[0] > 6
        ):
            raise SchemaParityError(
                f"unsupported PostgreSQL cast precision for {cast_type!r} in {value!r}"
            )
        return
    if cast_type in (
        "character varying",
        "character",
        "bit",
        "bit varying",
    ):
        if len(modifiers) != 1 or modifiers[0] < 1:
            raise SchemaParityError(
                f"unsupported PostgreSQL cast length for {cast_type!r} in {value!r}"
            )
        return
    if cast_type == "numeric":
        if len(modifiers) not in (1, 2):
            raise SchemaParityError(
                f"invalid PostgreSQL numeric cast type modifier in {value!r}"
            )
        precision = modifiers[0]
        if precision < 1 or precision > 1000:
            raise SchemaParityError(
                f"invalid PostgreSQL numeric cast precision in {value!r}"
            )
        if len(modifiers) == 2 and (modifiers[1] < -1000 or modifiers[1] > 1000):
            raise SchemaParityError(
                f"invalid PostgreSQL numeric cast scale in {value!r}"
            )
        return
    raise SchemaParityError(
        f"PostgreSQL cast type modifier is not allowed for {cast_type!r} in {value!r}"
    )


def _parse_one_pg_cast(
    tokens: list[_SqlToken], cast_op_index: int, value: str
) -> tuple[str, bool, int]:
    """Parse one PostgreSQL ``::type[(typmod)][fields][[]]`` at ``::``.

    Returns ``(canonical_type, is_array, last_token_index)`` or raises
    SchemaParityError for unsupported/malformed cast syntax.
    """
    sig_positions = [
        index
        for index in range(cast_op_index + 1, len(tokens))
        if tokens[index].kind not in SQL_TRIVIA_TOKEN_KINDS
    ]
    pos = 0

    def fail(detail: str) -> None:
        raise SchemaParityError(f"{detail} in {value!r}")

    def peek(offset: int = 0) -> _SqlToken | None:
        index = pos + offset
        return tokens[sig_positions[index]] if index < len(sig_positions) else None

    def take_word(expected: str | None = None) -> str:
        nonlocal pos
        token = peek()
        if token is None or token.kind != "word":
            fail("unsupported PostgreSQL cast syntax")
            raise AssertionError("unreachable")
        lower = token.text.lower()
        if expected is not None and lower != expected:
            fail(f"unsupported PostgreSQL cast type {token.text!r}")
        pos += 1
        return lower

    def take_typmod() -> list[int] | None:
        nonlocal pos
        token = peek()
        if token is None or token.text != "(":
            return None
        pos += 1
        modifiers: list[int] = []
        expect_number = True
        while True:
            token = peek()
            if token is None:
                fail("unterminated PostgreSQL cast type modifier")
                raise AssertionError("unreachable")
            if token.text == ")":
                if expect_number or not modifiers:
                    fail("malformed PostgreSQL cast type modifier")
                pos += 1
                return modifiers
            if not expect_number:
                if token.text != ",":
                    fail("malformed PostgreSQL cast type modifier")
                pos += 1
                expect_number = True
                continue
            sign = ""
            if token.text == "-":
                sign = "-"
                pos += 1
                token = peek()
                if token is None:
                    fail("unterminated PostgreSQL cast type modifier")
                    raise AssertionError("unreachable")
            if token.kind != "number" or not re.fullmatch(r"\d+", token.text):
                fail("unsupported PostgreSQL cast type modifier")
            modifiers.append(int(sign + token.text))
            pos += 1
            expect_number = False

    type_token = peek()
    if type_token is None or type_token.kind != "word":
        fail("unsupported PostgreSQL cast syntax")
        raise AssertionError("unreachable")
    first = type_token.text.lower()
    pos += 1
    modifiers: list[int] | None = None

    if first in ("timestamp", "timestamptz", "time", "timetz"):
        modifiers = take_typmod()
        if first in ("timestamp", "time"):
            following = peek()
            if (
                following is not None
                and following.kind == "word"
                and following.text.lower() in ("with", "without")
            ):
                qualifier = take_word()
                take_word("time")
                take_word("zone")
                cast_type = f"{first} {qualifier} time zone"
            else:
                cast_type = first
        else:
            cast_type = (
                "timestamp with time zone"
                if first == "timestamptz"
                else "time with time zone"
            )
    elif first == "character":
        following = peek()
        if (
            following is not None
            and following.kind == "word"
            and following.text.lower() == "varying"
        ):
            take_word("varying")
            cast_type = "character varying"
        else:
            cast_type = "character"
        modifiers = take_typmod()
    elif first == "varchar":
        cast_type = "character varying"
        modifiers = take_typmod()
    elif first in ("char", "bpchar"):
        cast_type = "character"
        modifiers = take_typmod()
    elif first == "bit":
        following = peek()
        if (
            following is not None
            and following.kind == "word"
            and following.text.lower() == "varying"
        ):
            take_word("varying")
            cast_type = "bit varying"
        else:
            cast_type = "bit"
        modifiers = take_typmod()
    elif first == "double":
        take_word("precision")
        cast_type = "double precision"
    elif first == "interval":
        modifiers = take_typmod()
        leading_precision = modifiers is not None
        following = peek()
        if following is not None and following.kind == "word":
            field_word = following.text.lower()
            if field_word in {
                field for fields in INTERVAL_FIELD_SEQUENCES for field in fields
            }:
                if leading_precision:
                    fail("PostgreSQL interval cast cannot combine leading precision and fields")
                start_field = take_word()
                maybe_to = peek()
                fields: tuple[str, ...]
                if (
                    maybe_to is not None
                    and maybe_to.kind == "word"
                    and maybe_to.text.lower() == "to"
                ):
                    take_word("to")
                    end_field = take_word()
                    fields = (start_field, end_field)
                else:
                    fields = (start_field,)
                if fields not in INTERVAL_FIELD_SEQUENCES:
                    fail("unsupported PostgreSQL interval cast field range")
                if fields[-1] == "second":
                    modifiers = take_typmod()
                else:
                    following_token = peek()
                    if following_token is not None and following_token.text == "(":
                        fail(
                            "PostgreSQL interval precision requires a SECOND field range"
                        )
        cast_type = "interval"
    elif first in ("numeric", "decimal"):
        cast_type = "numeric"
        modifiers = take_typmod()
    elif first in (
        "text",
        "integer",
        "bigint",
        "smallint",
        "int8",
        "int4",
        "int2",
        "int",
        "boolean",
        "bool",
        "real",
        "bytea",
        "uuid",
        "inet",
        "cidr",
        "blob",
    ):
        cast_type = "boolean" if first == "bool" else first
        modifiers = take_typmod()
    else:
        fail(f"unsupported PostgreSQL cast type {type_token.text!r}")
        raise AssertionError("unreachable")

    _validate_pg_cast_typmod(cast_type, modifiers, value)

    is_array = False
    while True:
        token = peek()
        if token is None or token.text != "[":
            break
        pos += 1
        close = peek()
        if close is None or close.text != "]":
            fail("unsupported PostgreSQL array cast syntax")
        pos += 1
        is_array = True

    token = peek()
    if token is not None:
        if token.text == "(":
            fail("unexpected PostgreSQL cast type modifier")
        if token.kind == "word" and token.text.lower() not in CAST_FOLLOW_WORD_KEYWORDS:
            fail(f"unsupported PostgreSQL cast type suffix {token.text!r}")

    if not sig_positions or pos == 0:
        fail("unsupported PostgreSQL cast syntax")
    return cast_type, is_array, sig_positions[pos - 1]


def _parse_pg_cast_chain(
    tokens: list[_SqlToken], operand_index: int, value: str
) -> tuple[list[tuple[str, bool]], int] | None:
    cast_op = _next_significant_token_index(tokens, operand_index + 1)
    if cast_op >= len(tokens) or tokens[cast_op].text != "::":
        return None
    casts: list[tuple[str, bool]] = []
    while True:
        cast_type, is_array, last_index = _parse_one_pg_cast(tokens, cast_op, value)
        casts.append((cast_type, is_array))
        next_cast = _next_significant_token_index(tokens, last_index + 1)
        if next_cast < len(tokens) and tokens[next_cast].text == "::":
            cast_op = next_cast
            continue
        return casts, last_index + 1


def _string_literal_prefix(text: str) -> str:
    if text.startswith("'"):
        return ""
    if text.startswith("$"):
        return "$"
    if len(text) >= 3 and text[:2].lower() == "u&" and text[2] == "'":
        return text[:2]
    if len(text) >= 2 and text[0] in "eEbBxX" and text[1] == "'":
        return text[0]
    raise SchemaParityError(f"unrecognized SQL string literal token: {text!r}")


def _matching_open_paren_token_index(
    tokens: list[_SqlToken], close_index: int
) -> int | None:
    depth = 0
    for index in range(close_index, -1, -1):
        token = tokens[index]
        if token.kind not in ("punct", "op"):
            continue
        if token.text == ")":
            depth += 1
        elif token.text == "(":
            depth -= 1
            if depth == 0:
                return index
    return None


def _matching_close_paren_token_index(
    tokens: list[_SqlToken], open_index: int
) -> int | None:
    depth = 0
    for index in range(open_index, len(tokens)):
        token = tokens[index]
        if token.kind not in ("punct", "op"):
            continue
        if token.text == "(":
            depth += 1
        elif token.text == ")":
            depth -= 1
            if depth == 0:
                return index
    return None


def _parenthesized_cast_subtree_has_numeric(
    tokens: list[_SqlToken],
    open_index: int,
    close_index: int,
    value: str,
    *,
    numeric_context: bool = False,
    _cache: dict[tuple[int, int, bool], bool] | None = None,
) -> bool:
    """Return whether a parenthesized expression contains numeric content.

    ``numeric_context`` is set while scanning the operand of a cast chain that
    includes a numeric cast, so a numeric-looking string literal becomes a
    numeric value even when it has an intermediate text cast or no cast.
    """
    if _cache is None:
        _cache = {}

    def scan(
        scan_open: int, scan_close: int, in_numeric_context: bool
    ) -> bool:
        key = (scan_open, scan_close, in_numeric_context)
        if key in _cache:
            return _cache[key]
        index = scan_open + 1
        result = False
        while index < scan_close:
            token = tokens[index]
            if token.kind in SQL_TRIVIA_TOKEN_KINDS:
                index += 1
                continue
            cast = None
            if (
                token.kind in SQL_LITERAL_TOKEN_KINDS
                or token.kind in ("word", "number")
                or token.text in (")", "]")
            ):
                cast = _parse_pg_cast_chain(tokens, index, value)
            if token.kind == "number":
                result = True
                break
            if token.kind == "str":
                if (
                    _string_literal_prefix(token.text) == ""
                    and NUMBER_LITERAL_RE.fullmatch(
                        token.text[1:-1].replace("''", "'")
                    )
                ):
                    if in_numeric_context:
                        result = True
                        break
                    if cast is not None:
                        casts, _ = cast
                        final_type, final_is_array = casts[-1]
                        if (
                            not final_is_array
                            and final_type in NUMERIC_CAST_TYPES
                        ):
                            result = True
                            break
                if cast is not None:
                    _, next_index = cast
                    index = next_index
                    continue
                index += 1
                continue
            if cast is not None and token.text == ")":
                casts, next_index = cast
                inner_open = _matching_open_paren_token_index(tokens, index)
                if inner_open is not None and inner_open >= scan_open:
                    chain_has_numeric = any(
                        cast_type in NUMERIC_CAST_TYPES
                        for cast_type, _ in casts
                    )
                    if scan(
                        inner_open,
                        index,
                        True if chain_has_numeric else in_numeric_context,
                    ):
                        result = True
                        break
                index = next_index
                continue
            if cast is not None:
                _, next_index = cast
                index = next_index
                continue
            index += 1
        _cache[key] = result
        return result

    return scan(open_index, close_index, numeric_context)


def _parenthesized_expression_is_string_literal(
    tokens: list[_SqlToken],
    open_index: int,
    close_index: int,
    value: str,
    *,
    _cache: dict[tuple[int, int], bool] | None = None,
) -> bool:
    """Return whether a parenthesized expression is a string literal expression.

    Parentheses and cast chains around a string literal keep this predicate
    true, mirroring the direct string-literal array-cast rejection.
    """
    if _cache is None:
        _cache = {}

    def is_string_expression(start: int, end: int) -> bool:
        while start < end and tokens[start].kind in SQL_TRIVIA_TOKEN_KINDS:
            start += 1
        while end > start and tokens[end - 1].kind in SQL_TRIVIA_TOKEN_KINDS:
            end -= 1
        key = (start, end)
        if key in _cache:
            return _cache[key]
        result = False
        if start < end:
            first = tokens[start]
            if first.kind == "str":
                cast = _parse_pg_cast_chain(tokens, start, value)
                end_after = cast[1] if cast is not None else start + 1
                result = all(
                    tokens[i].kind in SQL_TRIVIA_TOKEN_KINDS
                    for i in range(end_after, end)
                )
            elif first.text == "(":
                matching = _matching_close_paren_token_index(tokens, start)
                if matching is not None and matching < end:
                    cast = _parse_pg_cast_chain(tokens, matching, value)
                    end_after = cast[1] if cast is not None else matching + 1
                    if all(
                        tokens[i].kind in SQL_TRIVIA_TOKEN_KINDS
                        for i in range(end_after, end)
                    ):
                        result = is_string_expression(start + 1, matching)
        _cache[key] = result
        return result

    return is_string_expression(open_index + 1, close_index)


def _normalize_unary_numeric_expression(value: str, dialect: str) -> str | None:
    tokens = [
        token
        for token in _sql_lex(value, dialect)
        if token.kind not in SQL_TRIVIA_TOKEN_KINDS
    ]
    if not tokens:
        return None

    def parse_range(start: int, end: int) -> str | None:
        if start >= end:
            return None
        index = start
        negative = False
        while (
            index < end
            and tokens[index].kind in ("punct", "op")
            and tokens[index].text in ("+", "-")
        ):
            if tokens[index].text == "-":
                negative = not negative
            index += 1
        if index >= end:
            return None
        token = tokens[index]
        operand: str | None = None
        if token.kind == "number":
            if index + 1 != end:
                return None
            operand = _normalize_numeric_literal(token.text)
        elif token.kind == "punct" and token.text == "(":
            close = _matching_close_paren_token_index(tokens, index)
            if close is None or close != end - 1:
                return None
            operand = parse_range(index + 1, close)
            if operand is None:
                return None
        else:
            return None
        if operand is None:
            return None
        if negative:
            if operand == "0":
                return "0"
            if operand.startswith("-"):
                return operand[1:]
            return "-" + operand
        return operand

    return parse_range(0, len(tokens))


def _normalize_parenthesized_numeric_operand(rendered: str) -> str | None:
    candidate = rendered.strip()
    if not candidate:
        return None
    candidate = _strip_outer_parens(candidate, SQL_DIALECT_POSTGRES)
    if NUMBER_LITERAL_RE.fullmatch(candidate):
        return _normalize_numeric_literal(candidate)
    unary_numeric = _normalize_unary_numeric_expression(
        candidate, SQL_DIALECT_POSTGRES
    )
    if unary_numeric is not None:
        return unary_numeric
    tokens = _sql_lex(candidate, SQL_DIALECT_POSTGRES)
    significant = [
        token
        for token in tokens
        if token.kind not in SQL_TRIVIA_TOKEN_KINDS
    ]
    if len(significant) == 1 and significant[0].kind == "str":
        token = significant[0]
        if _string_literal_prefix(token.text) == "":
            inner = token.text[1:-1].replace("''", "'")
            if NUMBER_LITERAL_RE.fullmatch(inner):
                return _normalize_numeric_literal(inner)
    return None


POSTGRES_OPERATOR_CHARS = frozenset("+-*/<>=~!@#%^&|`?")


def _sql_boundary_needs_separator(left: str, right: str, dialect: str) -> bool:
    """Return whether adjacent emitted SQL pieces must be space-separated.

    Cast removal and numeric normalization can place tokens next to each other
    that were previously separated by parentheses, casts, or whitespace.
    Without an explicit separator, ``-`` plus ``-123`` would become a ``--``
    comment, ``1`` plus ``x`` would become a PostgreSQL trailing-junk numeric
    literal, and PostgreSQL operator characters can merge into a different
    (or missing) operator name.
    """
    if not left or not right:
        return False
    left_char = left[-1]
    right_char = right[0]
    if left_char.isspace() or right_char.isspace():
        return False
    if (left_char.isalnum() or left_char in "_$") and (
        right_char.isalnum() or right_char in "_$"
    ):
        return True
    if left_char.isdigit() and right_char == ".":
        return True
    if left_char == "." and right_char.isdigit():
        return True
    if dialect == SQL_DIALECT_POSTGRES:
        if (
            left_char in POSTGRES_OPERATOR_CHARS
            and right_char in POSTGRES_OPERATOR_CHARS
        ):
            return True
    elif left_char in "+-" and right_char in "+-":
        return True
    if left_char == right_char and left_char in "'\"`":
        return True
    if (left_char.isalpha() or left_char in "_$") and right_char in "'\"`[":
        return True
    try:
        left_tokens = [
            (token.kind, token.text)
            for token in _sql_lex(left, dialect)
        ]
        right_tokens = [
            (token.kind, token.text)
            for token in _sql_lex(right, dialect)
        ]
        combined_tokens = [
            (token.kind, token.text)
            for token in _sql_lex(left + right, dialect)
        ]
    except SchemaParityError:
        return True
    return combined_tokens != left_tokens + right_tokens


class _EmittedSqlPiece(NamedTuple):
    text: str
    source_start: int | None
    source_end: int | None


def _append_sql_piece(
    out: list[_EmittedSqlPiece],
    piece: str,
    dialect: str,
    source_start: int | None = None,
    source_end: int | None = None,
) -> None:
    if not piece:
        return
    if out:
        previous = out[-1]
        original_contiguous = (
            previous.source_start is not None
            and previous.source_end is not None
            and source_start is not None
            and source_end is not None
            and previous.source_end == source_start
        )
        if not original_contiguous and _sql_boundary_needs_separator(
            previous.text, piece, dialect
        ):
            out.append(_EmittedSqlPiece(" ", None, None))
    out.append(_EmittedSqlPiece(piece, source_start, source_end))


def _remove_pg_casts(value: str) -> str:
    tokens = _sql_lex(value, SQL_DIALECT_POSTGRES)
    out: list[_EmittedSqlPiece] = []
    paren_out_positions: dict[int, int] = {}
    numeric_cache: dict[tuple[int, int, bool], bool] = {}
    string_cache: dict[tuple[int, int], bool] = {}
    index = 0
    bracket_depth = 0
    while index < len(tokens):
        token = tokens[index]
        cast = None
        if (
            token.kind in SQL_LITERAL_TOKEN_KINDS
            or token.kind in ("word", "number")
            or token.text in (")", "]")
        ):
            cast = _parse_pg_cast_chain(tokens, index, value)
        emitted = token.text
        emitted_source_start: int | None = token.start
        emitted_source_end: int | None = token.end
        emit_token = True
        next_index = index + 1
        if cast is None:
            if token.kind == "op" and token.text == "::":
                raise SchemaParityError(
                    f"orphan PostgreSQL cast operator in expression: {value!r}"
                )
        else:
            casts, next_index = cast
            final_type, final_is_array = casts[-1]
            chain_has_numeric = any(
                cast_type in NUMERIC_CAST_TYPES
                for cast_type, _ in casts
            )
            chain_has_array = any(is_array for _, is_array in casts)
            if token.kind == "str":
                if chain_has_array:
                    raise SchemaParityError(
                        f"unsupported PostgreSQL array cast on string literal: {value!r}"
                    )
                prefix = _string_literal_prefix(token.text)
                if prefix == "":
                    inner = token.text[1:-1].replace("''", "'")
                    if (
                        NUMBER_LITERAL_RE.fullmatch(inner)
                        and not final_is_array
                        and final_type in NUMERIC_CAST_TYPES
                    ):
                        emitted = _normalize_numeric_literal(inner)
                        emitted_source_start = None
                        emitted_source_end = None
                    else:
                        emitted = token.text
                else:
                    emitted = token.text
            elif token.kind == "number":
                if final_is_array or final_type not in NUMERIC_CAST_TYPES:
                    raise SchemaParityError(
                        "lossy PostgreSQL numeric-to-"
                        f"{final_type} cast is not supported: {value!r}"
                    )
                emitted = _normalize_numeric_literal(token.text)
                emitted_source_start = None
                emitted_source_end = None
            elif token.text == ")":
                open_index = _matching_open_paren_token_index(tokens, index)
                if open_index is not None:
                    if chain_has_array:
                        if (
                            _parenthesized_expression_is_string_literal(
                                tokens,
                                open_index,
                                index,
                                value,
                                _cache=string_cache,
                            )
                            or _parenthesized_cast_subtree_has_numeric(
                                tokens,
                                open_index,
                                index,
                                value,
                                numeric_context=chain_has_numeric,
                                _cache=numeric_cache,
                            )
                        ):
                            raise SchemaParityError(
                                "unsupported PostgreSQL array cast on "
                                f"parenthesized expression: {value!r}"
                            )
                    elif final_type not in NUMERIC_CAST_TYPES:
                        if _parenthesized_cast_subtree_has_numeric(
                            tokens,
                            open_index,
                            index,
                            value,
                            numeric_context=chain_has_numeric,
                            _cache=numeric_cache,
                        ):
                            raise SchemaParityError(
                                "lossy PostgreSQL parenthesized numeric-to-"
                                f"{final_type} cast is not supported: {value!r}"
                            )
                    else:
                        open_out = paren_out_positions.get(open_index)
                        if open_out is not None:
                            normalized = _normalize_parenthesized_numeric_operand(
                                "".join(
                                    piece.text for piece in out[open_out + 1 :]
                                )
                            )
                            if normalized is not None:
                                del out[open_out:]
                                _append_sql_piece(
                                    out, normalized, SQL_DIALECT_POSTGRES
                                )
                                for key in [
                                    key
                                    for key in paren_out_positions
                                    if key >= open_index
                                ]:
                                    del paren_out_positions[key]
                                emit_token = False
            else:
                emitted = token.text
        if token.kind == "punct" and token.text == "[":
            bracket_depth += 1
        elif token.kind == "punct" and token.text == "]":
            if bracket_depth == 0:
                raise SchemaParityError(
                    f"unmatched closing bracket in expression: {value!r}"
                )
            bracket_depth -= 1
        if emit_token:
            _append_sql_piece(
                out,
                emitted,
                SQL_DIALECT_POSTGRES,
                emitted_source_start,
                emitted_source_end,
            )
            if token.kind == "punct" and token.text == "(" and cast is None:
                paren_out_positions[index] = len(out) - 1
        index = next_index
    if bracket_depth != 0:
        raise SchemaParityError(f"unmatched opening bracket in expression: {value!r}")
    return "".join(piece.text for piece in out)


def normalize_default(raw: str | None, dialect: str) -> str | None:
    _require_dialect(dialect)
    if raw is None:
        return None
    value = raw.strip()
    if value.upper() == "NULL":
        return None
    if dialect == SQL_DIALECT_POSTGRES:
        value = _remove_pg_casts(value)
    value = _strip_outer_parens(value, dialect)
    low = value.lower()
    if low in ("current_timestamp", "now()", "datetime('now')"):
        return "current_timestamp"
    if low == "true":
        return "1"
    if low == "false":
        return "0"
    if NUMBER_LITERAL_RE.fullmatch(value):
        return _normalize_numeric_literal(value)
    if value.startswith(("+", "-")):
        unary_numeric = _normalize_unary_numeric_expression(value, dialect)
        if unary_numeric is not None:
            return unary_numeric
    return _collapse_sql_whitespace(value, dialect)


# ---------------------------------------------------------------------------
# Check-expression canonicalization


TOKEN_RE = re.compile(
    r"\s*(?:"
    r"(?P<str>"
    r"[eE]'(?:[^'\\]|\\.|'')*'"
    r"|[bBxX]'(?:[^']|'')*'"
    r"|[uU]&'(?:[^']|'')*'"
    r"|'(?:[^']|'')*'"
    r")"
    r"|(?P<num>(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?)"
    r"|(?P<ident>[A-Za-z_][A-Za-z0-9_.]*)"
    r"|(?P<op><=|>=|<>|!=|[=<>()+\-*/,]))",
    re.X,
)


_LENGTH_CAST_BLOB_RE = re.compile(
    r"\blength\s*\(\s*CAST\s*\(\s*([A-Za-z_][\w.]*)\s+AS\s+BLOB\s*\)\s*\)",
    re.I,
)
_REDUNDANT_IDENT_PARENS_RE = re.compile(
    r"(?<![A-Za-z0-9_])\(\s*([A-Za-z_][\w.]*)\s*\)"
)
_ANY_ALL_RE = re.compile(r"([A-Za-z_][\w.]*)\s*(=|<>|!=)\s*(ANY|ALL)\s*\(", re.I)


def _preprocess_expression(expr: str, pg_side: bool) -> str:
    dialect = SQL_DIALECT_POSTGRES if pg_side else SQL_DIALECT_SQLITE
    if pg_side:
        match = re.fullmatch(r"CHECK\s*\((.*)\)", expr.strip(), re.S | re.I)
        if match:
            expr = match.group(1)
    expr = _collapse_sql_whitespace(expr, dialect)
    expr = _rewrite_sql_outside_literals(
        expr, _LENGTH_CAST_BLOB_RE, r"octet_length(\1)", dialect
    )
    expr = _remove_pg_casts(expr)
    while True:
        updated = _rewrite_sql_outside_literals(
            expr, _REDUNDANT_IDENT_PARENS_RE, r"\1", dialect
        )
        if updated == expr:
            break
        expr = updated

    while True:
        match = _find_regex_outside_literals(expr, _ANY_ALL_RE, dialect)
        if not match:
            break
        start = match.start()
        op = match.group(2)
        quantifier = match.group(3).upper()
        paren_start = match.end() - 1
        close_index = _matching_paren_index(expr, paren_start, dialect)
        inner = _strip_outer_parens(expr[paren_start + 1 : close_index], dialect)
        array_match = re.fullmatch(r"ARRAY\s*\[(.*)\]", inner, re.I | re.S)
        if not array_match:
            raise SchemaParityError(
                f"cannot parse ANY/ALL array in CHECK expression: {expr!r}"
            )
        positive = op == "=" and quantifier == "ANY"
        negative = op in ("<>", "!=") and quantifier == "ALL"
        if positive:
            replacement = f"{match.group(1)} IN ({array_match.group(1)})"
        elif negative:
            replacement = f"{match.group(1)} NOT IN ({array_match.group(1)})"
        else:
            raise SchemaParityError(f"unsupported quantified comparison in: {expr!r}")
        expr = expr[:start] + replacement + expr[close_index + 1 :]
    return expr


class _ExpressionParser:
    def __init__(self, text: str):
        self.tokens: list[tuple[str, str]] = []
        pos = 0
        while pos < len(text):
            while pos < len(text) and text[pos].isspace():
                pos += 1
            if pos >= len(text):
                break
            match = TOKEN_RE.match(text, pos)
            if not match:
                raise SchemaParityError(
                    f"bad token in CHECK expression at {pos}: {text[pos:]!r}"
                )
            pos = match.end()
            kind = match.lastgroup
            assert kind is not None
            value = match.group(kind)
            if kind == "ident":
                value = value.lower()
            self.tokens.append((kind, value))
        self.index = 0

    def peek(self, offset: int = 0) -> tuple[str | None, str | None]:
        index = self.index + offset
        return self.tokens[index] if index < len(self.tokens) else (None, None)

    def eat(self, value: str | None = None, kind: str | None = None) -> str:
        token_kind, token_value = self.peek()
        if value is not None and token_value != value:
            raise SchemaParityError(
                f"expected {value!r} in CHECK expression, got {token_value!r}"
            )
        if kind is not None and token_kind != kind:
            raise SchemaParityError(
                f"expected {kind} token in CHECK expression, got {token_kind}:{token_value!r}"
            )
        if token_value is None:
            raise SchemaParityError("unexpected end of CHECK expression")
        self.index += 1
        return token_value

    def parse(self) -> tuple[Any, ...]:
        node = self.parse_or()
        if self.index != len(self.tokens):
            raise SchemaParityError(
                f"trailing tokens in CHECK expression: {self.tokens[self.index:]!r}"
            )
        return node

    def parse_or(self) -> tuple[Any, ...]:
        parts = [self.parse_and()]
        while self.peek()[1] == "or":
            self.eat("or")
            parts.append(self.parse_and())
        return _normalize_bool("OR", parts)

    def parse_and(self) -> tuple[Any, ...]:
        parts = [self.parse_not()]
        while self.peek()[1] == "and":
            self.eat("and")
            parts.append(self.parse_not())
        return _normalize_bool("AND", parts)

    def parse_not(self) -> tuple[Any, ...]:
        if self.peek()[1] == "not":
            self.eat("not")
            return ("NOT", self.parse_not())
        return self.parse_predicate()

    def parse_predicate(self) -> tuple[Any, ...]:
        left = self.parse_sum()
        _, peeked = self.peek()
        if peeked == "is":
            self.eat("is")
            negated = False
            if self.peek()[1] == "not":
                self.eat("not")
                negated = True
            self.eat("null")
            return ("IS_NOT_NULL" if negated else "IS_NULL", left)
        negated = False
        if peeked == "not":
            self.eat("not")
            negated = True
            _, peeked = self.peek()
        if peeked == "in":
            self.eat("in")
            self.eat("(")
            items = []
            if self.peek()[1] != ")":
                items.append(self.parse_or())
                while self.peek()[1] == ",":
                    self.eat(",")
                    items.append(self.parse_or())
            self.eat(")")
            unique_items = sorted(set(items), key=_render_expression)
            if len(unique_items) == 1:
                node: tuple[Any, ...] = ("EQ", left, unique_items[0])
                if negated:
                    return ("NE", left, unique_items[0])
                return node
            node = ("IN", left, tuple(unique_items))
            return ("NOT", node) if negated else node
        if peeked == "between":
            self.eat("between")
            low = self.parse_sum()
            self.eat("and")
            high = self.parse_sum()
            if negated:
                return ("OR", (("LT", left, low), ("GT", left, high)))
            return _normalize_bool("AND", [("GTE", left, low), ("LTE", left, high)])
        if negated:
            raise SchemaParityError("unexpected NOT in CHECK expression")
        if peeked in ("=", "==", "!=", "<>", "<", "<=", ">", ">="):
            self.eat()
            op = {"==": "=", "<>": "!="}.get(peeked, peeked)
            right = self.parse_sum()
            mapping = {
                "=": "EQ",
                "!=": "NE",
                "<": "LT",
                "<=": "LTE",
                ">": "GT",
                ">=": "GTE",
            }
            return (mapping[op], left, right)
        return left

    def parse_sum(self) -> tuple[Any, ...]:
        left = self.parse_product()
        while self.peek()[1] in ("+", "-"):
            op = self.eat()
            right = self.parse_product()
            left = ("ADD" if op == "+" else "SUB", left, right)
        return left

    def parse_product(self) -> tuple[Any, ...]:
        left = self.parse_unary()
        while self.peek()[1] in ("*", "/"):
            op = self.eat()
            right = self.parse_unary()
            left = ("MUL" if op == "*" else "DIV", left, right)
        return left

    def parse_unary(self) -> tuple[Any, ...]:
        if self.peek()[1] == "-":
            self.eat("-")
            return ("NEG", self.parse_unary())
        return self.parse_primary()

    def parse_primary(self) -> tuple[Any, ...]:
        kind, value = self.peek()
        if value == "(":
            self.eat("(")
            node = self.parse_or()
            self.eat(")")
            return node
        if kind == "str":
            self.eat()
            return ("LIT", value)
        if kind == "num":
            self.eat()
            return ("NUM", _normalize_numeric_literal(value))  # type: ignore[arg-type]
        if kind == "ident":
            self.eat()
            if self.peek()[1] == "(":
                self.eat("(")
                if value == "cast":
                    inner = self.parse_or()
                    self.eat("as")
                    cast_type = self.eat(kind="ident")
                    self.eat(")")
                    return ("CAST", cast_type, inner)
                args = []
                if self.peek()[1] != ")":
                    args.append(self.parse_or())
                    while self.peek()[1] == ",":
                        self.eat(",")
                        args.append(self.parse_or())
                self.eat(")")
                normalized_name = value
                if normalized_name in ("length", "char_length", "character_length"):
                    normalized_name = "length"
                if (
                    normalized_name == "length"
                    and len(args) == 1
                    and args[0][0] == "CAST"
                    and args[0][1] in ("blob", "bytea")
                ):
                    normalized_name = "octet_length"
                    args = [args[0][2]]
                return ("CALL", normalized_name, tuple(args))
            return ("ID", value)
        raise SchemaParityError(f"unexpected token in CHECK expression: {kind}:{value!r}")


def _normalize_bool(op: str, parts: list[tuple[Any, ...]]) -> tuple[Any, ...]:
    flat: list[tuple[Any, ...]] = []
    for part in parts:
        if part[0] == op:
            flat.extend(part[1])  # type: ignore[arg-type]
        else:
            flat.append(part)
    unique = sorted(set(flat), key=_render_expression)
    if len(unique) == 1:
        return unique[0]
    return (op, tuple(unique))


def _render_expression(node: tuple[Any, ...]) -> str:
    kind = node[0]
    if kind in ("LIT", "NUM", "ID"):
        return f"{kind}:{node[1]}"
    if kind in ("AND", "OR"):
        return kind + "(" + ",".join(_render_expression(item) for item in node[1]) + ")"
    if kind == "IN":
        return "IN(" + _render_expression(node[1]) + ",[" + ",".join(
            _render_expression(item) for item in node[2]
        ) + "])"
    if kind in ("NOT", "IS_NULL", "IS_NOT_NULL", "NEG"):
        return f"{kind}({_render_expression(node[1])})"
    if kind == "CALL":
        return f"CALL({node[1]};" + ",".join(
            _render_expression(item) for item in node[2]
        ) + ")"
    if kind == "CAST":
        return f"CAST({node[1]},{_render_expression(node[2])})"
    return f"{kind}({_render_expression(node[1])},{_render_expression(node[2])})"


def canonical_check_expression(expr: str, pg_side: bool) -> str:
    return _render_expression(
        _ExpressionParser(_preprocess_expression(expr, pg_side)).parse()
    )


def canonical_predicate(expr: str | None, pg_side: bool) -> str | None:
    if expr is None:
        return None
    return canonical_check_expression(expr, pg_side)


# ---------------------------------------------------------------------------
# Normalized schema extraction


def _empty_table() -> dict[str, Any]:
    return {
        "columns": {},
        "primary_key": (),
        "unique_keys": set(),
        "indexes": set(),
        "foreign_keys": set(),
        "checks": set(),
    }


def _sqlite_table_columns(
    conn: sqlite3.Connection, table: str
) -> tuple[dict[str, dict[str, Any]], tuple[str, ...]]:
    rows = list(conn.execute(f"PRAGMA table_xinfo('{table}')"))
    for row in rows:
        if len(row) > 6 and row[6] != 0:
            raise SchemaParityError(
                "generated/hidden SQLite columns are not supported by parity check: "
                f"{table}.{row[1]} (hidden={row[6]})"
            )
    pk_columns = [
        row[1] for row in sorted((row for row in rows if row[5] > 0), key=lambda row: row[5])
    ]
    columns: dict[str, dict[str, Any]] = {}
    for _, name, raw_type, notnull, default, pk, *_ in rows:
        columns[name] = {
            "type": canonical_sqlite_type(raw_type),
            "raw_type": raw_type,
            "nullable": not bool(notnull) and not bool(pk),
            "default": normalize_default(default, SQL_DIALECT_SQLITE),
            "raw_default": default,
        }
    return columns, tuple(pk_columns)


def _sqlite_token_text(token: _SqlToken) -> str | None:
    if token.kind == "word":
        return token.text
    if token.kind == "str" and token.text.startswith("'"):
        return token.text[1:-1].replace("''", "'")
    if token.kind == "qident":
        if token.text.startswith("[") and token.text.endswith("]"):
            return token.text[1:-1]
        if token.text.startswith('"') and token.text.endswith('"'):
            return token.text[1:-1].replace('""', '"')
    if token.kind == "bqident" and token.text.startswith("`") and token.text.endswith("`"):
        return token.text[1:-1].replace("``", "`")
    return None


def _sqlite_table_body_items(
    tokens: list[_SqlToken], table: str
) -> tuple[list[list[_SqlToken]], list[_SqlToken]]:
    open_index = next(
        (index for index, token in enumerate(tokens) if token.text == "("), None
    )
    if open_index is None:
        raise SchemaParityError(
            f"SQLite CREATE TABLE lacks a table-definition body: {table}"
        )
    depth = 0
    close_index: int | None = None
    for index in range(open_index, len(tokens)):
        token = tokens[index]
        if token.text == "(":
            depth += 1
        elif token.text == ")":
            depth -= 1
            if depth == 0:
                close_index = index
                break
    if close_index is None:
        raise SchemaParityError(
            f"unterminated SQLite CREATE TABLE body: {table}"
        )
    body = tokens[open_index + 1 : close_index]
    items: list[list[_SqlToken]] = []
    current: list[_SqlToken] = []
    depth = 0
    for token in body:
        if token.text == "(":
            depth += 1
        elif token.text == ")":
            depth -= 1
            if depth < 0:
                raise SchemaParityError(
                    f"unbalanced SQLite CREATE TABLE body parenthesis: {table}"
                )
        if token.text == "," and depth == 0:
            if not current:
                raise SchemaParityError(
                    f"empty SQLite column/constraint definition in table {table}"
                )
            items.append(current)
            current = []
        else:
            current.append(token)
    if depth != 0:
        raise SchemaParityError(
            f"unbalanced SQLite CREATE TABLE body parenthesis: {table}"
        )
    if not current:
        raise SchemaParityError(
            f"trailing comma in SQLite CREATE TABLE body: {table}"
        )
    items.append(current)
    return items, tokens[close_index + 1 :]


def _validate_sqlite_table_options(
    table: str, suffix: list[_SqlToken]
) -> None:
    index = 0
    while index < len(suffix):
        token = suffix[index]
        if token.text == ";":
            index += 1
            continue
        if token.kind == "word":
            word = token.text.lower()
            next_word = ""
            if index + 1 < len(suffix) and suffix[index + 1].kind == "word":
                next_word = suffix[index + 1].text.lower()
            if word == "strict":
                raise SchemaParityError(
                    f"unsupported SQLite STRICT table option in table {table}"
                )
            if word == "without" and next_word == "rowid":
                raise SchemaParityError(
                    f"unsupported SQLite WITHOUT ROWID table option in table {table}"
                )
        raise SchemaParityError(
            f"unsupported SQLite table option {token.text!r} in table {table}"
        )
    return


def _validate_sqlite_table_attributes(table: str, create_sql: str) -> None:
    tokens = _significant_sql_tokens(create_sql, SQL_DIALECT_SQLITE)
    items, suffix = _sqlite_table_body_items(tokens, table)
    _validate_sqlite_table_options(table, suffix)

    for item in items:
        skip_indices: set[int] = set()
        first = item[0].text.lower() if item[0].kind == "word" else ""
        if first == "constraint":
            if (
                len(item) >= 3
                and item[2].kind == "word"
                and item[2].text.lower() in ("primary", "unique", "check", "foreign")
                and item[1].kind in ("word", "qident", "bqident", "str")
            ):
                skip_indices.update((0, 1))
            else:
                # A column may itself be named ``constraint``.
                skip_indices.add(0)
        elif first in ("primary", "unique", "check", "foreign"):
            pass
        else:
            # Column definition: the leading token is the column name.
            skip_indices.add(0)

        depth = 0
        saw_references = False
        for pos, token in enumerate(item):
            if pos in skip_indices:
                continue
            if token.text == "(":
                depth += 1
                continue
            if token.text == ")":
                depth -= 1
                if depth < 0:
                    raise SchemaParityError(
                        f"unbalanced SQLite constraint parentheses in table {table}"
                    )
                continue
            if depth != 0 or token.kind != "word":
                continue
            word = token.text.lower()
            next_word = ""
            if pos + 1 < len(item) and item[pos + 1].kind == "word":
                next_word = item[pos + 1].text.lower()
            if word == "autoincrement":
                raise SchemaParityError(
                    f"unsupported SQLite AUTOINCREMENT attribute in table {table}"
                )
            if word in ("collate", "deferrable", "initially"):
                raise SchemaParityError(
                    f"unsupported SQLite table attribute {word!r} in table {table}"
                )
            if word == "on" and next_word == "conflict":
                raise SchemaParityError(
                    f"unsupported SQLite ON CONFLICT clause in table {table}"
                )
            if word == "not" and next_word == "valid":
                raise SchemaParityError(
                    f"unsupported SQLite CHECK NOT VALID in table {table}"
                )
            if word == "no" and next_word == "inherit":
                raise SchemaParityError(
                    f"unsupported SQLite CHECK NO INHERIT in table {table}"
                )
            if word == "constraint":
                if pos + 1 >= len(item):
                    raise SchemaParityError(
                        f"malformed SQLite CONSTRAINT clause in table {table}"
                    )
                skip_indices.add(pos + 1)
                continue
            if word == "references":
                saw_references = True
                if pos + 1 < len(item):
                    skip_indices.add(pos + 1)
                    if (
                        pos + 3 < len(item)
                        and item[pos + 2].text == "."
                    ):
                        skip_indices.add(pos + 3)
                continue
            if word == "match" and saw_references:
                if pos + 1 >= len(item) or item[pos + 1].text in ("(", ",", ")"):
                    raise SchemaParityError(
                        f"unsupported SQLite foreign-key MATCH clause in table {table}"
                    )
                match_name = _sqlite_token_text(item[pos + 1])
                if match_name is None or match_name.upper() not in ("NONE", "SIMPLE"):
                    displayed = (
                        match_name if match_name is not None else item[pos + 1].text
                    )
                    raise SchemaParityError(
                        "unsupported SQLite foreign-key MATCH "
                        f"{displayed.upper()} in table {table}; only NONE/SIMPLE "
                        "are supported by parity check"
                    )
        if depth != 0:
            raise SchemaParityError(
                f"unbalanced SQLite constraint parentheses in table {table}"
            )


def _validate_sqlite_index_attributes(
    table: str,
    index_name: str,
    index_sql: str | None,
    xinfo_rows: list[tuple[Any, ...]],
) -> tuple[str, ...]:
    if index_sql:
        tokens = _significant_sql_tokens(index_sql, SQL_DIALECT_SQLITE)
        for index, token in enumerate(tokens):
            if token.kind != "word" or token.text.lower() != "nulls":
                continue
            if index + 1 < len(tokens) and tokens[index + 1].kind == "word":
                following = tokens[index + 1].text.lower()
                if following in ("first", "last"):
                    raise SchemaParityError(
                        "SQLite explicit NULLS ordering is not supported by parity check: "
                        f"{table}.{index_name} ({following.upper()})"
                    )
    key_rows = [row for row in xinfo_rows if row[5] == 1]
    if not key_rows:
        raise SchemaParityError(
            f"SQLite index has no key columns for parity check: {table}.{index_name}"
        )
    columns: list[str] = []
    for _, cid, name, desc, coll, _ in key_rows:
        if name is None or cid is None or cid < 0:
            raise SchemaParityError(
                f"SQLite expression index is not supported by parity check: {table}.{index_name}"
            )
        if int(desc) != 0:
            raise SchemaParityError(
                "SQLite DESC index ordering is not supported by parity check: "
                f"{table}.{index_name}.{name}"
            )
        if str(coll).upper() != "BINARY":
            raise SchemaParityError(
                "SQLite non-default index collation is not supported by parity check: "
                f"{table}.{index_name}.{name} COLLATE {coll}"
            )
        columns.append(name)
    return tuple(columns)


def _sqlite_schema(conn: sqlite3.Connection) -> dict[str, Any]:
    tables = [
        row[0]
        for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' "
            "AND name NOT LIKE 'sqlite_%' AND name <> '_sqlx_migrations' ORDER BY name"
        )
    ]
    schema: dict[str, Any] = {"tables": {}}
    for table in tables:
        entry = _empty_table()
        columns, primary_key = _sqlite_table_columns(conn, table)
        entry["columns"] = columns
        entry["primary_key"] = primary_key
        table_row = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)
        ).fetchone()
        if not table_row or not table_row[0]:
            raise SchemaParityError(f"missing SQLite CREATE TABLE SQL for {table}")
        _validate_sqlite_table_attributes(table, table_row[0])
        for _, index_name, unique, origin, partial in conn.execute(
            f"PRAGMA index_list('{table}')"
        ):
            index_row = conn.execute(
                "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = ?",
                (index_name,),
            ).fetchone()
            index_sql = index_row[0] if index_row and index_row[0] else None
            xinfo_rows = list(conn.execute(f"PRAGMA index_xinfo('{index_name}')"))
            index_columns = _validate_sqlite_index_attributes(
                table, index_name, index_sql, xinfo_rows
            )
            if origin == "pk":
                if index_columns != primary_key:
                    raise SchemaParityError(
                        "SQLite primary-key index columns do not match table primary key: "
                        f"{table}.{index_name}"
                    )
                continue
            predicate = None
            if partial and index_sql:
                raw_predicate = _sqlite_index_predicate(index_sql)
                predicate = canonical_predicate(raw_predicate, pg_side=False)
            signature = (index_columns, predicate)
            if unique:
                entry["unique_keys"].add(signature)
            else:
                entry["indexes"].add(signature)

        grouped_fks: dict[int, list[tuple[Any, ...]]] = {}
        for fk_row in conn.execute(f"PRAGMA foreign_key_list('{table}')"):
            fk_id, seq, ref_table, from_col, to_col, on_update, on_delete, match = fk_row
            match_type = str(match).upper()
            if match_type not in ("NONE", "SIMPLE"):
                raise SchemaParityError(
                    "unsupported SQLite foreign-key MATCH type "
                    f"{match_type} in table {table}"
                )
            grouped_fks.setdefault(fk_id, []).append(
                (seq, ref_table, from_col, to_col, on_update, on_delete)
            )
        for items in grouped_fks.values():
            items.sort()
            ref_table = items[0][1]
            from_columns = tuple(item[2] for item in items)
            to_columns = tuple(item[3] for item in items if item[3] is not None)
            if len(to_columns) != len(items):
                ref_pk = tuple(
                    row[1]
                    for row in sorted(
                        (row for row in conn.execute(f"PRAGMA table_xinfo('{ref_table}')") if row[5] > 0),
                        key=lambda row: row[5],
                    )
                )
                to_columns = ref_pk
            entry["foreign_keys"].add(
                (
                    from_columns,
                    ref_table,
                    to_columns,
                    str(items[0][4]).upper(),
                    str(items[0][5]).upper(),
                )
            )

        for check in _extract_sqlite_checks(table_row[0]):
            entry["checks"].add(canonical_check_expression(check, pg_side=False))
        schema["tables"][table] = entry
    return schema


def extract_sqlite_schema_from_connection(conn: sqlite3.Connection) -> dict[str, Any]:
    return _sqlite_schema(conn)


def extract_sqlite_schema(db_path: Path) -> dict[str, Any]:
    conn = sqlite3.connect(str(db_path))
    try:
        return _sqlite_schema(conn)
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# PostgreSQL application and catalog extraction


def _psql(
    url: str,
    args: list[str],
    *,
    input_text: str | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    command = ["psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-d", url, *args]
    result = subprocess.run(
        command,
        input=input_text,
        capture_output=True,
        text=True,
        check=False,
    )
    if check and result.returncode != 0:
        raise SchemaParityError(
            "psql failed"
            + (f": {result.stderr.strip()}" if result.stderr.strip() else "")
        )
    return result


def _require_tool(name: str) -> None:
    if shutil.which(name) is None:
        raise SchemaParityError(f"required tool not found on PATH: {name}")


def _database_url_for_name(admin_url: str, database: str) -> str:
    from urllib.parse import urlsplit

    parts = urlsplit(admin_url)
    if parts.scheme not in ("postgres", "postgresql"):
        raise SchemaParityError(
            "PostgreSQL URL must use postgres:// or postgresql:// scheme"
        )
    # urlunsplit would collapse "scheme:///db" (empty netloc, local socket)
    # into "scheme:/db", which psql interprets as a database name instead of
    # a URL.  Build the authority form explicitly.
    result = f"{parts.scheme}://{parts.netloc}/{database}"
    if parts.query:
        result += "?" + parts.query
    if parts.fragment:
        result += "#" + parts.fragment
    return result


def _quote_ident(name: str) -> str:
    if not re.fullmatch(r"[a-z][a-z0-9_]*", name):
        raise SchemaParityError(f"unsafe PostgreSQL identifier generated: {name!r}")
    return '"' + name + '"'


def _psql_json(url: str, sql: str) -> list[dict[str, Any]]:
    result = _psql(url, ["-At", "-c", sql])
    rows: list[dict[str, Any]] = []
    for line in result.stdout.splitlines():
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError as error:
            raise SchemaParityError(f"invalid JSON from psql: {line!r}") from error
        if not isinstance(value, dict):
            raise SchemaParityError(f"expected JSON object from psql, got: {line!r}")
        rows.append(value)
    return rows


def _pg_json_query(body: str) -> str:
    return f"SELECT row_to_json(t) FROM ({body}) t"


PG_ACTION_CODES = {
    "a": "NO ACTION",
    "r": "RESTRICT",
    "c": "CASCADE",
    "n": "SET NULL",
    "d": "SET DEFAULT",
}
PG_FK_MATCH_CODES = {"s": "SIMPLE", "f": "FULL", "p": "PARTIAL"}


def _validate_postgres_index_attributes(row: dict[str, Any]) -> None:
    index_label = f"{row['table_name']}.{row['index_name']}"
    if not row["is_valid"]:
        raise SchemaParityError(
            f"invalid PostgreSQL index is not supported by parity check: {index_label}"
        )
    if row["has_expressions"] or row["has_included_columns"]:
        raise SchemaParityError(
            "expression/included-column PostgreSQL index is not supported by parity check: "
            f"{index_label}"
        )
    if row["nulls_not_distinct"]:
        raise SchemaParityError(
            "NULLS NOT DISTINCT PostgreSQL index is not supported by parity check: "
            f"{index_label}"
        )
    if row["access_method"] != "btree":
        raise SchemaParityError(
            "non-btree PostgreSQL index is not supported by parity check: "
            f"{index_label} ({row['access_method']})"
        )
    if row["has_nondefault_sort_or_nulls"]:
        raise SchemaParityError(
            "non-default PostgreSQL index sort direction or NULLS ordering is not "
            f"supported by parity check: {index_label}"
        )
    if row["has_nondefault_opclass"]:
        raise SchemaParityError(
            "non-default PostgreSQL index operator class is not supported by parity check: "
            f"{index_label}"
        )
    if row["has_nondefault_collation"]:
        raise SchemaParityError(
            "non-default PostgreSQL index collation is not supported by parity check: "
            f"{index_label}"
        )
    if not row["is_immediate"]:
        raise SchemaParityError(
            "non-immediate/deferrable PostgreSQL index is not supported by parity check: "
            f"{index_label}"
        )
    if not row["columns"]:
        raise SchemaParityError(
            f"PostgreSQL index columns could not be read for parity check: {index_label}"
        )


def _validate_postgres_foreign_key_attributes(row: dict[str, Any]) -> None:
    label = f"{row['table_name']}.{row['constraint_name']}"
    match = PG_FK_MATCH_CODES.get(row["match_type"])
    if match is None:
        raise SchemaParityError(
            f"unknown PostgreSQL foreign-key match type {row['match_type']!r} on {label}"
        )
    if match != "SIMPLE":
        raise SchemaParityError(
            f"PostgreSQL foreign-key MATCH {match} is not supported by parity check: {label}"
        )
    if row["deferrable"] or row["deferred"]:
        raise SchemaParityError(
            "deferrable PostgreSQL foreign key is not supported by parity check: "
            f"{label}"
        )
    if row["has_delete_set_columns"] or row["has_update_set_columns"]:
        actions = []
        if row["has_delete_set_columns"]:
            actions.append("ON DELETE")
        if row["has_update_set_columns"]:
            actions.append("ON UPDATE")
        raise SchemaParityError(
            "PostgreSQL foreign-key SET NULL/SET DEFAULT column list is not "
            f"supported by parity check ({'/'.join(actions)}): {label}"
        )


def _validate_postgres_constraint_attributes(row: dict[str, Any]) -> None:
    label = f"{row['table_name']}.{row['constraint_name']}"
    if not row["validated"]:
        raise SchemaParityError(
            f"NOT VALID PostgreSQL constraint is not supported by parity check: {label}"
        )
    if row["constraint_type"] == "c" and row["no_inherit"]:
        raise SchemaParityError(
            f"NO INHERIT PostgreSQL CHECK constraint is not supported by parity check: {label}"
        )
    if row["constraint_type"] in ("p", "u") and (
        row["deferrable"] or row["deferred"]
    ):
        raise SchemaParityError(
            "deferrable PostgreSQL unique/primary constraint is not supported by parity check: "
            f"{label}"
        )


def _postgres_schema(url: str) -> dict[str, Any]:
    table_filter = (
        "c.relkind IN ('r','p') AND n.nspname = 'public' "
        "AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.objid = c.oid "
        "AND d.classid = 'pg_class'::regclass AND d.deptype = 'e')"
    )
    tables = [
        row["name"]
        for row in _psql_json(
            url,
            _pg_json_query(
                f"SELECT c.relname AS name FROM pg_class c "
                f"JOIN pg_namespace n ON n.oid = c.relnamespace WHERE {table_filter}"
            ),
        )
    ]
    schema: dict[str, Any] = {"tables": {name: _empty_table() for name in sorted(tables)}}

    columns_by_table: dict[str, dict[str, dict[str, Any]]] = {t: {} for t in tables}
    for row in _psql_json(
        url,
        _pg_json_query(
            f"""
            SELECT c.relname AS table_name, a.attname AS name,
                   format_type(a.atttypid, a.atttypmod) AS typ,
                   NOT a.attnotnull AS nullable,
                   a.attgenerated AS generated,
                   a.attidentity AS identity,
                   (a.attcollation <> 0 AND a.attcollation <> (
                       SELECT c.oid FROM pg_collation c
                       WHERE c.collname = 'default'
                         AND c.collnamespace = 'pg_catalog'::regnamespace
                       LIMIT 1
                   )) AS has_nondefault_collation,
                   pg_get_expr(d.adbin, d.adrelid) AS default_expr
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
            LEFT JOIN pg_attrdef d ON d.adrelid = c.oid AND d.adnum = a.attnum
            WHERE {table_filter}
            """
        ),
    ):
        if row["generated"] or row["identity"]:
            raise SchemaParityError(
                "generated/identity columns are not supported by parity check: "
                f"{row['table_name']}.{row['name']}"
            )
        if row["has_nondefault_collation"]:
            raise SchemaParityError(
                "non-default PostgreSQL column collation is not supported by parity check: "
                f"{row['table_name']}.{row['name']}"
            )
        raw_type = row["typ"]
        columns_by_table[row["table_name"]][row["name"]] = {
            "type": canonical_postgres_type(raw_type),
            "raw_type": raw_type,
            "nullable": bool(row["nullable"]),
            "default": normalize_default(row["default_expr"], SQL_DIALECT_POSTGRES),
            "raw_default": row["default_expr"],
        }

    for row in _psql_json(
        url,
        _pg_json_query(
            f"""
            SELECT c.relname AS table_name, con.conname AS constraint_name,
                   (SELECT string_agg(a.attname, ',' ORDER BY u.ord)
                    FROM unnest(con.conkey) WITH ORDINALITY AS u(attnum, ord)
                    JOIN pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = u.attnum)
                   AS columns
            FROM pg_constraint con
            JOIN pg_class c ON c.oid = con.conrelid
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE con.contype = 'p' AND {table_filter}
            """
        ),
    ):
        columns = tuple(row["columns"].split(",")) if row["columns"] else ()
        schema["tables"][row["table_name"]]["primary_key"] = columns

    for row in _psql_json(
        url,
        _pg_json_query(
            f"""
            SELECT c.relname AS table_name, i.relname AS index_name,
                   x.indisunique AS is_unique, x.indisprimary AS is_primary,
                   x.indisvalid AS is_valid,
                   x.indnatts <> x.indnkeyatts AS has_included_columns,
                   x.indnullsnotdistinct AS nulls_not_distinct,
                   x.indexprs IS NOT NULL AS has_expressions,
                   x.indimmediate AS is_immediate,
                   am.amname AS access_method,
                   EXISTS (
                       SELECT 1
                       FROM unnest(string_to_array(x.indoption::text, ' ')) AS o(opt)
                       WHERE o.opt::int <> 0
                   ) AS has_nondefault_sort_or_nulls,
                   EXISTS (
                       SELECT 1
                       FROM unnest(x.indkey) WITH ORDINALITY AS u(attnum, ord)
                       JOIN pg_attribute a
                         ON a.attrelid = x.indrelid AND a.attnum = u.attnum
                       JOIN pg_opclass opc
                         ON opc.oid = ((string_to_array(x.indclass::text, ' '))[u.ord])::oid
                       WHERE NOT (
                           opc.opcdefault
                           AND opc.opcmethod = i.relam
                           AND opc.opcnamespace = 'pg_catalog'::regnamespace
                       )
                   ) AS has_nondefault_opclass,
                   EXISTS (
                       SELECT 1
                       FROM unnest(x.indkey) WITH ORDINALITY AS u(attnum, ord)
                       JOIN pg_attribute a
                         ON a.attrelid = x.indrelid AND a.attnum = u.attnum
                       WHERE ((string_to_array(x.indcollation::text, ' '))[u.ord])::oid
                             <> COALESCE(a.attcollation, 0)
                   ) AS has_nondefault_collation,
                   pg_get_expr(x.indpred, x.indrelid) AS predicate,
                   (SELECT string_agg(a.attname, ',' ORDER BY u.ord)
                    FROM unnest(x.indkey) WITH ORDINALITY AS u(attnum, ord)
                    JOIN pg_attribute a ON a.attrelid = x.indrelid AND a.attnum = u.attnum)
                   AS columns
            FROM pg_index x
            JOIN pg_class i ON i.oid = x.indexrelid
            JOIN pg_class c ON c.oid = x.indrelid
            JOIN pg_namespace n ON n.oid = c.relnamespace
            JOIN pg_am am ON am.oid = i.relam
            WHERE {table_filter}
            """
        ),
    ):
        _validate_postgres_index_attributes(row)
        columns = tuple(row["columns"].split(","))
        if row["is_primary"]:
            if columns != schema["tables"][row["table_name"]]["primary_key"]:
                raise SchemaParityError(
                    "PostgreSQL primary-key index columns do not match table primary key: "
                    f"{row['table_name']}.{row['index_name']}"
                )
            continue
        predicate = canonical_predicate(row["predicate"], pg_side=True)
        signature = (columns, predicate)
        if row["is_unique"]:
            schema["tables"][row["table_name"]]["unique_keys"].add(signature)
        else:
            schema["tables"][row["table_name"]]["indexes"].add(signature)

    for row in _psql_json(
        url,
        _pg_json_query(
            f"""
            SELECT c.relname AS table_name, con.conname AS constraint_name,
                   rc.relname AS reference_table,
                   (SELECT string_agg(a.attname, ',' ORDER BY u.ord)
                    FROM unnest(con.conkey) WITH ORDINALITY AS u(attnum, ord)
                    JOIN pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = u.attnum)
                   AS columns,
                   (SELECT string_agg(a.attname, ',' ORDER BY u.ord)
                    FROM unnest(con.confkey) WITH ORDINALITY AS u(attnum, ord)
                    JOIN pg_attribute a ON a.attrelid = con.confrelid AND a.attnum = u.attnum)
                   AS reference_columns,
                   con.confupdtype AS update_action,
                   con.confdeltype AS delete_action,
                   con.confmatchtype AS match_type,
                   con.condeferrable AS deferrable,
                   con.condeferred AS deferred,
                   (to_jsonb(con)->>'confdelsetcols') IS NOT NULL
                       AS has_delete_set_columns,
                   (to_jsonb(con)->>'confupdsetcols') IS NOT NULL
                       AS has_update_set_columns
            FROM pg_constraint con
            JOIN pg_class c ON c.oid = con.conrelid
            JOIN pg_class rc ON rc.oid = con.confrelid
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE con.contype = 'f' AND {table_filter}
            """
        ),
    ):
        _validate_postgres_foreign_key_attributes(row)
        update_action = PG_ACTION_CODES.get(row["update_action"])
        delete_action = PG_ACTION_CODES.get(row["delete_action"])
        if update_action is None or delete_action is None:
            raise SchemaParityError(
                "unknown PostgreSQL foreign-key action on "
                f"{row['table_name']}.{row['constraint_name']}: "
                f"update={row['update_action']!r} delete={row['delete_action']!r}"
            )
        schema["tables"][row["table_name"]]["foreign_keys"].add(
            (
                tuple(row["columns"].split(",")),
                row["reference_table"],
                tuple(row["reference_columns"].split(",")),
                update_action,
                delete_action,
            )
        )

    for row in _psql_json(
        url,
        _pg_json_query(
            f"""
            SELECT c.relname AS table_name, con.conname AS constraint_name,
                   con.contype AS constraint_type
            FROM pg_constraint con
            JOIN pg_class c ON c.oid = con.conrelid
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE {table_filter} AND con.contype NOT IN ('c', 'f', 'p', 'u')
            """
        ),
    ):
        raise SchemaParityError(
            "unsupported PostgreSQL constraint type "
            f"{row['constraint_type']!r} on {row['table_name']}.{row['constraint_name']}"
        )

    for row in _psql_json(
        url,
        _pg_json_query(
            f"""
            SELECT c.relname AS table_name, con.conname AS constraint_name,
                   con.contype AS constraint_type,
                   con.convalidated AS validated,
                   con.connoinherit AS no_inherit,
                   con.condeferrable AS deferrable,
                   con.condeferred AS deferred
            FROM pg_constraint con
            JOIN pg_class c ON c.oid = con.conrelid
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE {table_filter} AND (
                NOT con.convalidated
                OR (con.contype = 'c' AND con.connoinherit)
                OR (
                    con.contype IN ('p', 'u')
                    AND (con.condeferrable OR con.condeferred)
                )
            )
            """
        ),
    ):
        _validate_postgres_constraint_attributes(row)

    for row in _psql_json(
        url,
        _pg_json_query(
            f"""
            SELECT c.relname AS table_name, con.conname AS constraint_name,
                   pg_get_constraintdef(con.oid) AS definition
            FROM pg_constraint con
            JOIN pg_class c ON c.oid = con.conrelid
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE con.contype = 'c' AND {table_filter}
            """
        ),
    ):
        schema["tables"][row["table_name"]]["checks"].add(
            canonical_check_expression(row["definition"], pg_side=True)
        )

    for table in tables:
        schema["tables"][table]["columns"] = columns_by_table[table]
    return schema


def apply_postgres_migrations(url: str, migrations_dir: Path) -> None:
    for migration in _ordered_sql_files(migrations_dir):
        result = _psql(
            url, ["-f", str(migration)], check=False
        )
        if result.returncode != 0:
            raise SchemaParityError(
                f"PostgreSQL migration {migration.name} failed: {result.stderr.strip()}"
            )


def _create_disposable_database(admin_url: str) -> tuple[str, str]:
    database = "o3k_schema_parity_" + uuid.uuid4().hex[:16]
    quoted = _quote_ident(database)
    result = _psql(admin_url, ["-c", f"CREATE DATABASE {quoted}"], check=False)
    if result.returncode != 0:
        raise SchemaParityError(
            "could not create disposable PostgreSQL database for schema parity check: "
            + result.stderr.strip()
        )
    return database, _database_url_for_name(admin_url, database)


def _drop_disposable_database(admin_url: str, database: str) -> None:
    quoted = _quote_ident(database)
    result = _psql(admin_url, ["-c", f"DROP DATABASE IF EXISTS {quoted} WITH (FORCE)"], check=False)
    if result.returncode != 0:
        raise SchemaParityError(
            f"could not drop disposable PostgreSQL database {database}: "
            + result.stderr.strip()
        )


# ---------------------------------------------------------------------------
# Comparison and allow-list evaluation


def _format_columns(columns: tuple[str, ...]) -> str:
    return ",".join(columns)


def _format_index_signature(signature: tuple[tuple[str, ...], str | None]) -> str:
    columns, predicate = signature
    return f"{_format_columns(columns)}:pred={predicate if predicate is not None else '-'}"


def _format_fk_identity(
    from_columns: tuple[str, ...],
    reference_table: str,
    reference_columns: tuple[str, ...],
) -> str:
    return (
        f"{_format_columns(from_columns)}->{reference_table}."
        f"{_format_columns(reference_columns)}"
    )


def compare_schemas(sqlite: dict[str, Any], postgres: dict[str, Any]) -> dict[str, str]:
    findings: dict[str, str] = {}

    def add(key: str, detail: str) -> None:
        if key in findings:
            raise SchemaParityError(f"duplicate parity finding key generated: {key}")
        findings[key] = detail

    sqlite_tables = sqlite["tables"]
    postgres_tables = postgres["tables"]
    for table in sorted(set(sqlite_tables) - set(postgres_tables)):
        add(f"table:only_in_sqlite:{table}", f"table {table} exists only in SQLite")
    for table in sorted(set(postgres_tables) - set(sqlite_tables)):
        add(f"table:only_in_postgresql:{table}", f"table {table} exists only in PostgreSQL")

    for table in sorted(set(sqlite_tables) & set(postgres_tables)):
        sqlite_table = sqlite_tables[table]
        postgres_table = postgres_tables[table]
        sqlite_columns = sqlite_table["columns"]
        postgres_columns = postgres_table["columns"]

        for column in sorted(set(sqlite_columns) - set(postgres_columns)):
            add(
                f"column:only_in_sqlite:{table}.{column}",
                f"column {table}.{column} exists only in SQLite",
            )
        for column in sorted(set(postgres_columns) - set(sqlite_columns)):
            add(
                f"column:only_in_postgresql:{table}.{column}",
                f"column {table}.{column} exists only in PostgreSQL",
            )
        for column in sorted(set(sqlite_columns) & set(postgres_columns)):
            sqlite_column = sqlite_columns[column]
            postgres_column = postgres_columns[column]
            if sqlite_column["type"] != postgres_column["type"]:
                add(
                    f"column_type:{table}.{column}",
                    f"{table}.{column} type SQLite={sqlite_column['raw_type']} "
                    f"({sqlite_column['type']}) PostgreSQL={postgres_column['raw_type']} "
                    f"({postgres_column['type']})",
                )
            if sqlite_column["nullable"] != postgres_column["nullable"]:
                add(
                    f"column_nullable:{table}.{column}",
                    f"{table}.{column} nullable SQLite={sqlite_column['nullable']} "
                    f"PostgreSQL={postgres_column['nullable']}",
                )
            if sqlite_column["default"] != postgres_column["default"]:
                add(
                    f"column_default:{table}.{column}",
                    f"{table}.{column} default SQLite={sqlite_column['raw_default']!r} "
                    f"PostgreSQL={postgres_column['raw_default']!r}",
                )

        if sqlite_table["primary_key"] != postgres_table["primary_key"]:
            add(
                f"primary_key:{table}",
                f"{table} primary key SQLite={sqlite_table['primary_key']} "
                f"PostgreSQL={postgres_table['primary_key']}",
            )

        sqlite_unique = sqlite_table["unique_keys"]
        postgres_unique = postgres_table["unique_keys"]
        for signature in sorted(sqlite_unique - postgres_unique, key=repr):
            add(
                f"unique:only_in_sqlite:{table}:{_format_index_signature(signature)}",
                f"{table} unique key/index exists only in SQLite: {signature}",
            )
        for signature in sorted(postgres_unique - sqlite_unique, key=repr):
            add(
                f"unique:only_in_postgresql:{table}:{_format_index_signature(signature)}",
                f"{table} unique key/index exists only in PostgreSQL: {signature}",
            )

        sqlite_indexes = sqlite_table["indexes"]
        postgres_indexes = postgres_table["indexes"]
        for signature in sorted(sqlite_indexes - postgres_indexes, key=repr):
            add(
                f"index:only_in_sqlite:{table}:{_format_index_signature(signature)}",
                f"{table} non-unique index exists only in SQLite: {signature}",
            )
        for signature in sorted(postgres_indexes - sqlite_indexes, key=repr):
            add(
                f"index:only_in_postgresql:{table}:{_format_index_signature(signature)}",
                f"{table} non-unique index exists only in PostgreSQL: {signature}",
            )

        sqlite_fks = {(fk[0], fk[1], fk[2]): (fk[3], fk[4]) for fk in sqlite_table["foreign_keys"]}
        postgres_fks = {
            (fk[0], fk[1], fk[2]): (fk[3], fk[4]) for fk in postgres_table["foreign_keys"]
        }
        for identity in sorted(set(sqlite_fks) - set(postgres_fks)):
            add(
                f"foreign_key:only_in_sqlite:{table}:{_format_fk_identity(*identity)}",
                f"{table} foreign key exists only in SQLite: {identity} "
                f"actions={sqlite_fks[identity]}",
            )
        for identity in sorted(set(postgres_fks) - set(sqlite_fks)):
            add(
                f"foreign_key:only_in_postgresql:{table}:{_format_fk_identity(*identity)}",
                f"{table} foreign key exists only in PostgreSQL: {identity} "
                f"actions={postgres_fks[identity]}",
            )
        for identity in sorted(set(sqlite_fks) & set(postgres_fks)):
            if sqlite_fks[identity] != postgres_fks[identity]:
                add(
                    f"foreign_key:actions:{table}:{_format_fk_identity(*identity)}",
                    f"{table} foreign key {identity} actions SQLite={sqlite_fks[identity]} "
                    f"PostgreSQL={postgres_fks[identity]}",
                )

        sqlite_checks = sqlite_table["checks"]
        postgres_checks = postgres_table["checks"]
        for check in sorted(sqlite_checks - postgres_checks):
            add(
                f"check:sqlite_only:{table}:{check}",
                f"{table} CHECK exists only in SQLite: {check}",
            )
        for check in sorted(postgres_checks - sqlite_checks):
            add(
                f"check:postgres_only:{table}:{check}",
                f"{table} CHECK exists only in PostgreSQL: {check}",
            )

    return findings


def _allowlist_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise SchemaParityError(
                f"duplicate JSON object key in allow-list: {key!r}"
            )
        result[key] = value
    return result


def load_allowlist(path: Path) -> dict[str, dict[str, str]]:
    try:
        payload = json.loads(
            path.read_text(encoding="utf-8"),
            object_pairs_hook=_allowlist_json_object,
        )
    except FileNotFoundError as error:
        raise SchemaParityError(f"allow-list file not found: {path}") from error
    except json.JSONDecodeError as error:
        raise SchemaParityError(f"invalid allow-list JSON {path}: {error}") from error
    if not isinstance(payload, dict):
        raise SchemaParityError("allow-list must be an object with schema_version 1")
    schema_version = payload.get("schema_version")
    if (
        isinstance(schema_version, bool)
        or not isinstance(schema_version, int)
        or schema_version != 1
    ):
        raise SchemaParityError("allow-list must be an object with integer schema_version 1")
    if set(payload) != {"schema_version", "entries"}:
        raise SchemaParityError("allow-list top-level keys must be schema_version and entries")
    entries = payload.get("entries")
    if not isinstance(entries, list):
        raise SchemaParityError("allow-list entries must be a list")
    result: dict[str, dict[str, str]] = {}
    allowed_fields = {"key", "classification", "rationale", "follow_up"}
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise SchemaParityError(f"allow-list entry {index} must be an object")
        unknown = set(entry) - allowed_fields
        if unknown:
            raise SchemaParityError(
                f"allow-list entry {index} has unknown fields: {sorted(unknown)}"
            )
        key = entry.get("key")
        classification = entry.get("classification")
        rationale = entry.get("rationale")
        if not isinstance(key, str) or not key.strip():
            raise SchemaParityError(f"allow-list entry {index} requires non-empty string key")
        if key in result:
            raise SchemaParityError(f"duplicate allow-list key: {key}")
        if not isinstance(classification, str) or classification not in VALID_CLASSES:
            raise SchemaParityError(
                f"allow-list entry {key!r} classification must be one of {sorted(VALID_CLASSES)}"
            )
        if not isinstance(rationale, str) or not rationale.strip():
            raise SchemaParityError(f"allow-list entry {key!r} requires a rationale")
        follow_up = entry.get("follow_up")
        if classification == CLASS_GAP:
            if not isinstance(follow_up, str) or not follow_up.strip():
                raise SchemaParityError(
                    f"known_schema_gap entry {key!r} requires a non-empty follow_up"
                )
        elif follow_up is not None and not isinstance(follow_up, str):
            raise SchemaParityError(f"allow-list entry {key!r} follow_up must be a string")
        result[key] = {
            "key": key,
            "classification": classification,
            "rationale": rationale,
            "follow_up": follow_up or "",
        }
    return result


def evaluate_findings(
    findings: dict[str, str], allowlist: dict[str, dict[str, str]]
) -> tuple[list[str], list[str]]:
    actual_keys = set(findings)
    allowlisted_keys = set(allowlist)
    return sorted(actual_keys - allowlisted_keys), sorted(allowlisted_keys - actual_keys)


def _summarize_schema(schema: dict[str, Any]) -> tuple[int, int, int]:
    tables = schema["tables"]
    columns = sum(len(table["columns"]) for table in tables.values())
    checks = sum(len(table["checks"]) for table in tables.values())
    return len(tables), columns, checks


def _run_live_check(args: argparse.Namespace) -> int:
    sqlite_migrations = Path(args.sqlite_migrations_dir).resolve()
    postgres_migrations = Path(args.postgres_migrations_dir).resolve()
    allowlist = load_allowlist(Path(args.allowlist).resolve())

    _require_tool("psql")
    admin_url = (
        args.postgres_admin_url
        or os.environ.get("O3K_SCHEMA_PARITY_ADMIN_URL")
        or os.environ.get("O3K_DATABASE_URL")
        or "postgresql:///postgres"
    )
    if not admin_url:
        raise SchemaParityError("no PostgreSQL admin URL available")

    database, database_url = _create_disposable_database(admin_url)
    try:
        with tempfile.TemporaryDirectory(prefix="o3k-schema-parity-") as tmp:
            sqlite_path = Path(tmp) / "store.sqlite"
            apply_sqlite_migrations(sqlite_path, sqlite_migrations)
            apply_postgres_migrations(database_url, postgres_migrations)
            sqlite_schema = extract_sqlite_schema(sqlite_path)
            postgres_schema = _postgres_schema(database_url)
    finally:
        _drop_disposable_database(admin_url, database)

    findings = compare_schemas(sqlite_schema, postgres_schema)
    unapproved, stale = evaluate_findings(findings, allowlist)
    sqlite_tables, sqlite_columns, _ = _summarize_schema(sqlite_schema)
    postgres_tables, postgres_columns, _ = _summarize_schema(postgres_schema)

    if unapproved or stale:
        print("Store schema parity FAILED", file=sys.stderr)
        if unapproved:
            print(
                f"Unapproved schema differences ({len(unapproved)}):",
                file=sys.stderr,
            )
            for key in unapproved:
                print(f"  {key}\n    {findings[key]}", file=sys.stderr)
        if stale:
            print(f"Stale allow-list entries ({len(stale)}):", file=sys.stderr)
            for key in stale:
                print(f"  {key}", file=sys.stderr)
        return 1

    dialect_changes = sorted(
        key
        for key, entry in allowlist.items()
        if entry["classification"] == CLASS_DIALECT
    )
    known_gaps = sorted(
        key for key, entry in allowlist.items() if entry["classification"] == CLASS_GAP
    )
    print(
        f"Store schema parity PASS: SQLite {sqlite_tables} tables/{sqlite_columns} columns; "
        f"PostgreSQL {postgres_tables} tables/{postgres_columns} columns; "
        f"{len(dialect_changes)} intended dialect difference(s), "
        f"{len(known_gaps)} known schema gap(s) explicitly allow-listed."
    )
    if known_gaps:
        print("Known schema gaps still present (visible, not hidden):")
        for key in known_gaps:
            print(f"  - {key}")
    return 0


# ---------------------------------------------------------------------------
# Fail-closed self-test / fixture mode


def _fixture_schema() -> dict[str, Any]:
    return {
        "tables": {
            "parents": {
                "columns": {
                    "id": {
                        "type": "text",
                        "raw_type": "TEXT",
                        "nullable": False,
                        "default": None,
                        "raw_default": None,
                    }
                },
                "primary_key": ("id",),
                "unique_keys": set(),
                "indexes": set(),
                "foreign_keys": set(),
                "checks": set(),
            },
            "children": {
                "columns": {
                    "id": {
                        "type": "text",
                        "raw_type": "TEXT",
                        "nullable": False,
                        "default": None,
                        "raw_default": None,
                    },
                    "parent_id": {
                        "type": "text",
                        "raw_type": "TEXT",
                        "nullable": False,
                        "default": None,
                        "raw_default": None,
                    },
                    "code": {
                        "type": "text",
                        "raw_type": "TEXT",
                        "nullable": True,
                        "default": None,
                        "raw_default": None,
                    },
                    "enabled": {
                        "type": "integer",
                        "raw_type": "INTEGER",
                        "nullable": False,
                        "default": "1",
                        "raw_default": "1",
                    },
                    "created_at": {
                        "type": "text",
                        "raw_type": "TEXT",
                        "nullable": False,
                        "default": "current_timestamp",
                        "raw_default": "CURRENT_TIMESTAMP",
                    },
                },
                "primary_key": ("id",),
                "unique_keys": {(("parent_id", "code"), None)},
                "indexes": {(("parent_id",), None)},
                "foreign_keys": {
                    (
                        ("parent_id",),
                        "parents",
                        ("id",),
                        "NO ACTION",
                        "CASCADE",
                    )
                },
                "checks": {"GTE(ID:enabled,NUM:0)"},
            },
        }
    }


def _assert_equal(actual: Any, expected: Any, label: str) -> None:
    if actual != expected:
        raise AssertionError(f"self-test failed: {label}: expected {expected!r}, got {actual!r}")


def _assert_true(condition: bool, label: str) -> None:
    if not condition:
        raise AssertionError(f"self-test failed: {label}")


def _assert_raises_schema_error(action: Callable[[], Any], label: str) -> None:
    try:
        action()
    except SchemaParityError:
        return
    raise AssertionError(f"self-test failed: {label}: expected SchemaParityError")


def _mutation_allowlist_entry(key: str) -> dict[str, dict[str, str]]:
    return {
        key: {
            "key": key,
            "classification": CLASS_DIALECT,
            "rationale": "self-test fixture",
            "follow_up": "",
        }
    }


def _test_normalization() -> None:
    _assert_equal(canonical_sqlite_type("TEXT"), "text", "SQLite TEXT family")
    _assert_equal(
        canonical_postgres_type("character varying(64)"), "text", "PostgreSQL varchar family"
    )
    _assert_equal(canonical_postgres_type("uuid"), "text", "PostgreSQL uuid family")
    _assert_equal(canonical_postgres_type("timestamp with time zone"), "text", "PostgreSQL timestamptz family")
    _assert_equal(canonical_sqlite_type("TIMESTAMP"), "text", "SQLite TIMESTAMP storage family")
    _assert_equal(canonical_sqlite_type("INTEGER"), "integer", "SQLite INTEGER family")
    _assert_equal(canonical_postgres_type("boolean"), "integer", "PostgreSQL boolean family")
    _assert_equal(canonical_postgres_type("bigint"), "integer", "PostgreSQL bigint family")
    _assert_equal(canonical_sqlite_type("BLOB"), "blob", "SQLite BLOB family")
    _assert_equal(canonical_postgres_type("bytea"), "blob", "PostgreSQL bytea family")
    _assert_equal(
        canonical_postgres_type("double precision"),
        canonical_sqlite_type("REAL"),
        "REAL/double precision family",
    )

    _assert_equal(
        normalize_default("'{}'::text", SQL_DIALECT_POSTGRES),
        "'{}'",
        "PostgreSQL text cast default",
    )
    _assert_equal(normalize_default("'{}'", SQL_DIALECT_SQLITE), "'{}'", "SQLite JSON default")
    _assert_equal(
        normalize_default("datetime('now')", SQL_DIALECT_SQLITE),
        normalize_default("now()", SQL_DIALECT_POSTGRES),
        "timestamp default functions",
    )
    _assert_equal(
        normalize_default("CURRENT_TIMESTAMP", SQL_DIALECT_SQLITE),
        normalize_default("datetime('now')", SQL_DIALECT_SQLITE),
        "CURRENT_TIMESTAMP equivalence",
    )
    _assert_equal(
        normalize_default("true", SQL_DIALECT_POSTGRES), "1", "PostgreSQL boolean default"
    )
    _assert_equal(
        normalize_default("false", SQL_DIALECT_POSTGRES), "0", "PostgreSQL false default"
    )
    _assert_equal(
        normalize_default("0.5", SQL_DIALECT_SQLITE), "0.5", "SQLite decimal default normalized"
    )
    _assert_equal(
        normalize_default("1e3", SQL_DIALECT_SQLITE), "1000", "SQLite exponent default normalized"
    )
    _assert_equal(
        normalize_default("'Active'::character varying", SQL_DIALECT_POSTGRES),
        "'Active'",
        "varchar cast default",
    )

    _assert_equal(
        canonical_check_expression("state IN ('active', 'error')", pg_side=False),
        canonical_check_expression(
            "CHECK (((state)::text = ANY ((ARRAY['active'::character varying, 'error'::character varying])::text[])))",
            pg_side=True,
        ),
        "CHECK IN / ANY equivalence",
    )
    _assert_equal(
        canonical_check_expression(
            "state <> ALL (ARRAY['a'::text, 'b'::text])", pg_side=False
        ),
        canonical_check_expression("state NOT IN ('b', 'a')", pg_side=False),
        "CHECK NOT IN equivalence",
    )
    _assert_equal(
        canonical_check_expression("CHECK (amount >= 0.5)", pg_side=True),
        canonical_check_expression("amount >= 0.5", pg_side=False),
        "CHECK decimal literal is consistent across SQLite/PostgreSQL",
    )
    _assert_equal(
        canonical_check_expression("amount >= 0.5", pg_side=False),
        "GTE(ID:amount,NUM:0.5)",
        "CHECK decimal literal keeps fractional precision",
    )
    _assert_equal(
        canonical_check_expression("amount >= 1e3", pg_side=False),
        "GTE(ID:amount,NUM:1000)",
        "CHECK exponent integer literal normalized",
    )
    _assert_equal(
        canonical_check_expression(
            "CHECK (amount >= '1000'::numeric)", pg_side=True
        ),
        canonical_check_expression("amount >= 1e3", pg_side=False),
        "PostgreSQL numeric string cast matches SQLite exponent literal",
    )
    _assert_equal(
        canonical_check_expression("amount >= 1.5e2", pg_side=False),
        "GTE(ID:amount,NUM:150)",
        "CHECK fractional exponent literal normalized",
    )
    _assert_equal(
        canonical_check_expression("amount >= 1.50", pg_side=False),
        "GTE(ID:amount,NUM:1.5)",
        "CHECK decimal trailing zeros normalized",
    )
    _assert_equal(
        canonical_check_expression(
            "length(CAST(idempotency_key AS BLOB)) BETWEEN 1 AND 128", pg_side=False
        ),
        canonical_check_expression(
            "CHECK (((octet_length(idempotency_key) >= 1) AND (octet_length(idempotency_key) <= 128)))",
            pg_side=True,
        ),
        "CHECK byte-length equivalence",
    )
    _assert_equal(
        canonical_check_expression(
            "length(command_id) BETWEEN 1 AND 128 AND accepted_sequence >= 0",
            pg_side=False,
        ),
        canonical_check_expression(
            "CHECK (((length(command_id) >= 1) AND (length(command_id) <= 128)) AND (accepted_sequence >= 0))",
            pg_side=True,
        ),
        "CHECK boolean ordering equivalence",
    )
    _assert_equal(
        canonical_predicate("state = 'active'", pg_side=False),
        canonical_predicate("((state)::text = 'active'::text)", pg_side=True),
        "partial index predicate equivalence",
    )
    _assert_equal(
        _remove_pg_casts("'foo::text'"),
        "'foo::text'",
        "cast removal preserves :: inside string literal",
    )
    _assert_equal(
        _remove_pg_casts("'foo::text'::text"),
        "'foo::text'",
        "cast removal strips only the outer cast of a literal",
    )
    _assert_equal(
        normalize_default("'foo::text'", SQL_DIALECT_POSTGRES),
        "'foo::text'",
        "default normalization preserves :: inside literal",
    )
    _assert_equal(
        normalize_default("'it''s'::text", SQL_DIALECT_POSTGRES),
        "'it''s'",
        "cast removal preserves doubled quotes",
    )
    _assert_equal(_remove_pg_casts("value::text"), "value", "identifier cast removed")
    _assert_equal(_remove_pg_casts("'1'::integer"), "1", "numeric string cast normalized")
    _assert_equal(
        _remove_pg_casts("'abc'::character varying(64)"),
        "'abc'",
        "cast type modifier is removed with the cast",
    )
    _assert_equal(
        _remove_pg_casts("'123'::numeric(10,2)"),
        "123",
        "numeric typmod cast normalizes numeric literal",
    )
    _assert_equal(_remove_pg_casts("0::integer"), "0", "numeric operand cast removed")
    _assert_equal(
        normalize_default("0::integer", SQL_DIALECT_POSTGRES),
        "0",
        "numeric operand default cast normalized",
    )
    _assert_equal(
        normalize_default("'abc'::character varying(64)", SQL_DIALECT_POSTGRES),
        "'abc'",
        "typmod cast default normalized without trailing modifier",
    )
    _assert_equal(
        _remove_pg_casts("value::text[]"),
        "value",
        "array cast on non-string operand removed",
    )
    _assert_raises_schema_error(
        lambda: _remove_pg_casts("'1'::integer[]"),
        "array cast on string literal fails closed",
    )
    _assert_raises_schema_error(
        lambda: _remove_pg_casts("'x'::custom_type"),
        "unknown cast type fails closed",
    )
    _assert_raises_schema_error(
        lambda: normalize_default("'x'::custom_type", SQL_DIALECT_POSTGRES),
        "unknown cast type in default fails closed",
    )
    _assert_raises_schema_error(
        lambda: _remove_pg_casts("'x'::numeric(10,)"),
        "malformed cast type modifier fails closed",
    )
    _assert_raises_schema_error(
        lambda: _remove_pg_casts("'x'::text[1]"),
        "array bounds cast syntax fails closed",
    )
    _assert_equal(
        normalize_default(
            "'2020-01-01 00:00:00+00'::timestamp(3) with time zone",
            SQL_DIALECT_POSTGRES,
        ),
        "'2020-01-01 00:00:00+00'",
        "timestamp precision with time zone default normalized",
    )
    _assert_equal(
        _remove_pg_casts("'2020-01-01'::timestamp(3) without time zone"),
        "'2020-01-01'",
        "timestamp precision without time zone cast removed",
    )
    _assert_equal(
        canonical_check_expression(
            "CHECK (created_at >= '2020-01-01'::timestamp(3) with time zone)",
            pg_side=True,
        ),
        "GTE(ID:created_at,LIT:'2020-01-01')",
        "timestamp precision cast in CHECK normalized",
    )
    _assert_equal(
        _remove_pg_casts("'12:00:00+00'::time(3) with time zone"),
        "'12:00:00+00'",
        "time precision with time zone cast removed",
    )
    _assert_equal(
        _remove_pg_casts("'12:00:00'::time(3) without time zone"),
        "'12:00:00'",
        "time precision without time zone cast removed",
    )
    _assert_equal(
        _remove_pg_casts("B'101'::bit varying(8)"),
        "B'101'",
        "bit varying typmod cast removed",
    )
    _assert_equal(
        _remove_pg_casts("'1 day'::interval(3)"),
        "'1 day'",
        "interval precision cast removed",
    )
    _assert_equal(
        _remove_pg_casts("'1 day'::interval day to second(6)"),
        "'1 day'",
        "interval fields and precision cast removed",
    )
    _assert_equal(
        _remove_pg_casts("'1 day'::interval second(3)"),
        "'1 day'",
        "interval second precision cast removed",
    )
    _assert_equal(
        _remove_pg_casts("'1 day'::interval day to second(3)"),
        "'1 day'",
        "interval day-to-second precision cast removed",
    )
    _assert_equal(
        _remove_pg_casts("'1 day'::interval hour to second(3)"),
        "'1 day'",
        "interval hour-to-second precision cast removed",
    )
    _assert_equal(
        _remove_pg_casts("1.::numeric"),
        "1",
        "trailing-dot numeric cast removed",
    )
    _assert_equal(
        _remove_pg_casts("0.5::numeric"),
        "0.5",
        "decimal numeric cast removed",
    )
    _assert_equal(
        _remove_pg_casts(".5::numeric"),
        "0.5",
        "leading-dot decimal numeric cast removed",
    )
    _assert_equal(
        normalize_default("1.::numeric", SQL_DIALECT_POSTGRES),
        "1",
        "trailing-dot numeric default normalized",
    )
    _assert_equal(
        normalize_default(".5::numeric", SQL_DIALECT_POSTGRES),
        "0.5",
        "leading-dot decimal default normalized",
    )
    decimal_token_texts = [
        token.text
        for token in _significant_sql_tokens(
            "1. .5 0.5", SQL_DIALECT_POSTGRES
        )
        if token.kind == "number"
    ]
    _assert_equal(
        decimal_token_texts,
        ["1.", ".5", "0.5"],
        "SQL lexer keeps trailing-dot and leading-dot numeric literals intact",
    )
    _assert_equal(
        normalize_default("1::double precision", SQL_DIALECT_POSTGRES),
        "1",
        "double precision cast default normalized",
    )
    _assert_equal(
        _remove_pg_casts("1::numeric(10,-2)"),
        "1",
        "numeric cast negative scale accepted",
    )
    for expression, label in (
        ("::integer", "leading orphan cast operator fails closed"),
        ("x::text]", "unmatched closing bracket after cast fails closed"),
        ("x::int foo", "leftover cast type suffix word fails closed"),
        ("'x'::timestamp with time zone trailing", "leftover suffix after timestamp zone fails closed"),
        ("x::numeric(10,2,3)", "numeric typmod arity fails closed"),
        ("x::numeric(10.5)", "non-integer numeric typmod fails closed"),
        ("x::timestamp(7) with time zone", "timestamp precision range fails closed"),
        ("x::timestamp(-1)", "negative timestamp precision fails closed"),
        ("x::text(3)", "typmod on unsupported cast type fails closed"),
        ("x::character varying foo", "leftover suffix after varchar fails closed"),
        ("x::interval(3) day to second", "interval leading precision plus fields fails closed"),
        ("'1 day'::interval day(3)", "interval day precision fails closed"),
        ("'1 day'::interval year to month(3)", "interval year-to-month precision fails closed"),
        ("'1 day'::interval day to minute(3)", "interval day-to-minute precision fails closed"),
        ("1.::text", "trailing-dot numeric cast to text fails closed"),
    ):
        _assert_raises_schema_error(
            lambda expression=expression: _remove_pg_casts(expression),
            label,
        )
    _assert_raises_schema_error(
        lambda: normalize_default("::integer", SQL_DIALECT_POSTGRES),
        "orphan cast in default fails closed",
    )

    # Cast-chain order: only a final numeric cast changes string-literal
    # semantics; numeric-to-text chains and catalog parenthesized numeric-to-text
    # constructs preserve text semantics or fail closed.
    _assert_equal(
        _remove_pg_casts("'123'::integer::text"),
        "'123'",
        "numeric-to-text chain preserves string literal",
    )
    _assert_equal(
        normalize_default("'123'::integer::text", SQL_DIALECT_POSTGRES),
        "'123'",
        "numeric-to-text chain default preserves string literal",
    )
    _assert_equal(
        canonical_check_expression("state = '123'::integer::text", pg_side=True),
        canonical_check_expression("state = '123'", pg_side=False),
        "numeric-to-text chain CHECK preserves text comparison",
    )
    _assert_equal(
        _remove_pg_casts("'123'::text::integer"),
        "123",
        "text-to-numeric chain with final numeric cast normalizes number",
    )
    for expression, label in (
        ("1::text", "numeric operand cast to text fails closed"),
        ("1::numeric::text", "numeric chain ending in text fails closed"),
        ("(123)::text", "catalog parenthesized numeric-to-text cast fails closed"),
    ):
        _assert_raises_schema_error(
            lambda expression=expression: _remove_pg_casts(expression),
            label,
        )
    _assert_raises_schema_error(
        lambda: normalize_default("(123)::text", SQL_DIALECT_POSTGRES),
        "catalog parenthesized numeric-to-text default fails closed",
    )
    _assert_equal(
        normalize_default(
            "('2020-01-01 00:00:00+00'::timestamp(3) with time zone)::text",
            SQL_DIALECT_POSTGRES,
        ),
        "'2020-01-01 00:00:00+00'",
        "catalog timestamp-to-text default preserves string literal",
    )
    for expression, label in (
        ("('123'::int)::text", "parenthesized string-to-int-to-text cast fails closed"),
        (
            "('123'::numeric)::text",
            "parenthesized string-to-numeric-to-text cast fails closed",
        ),
        ("((123))::text", "nested parenthesized numeric-to-text cast fails closed"),
        ("(-123)::text", "negated numeric-to-text cast fails closed"),
        (
            "('-123'::integer)::text",
            "catalog deparsed negative string-to-integer-to-text cast fails closed",
        ),
    ):
        _assert_raises_schema_error(
            lambda expression=expression: _remove_pg_casts(expression),
            label,
        )
    _assert_raises_schema_error(
        lambda: normalize_default("('123'::int)::text", SQL_DIALECT_POSTGRES),
        "parenthesized numeric-to-text default fails closed",
    )
    _assert_raises_schema_error(
        lambda: normalize_default(
            "('-123'::integer)::text", SQL_DIALECT_POSTGRES
        ),
        "catalog negative numeric-to-text default fails closed",
    )
    _assert_raises_schema_error(
        lambda: canonical_check_expression(
            "CHECK ((state <> ('-123'::integer)::text))", pg_side=True
        ),
        "catalog negative numeric-to-text CHECK cast fails closed",
    )
    _assert_equal(
        canonical_check_expression("state <> '-123'", pg_side=False),
        "NE(ID:state,LIT:'-123')",
        "SQLite text comparison with negative-looking literal stays text",
    )
    _assert_equal(
        normalize_default("('123'::text)::text", SQL_DIALECT_POSTGRES),
        "'123'",
        "parenthesized text-to-text cast default accepted",
    )
    _assert_equal(
        canonical_check_expression(
            "CHECK (state = ('123'::text)::text)", pg_side=True
        ),
        canonical_check_expression("state = '123'", pg_side=False),
        "parenthesized text-to-text cast CHECK matches SQLite text literal",
    )
    _assert_equal(
        canonical_check_expression(
            "CHECK (((state))::text = 'x')", pg_side=True
        ),
        canonical_check_expression("state = 'x'", pg_side=False),
        "parenthesized identifier cast CHECK still works",
    )
    _assert_equal(
        canonical_check_expression(
            "CHECK ((state::character varying(64))::text = 'x')", pg_side=True
        ),
        canonical_check_expression("state = 'x'", pg_side=False),
        "parenthesized identifier with typmod cast CHECK still works",
    )
    for expression, label in (
        (
            "(('00123')::numeric)::text",
            "parenthesized numeric cast of string to text fails closed",
        ),
        (
            "(('00123'::text)::numeric)::text",
            "nested text-then-numeric parenthesized cast to text fails closed",
        ),
        (
            "((('00123'::text)::numeric)::text)::text",
            "deep parenthesized numeric-to-text chain fails closed",
        ),
        (
            "(((('00123')::numeric))::text)::text",
            "deep nested parentheses around numeric cast fail closed",
        ),
        (
            "(('00123'::text)::numeric::text)",
            "intermediate numeric-to-text cast chain fails closed",
        ),
        (
            "((('00123'::text)::numeric::text)::text)",
            "nested intermediate numeric-to-text cast chain fails closed",
        ),
        (
            "(-(('00123'::text)::numeric))::text",
            "negated nested parenthesized numeric-to-text cast fails closed",
        ),
        (
            "((-('00123'::text)::numeric)::text)",
            "nested unary sign with parenthesized numeric-to-text cast fails closed",
        ),
        (
            "(('00123'::text)::numeric)::character varying(64)",
            "parenthesized numeric cast to varchar fails closed",
        ),
    ):
        _assert_raises_schema_error(
            lambda expression=expression: _remove_pg_casts(expression),
            label,
        )
    for expression in (
        "(('00123')::numeric)::text",
        "(('00123'::text)::numeric)::text",
    ):
        _assert_raises_schema_error(
            lambda expression=expression: normalize_default(
                expression, SQL_DIALECT_POSTGRES
            ),
            f"parenthesized numeric-to-text default fails closed: {expression}",
        )
    _assert_raises_schema_error(
        lambda: canonical_check_expression(
            "CHECK ((v <> (('00123'::text)::numeric)::text))", pg_side=True
        ),
        "live catalog deparsed parenthesized numeric-to-text CHECK fails closed",
    )
    _assert_equal(
        canonical_check_expression("v <> '123'", pg_side=False),
        "NE(ID:v,LIT:'123')",
        "SQLite text comparison for catalog numeric-to-text value stays text",
    )
    _assert_equal(
        normalize_default("(('123'::text)::text)::text", SQL_DIALECT_POSTGRES),
        "'123'",
        "nested parenthesized text-only cast default remains accepted",
    )
    _assert_equal(
        canonical_check_expression(
            "CHECK (((((state)::text)::text))::text = 'x')", pg_side=True
        ),
        canonical_check_expression("state = 'x'", pg_side=False),
        "nested parenthesized text-only cast CHECK remains accepted",
    )

    # Parenthesized final numeric casts normalize numeric string values and
    # numeric literals just like direct string-literal chains.
    _assert_equal(
        _remove_pg_casts("('00123'::text)::numeric"),
        "123",
        "parenthesized text-to-numeric cast normalizes string value",
    )
    _assert_equal(
        _remove_pg_casts("(('00123')::int)::bigint"),
        "123",
        "nested parenthesized integer-to-bigint cast normalizes string value",
    )
    _assert_equal(
        _remove_pg_casts("(123)::numeric"),
        "123",
        "parenthesized numeric literal cast normalized",
    )
    for expression in (
        "(('00123'::text)::numeric)",
        "('00123'::text)::numeric",
        "((('00123'::text)::numeric))::numeric",
        "(('00123')::int)::bigint",
        "(123)::numeric",
        "('-00123'::text)::numeric",
    ):
        _assert_equal(
            normalize_default(expression, SQL_DIALECT_POSTGRES),
            "-123" if "-00123" in expression else "123",
            f"parenthesized final numeric cast default normalized: {expression}",
        )
    _assert_equal(
        canonical_check_expression(
            "CHECK ((v >= ('00123'::text)::numeric))", pg_side=True
        ),
        canonical_check_expression("v >= 123", pg_side=False),
        "live catalog deparsed parenthesized final numeric CHECK normalizes",
    )
    _assert_equal(
        canonical_check_expression(
            "(v >= ('00123'::text)::numeric)", pg_side=True
        ),
        "GTE(ID:v,NUM:123)",
        "parenthesized final numeric CHECK matches numeric literal",
    )

    # PostgreSQL 16 deparses unary-signed numeric defaults with whitespace
    # after the sign and optional parentheses; normalize them to the same
    # numeric literal as SQLite defaults.
    for pg_expression, sqlite_expression, expected in (
        ("(- 0.5)", "-0.5", "-0.5"),
        ("(- '123'::numeric)", "-123", "-123"),
        ("(+ '123'::numeric)", "123", "123"),
        ("(- ('00123'::text)::numeric)", "-123", "-123"),
        ("(-0.5::numeric)", "-0.5", "-0.5"),
        ("-('0.5'::numeric)", "-0.5", "-0.5"),
        ("+('00123'::numeric)", "123", "123"),
        ("-('00123'::text)::numeric", "-123", "-123"),
        ("(+ 1.5e2)", "150", "150"),
        ("-(0.5)", "-0.5", "-0.5"),
        ("-((0.5))", "-0.5", "-0.5"),
        ("- 0", "0", "0"),
    ):
        normalized_pg = normalize_default(pg_expression, SQL_DIALECT_POSTGRES)
        normalized_sqlite = normalize_default(sqlite_expression, SQL_DIALECT_SQLITE)
        _assert_equal(
            normalized_pg,
            expected,
            f"unary-signed PostgreSQL numeric default normalized: {pg_expression}",
        )
        _assert_equal(
            normalized_sqlite,
            expected,
            f"SQLite numeric default normalized: {sqlite_expression}",
        )
        _assert_equal(
            normalized_pg,
            normalized_sqlite,
            f"unary-signed PostgreSQL default matches SQLite numeric default: "
            f"{pg_expression}",
        )
    _assert_equal(
        _remove_pg_casts("((- ('00123'::text)::numeric)::numeric)"),
        "(-123)",
        "parenthesized unary-signed nested final numeric cast normalizes string value",
    )
    for expression, expected in (
        ("- foo", "- foo"),
        ("(- foo)", "- foo"),
        ("'- foo'", "'- foo'"),
        ("- (foo)", "- (foo)"),
    ):
        _assert_equal(
            normalize_default(expression, SQL_DIALECT_POSTGRES),
            expected,
            f"non-numeric unary-looking default remains accepted: {expression}",
        )

    # Compact unary-signed PostgreSQL expressions must not collapse adjacent
    # signs into a SQL comment or merge tokens after cast/parenthesis removal.
    for expression, expected in (
        ("-(- 123)::numeric", "123"),
        ("-(-0.5)::numeric", "0.5"),
        ("-(-19)::numeric", "19"),
        ("-'-123'::numeric", "123"),
        ("(-'-123'::numeric)", "123"),
        ("-((- 123)::numeric)::numeric", "123"),
        ("+(- 123)::numeric", "-123"),
        ("+(+ 123)::numeric", "123"),
    ):
        _assert_equal(
            normalize_default(expression, SQL_DIALECT_POSTGRES),
            expected,
            f"compact unary-signed PostgreSQL expression normalized: {expression}",
        )
    _assert_equal(
        _remove_pg_casts("-(- 123)::numeric"),
        "- -123",
        "compact nested unary signs retain a token separator",
    )
    _assert_equal(
        _remove_pg_casts("(-'-123'::numeric)"),
        "(- -123)",
        "parenthesized compact negative string cast retains token separator",
    )
    _assert_equal(
        _remove_pg_casts("x('00123'::text)::numeric"),
        "x 123",
        "identifier and normalized numeric token retain a separator",
    )
    _assert_equal(
        _remove_pg_casts("('00123'::text)::numeric.foo"),
        "123 .foo",
        "normalized numeric token and dot retain a separator",
    )
    for left, right, label in (
        ("-", "-123", "minus before negative numeric literal"),
        ("+", "-123", "plus before negative numeric literal"),
        ("+", "+123", "plus before positive numeric literal"),
        ("123", ".foo", "numeric before dot"),
        ("123", "x", "numeric before identifier"),
        ("foo", "123", "identifier before numeric"),
        (".", "5", "dot before numeric"),
        ("/", "*", "slash before star comment opener"),
        ("<", "=", "less-than before equals operator merge"),
        ("1", "e2", "numeric before exponent-like identifier"),
    ):
        _assert_true(
            _sql_boundary_needs_separator(left, right, SQL_DIALECT_POSTGRES),
            f"SQL token boundary separator required: {label}",
        )
    for operator in ("!=", "||", "%", "^", "@", "~", "!", "#", "&", "|", "?"):
        _assert_true(
            _sql_boundary_needs_separator(
                operator, "-123", SQL_DIALECT_POSTGRES
            ),
            f"PostgreSQL operator-character merge separated: {operator}",
        )
    for left, right, label in (
        ("foo", ".bar", "qualified identifier dot"),
        (":", "=", "assignment operator remains separate"),
        ("x", "-123", "identifier before sign-led numeric expression"),
    ):
        _assert_true(
            not _sql_boundary_needs_separator(left, right, SQL_DIALECT_POSTGRES),
            f"SQL token boundary remains unseparated: {label}",
        )

    # Normalized negative operands must be separated from every preceding
    # PostgreSQL operator-character token, even when the simplified checker
    # lexer splits the original multi-character operator.
    for expression, expected in (
        ("x!=(-123)::numeric", "x!= -123"),
        ("x||(-123)::numeric", "x|| -123"),
        ("5%(-2)::numeric", "5% -2"),
        ("5^(-2)::numeric", "5^ -2"),
        ("x@(-123)::numeric", "x@ -123"),
        ("x~(-123)::numeric", "x~ -123"),
        ("x!(-123)::numeric", "x! -123"),
        ("x#(-123)::numeric", "x# -123"),
        ("x&(-123)::numeric", "x& -123"),
        ("x|(-123)::numeric", "x| -123"),
        ("x?(-123)::numeric", "x? -123"),
    ):
        _assert_equal(
            _remove_pg_casts(expression),
            expected,
            f"PostgreSQL operator and normalized negative literal separated: "
            f"{expression}",
        )

    # Original contiguous custom operators remain one token; only newly
    # adjacent content after cast/parenthesis normalization is separated.
    for expression, expected, label in (
        ("x@+-y", "x@+-y", "original custom operator @+- preserved"),
        (
            "x@+-(-123)::numeric",
            "x@+- -123",
            "original custom operator preserved while normalized operand separated",
        ),
        ("x=>y", "x=>y", "original named-argument arrow operator preserved"),
        ("x->y", "x->y", "original arrow operator preserved"),
        ("foo.bar", "foo.bar", "qualified identifier preserved"),
    ):
        _assert_equal(
            _remove_pg_casts(expression),
            expected,
            label,
        )

    # Any parenthesized array cast on a string expression fails closed,
    # mirroring direct string-literal array cast rejection.
    for expression, label in (
        (
            "('00123'::text)::numeric[]",
            "parenthesized array cast on string expression fails closed",
        ),
        (
            "('{00123}'::text::numeric[])::text",
            "direct string numeric array cast chain fails closed",
        ),
        (
            "(('{00123}'::text)::numeric[])::text",
            "live catalog parenthesized numeric array default fails closed",
        ),
    ):
        _assert_raises_schema_error(
            lambda expression=expression: _remove_pg_casts(expression),
            label,
        )
    _assert_raises_schema_error(
        lambda: normalize_default(
            "(('{00123}'::text)::numeric[])::text", SQL_DIALECT_POSTGRES
        ),
        "live catalog numeric array default fails closed",
    )
    _assert_raises_schema_error(
        lambda: canonical_check_expression(
            "CHECK ((v <> (('{00123}'::text)::numeric[])::text))",
            pg_side=True,
        ),
        "live catalog numeric array CHECK fails closed",
    )

    # Deeply nested chains must remain polynomial after memoizing recursive
    # numeric-subtree scans.
    deep_text_cast = "'x'::text"
    for _ in range(50):
        deep_text_cast = f"({deep_text_cast})::text"
    _assert_equal(
        normalize_default(deep_text_cast, SQL_DIALECT_POSTGRES),
        "'x'",
        "deep nested text-only cast chain completes without exponential scan",
    )
    deep_numeric_cast = "'00123'::text"
    for _ in range(50):
        deep_numeric_cast = f"({deep_numeric_cast})::numeric"
    _assert_equal(
        normalize_default(deep_numeric_cast, SQL_DIALECT_POSTGRES),
        "123",
        "deep nested final numeric cast chain normalizes string value",
    )
    deep_numeric_to_text = "'00123'::numeric"
    for _ in range(50):
        deep_numeric_to_text = f"({deep_numeric_to_text})::text"
    _assert_raises_schema_error(
        lambda: normalize_default(deep_numeric_to_text, SQL_DIALECT_POSTGRES),
        "deep nested numeric-to-text cast chain fails closed without hang",
    )

    # Decimal normalization must not rely on the default Decimal precision.
    long_decimal_a = "0.123456789012345678901234567890123"
    long_decimal_b = "0.123456789012345678901234567890124"
    _assert_equal(
        _normalize_numeric_literal(long_decimal_a),
        long_decimal_a,
        "long decimal literal keeps all digits",
    )
    _assert_equal(
        _normalize_numeric_literal(long_decimal_b),
        long_decimal_b,
        "distinct long decimal literal keeps all digits",
    )
    _assert_true(
        _normalize_numeric_literal(long_decimal_a)
        != _normalize_numeric_literal(long_decimal_b),
        "distinct long decimal literals do not round to the same canonical value",
    )
    _assert_true(
        canonical_check_expression(f"CHECK (x >= {long_decimal_a})", pg_side=True)
        != canonical_check_expression(f"CHECK (x >= {long_decimal_b})", pg_side=True),
        "distinct long decimal CHECK literals remain distinct",
    )
    _assert_equal(
        normalize_default("E'123'::integer", SQL_DIALECT_POSTGRES),
        "E'123'",
        "E-prefixed numeric default preserves prefix and literal",
    )
    _assert_equal(
        normalize_default("E'it\\'s'::text", SQL_DIALECT_POSTGRES),
        "E'it\\'s'",
        "E-prefixed escaped-quote default preserved",
    )
    _assert_equal(
        _remove_pg_casts("B'1010'::text"),
        "B'1010'",
        "B-prefixed bit literal preserved",
    )
    _assert_equal(
        _remove_pg_casts("X'1F'::text"),
        "X'1F'",
        "X-prefixed hex literal preserved",
    )
    _assert_equal(
        _remove_pg_casts("U&'d\\0061t'::text"),
        "U&'d\\0061t'",
        "U&-prefixed unicode literal preserved",
    )
    _assert_raises_schema_error(
        lambda: _sql_lex("N'foo'", SQL_DIALECT_POSTGRES),
        "unknown prefixed literal fails closed",
    )
    _assert_raises_schema_error(
        lambda: _sql_lex("E'foo'", SQL_DIALECT_SQLITE),
        "PostgreSQL-only prefixed literal fails closed in SQLite dialect",
    )
    _assert_equal(
        canonical_check_expression("state = E'1'::integer", pg_side=True),
        "EQ(ID:state,LIT:E'1')",
        "CHECK E-prefixed numeric literal is not corrupted by cast removal",
    )
    _assert_equal(
        canonical_check_expression("state = E'it\\'s'::text", pg_side=True),
        "EQ(ID:state,LIT:E'it\\'s')",
        "CHECK E-prefixed escaped quote literal preserved",
    )
    _assert_equal(
        _strip_sql_comments(
            "SELECT 'a--b', 'c/*d*/e' -- real comment\n", SQL_DIALECT_POSTGRES
        ),
        "SELECT 'a--b', 'c/*d*/e'  \n",
        "comment stripping preserves literal comment markers",
    )
    _assert_equal(
        _strip_sql_comments(
            "SELECT E'it\\'s -- not comment', 'a--b' -- gone\n",
            SQL_DIALECT_POSTGRES,
        ),
        "SELECT E'it\\'s -- not comment', 'a--b'  \n",
        "comment stripping preserves backslash-escaped quote in E-string",
    )
    _assert_equal(
        _remove_pg_casts("E'foo::text'::text"),
        "E'foo::text'",
        "cast removal preserves E-string literal contents",
    )
    _assert_equal(
        _collapse_sql_whitespace(
            "SELECT /* outer /* inner */ outer */ 1", SQL_DIALECT_POSTGRES
        ),
        "SELECT 1",
        "PostgreSQL nested block comments consume nested delimiters",
    )
    _assert_equal(
        _collapse_sql_whitespace(
            "SELECT /* outer /* inner */ tail */ 1", SQL_DIALECT_SQLITE
        ),
        "SELECT tail */ 1",
        "SQLite block comments stop at the first closing delimiter",
    )
    _assert_raises_schema_error(
        lambda: _collapse_sql_whitespace("SELECT 1 /*", SQL_DIALECT_SQLITE),
        "unterminated SQLite block comment fails closed",
    )
    _assert_raises_schema_error(
        lambda: _collapse_sql_whitespace("SELECT 1 /* outer", SQL_DIALECT_POSTGRES),
        "unterminated PostgreSQL block comment fails closed",
    )
    _assert_equal(
        _collapse_sql_whitespace(
            "SELECT $$a  b$$, $tag$x$$y$tag$", SQL_DIALECT_POSTGRES
        ),
        "SELECT $$a  b$$, $tag$x$$y$tag$",
        "PostgreSQL dollar-quoted strings preserve contents verbatim",
    )
    _assert_equal(
        _remove_pg_casts("$$foo::text$$::text"),
        "$$foo::text$$",
        "cast removal preserves dollar-quoted string literal contents",
    )
    sqlite_bracket_tokens = _significant_sql_tokens(
        "[a,b'c1] [123,456] [strict] `match`", SQL_DIALECT_SQLITE
    )
    _assert_equal(
        [token.kind for token in sqlite_bracket_tokens],
        ["qident", "qident", "qident", "bqident"],
        "SQLite bracket identifiers with commas/quotes/digits are quoted identifiers",
    )
    _assert_equal(
        [token.text for token in sqlite_bracket_tokens],
        ["[a,b'c1]", "[123,456]", "[strict]", "`match`"],
        "SQLite bracket identifiers preserve their full text",
    )
    pg_subscript_tokens = _significant_sql_tokens(
        "value = arr[idx] AND other = arr2[1]", SQL_DIALECT_POSTGRES
    )
    _assert_equal(
        [token.text for token in pg_subscript_tokens if token.kind == "punct"],
        ["=", "[", "]", "=", "[", "]"],
        "PostgreSQL brackets are subscripts, not quoted identifiers",
    )
    _assert_equal(
        _collapse_sql_whitespace("a /* block */ b 'c  --  /* d */'", SQL_DIALECT_POSTGRES),
        "a b 'c  --  /* d */'",
        "whitespace collapsing preserves literal spacing and comments markers",
    )
    _assert_equal(
        _strip_outer_parens("(('a''))b'))", SQL_DIALECT_POSTGRES),
        "'a''))b'",
        "outer paren stripping skips doubled quotes",
    )
    _assert_equal(
        _strip_outer_parens("('foo)')", SQL_DIALECT_POSTGRES),
        "'foo)'",
        "outer paren stripping ignores parens inside literal",
    )
    _assert_equal(
        _strip_outer_parens("'foo(bar)'", SQL_DIALECT_POSTGRES),
        "'foo(bar)'",
        "outer paren stripping does not alter literal-only value",
    )
    literal_canonical = canonical_check_expression("state = 'foo::text'", pg_side=False)
    _assert_equal(
        literal_canonical,
        canonical_check_expression("((state)::text = 'foo::text'::text)", pg_side=True),
        "CHECK literal with :: matches after PG casts are stripped",
    )
    _assert_equal(
        literal_canonical,
        "EQ(ID:state,LIT:'foo::text')",
        "CHECK literal with :: is preserved exactly",
    )
    doubled_literal_canonical = canonical_check_expression(
        "state = 'it''s -- not /* comment */'", pg_side=False
    )
    _assert_equal(
        doubled_literal_canonical,
        canonical_check_expression(
            "CHECK (((state)::text = 'it''s -- not /* comment */'::text))",
            pg_side=True,
        ),
        "CHECK literal with doubled quotes and comment markers matches",
    )
    _assert_equal(
        doubled_literal_canonical,
        "EQ(ID:state,LIT:'it''s -- not /* comment */')",
        "CHECK doubled-quoted literal rendered intact",
    )
    _assert_raises_schema_error(
        lambda: canonical_sqlite_type("UNKNOWN_TYPE"),
        "unknown SQLite type fails closed",
    )
    _assert_raises_schema_error(
        lambda: canonical_postgres_type("custom_domain"),
        "unknown PostgreSQL type fails closed",
    )
    _assert_raises_schema_error(
        lambda: canonical_check_expression("state LIKE 'active%'", pg_side=False),
        "unsupported CHECK expression fails closed",
    )


def _test_comparator_fail_closed() -> None:
    base = _fixture_schema()
    identical = copy.deepcopy(base)
    _assert_equal(compare_schemas(base, identical), {}, "identical fixture schemas pass")

    cases: list[tuple[str, Callable[[dict[str, Any]], None], str]] = [
        (
            "missing column",
            lambda schema: schema["tables"]["children"]["columns"].pop("code"),
            "column:only_in_sqlite:children.code",
        ),
        (
            "extra column",
            lambda schema: schema["tables"]["children"]["columns"].__setitem__(
                "extra",
                {
                    "type": "text",
                    "raw_type": "TEXT",
                    "nullable": True,
                    "default": None,
                    "raw_default": None,
                },
            ),
            "column:only_in_postgresql:children.extra",
        ),
        (
            "column type",
            lambda schema: schema["tables"]["children"]["columns"]["code"].__setitem__(
                "type", "integer"
            ),
            "column_type:children.code",
        ),
        (
            "column nullability",
            lambda schema: schema["tables"]["children"]["columns"]["enabled"].__setitem__(
                "nullable", True
            ),
            "column_nullable:children.enabled",
        ),
        (
            "column default",
            lambda schema: schema["tables"]["children"]["columns"]["enabled"].__setitem__(
                "default", "0"
            ),
            "column_default:children.enabled",
        ),
        (
            "primary key",
            lambda schema: schema["tables"]["children"].__setitem__(
                "primary_key", ()
            ),
            "primary_key:children",
        ),
        (
            "unique constraint removed",
            lambda schema: schema["tables"]["children"]["unique_keys"].clear(),
            "unique:only_in_sqlite:children:parent_id,code:pred=-",
        ),
        (
            "non-unique index added",
            lambda schema: schema["tables"]["children"]["indexes"].add(
                (("enabled",), None)
            ),
            "index:only_in_postgresql:children:enabled:pred=-",
        ),
        (
            "foreign key removed",
            lambda schema: schema["tables"]["children"]["foreign_keys"].clear(),
            "foreign_key:only_in_sqlite:children:parent_id->parents.id",
        ),
        (
            "foreign key action",
            lambda schema: schema["tables"]["children"]["foreign_keys"].__iter__(),
            "foreign_key:actions:children:parent_id->parents.id",
        ),
        (
            "check constraint changed",
            lambda schema: schema["tables"]["children"]["checks"].add(
                "GTE(ID:enabled,NUM:1)"
            ),
            "check:postgres_only:children:GTE(ID:enabled,NUM:1)",
        ),
        (
            "table missing",
            lambda schema: schema["tables"].pop("parents"),
            "table:only_in_sqlite:parents",
        ),
    ]
    # Replace the foreign-key action case with a real replacement rather than
    # a no-op lambda iteration.
    cases[9] = (
        "foreign key action",
        lambda schema: schema["tables"]["children"].__setitem__(
            "foreign_keys",
            {(("parent_id",), "parents", ("id",), "NO ACTION", "NO ACTION")},
        ),
        "foreign_key:actions:children:parent_id->parents.id",
    )

    for label, mutate, expected_key in cases:
        mutated = copy.deepcopy(base)
        mutate(mutated)
        findings = compare_schemas(base, mutated)
        _assert_true(
            expected_key in findings,
            f"{label} produced expected finding {expected_key!r} (got {sorted(findings)})",
        )
        unapproved, stale = evaluate_findings(findings, {})
        _assert_true(unapproved == sorted(findings), f"{label} fails with empty allow-list")
        _assert_equal(stale, [], f"{label} has no stale entries")
        allowed = _mutation_allowlist_entry(expected_key)
        unapproved, stale = evaluate_findings(findings, allowed)
        if set(findings) == {expected_key}:
            _assert_equal(unapproved, [], f"{label} passes when exact key allow-listed")
            _assert_equal(stale, [], f"{label} no stale key when allow-listed")

        fake_key = "column:only_in_postgresql:children.not_real"
        stale_unapproved, stale_keys = evaluate_findings(
            findings, {**allowed, **_mutation_allowlist_entry(fake_key)}
        )
        _assert_true(fake_key in stale_keys, f"{label} detects stale allow-list entry")

    # A stale allow-list entry on a completely matching schema fails.
    _assert_equal(
        evaluate_findings(
            {},
            _mutation_allowlist_entry("column:only_in_postgresql:children.stale"),
        ),
        ([], ["column:only_in_postgresql:children.stale"]),
        "stale allow-list entry fails on clean schema",
    )


def _test_sqlite_fixture_extraction() -> None:
    conn = sqlite3.connect(":memory:")
    try:
        conn.executescript(
            """
            CREATE TABLE parents (
                id TEXT PRIMARY KEY NOT NULL
            );
            CREATE TABLE children (
                id TEXT PRIMARY KEY NOT NULL,
                parent_id TEXT NOT NULL REFERENCES parents(id) ON DELETE CASCADE,
                code TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                UNIQUE (parent_id, code)
            );
            CREATE INDEX children_enabled_idx ON children(enabled) WHERE enabled = 1;
            CREATE UNIQUE INDEX children_active_code_idx
                ON children(parent_id, code) WHERE code <> 'deleted';
            """
        )
        schema = extract_sqlite_schema_from_connection(conn)
        children = schema["tables"]["children"]
        _assert_equal(
            children["columns"]["parent_id"]["nullable"], False, "SQLite column not null"
        )
        _assert_equal(
            children["columns"]["created_at"]["default"],
            "current_timestamp",
            "SQLite timestamp default normalized",
        )
        _assert_true(
            (("parent_id",), "parents", ("id",), "NO ACTION", "CASCADE")
            in children["foreign_keys"],
            "SQLite FK extracted with action and referenced PK",
        )
        _assert_true(
            (("parent_id", "code"), None) in children["unique_keys"],
            "SQLite unique constraint extracted",
        )
        _assert_true(
            (("enabled",), "EQ(ID:enabled,NUM:1)") in children["indexes"],
            "SQLite partial index predicate extracted",
        )
        _assert_true(
            ("IN(ID:enabled,[NUM:0,NUM:1])") in children["checks"],
            "SQLite CHECK extracted",
        )
    finally:
        conn.close()

    _assert_equal(
        _extract_sqlite_checks(
            "CREATE TABLE t (x TEXT DEFAULT 'CHECK (x = 1)')"
        ),
        [],
        "CHECK text inside default string literal is not extracted",
    )
    _assert_equal(
        _extract_sqlite_checks('CREATE TABLE t ("CHECK (" TEXT)'),
        [],
        "CHECK text inside quoted identifier is not extracted",
    )
    _assert_equal(
        _extract_sqlite_checks(
            "CREATE TABLE t (x TEXT DEFAULT 'CHECK (x = 1)', CHECK (x <> ''))"
        ),
        ["x <> ''"],
        "real CHECK alongside string decoy is extracted",
    )
    decoy_conn = sqlite3.connect(":memory:")
    try:
        decoy_conn.executescript(
            """
            CREATE TABLE decoys (
                x TEXT DEFAULT 'CHECK (x = 1)',
                "CHECK (" TEXT
            );
            CREATE TABLE real_checks (
                x TEXT CHECK (x <> '')
            );
            """
        )
        decoy_schema = extract_sqlite_schema_from_connection(decoy_conn)
        _assert_equal(
            decoy_schema["tables"]["decoys"]["checks"],
            set(),
            "SQLite schema extraction ignores literal/quoted CHECK decoys",
        )
        _assert_true(
            "NE(ID:x,LIT:'')" in decoy_schema["tables"]["real_checks"]["checks"],
            "SQLite schema extraction still finds real CHECK",
        )
    finally:
        decoy_conn.close()


def _test_unsupported_attributes_fail_closed() -> None:
    sqlite_rejections = [
        (
            "SQLite column COLLATE",
            "CREATE TABLE t (id TEXT PRIMARY KEY, value TEXT COLLATE NOCASE);",
        ),
        (
            "SQLite foreign-key MATCH FULL",
            "CREATE TABLE p (id TEXT PRIMARY KEY); "
            "CREATE TABLE c (id TEXT, pid TEXT REFERENCES p(id) MATCH FULL);",
        ),
        (
            "SQLite foreign-key MATCH FOO",
            "CREATE TABLE p (id TEXT PRIMARY KEY); "
            "CREATE TABLE c (id TEXT, pid TEXT REFERENCES p(id) MATCH FOO);",
        ),
        (
            "SQLite foreign-key quoted MATCH FOO",
            "CREATE TABLE p (id TEXT PRIMARY KEY); "
            "CREATE TABLE c (id TEXT, pid TEXT REFERENCES p(id) MATCH 'FOO');",
        ),
        (
            "SQLite deferrable foreign key",
            "CREATE TABLE p (id TEXT PRIMARY KEY); "
            "CREATE TABLE c (id TEXT, pid TEXT REFERENCES p(id) "
            "DEFERRABLE INITIALLY DEFERRED);",
        ),
        (
            "SQLite DESC index",
            "CREATE TABLE t (id TEXT PRIMARY KEY, value TEXT); "
            "CREATE INDEX t_desc_idx ON t(value DESC);",
        ),
        (
            "SQLite collated index",
            "CREATE TABLE t (id TEXT PRIMARY KEY, value TEXT); "
            "CREATE INDEX t_nocase_idx ON t(value COLLATE NOCASE);",
        ),
        (
            "SQLite DESC primary key",
            "CREATE TABLE t (id TEXT, value TEXT, PRIMARY KEY(id DESC));",
        ),
        (
            "SQLite collated primary key",
            "CREATE TABLE t (id TEXT, value TEXT, PRIMARY KEY(value COLLATE NOCASE));",
        ),
        (
            "SQLite generated column",
            "CREATE TABLE t (id TEXT PRIMARY KEY, value TEXT, "
            "derived TEXT GENERATED ALWAYS AS (value || 'x') STORED);",
        ),
        (
            "SQLite AUTOINCREMENT",
            "CREATE TABLE t (id INTEGER PRIMARY KEY AUTOINCREMENT);",
        ),
        (
            "SQLite WITHOUT ROWID",
            "CREATE TABLE t (id TEXT PRIMARY KEY) WITHOUT ROWID;",
        ),
        (
            "SQLite STRICT table",
            "CREATE TABLE t (id TEXT PRIMARY KEY) STRICT;",
        ),
    ]
    for label, script in sqlite_rejections:
        conn = sqlite3.connect(":memory:")
        try:
            conn.executescript(script)
            _assert_raises_schema_error(
                lambda conn=conn: extract_sqlite_schema_from_connection(conn),
                label,
            )
        finally:
            conn.close()

    _assert_raises_schema_error(
        lambda: _validate_sqlite_table_attributes(
            "t", "CREATE TABLE t (id TEXT UNIQUE DEFERRABLE)"
        ),
        "SQLite unique DEFERRABLE rejected",
    )
    _assert_raises_schema_error(
        lambda: _validate_sqlite_table_attributes(
            "t", "CREATE TABLE t (id TEXT CHECK (id <> '') NOT VALID)"
        ),
        "SQLite CHECK NOT VALID rejected",
    )
    _assert_raises_schema_error(
        lambda: _validate_sqlite_table_attributes(
            "t", "CREATE TABLE t (id TEXT, CHECK (id <> '') NO INHERIT)"
        ),
        "SQLite CHECK NO INHERIT rejected",
    )
    _assert_raises_schema_error(
        lambda: _validate_sqlite_table_attributes(
            "t", "CREATE TABLE t (id TEXT UNIQUE ON CONFLICT REPLACE)"
        ),
        "SQLite ON CONFLICT rejected",
    )
    # Identifiers/expressions named like attributes are valid when they are not
    # in a SQLite table-option or constraint-attribute position.
    strict_conn = sqlite3.connect(":memory:")
    try:
        strict_conn.executescript(
            """
            CREATE TABLE strict_identifiers (
                strict TEXT NOT NULL,
                value TEXT NOT NULL CHECK (strict <> '' AND value <> 'strict')
            );
            CREATE INDEX strict_idx ON strict_identifiers(strict)
                WHERE strict <> '';
            CREATE TABLE constraint_identifiers (
                id INTEGER PRIMARY KEY,
                "constraint" TEXT
            );
            """
        )
        strict_schema = extract_sqlite_schema_from_connection(strict_conn)
        _assert_true(
            "strict_identifiers" in strict_schema["tables"],
            "SQLite column/expression named strict is accepted",
        )
        _assert_true(
            "constraint" in strict_schema["tables"]["constraint_identifiers"]["columns"],
            "SQLite quoted column named constraint is accepted",
        )
    finally:
        strict_conn.close()
    _validate_sqlite_table_attributes(
        "t", "CREATE TABLE t (id INTEGER PRIMARY KEY, constraint TEXT)"
    )
    _assert_true(
        True,
        "SQLite leading CONSTRAINT token without constraint keyword is treated as column name",
    )
    _assert_raises_schema_error(
        lambda: _validate_sqlite_index_attributes(
            "t",
            "i",
            "CREATE INDEX i ON t(value NULLS FIRST)",
            [(0, 0, "value", 0, "BINARY", 1)],
        ),
        "SQLite explicit NULLS ordering rejected",
    )

    valid_index = {
        "table_name": "t",
        "index_name": "idx",
        "is_valid": True,
        "has_expressions": False,
        "has_included_columns": False,
        "nulls_not_distinct": False,
        "access_method": "btree",
        "has_nondefault_sort_or_nulls": False,
        "has_nondefault_opclass": False,
        "has_nondefault_collation": False,
        "is_immediate": True,
        "columns": "a",
    }
    _validate_postgres_index_attributes(valid_index)
    for field, value, label in (
        ("has_nondefault_sort_or_nulls", True, "PostgreSQL index sort/NULLS ordering"),
        ("has_nondefault_opclass", True, "PostgreSQL index opclass"),
        ("has_nondefault_collation", True, "PostgreSQL index collation"),
        ("is_immediate", False, "PostgreSQL non-immediate index"),
        ("nulls_not_distinct", True, "PostgreSQL NULLS NOT DISTINCT index"),
        ("access_method", "hash", "PostgreSQL non-btree index"),
    ):
        row = {**valid_index, field: value}
        _assert_raises_schema_error(
            lambda row=row: _validate_postgres_index_attributes(row),
            label,
        )

    valid_fk = {
        "table_name": "t",
        "constraint_name": "fk",
        "match_type": "s",
        "deferrable": False,
        "deferred": False,
        "has_delete_set_columns": False,
        "has_update_set_columns": False,
    }
    _validate_postgres_foreign_key_attributes(valid_fk)
    for field, value, label in (
        ("match_type", "f", "PostgreSQL FK MATCH FULL"),
        ("match_type", "p", "PostgreSQL FK MATCH PARTIAL"),
        ("deferrable", True, "PostgreSQL deferrable FK"),
        ("deferred", True, "PostgreSQL initially deferred FK"),
        ("has_delete_set_columns", True, "PostgreSQL FK ON DELETE column list"),
        ("has_update_set_columns", True, "PostgreSQL FK ON UPDATE column list"),
    ):
        row = {**valid_fk, field: value}
        _assert_raises_schema_error(
            lambda row=row: _validate_postgres_foreign_key_attributes(row),
            label,
        )

    valid_constraint = {
        "table_name": "t",
        "constraint_name": "c",
        "constraint_type": "u",
        "validated": True,
        "no_inherit": False,
        "deferrable": False,
        "deferred": False,
    }
    _validate_postgres_constraint_attributes(valid_constraint)
    for field, value, label in (
        ("validated", False, "PostgreSQL NOT VALID constraint"),
        ("deferrable", True, "PostgreSQL deferrable unique constraint"),
        ("deferred", True, "PostgreSQL initially deferred unique constraint"),
    ):
        row = {**valid_constraint, field: value}
        _assert_raises_schema_error(
            lambda row=row: _validate_postgres_constraint_attributes(row),
            label,
        )
    _assert_raises_schema_error(
        lambda: _validate_postgres_constraint_attributes(
            {**valid_constraint, "constraint_type": "c", "no_inherit": True}
        ),
        "PostgreSQL NO INHERIT CHECK",
    )


def _test_allowlist_validation() -> None:
    valid_entries = {
        "schema_version": 1,
        "entries": [
            {
                "key": "check:sqlite_only:fixture:IN(ID:enabled,[NUM:0,NUM:1])",
                "classification": CLASS_DIALECT,
                "rationale": "self-test dialect rationale",
            },
            {
                "key": "column:only_in_postgresql:fixture.extra",
                "classification": CLASS_GAP,
                "rationale": "self-test known gap",
                "follow_up": "self-test follow-up",
            },
        ],
    }
    with tempfile.TemporaryDirectory(prefix="o3k-schema-parity-allowlist-") as tmp:
        path = Path(tmp) / "allowlist.json"

        def write_payload(payload: Any) -> Path:
            path.write_text(json.dumps(payload), encoding="utf-8")
            return path

        loaded = load_allowlist(write_payload(valid_entries))
        _assert_equal(len(loaded), 2, "valid allow-list loads both entries")
        _assert_equal(
            loaded["column:only_in_postgresql:fixture.extra"]["classification"],
            CLASS_GAP,
            "known gap classification preserved",
        )

        invalid_payloads: list[tuple[str, Any]] = [
            (
                "duplicate allow-list key",
                {
                    "schema_version": 1,
                    "entries": [valid_entries["entries"][0], valid_entries["entries"][0]],
                },
            ),
            (
                "unknown allow-list field",
                {
                    "schema_version": 1,
                    "entries": [{**valid_entries["entries"][0], "extra": True}],
                },
            ),
            (
                "invalid classification",
                {
                    "schema_version": 1,
                    "entries": [
                        {
                            **valid_entries["entries"][0],
                            "classification": "accepted_for_now",
                        }
                    ],
                },
            ),
            (
                "non-string classification",
                {
                    "schema_version": 1,
                    "entries": [
                        {
                            **valid_entries["entries"][0],
                            "classification": [],
                        }
                    ],
                },
            ),
            (
                "whitespace-only allow-list key",
                {
                    "schema_version": 1,
                    "entries": [{**valid_entries["entries"][0], "key": "   "}],
                },
            ),
            (
                "missing rationale",
                {
                    "schema_version": 1,
                    "entries": [{**valid_entries["entries"][0], "rationale": " "}],
                },
            ),
            (
                "known gap missing follow_up",
                {
                    "schema_version": 1,
                    "entries": [{**valid_entries["entries"][1], "follow_up": ""}],
                },
            ),
            (
                "unsupported schema_version",
                {"schema_version": 2, "entries": []},
            ),
            (
                "boolean schema_version",
                {"schema_version": True, "entries": []},
            ),
            (
                "floating-point schema_version",
                {"schema_version": 1.0, "entries": []},
            ),
            (
                "unknown top-level field",
                {"schema_version": 1, "entries": [], "notes": "not allowed"},
            ),
            (
                "non-object top-level JSON",
                [],
            ),
        ]
        for label, payload in invalid_payloads:
            candidate = write_payload(payload)
            _assert_raises_schema_error(
                lambda candidate=candidate: load_allowlist(candidate), label
            )

        path.write_text("{not valid json", encoding="utf-8")
        _assert_raises_schema_error(
            lambda: load_allowlist(path), "malformed allow-list JSON fails closed"
        )
        path.write_text(
            '{"schema_version": 1, "schema_version": 1, "entries": []}',
            encoding="utf-8",
        )
        _assert_raises_schema_error(
            lambda: load_allowlist(path),
            "duplicate top-level JSON object key fails closed",
        )
        path.write_text(
            '{"schema_version": 1, "entries": ['
            '{"key": "a", "key": "b", '
            '"classification": "intended_dialect_difference", '
            '"rationale": "r"}]}',
            encoding="utf-8",
        )
        _assert_raises_schema_error(
            lambda: load_allowlist(path),
            "duplicate entry JSON object key fails closed",
        )
        _assert_raises_schema_error(
            lambda: load_allowlist(Path(tmp) / "missing.json"),
            "missing allow-list file fails closed",
        )


def _fixture_migration_sql(check_expression: str = "enabled >= 0") -> str:
    return f"""
CREATE TABLE parents (
    id TEXT PRIMARY KEY NOT NULL
);
CREATE TABLE children (
    id TEXT PRIMARY KEY NOT NULL,
    parent_id TEXT NOT NULL REFERENCES parents(id) ON DELETE CASCADE,
    code TEXT,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK ({check_expression}),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (parent_id, code)
);
CREATE INDEX children_parent_idx ON children(parent_id);
"""


def _test_injected_migration_mismatch() -> None:
    """Prove fail-closed behavior on mismatched migration SQL without PostgreSQL."""
    expected = _fixture_schema()
    with tempfile.TemporaryDirectory(prefix="o3k-schema-parity-migration-") as tmp:
        root = Path(tmp)

        def schema_from_migrations(name: str, files: list[tuple[str, str]]) -> dict[str, Any]:
            migration_dir = root / name
            migration_dir.mkdir()
            for filename, sql in files:
                (migration_dir / filename).write_text(sql, encoding="utf-8")
            database = root / f"{name}.sqlite"
            apply_sqlite_migrations(database, migration_dir)
            return extract_sqlite_schema(database)

        matching = schema_from_migrations(
            "matching", [("0001_fixture.sql", _fixture_migration_sql())]
        )
        _assert_equal(
            compare_schemas(matching, expected),
            {},
            "synthetic SQLite migration fixture matches expected normalized catalog",
        )

        injected_column_schema = schema_from_migrations(
            "injected-column",
            [
                ("0001_fixture.sql", _fixture_migration_sql()),
                (
                    "0002_injected_column.sql",
                    "ALTER TABLE children ADD COLUMN unexpected_column TEXT;\n",
                ),
            ],
        )
        column_findings = compare_schemas(injected_column_schema, expected)
        column_key = "column:only_in_sqlite:children.unexpected_column"
        _assert_true(
            column_key in column_findings,
            f"injected migration column mismatch detected (got {sorted(column_findings)})",
        )
        unapproved, _ = evaluate_findings(column_findings, {})
        _assert_true(
            column_key in unapproved,
            "injected migration column mismatch fails with empty allow-list",
        )

        injected_check_schema = schema_from_migrations(
            "injected-check",
            [("0001_fixture.sql", _fixture_migration_sql("enabled >= 1"))],
        )
        check_findings = compare_schemas(injected_check_schema, expected)
        check_keys = {
            "check:sqlite_only:children:GTE(ID:enabled,NUM:1)",
            "check:postgres_only:children:GTE(ID:enabled,NUM:0)",
        }
        for key in sorted(check_keys):
            _assert_true(
                key in check_findings,
                f"injected migration CHECK mismatch detected {key!r} "
                f"(got {sorted(check_findings)})",
            )
        unapproved, _ = evaluate_findings(check_findings, {})
        _assert_true(
            check_keys.issubset(unapproved),
            "injected migration CHECK mismatch fails with empty allow-list",
        )

        if DEFAULT_ALLOWLIST.is_file():
            production_allowlist = load_allowlist(DEFAULT_ALLOWLIST)
            unapproved_columns, _ = evaluate_findings(
                column_findings, production_allowlist
            )
            _assert_true(
                column_key in unapproved_columns,
                "production allow-list does not hide injected column mismatch",
            )
            unapproved_checks, _ = evaluate_findings(
                check_findings, production_allowlist
            )
            _assert_true(
                check_keys.issubset(unapproved_checks),
                "production allow-list does not hide injected CHECK mismatch",
            )

        bad_dir = root / "malformed"
        bad_dir.mkdir()
        (bad_dir / "0001_bad.sql").write_text(
            "CREATE TABLE broken (\n", encoding="utf-8"
        )
        _assert_raises_schema_error(
            lambda: apply_sqlite_migrations(root / "malformed.sqlite", bad_dir),
            "malformed migration SQL fails closed",
        )


def _test_real_sqlite_migration_extraction() -> None:
    if not DEFAULT_SQLITE_MIGRATIONS.is_dir():
        return
    with tempfile.TemporaryDirectory(prefix="o3k-schema-parity-selftest-") as tmp:
        path = Path(tmp) / "store.sqlite"
        apply_sqlite_migrations(path, DEFAULT_SQLITE_MIGRATIONS)
        schema = extract_sqlite_schema(path)
    tables = schema["tables"]
    _assert_true("operations" in tables and "resources" in tables, "real SQLite migrations applied")
    _assert_true(
        all(fk[2] != "resources" for fk in tables["operations"]["foreign_keys"]),
        "SQLite runtime rebuild removed generic operations FK",
    )
    _assert_equal(
        tables["operations"]["primary_key"],
        ("id",),
        "SQLite runtime schema has operations primary key",
    )


def _normalize_runtime_schema_sql(sql: str) -> str:
    collapsed = _collapse_sql_whitespace(sql, SQL_DIALECT_SQLITE)
    collapsed = re.sub(
        r"^(CREATE\s+(?:TABLE|INDEX|TRIGGER))\s+IF\s+NOT\s+EXISTS\s+",
        r"\1 ",
        collapsed,
        flags=re.I,
    )
    return collapsed.rstrip(";").strip()


def _test_runtime_schema_mirror() -> None:
    if not RUNTIME_SCHEMA_SOURCE.is_file():
        raise AssertionError(
            f"self-test failed: runtime schema source missing: {RUNTIME_SCHEMA_SOURCE}"
        )
    source = RUNTIME_SCHEMA_SOURCE.read_text(encoding="utf-8")
    match = re.search(
        r"pub\(super\) async fn migrate_operation_resource_scope\b.*?"
        r"(?=\n///|\n#\[|\npub\()",
        source,
        re.S,
    )
    if not match:
        raise AssertionError(
            "self-test failed: migrate_operation_resource_scope not found in core.rs"
        )
    fragment = match.group(0)
    candidates = re.findall(r'r#"(.*?)"#', fragment, re.S)
    candidates.extend(re.findall(r'"((?:\\.|[^"\\])*)"', fragment))
    rust_create_statements = {
        _normalize_runtime_schema_sql(candidate)
        for candidate in candidates
        if candidate.lstrip().lower().startswith("create ")
    }
    expected_statements = {
        _normalize_runtime_schema_sql(statement)
        for statement in SQLITE_RUNTIME_SCHEMA_STATEMENTS
    }
    _assert_equal(
        rust_create_statements,
        expected_statements,
        "runtime operations rebuild/triggers mirror matches core.rs CREATE statements",
    )


def run_self_test() -> int:
    _test_normalization()
    _test_comparator_fail_closed()
    _test_allowlist_validation()
    _test_sqlite_fixture_extraction()
    _test_unsupported_attributes_fail_closed()
    _test_injected_migration_mismatch()
    _test_real_sqlite_migration_extraction()
    _test_runtime_schema_mirror()
    print(
        "Store schema parity self-test PASS: normalization, quote-aware SQL literals, "
        "fail-closed column/constraint/index/check/table mutations, unsupported attribute "
        "rejection, allow-list validation, deliberately mismatched migration fixtures, stale "
        "allow-list detection, SQLite extraction, and runtime schema mirror drift verified "
        "without PostgreSQL."
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true", help="run fixture-based fail-closed self-test without PostgreSQL")
    parser.add_argument(
        "--sqlite-migrations-dir",
        default=str(DEFAULT_SQLITE_MIGRATIONS),
        help="SQLite migration directory",
    )
    parser.add_argument(
        "--postgres-migrations-dir",
        default=str(DEFAULT_POSTGRES_MIGRATIONS),
        help="PostgreSQL migration directory",
    )
    parser.add_argument(
        "--allowlist",
        default=str(DEFAULT_ALLOWLIST),
        help="schema parity allow-list JSON",
    )
    parser.add_argument(
        "--postgres-admin-url",
        default=None,
        help=(
            "PostgreSQL URL for an existing database used only to CREATE/DROP a disposable "
            "comparison database (default: O3K_SCHEMA_PARITY_ADMIN_URL, O3K_DATABASE_URL, "
            "or postgresql:///postgres)"
        ),
    )
    args = parser.parse_args()
    try:
        if args.self_test:
            return run_self_test()
        return _run_live_check(args)
    except SchemaParityError as error:
        print(f"store schema parity error: {error}", file=sys.stderr)
        return 2
    except AssertionError as error:
        print(str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

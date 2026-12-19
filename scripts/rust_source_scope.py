"""Classify Rust source lines that are excluded from production builds."""

import re
from pathlib import Path

# An `r` that does not open a raw string is ordinary code, so it does not
# end the run (identifiers such as `return` or `Err` stay on the fast path).
_PLAIN_CODE_RUN = re.compile(r"(?:[^/'\"r]|r(?!#*\"))+")
_CHAR_LITERAL = re.compile(r"'(?:\\.|[^'\\\n])'")
_RAW_STRING_OPEN = re.compile(r'r(#+)?"')


class RustLexState:
    """Small Rust-aware lexer for cfg(test) item and module scope tracking."""

    def __init__(self):
        self.block_comment_depth = 0
        self.quote = None
        self.raw_hashes = None

    def code(self, line):
        # Fast path: outside any comment/string, a line without quote or
        # comment characters is all code.  Most lines take this path.
        if (
            not self.block_comment_depth
            and self.quote is None
            and self.raw_hashes is None
            and '"' not in line
            and "'" not in line
            and "/" not in line
        ):
            return line
        output = []
        i = 0
        while i < len(line):
            if self.block_comment_depth:
                if line.startswith("/*", i):
                    self.block_comment_depth += 1
                    i += 2
                elif line.startswith("*/", i):
                    self.block_comment_depth -= 1
                    i += 2
                else:
                    i += 1
                continue
            if self.raw_hashes is not None:
                terminator = '"' + ("#" * self.raw_hashes)
                if line.startswith(terminator, i):
                    output.append(terminator)
                    i += len(terminator)
                    self.raw_hashes = None
                else:
                    i += 1
                continue
            if self.quote is not None:
                if line[i] == "\\":
                    i += 2
                elif line[i] == self.quote:
                    self.quote = None
                    i += 1
                else:
                    i += 1
                continue
            # Copy ordinary code up to the next character that can open a
            # comment, string, char literal or raw string.
            plain = _PLAIN_CODE_RUN.match(line, i)
            if plain:
                output.append(plain.group(0))
                i = plain.end()
                continue
            if line.startswith("//", i):
                break
            if line.startswith("/*", i):
                self.block_comment_depth = 1
                i += 2
                continue
            if line[i] == "'" and not _CHAR_LITERAL.match(line, i):
                output.append(line[i])
                i += 1
                continue
            if line[i] in ('"', "'"):
                self.quote = line[i]
                i += 1
                continue
            if line[i] == "r":
                match = _RAW_STRING_OPEN.match(line, i)
                if match:
                    self.raw_hashes = len(match.group(1) or "")
                    i += len(match.group(0))
                    continue
            output.append(line[i])
            i += 1
        return "".join(output)


def rust_comments(lines):
    """Return comment text per 1-based line, ignoring strings/comments state.

    Only real Rust comments are returned. Line, block, and nested block
    comments are captured; string, raw string, byte/raw-byte string, and char
    literal contents are skipped. Each value is the concatenated comment text
    that appears on that source line.
    """
    comments = {}
    block_comment_depth = 0
    quote = None
    raw_hashes = None

    def record(line_number, text):
        if text:
            comments[line_number] = comments.get(line_number, "") + text

    for line_number, line in enumerate(lines, 1):
        text = []
        i = 0
        while i < len(line):
            if block_comment_depth:
                if line.startswith("/*", i):
                    block_comment_depth += 1
                    text.append("/*")
                    i += 2
                elif line.startswith("*/", i):
                    block_comment_depth -= 1
                    text.append("*/")
                    i += 2
                else:
                    text.append(line[i])
                    i += 1
                continue
            if raw_hashes is not None:
                terminator = '"' + ("#" * raw_hashes)
                if line.startswith(terminator, i):
                    raw_hashes = None
                    i += len(terminator)
                else:
                    i += 1
                continue
            if quote is not None:
                if line[i] == "\\":
                    i += 2
                elif line[i] == quote:
                    quote = None
                    i += 1
                else:
                    i += 1
                continue
            if line.startswith("//", i):
                text.append(line[i:])
                break
            if line.startswith("/*", i):
                block_comment_depth = 1
                text.append("/*")
                i += 2
                continue
            char_literal = _CHAR_LITERAL.match(line, i)
            if char_literal:
                i = char_literal.end()
                continue
            if line[i] == '"':
                quote = '"'
                i += 1
                continue
            if line[i] == "'":
                # A lifetime or unmatched quote is ordinary code; only a
                # complete char literal is skipped above.
                i += 1
                continue
            if line[i] == "r":
                match = _RAW_STRING_OPEN.match(line, i)
                if match:
                    raw_hashes = len(match.group(1) or "")
                    i = len(match.group(0)) + i
                    continue
            i += 1
        record(line_number, "".join(text))
    return comments


def is_test_only_cfg(attribute):
    inner = attribute[len("#[cfg("):-2].replace(" ", "")
    if inner == "test":
        return True
    return inner.startswith("all(") and re.search(r"(?:all\(|,)test(?:,|\))", inner) is not None


def _is_test_attribute(line):
    stripped = line.strip()
    return (
        stripped.startswith("#[cfg(")
        and stripped.endswith(")]")
        and is_test_only_cfg(stripped)
    )


def classify_rust_lines(lines, dedicated_test=False):
    """Return a bool per line indicating whether it is test-only Rust code."""
    if dedicated_test:
        return [True] * len(lines)

    lexer = RustLexState()
    brace_depth = 0
    test_modules = []
    test_item = None
    pending_test = False
    classified = []
    for line in lines:
        code = lexer.code(line)
        stripped = code.strip()
        is_attribute = stripped.startswith("#[") and stripped.endswith("]")
        if _is_test_attribute(stripped):
            pending_test = True
            classified.append(True)
            continue
        if pending_test and (not stripped or is_attribute):
            classified.append(True)
            continue

        active_test = bool(test_modules) or test_item is not None
        if pending_test and stripped:
            if re.search(r"\bmod\b", stripped) and "{" in stripped:
                test_modules.append({"open_depth": brace_depth + 1})
            else:
                test_item = {"opened": False}
            active_test = True
            pending_test = False
        classified.append(active_test)

        opens = code.count("{")
        closes = code.count("}")
        if test_item is not None:
            if not test_item["opened"] and opens:
                test_item["opened"] = True
                test_item["body_depth"] = brace_depth + 1
            if ";" in code and not test_item["opened"]:
                test_item = None
        brace_depth += opens - closes
        if test_item is not None and test_item["opened"] and brace_depth < test_item["body_depth"]:
            test_item = None
        while test_modules and brace_depth < test_modules[-1]["open_depth"]:
            test_modules.pop()
    return classified


def is_non_production_path(path):
    """Return whether a Rust path is test-only, an example, or conformance.

    This is the single production/test scope predicate shared by the
    maintainability inventory and the architecture guards.
    """
    path = Path(path)
    if any(part in ("tests", "examples", "conformance") for part in path.parts):
        return True
    return path.name == "tests.rs" or path.name.endswith("_tests.rs")


def is_dedicated_test_file(path):
    """Backward-compatible alias for the shared non-production path predicate."""
    return is_non_production_path(path)

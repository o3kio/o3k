#!/usr/bin/env python3
"""Check tests/ and scripts/ classification inventory.

The manifest classifies every repository entry under ``tests/`` and
``scripts/`` as active-CI, evidence-only, or historical:

- ``active-ci`` is derived deterministically from path references in
  ``.github/workflows`` and transitive references/imports from those files.
- ``evidence-only`` and ``historical`` entries are explicit in the manifest and
  must include a reason. They must not also be active-CI.

Supported active-CI derivation mechanisms:

- explicit repository-root path references to an existing file (for example
  ``tests/foo.sh`` or ``scripts/bar.py``) in executable workflow/shell
  commands, shell assignments, and explicit Python file data references;
- relative references to an existing file from the referencing file, including
  ``$(dirname "$0")/name`` and ``$VAR/name`` forms;
- shell ``for VAR in ...; do ... "$VAR" ... done`` loops when the body invokes
  the variable, with literal items resolved relative to the loop prefix
  (``tests/$VAR`` or ``scripts/$VAR``) or referencing directory;
- shell globs in real command/loop contexts (for example ``tests/*.sh`` or
  ``cp tests/dir/*.tf dest/``), expanded only to matching repository files;
- Python imports and AST-visible path joins/file references, including chained
  ``Path(...) / "literal" / "file"`` expressions whose left operand is a path
  expression and whose resolved relative suffix exactly matches a repository
  entry (for example ``spec_from_file_location``/``exec_module`` loaders);
- simple shell command strings passed directly to Python execution calls such
  as ``subprocess.run(..., shell=True)``, ``os.system``, and ``os.popen``
  (including keyword ``args``/``cmd``/``command`` and import aliases), parsed
  with the same shell rules as shell scripts.

Unsupported or intentionally ignored forms:

- bare directory tokens are never expanded into all files below the directory;
- comments (whole-line or inline), docstrings, and printed/logged/asserted
  message strings are ignored;
- prose strings containing whitespace outside those explicit execution
  contexts are not treated as file references;
- absolute path expressions, non-path ``/`` expressions, and dynamic paths
  whose concrete file name cannot be resolved are ignored and must be
  classified explicitly instead.

Usage:
    python3 scripts/check-test-script-classification.py [--root REPO_ROOT]
    python3 scripts/check-test-script-classification.py --write
    python3 scripts/check-test-script-classification.py --self-test
"""

from __future__ import annotations

import argparse
import ast
import glob
import json
import os
import pathlib
import re
import sys
import tempfile
from typing import NamedTuple

MANIFEST_RELATIVE_PATH = pathlib.Path(
    "docs/maintainability/test-script-classification.json"
)
SCHEMA = "o3k.test-script-classification.v1"
ALLOWED_EXPLICIT = {"evidence-only", "historical"}
EXCLUDED_DIRS = {".git", "__pycache__", ".pytest_cache", "node_modules", "target"}
TOKEN_SUFFIX_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])((?:tests|scripts)/[A-Za-z0-9_.*?\-/]+)"
)
RELATIVE_PATH_RE = re.compile(
    r"(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|"
    r"dirname\s+[^)\n]*\))"
    r"\s*/\s*([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*"
    r"\.(?:sh|py|md|json|txt|yaml|yml|js|mjs|ts|tf|c|rs))"
)
IMPORT_RE = re.compile(
    r"^\s*(?:from|import)\s+([A-Za-z_][A-Za-z0-9_]*)", re.MULTILINE
)
SHELL_FOR_RE = re.compile(
    r"\bfor\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\s+(.*?);\s*do\b(.*?)\bdone\b",
    re.DOTALL,
)
SHELL_FOR_HEADER_RE = re.compile(
    r"\bfor\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\s+.*?;\s*do\b",
    re.DOTALL,
)
HEREDOC_RE = re.compile(r"<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1")
SHELL_SEPARATORS = {";", "&&", "||", "|", "&"}
IGNORED_MESSAGE_COMMANDS = {"echo", "printf", "logger"}
SHELL_IGNORED_COMMANDS = IGNORED_MESSAGE_COMMANDS | {
    "grep",
    "egrep",
    "fgrep",
    "rg",
    "sed",
    "awk",
    "test",
    "[",
    "[[",
    "case",
    ":",
    "true",
    "false",
}
SHELL_GLOB_COMMANDS = {
    "bash",
    "sh",
    "zsh",
    "dash",
    "python",
    "python3",
    "source",
    ".",
    "cp",
    "mv",
    "install",
    "cat",
    "head",
    "tail",
    "chmod",
    "rm",
    "ln",
    "readlink",
    "realpath",
    "tar",
    "rsync",
}
SHELL_CONTROL_WORDS = {
    "!",
    "if",
    "then",
    "elif",
    "else",
    "fi",
    "for",
    "while",
    "until",
    "do",
    "done",
    "case",
    "esac",
    "time",
    "exec",
    "command",
    "{",
    "}",
    "(",
    ")",
}
SHELL_WRAPPERS = {"env", "sudo", "timeout", "nice", "nohup", "stdbuf"}
PYTHON_IGNORED_CALLS = {
    "print",
    "debug",
    "info",
    "warning",
    "error",
    "exception",
    "critical",
    "log",
    "fail",
    "die",
    "skipTest",
}
PYTHON_PATH_CONSTRUCTORS = {"Path", "PurePath", "PosixPath", "PurePosixPath"}
PYTHON_SHELL_EXEC_CALLS = {
    "asyncio.create_subprocess_shell",
    "os.popen",
    "os.system",
    "subprocess.Popen",
    "subprocess.call",
    "subprocess.check_call",
    "subprocess.check_output",
    "subprocess.getoutput",
    "subprocess.getstatusoutput",
    "subprocess.run",
}


def repository_entries(root: pathlib.Path) -> list[str]:
    entries: list[str] = []
    for base in ("tests", "scripts"):
        base_path = root / base
        if not base_path.exists():
            continue
        for path in base_path.rglob("*"):
            if not path.is_file():
                continue
            if path.suffix == ".pyc":
                continue
            if any(part in EXCLUDED_DIRS for part in path.parts):
                continue
            entries.append(path.relative_to(root).as_posix())
    return sorted(entries)


def clean_token(raw_token: str) -> str:
    return raw_token.rstrip(".,;:'\"`)]}")


def resolve_glob_reference(
    root: pathlib.Path, all_entries: set[str], raw_token: str
) -> set[str]:
    """Resolve an explicit shell glob in a true loop/invocation context."""
    token = clean_token(raw_token)
    if (
        not token
        or "*" not in token
        or "**" in token
        or token.startswith("!")
        or ".." in token
    ):
        return set()
    matches = glob.glob(str(root / token), recursive=False)
    resolved: set[str] = set()
    for match in matches:
        candidate = pathlib.Path(match).resolve()
        try:
            relative = candidate.relative_to(root.resolve()).as_posix()
        except ValueError:
            continue
        if candidate.is_file() and relative in all_entries:
            resolved.add(relative)
    return resolved


def resolve_reference(
    root: pathlib.Path, all_entries: set[str], raw_token: str
) -> set[str]:
    """Resolve an explicit repository file reference.

    Bare directories and wildcard patterns are deliberately not expanded here.
    """
    token = clean_token(raw_token)
    if not token:
        return set()
    if any(char in token for char in "*?[]") or ".." in token:
        return set()
    if token in all_entries:
        return {token}
    return set()


def resolve_relative_reference(
    root: pathlib.Path,
    all_entries: set[str],
    owner: str,
    raw_token: str,
) -> set[str]:
    token = clean_token(raw_token)
    if not token or ".." in token or any(char in token for char in "*?[]"):
        return set()
    candidates: set[str] = set()
    if token in all_entries:
        candidates.add(token)
    relative = os.path.normpath(
        (pathlib.PurePosixPath(owner).parent / token).as_posix()
    ).replace("\\", "/")
    if relative in all_entries:
        candidates.add(relative)
    return candidates


def strip_shell_comments_and_heredocs(text: str) -> str:
    """Remove shell comments and heredoc bodies before token analysis."""
    output: list[str] = []
    heredoc: tuple[str, bool] | None = None
    for line in text.splitlines():
        if heredoc is not None:
            delimiter, strip_tabs = heredoc
            candidate = line.lstrip("\t") if strip_tabs else line
            if candidate.strip() == delimiter:
                heredoc = None
            output.append("")
            continue
        chars: list[str] = []
        quote: str | None = None
        index = 0
        while index < len(line):
            char = line[index]
            if quote is not None:
                chars.append(char)
                if char == "\\" and quote == '"' and index + 1 < len(line):
                    chars.append(line[index + 1])
                    index += 2
                    continue
                if char == quote:
                    quote = None
                index += 1
                continue
            if char in {"'", '"'}:
                quote = char
                chars.append(char)
                index += 1
                continue
            if char == "\\" and index + 1 < len(line):
                chars.append(char)
                chars.append(line[index + 1])
                index += 2
                continue
            if char == "#" and (
                index == 0 or line[index - 1] in " \t;|&(){}"
            ):
                break
            chars.append(char)
            index += 1
        cleaned = "".join(chars)
        output.append(cleaned)
        match = HEREDOC_RE.search(cleaned)
        if match:
            strip_tabs = "<<-" in match.group(0)
            heredoc = (match.group(2), strip_tabs)
    return "\n".join(output)


def logical_shell_lines(text: str) -> list[str]:
    joined: list[str] = []
    buffer = ""
    for line in text.splitlines():
        stripped = line.rstrip()
        if stripped.endswith("\\"):
            buffer += stripped[:-1] + " "
            continue
        buffer += line
        joined.append(buffer)
        buffer = ""
    if buffer:
        joined.append(buffer)
    return joined


class ShellWord(NamedTuple):
    text: str
    unquoted_glob: bool = False


def tokenize_shell_line(line: str) -> list[ShellWord]:
    """Split a shell line into words, preserving quoted contents."""
    tokens: list[ShellWord] = []
    current: list[str] = []
    unquoted_glob = False
    quote: str | None = None

    def flush() -> None:
        nonlocal current, unquoted_glob
        if current:
            tokens.append(ShellWord("".join(current), unquoted_glob))
            current = []
            unquoted_glob = False

    index = 0
    while index < len(line):
        char = line[index]
        if quote is not None:
            if char == "\\" and quote == '"' and index + 1 < len(line):
                current.append(line[index + 1])
                index += 2
                continue
            if char == quote:
                quote = None
                index += 1
                continue
            current.append(char)
            index += 1
            continue
        if char in {"'", '"'}:
            quote = char
            index += 1
            continue
        if char == "\\" and index + 1 < len(line):
            current.append(line[index + 1])
            index += 2
            continue
        if char.isspace():
            flush()
            index += 1
            continue
        if char in ";|&":
            flush()
            if index + 1 < len(line) and line[index:index + 2] in {"&&", "||"}:
                tokens.append(ShellWord(line[index:index + 2]))
                index += 2
            else:
                tokens.append(ShellWord(char))
                index += 1
            continue
        if char in "*?[":
            unquoted_glob = True
        current.append(char)
        index += 1
    flush()
    return tokens


def split_simple_commands(tokens: list[ShellWord]) -> list[list[ShellWord]]:
    commands: list[list[ShellWord]] = []
    current: list[ShellWord] = []
    for token in tokens:
        if token.text in SHELL_SEPARATORS:
            if current:
                commands.append(current)
                current = []
        else:
            current.append(token)
    if current:
        commands.append(current)
    return commands


def extract_command_substitutions(text: str) -> list[str]:
    """Return command text inside shell ``$(...)`` substitutions."""
    results: list[str] = []
    quote: str | None = None
    index = 0
    while index < len(text):
        char = text[index]
        if quote == "'":
            if char == "'":
                quote = None
            index += 1
            continue
        if char == "\\" and quote != "'" and index + 1 < len(text):
            index += 2
            continue
        if char == "'" and quote is None:
            quote = "'"
            index += 1
            continue
        if char == '"' and quote == '"':
            quote = None
            index += 1
            continue
        if char == '"' and quote is None:
            quote = '"'
            index += 1
            continue
        if char == "$" and index + 1 < len(text) and text[index + 1] == "(":
            if index + 2 < len(text) and text[index + 2] == "(":
                index += 2
                continue
            start = index + 2
            depth = 1
            cursor = start
            inner_quote: str | None = None
            while cursor < len(text):
                current = text[cursor]
                if inner_quote is not None:
                    if current == "\\" and inner_quote == '"' and cursor + 1 < len(text):
                        cursor += 2
                        continue
                    if current == inner_quote:
                        inner_quote = None
                    cursor += 1
                    continue
                if current in {"'", '"'}:
                    inner_quote = current
                    cursor += 1
                    continue
                if current == "\\" and cursor + 1 < len(text):
                    cursor += 2
                    continue
                if current == "$" and cursor + 1 < len(text) and text[cursor + 1] == "(":
                    depth += 1
                    cursor += 2
                    continue
                if current == ")":
                    depth -= 1
                    if depth == 0:
                        results.append(text[start:cursor])
                        index = cursor + 1
                        break
                cursor += 1
            else:
                break
            continue
        index += 1
    return results


def resolve_path_in_token(
    root: pathlib.Path,
    all_entries: set[str],
    owner: str,
    word: ShellWord,
    *,
    allow_glob: bool = False,
) -> set[str]:
    resolved: set[str] = set()
    token = word.text
    if not any(char.isspace() for char in token):
        for match in TOKEN_SUFFIX_RE.finditer(token):
            candidate = match.group(1)
            if any(char in candidate for char in "*?[]"):
                if word.unquoted_glob and allow_glob:
                    resolved |= resolve_glob_reference(
                        root, all_entries, candidate
                    )
            else:
                resolved |= resolve_reference(
                    root, all_entries, candidate
                )
    for match in RELATIVE_PATH_RE.finditer(token):
        resolved |= resolve_relative_reference(
            root, all_entries, owner, match.group(1)
        )
    return resolved


def shell_command_start(
    command: list[ShellWord],
) -> tuple[int | None, str | None]:
    """Return the executable token index and basename for a simple command."""
    index = 0
    while index < len(command):
        text = command[index].text
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", text):
            index += 1
            continue
        if text in SHELL_CONTROL_WORDS:
            index += 1
            continue
        if text in SHELL_WRAPPERS:
            wrapper = text
            index += 1
            if (
                wrapper == "timeout"
                and index < len(command)
                and re.fullmatch(
                    r"[0-9]+(?:\.[0-9]+)?[smhd]?", command[index].text
                )
            ):
                index += 1
            while index < len(command) and command[index].text.startswith("-"):
                index += 1
            continue
        break
    if index >= len(command):
        return None, None
    return index, command[index].text.rsplit("/", 1)[-1]


def loop_body_item_prefix(body: str, variable: str) -> str | None:
    """Return the static directory prefix applied to ``$variable`` in a body.

    ``None`` means the variable is combined with a dynamic/unresolvable path
    prefix, so loop items must not be guessed relative to the referencing file.
    An empty string means the variable is used without any path prefix.
    """
    variable_pattern = re.escape(variable)
    pattern = re.compile(
        rf"([A-Za-z0-9_.${{}}/\"'\\-]*/)\$\{{?{variable_pattern}\}}?"
        rf"(?![A-Za-z0-9_])"
    )
    saw_dynamic = False
    for match in pattern.finditer(body):
        raw = match.group(1).strip("\"'")
        parts = [part for part in raw.split("/") if part]
        static: list[str] = []
        for part in reversed(parts):
            if "$" in part or part in {".", ".."}:
                break
            static.insert(0, part)
        if static:
            return "/".join(static)
        saw_dynamic = True
    if saw_dynamic:
        return None
    return ""


def loop_body_invokes_variable(body: str, variable: str) -> bool:
    variable_re = re.compile(rf"\$\{{?{re.escape(variable)}\b")
    for line in logical_shell_lines(body):
        for command in split_simple_commands(tokenize_shell_line(line)):
            if not any(variable_re.search(word.text) for word in command):
                continue
            index, executable = shell_command_start(command)
            if index is None or executable is None:
                continue
            if executable in SHELL_IGNORED_COMMANDS:
                continue
            if executable in {"bash", "sh", "zsh"} and "-n" in [
                word.text for word in command[index + 1:]
            ]:
                continue
            return True
    return False


def extract_shell_heredoc_references(
    root: pathlib.Path,
    all_entries: set[str],
    owner: str,
    text: str,
) -> set[str]:
    """Parse Python heredoc bodies passed directly to a Python command."""
    candidates: set[str] = set()
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        line = lines[index]
        match = HEREDOC_RE.search(line)
        if not match:
            index += 1
            continue
        delimiter = match.group(2)
        strip_tabs = "<<-" in match.group(0)
        invokes_python = False
        cleaned_header = strip_shell_comments_and_heredocs(line)
        for command in split_simple_commands(tokenize_shell_line(cleaned_header)):
            _, executable = shell_command_start(command)
            if executable in {"python", "python3"}:
                invokes_python = True
                break
        body: list[str] = []
        index += 1
        while index < len(lines):
            candidate = lines[index].lstrip("\t") if strip_tabs else lines[index]
            if candidate.strip() == delimiter:
                index += 1
                break
            body.append(candidate)
            index += 1
        if invokes_python:
            candidates |= extract_python_references(
                root, all_entries, owner, "\n".join(body)
            )
    return candidates


def extract_shell_references(
    root: pathlib.Path,
    all_entries: set[str],
    owner: str,
    text: str,
) -> set[str]:
    candidates: set[str] = set()
    candidates |= extract_shell_heredoc_references(
        root, all_entries, owner, text
    )
    cleaned = strip_shell_comments_and_heredocs(text)
    for substitution in extract_command_substitutions(cleaned):
        candidates |= extract_shell_references(
            root, all_entries, owner, substitution
        )

    # True shell for/do/done loops: resolve literal/glob items only when the
    # loop body invokes the loop variable.
    for match in SHELL_FOR_RE.finditer(cleaned):
        variable = match.group(1)
        items_text = match.group(2).replace("\\\n", " ")
        body = match.group(3)
        if not loop_body_invokes_variable(body, variable):
            continue
        prefix = loop_body_item_prefix(body, variable)
        for item_word in tokenize_shell_line(items_text):
            item = item_word.text.strip().strip("\"'")
            if (
                not item
                or item.startswith("$(")
                or item.startswith("${")
                or item.startswith("#")
            ):
                continue
            if prefix:
                relative_item = f"{prefix}/{item.lstrip('./')}"
                if any(char in relative_item for char in "*?["):
                    if item_word.unquoted_glob:
                        candidates |= resolve_glob_reference(
                            root, all_entries, relative_item
                        )
                else:
                    candidates |= resolve_reference(
                        root, all_entries, relative_item
                    )
            elif prefix is None:
                # Dynamic prefix: only explicitly rooted items are resolvable.
                if item.startswith(("tests/", "scripts/")):
                    if any(char in item for char in "*?["):
                        if item_word.unquoted_glob:
                            candidates |= resolve_glob_reference(
                                root, all_entries, item
                            )
                    else:
                        candidates |= resolve_reference(
                            root, all_entries, item
                        )
            elif any(char in item for char in "*?["):
                if item_word.unquoted_glob:
                    if item.startswith(("tests/", "scripts/")):
                        candidates |= resolve_glob_reference(
                            root, all_entries, item
                        )
                    else:
                        base = pathlib.PurePosixPath(owner).parent.as_posix()
                        pattern = (
                            f"{base}/{item}"
                            if base not in ("", ".")
                            else item
                        )
                        candidates |= resolve_glob_reference(
                            root, all_entries, pattern
                        )
            else:
                candidates |= resolve_relative_reference(
                    root, all_entries, owner, item
                )

    regular_scan = SHELL_FOR_HEADER_RE.sub(r"for \1 in ...; do", cleaned)
    for line in logical_shell_lines(regular_scan):
        for command in split_simple_commands(tokenize_shell_line(line)):
            if not command:
                continue
            index, executable = shell_command_start(command)
            # Shell assignments hold explicit file references; directories are
            # still not expanded because resolve_reference only accepts files.
            assignment_words = (
                command[:index] if index is not None else command
            )
            for word in assignment_words:
                name, _, value = word.text.partition("=")
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name) and value:
                    candidates |= resolve_path_in_token(
                        root,
                        all_entries,
                        owner,
                        ShellWord(value, word.unquoted_glob),
                        allow_glob=False,
                    )
            if index is None or executable is None:
                continue
            if executable in SHELL_IGNORED_COMMANDS:
                continue
            if executable in {"bash", "sh", "zsh"} and "-n" in [
                word.text for word in command[index + 1:]
            ]:
                continue
            if executable in {"bash", "sh", "zsh"}:
                for arg_index in range(index + 1, len(command) - 1):
                    if command[arg_index].text == "-c":
                        candidates |= extract_shell_references(
                            root,
                            all_entries,
                            owner,
                            command[arg_index + 1].text,
                        )
                        break
            if executable in {"python", "python3"}:
                for arg_index in range(index + 1, len(command) - 1):
                    if command[arg_index].text == "-c":
                        candidates |= extract_python_references(
                            root,
                            all_entries,
                            owner,
                            command[arg_index + 1].text,
                        )
                        break
            for offset, token in enumerate(command[index:], start=index):
                is_executable = offset == index
                allow_glob = token.unquoted_glob and (
                    is_executable or executable in SHELL_GLOB_COMMANDS
                )
                candidates |= resolve_path_in_token(
                    root,
                    all_entries,
                    owner,
                    token,
                    allow_glob=allow_glob,
                )
    return candidates


def _is_ignored_python_call(node: ast.Call) -> bool:
    func = node.func
    if isinstance(func, ast.Name):
        name = func.id
    elif isinstance(func, ast.Attribute):
        name = func.attr
    else:
        return False
    if name in PYTHON_IGNORED_CALLS:
        return True
    if name.startswith("assert"):
        return True
    return False


def _python_dotted_name(node: ast.AST) -> str | None:
    parts: list[str] = []
    current = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if not isinstance(current, ast.Name):
        return None
    parts.append(current.id)
    parts.reverse()
    return ".".join(parts)


class PythonPath(NamedTuple):
    path: str
    trackable: bool = True


def _parent_python_path(value: PythonPath) -> PythonPath:
    if not value.path:
        return value
    parent = pathlib.PurePosixPath(value.path).parent.as_posix()
    return PythonPath(parent, value.trackable)


def _join_python_paths(left: PythonPath, right: PythonPath) -> PythonPath:
    if right.path.startswith("/"):
        path = right.path
    elif not left.path or left.path == ".":
        path = right.path
    elif not right.path or right.path == ".":
        path = left.path
    else:
        path = (pathlib.PurePosixPath(left.path) / right.path).as_posix()
    return PythonPath(path, left.trackable and right.trackable)


def _python_path_value(
    node: ast.AST,
    variables: dict[str, PythonPath],
    *,
    allow_literal: bool,
) -> PythonPath | None:
    """Reconstruct a path value from Path/literal ``/`` expressions.

    ``allow_literal`` permits a bare string only where a path component is
    expected (constructor arguments and right-hand operands). The left operand
    of ``/`` must be a path expression: a ``Path(...)`` call, a tracked path
    variable, or an accepted path chain. Absolute anchors are preserved
    through ``.parent``/``.parents`` and never collapsed to a relative suffix.
    Unresolved dynamic ``Path(...)`` arguments keep a path-like dynamic base
    but are marked non-trackable so temporary test roots are not propagated
    through variable assignments.
    """
    if isinstance(node, ast.Constant):
        if allow_literal and isinstance(node.value, str):
            return PythonPath(node.value)
        return None
    if isinstance(node, ast.Name):
        return variables.get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        left = _python_path_value(
            node.left, variables, allow_literal=False
        )
        right = _python_path_value(
            node.right, variables, allow_literal=True
        )
        if left is None or right is None:
            return None
        return _join_python_paths(left, right)
    if isinstance(node, ast.Call):
        dotted = _python_dotted_name(node.func)
        name = dotted.rsplit(".", 1)[-1] if dotted else ""
        if name in PYTHON_PATH_CONSTRUCTORS:
            parts: list[PythonPath] = []
            trackable = True
            for arg in node.args:
                if isinstance(arg, ast.Name) and arg.id == "__file__":
                    continue
                suffix = _python_path_value(
                    arg, variables, allow_literal=True
                )
                if suffix is None:
                    # Path(...) is itself path-like even when an argument is
                    # dynamic (for example Path(sys.argv[1])). Preserve a
                    # dynamic base so later `/ "relative/file"` joins resolve.
                    trackable = False
                    continue
                if not suffix.trackable:
                    trackable = False
                if suffix.path:
                    parts.append(suffix)
            if not parts:
                return PythonPath("", trackable)
            value = parts[0]
            for part in parts[1:]:
                value = _join_python_paths(value, part)
            return PythonPath(value.path, trackable and value.trackable)
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in {"absolute", "expanduser", "resolve"}
        ):
            return _python_path_value(
                node.func.value, variables, allow_literal=False
            )
        return None
    if isinstance(node, ast.Attribute):
        dotted = _python_dotted_name(node)
        if dotted is not None and dotted in variables:
            return variables[dotted]
        base = _python_path_value(
            node.value, variables, allow_literal=False
        )
        if base is None:
            return None
        if node.attr in {"absolute", "expanduser", "resolve"}:
            return base
        if node.attr == "parent":
            return _parent_python_path(base)
        return None
    if isinstance(node, ast.Subscript):
        if (
            isinstance(node.value, ast.Attribute)
            and node.value.attr == "parents"
        ):
            base = _python_path_value(
                node.value.value, variables, allow_literal=False
            )
            if base is None:
                return None
            index = node.slice
            if (
                isinstance(index, ast.Constant)
                and isinstance(index.value, int)
                and index.value >= 0
            ):
                parent_count = index.value + 1
            else:
                parent_count = 1
            for _ in range(parent_count):
                base = _parent_python_path(base)
            return base
        return None
    return None


def _python_assignment_target_name(target: ast.AST) -> str | None:
    if isinstance(target, ast.Name):
        return target.id
    if isinstance(target, ast.Attribute):
        return _python_dotted_name(target)
    return None


def _python_path_variables(tree: ast.AST) -> dict[str, PythonPath]:
    assignments: list[tuple[str, ast.AST]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                name = _python_assignment_target_name(target)
                if name is not None:
                    assignments.append((name, node.value))
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            name = _python_assignment_target_name(node.target)
            if name is not None:
                assignments.append((name, node.value))
    variables: dict[str, PythonPath] = {}
    for _ in range(len(assignments) + 1):
        updated = dict(variables)
        for name, value in assignments:
            suffix = _python_path_value(
                value, variables, allow_literal=True
            )
            if suffix is not None and suffix.trackable:
                updated[name] = suffix
        if updated == variables:
            break
        variables = updated
    return variables


def resolve_python_path_suffix(
    all_entries: set[str], owner: str, suffix: str
) -> set[str]:
    candidates: set[str] = set()
    if (
        not suffix
        or suffix.startswith("/")
        or any(ord(char) < 32 or ord(char) == 127 for char in suffix)
    ):
        return candidates
    normalized = os.path.normpath(suffix).replace("\\", "/")
    if normalized in all_entries:
        candidates.add(normalized)
    relative = os.path.normpath(
        (pathlib.PurePosixPath(owner).parent / suffix).as_posix()
    ).replace("\\", "/")
    if relative in all_entries:
        candidates.add(relative)
    return candidates


def _python_execution_call(
    func: ast.AST, aliases: dict[str, str]
) -> str | None:
    if isinstance(func, ast.Name):
        return aliases.get(func.id)
    dotted = _python_dotted_name(func)
    if dotted is None:
        return None
    root, _, rest = dotted.partition(".")
    if root in aliases:
        mapped = aliases[root]
        return f"{mapped}.{rest}" if rest else mapped
    return dotted


def _python_shell_command_arg(
    node: ast.Call, resolved: str
) -> ast.AST | None:
    if resolved in {
        "asyncio.create_subprocess_shell",
        "os.popen",
        "os.system",
    }:
        if node.args:
            return node.args[0]
        for keyword in node.keywords:
            if keyword.arg in {"cmd", "command"}:
                return keyword.value
        return None
    if node.args:
        return node.args[0]
    for keyword in node.keywords:
        if keyword.arg == "args":
            return keyword.value
    return None


def extract_python_references(
    root: pathlib.Path,
    all_entries: set[str],
    owner: str,
    text: str,
) -> set[str]:
    candidates: set[str] = set()
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return candidates

    docstrings: set[int] = set()
    execution_aliases: dict[str, str] = {}
    path_variables = _python_path_variables(tree)
    for node in ast.walk(tree):
        if isinstance(
            node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
        ):
            body = getattr(node, "body", [])
            if (
                body
                and isinstance(body[0], ast.Expr)
                and isinstance(body[0].value, ast.Constant)
                and isinstance(body[0].value.value, str)
            ):
                docstrings.add(id(body[0].value))

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                module = alias.name.split(".")[0]
                candidates |= _resolve_python_module(
                    owner, all_entries, module
                )
                if module in {"asyncio", "os", "subprocess"}:
                    local = alias.asname or module
                    execution_aliases[local] = module
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                module = node.module.split(".")[0]
                candidates |= _resolve_python_module(
                    owner, all_entries, module
                )
                if module in {"asyncio", "os", "subprocess"}:
                    for alias in node.names:
                        if alias.name == "*":
                            continue
                        local = alias.asname or alias.name
                        execution_aliases[local] = f"{module}.{alias.name}"
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            suffix = _python_path_value(
                node, path_variables, allow_literal=False
            )
            if suffix is not None and suffix.path:
                candidates |= resolve_python_path_suffix(
                    all_entries, owner, suffix.path
                )
        elif isinstance(node, ast.Call):
            func = node.func
            name = (
                func.id
                if isinstance(func, ast.Name)
                else func.attr
                if isinstance(func, ast.Attribute)
                else ""
            )
            if name == "join" and isinstance(func, ast.Attribute):
                for arg in node.args:
                    if isinstance(arg, ast.Constant) and isinstance(
                        arg.value, str
                    ):
                        candidates |= resolve_relative_reference(
                            root, all_entries, owner, arg.value
                        )
                        candidates |= resolve_reference(
                            root, all_entries, arg.value
                        )
            if name in PYTHON_PATH_CONSTRUCTORS:
                suffix = _python_path_value(
                    node, path_variables, allow_literal=False
                )
                if suffix is not None and suffix.path:
                    candidates |= resolve_python_path_suffix(
                        all_entries, owner, suffix.path
                    )

    # Collect explicitly referenced path strings, excluding docstrings and
    # message/assertion/print calls.
    class StringCollector(ast.NodeVisitor):
        def __init__(self) -> None:
            self.suppressed = 0

        def visit_Call(self, node: ast.Call) -> None:
            ignored = _is_ignored_python_call(node)
            self.visit(node.func)
            resolved = _python_execution_call(node.func, execution_aliases)
            if resolved in PYTHON_SHELL_EXEC_CALLS:
                command = _python_shell_command_arg(node, resolved)
                if isinstance(command, ast.Constant) and isinstance(
                    command.value, str
                ):
                    candidates.update(
                        extract_shell_references(
                            root, all_entries, owner, command.value
                        )
                    )
            if ignored:
                self.suppressed += 1
            for arg in node.args:
                self.visit(arg)
            for keyword in node.keywords:
                self.visit(keyword.value)
            if ignored:
                self.suppressed -= 1

        def visit_BinOp(self, node: ast.BinOp) -> None:
            if isinstance(node.op, ast.Div):
                # Path division is handled by the validated path-expression
                # walk; non-path division strings are not file references.
                return
            self.generic_visit(node)

        def visit_JoinedStr(self, node: ast.JoinedStr) -> None:
            return

        def visit_Assert(self, node: ast.Assert) -> None:
            self.suppressed += 1
            if node.test is not None:
                self.visit(node.test)
            if node.msg is not None:
                self.visit(node.msg)
            self.suppressed -= 1

        def visit_Constant(self, node: ast.Constant) -> None:
            if self.suppressed or id(node) in docstrings:
                return
            if not isinstance(node.value, str):
                return
            if any(char.isspace() for char in node.value):
                return
            for match in TOKEN_SUFFIX_RE.finditer(node.value):
                candidates.update(
                    resolve_reference(root, all_entries, match.group(1))
                )

    StringCollector().visit(tree)
    return candidates


def _resolve_python_module(
    owner: str, all_entries: set[str], module: str
) -> set[str]:
    candidates: set[str] = set()
    for candidate in (
        f"scripts/{module}.py",
        f"tests/{module}.py",
        (
            pathlib.PurePosixPath(owner).parent / f"{module}.py"
        ).as_posix(),
    ):
        if candidate in all_entries:
            candidates.add(candidate)
    return candidates


def extract_workflow_commands(text: str) -> list[str]:
    """Extract executable workflow command and env scalar values."""
    lines = text.splitlines()
    commands: list[str] = []
    index = 0
    while index < len(lines):
        line = lines[index]
        stripped = line.lstrip()
        if stripped.startswith("#"):
            index += 1
            continue
        run_match = re.match(r"^(\s*)(?:-\s+)?run:\s*(.*)$", line)
        if run_match:
            indent = len(run_match.group(1))
            value = run_match.group(2).strip()
            if value and not value.startswith(("|", ">")):
                commands.append(value)
                index += 1
                continue
            if value.startswith(("|", ">")):
                index += 1
                block: list[str] = []
                while index < len(lines):
                    candidate = lines[index]
                    if candidate.strip() and (
                        len(candidate) - len(candidate.lstrip())
                    ) <= indent:
                        break
                    block.append(candidate)
                    index += 1
                non_empty = [item for item in block if item.strip()]
                if non_empty:
                    minimum = min(
                        len(item) - len(item.lstrip()) for item in non_empty
                    )
                    commands.append(
                        "\n".join(
                            item[minimum:] if len(item) >= minimum else ""
                            for item in block
                        )
                    )
                continue
        env_match = re.match(r"^(\s*)env:\s*$", line)
        if env_match:
            indent = len(env_match.group(1))
            index += 1
            while index < len(lines):
                candidate = lines[index]
                if candidate.strip() and (
                    len(candidate) - len(candidate.lstrip())
                ) <= indent:
                    break
                env_value = re.match(r"^\s*[A-Za-z_][A-Za-z0-9_]*:\s*(.+?)\s*$", candidate)
                if env_value:
                    value = env_value.group(1)
                    if not value.startswith("#"):
                        commands.append(value)
                index += 1
            continue
        index += 1
    return commands


def extract_active_references(
    root: pathlib.Path,
    all_entries: set[str],
    owner: str,
    text: str,
) -> set[str]:
    if owner.endswith((".yml", ".yaml")):
        candidates: set[str] = set()
        for command in extract_workflow_commands(text):
            candidates |= extract_shell_references(
                root, all_entries, owner, command
            )
        return candidates
    if owner.endswith(".sh"):
        return extract_shell_references(root, all_entries, owner, text)
    if owner.endswith(".py"):
        return extract_python_references(root, all_entries, owner, text)
    return set()


def derive_active_ci(root: pathlib.Path, all_entries: set[str]) -> dict[str, str]:
    active: dict[str, str] = {}
    workflow_dir = root / ".github" / "workflows"
    workflows = sorted(
        list(workflow_dir.glob("*.yml")) + list(workflow_dir.glob("*.yaml")),
        key=lambda p: p.relative_to(root).as_posix(),
    ) if workflow_dir.exists() else []
    for workflow in workflows:
        rel_workflow = workflow.relative_to(root).as_posix()
        text = workflow.read_text(encoding="utf-8", errors="replace")
        for entry in sorted(
            extract_active_references(root, all_entries, rel_workflow, text)
        ):
            active.setdefault(entry, f"workflow:{rel_workflow}")

    changed = True
    while changed:
        changed = False
        for entry in sorted(list(active)):
            path = root / entry
            if path.suffix not in {".sh", ".py", ".yml", ".yaml"}:
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            candidates = extract_active_references(
                root, all_entries, entry, text
            )
            for candidate in sorted(candidates):
                if candidate not in active:
                    active[candidate] = f"referenced-by:{entry}"
                    changed = True
    return active


def validate_explicit(raw: object) -> dict[str, dict[str, str]]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ValueError("manifest 'explicit' must be a JSON object")
    explicit: dict[str, dict[str, str]] = {}
    for path, record in sorted(raw.items()):
        if not isinstance(path, str) or not path:
            raise ValueError("explicit entry path must be a non-empty string")
        if not isinstance(record, dict):
            raise ValueError(f"explicit entry {path!r} must be an object")
        classification = record.get("classification")
        reason = record.get("reason")
        if classification not in ALLOWED_EXPLICIT:
            raise ValueError(
                f"explicit entry {path!r} classification must be one of "
                f"{sorted(ALLOWED_EXPLICIT)}"
            )
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError(
                f"explicit entry {path!r} must include a non-empty reason"
            )
        explicit[path] = {"classification": classification, "reason": reason}
    return explicit


def load_manifest(root: pathlib.Path) -> dict:
    path = root / MANIFEST_RELATIVE_PATH
    if not path.exists():
        raise ValueError(f"classification manifest missing: {MANIFEST_RELATIVE_PATH}")
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        raise ValueError(f"classification manifest is not valid JSON: {error}") from error
    if not isinstance(document, dict):
        raise ValueError("classification manifest must be a JSON object")
    if document.get("schema") != SCHEMA:
        raise ValueError(
            f"classification manifest schema must be {SCHEMA!r}"
        )
    return document


def build_manifest_text(
    root: pathlib.Path,
    explicit: dict[str, dict[str, str]],
) -> tuple[str, list[str]]:
    all_entries = set(repository_entries(root))
    active = derive_active_ci(root, all_entries)
    missing = sorted(all_entries - set(active) - set(explicit))
    stale_explicit = sorted(set(explicit) - all_entries)
    conflicts = sorted(set(active) & set(explicit))
    problems: list[str] = []
    if missing:
        problems.append(
            "Unclassified entries under tests/ or scripts/ (add explicit "
            "historical/evidence-only classification or reference from workflow):\n"
            + "\n".join(f"  {path}" for path in missing)
        )
    if stale_explicit:
        problems.append(
            "Explicit manifest entries no longer exist:\n"
            + "\n".join(f"  {path}" for path in stale_explicit)
        )
    if conflicts:
        problems.append(
            "Explicit entries are also workflow-referenced active-CI:\n"
            + "\n".join(f"  {path}" for path in conflicts)
        )
    if problems:
        return "", problems
    document = {
        "schema": SCHEMA,
        "description": (
            "Generated active-CI entries are derived from .github/workflows "
            "references and transitive references/imports. Evidence-only and "
            "historical entries are explicit and must include a reason. Run "
            "scripts/check-test-script-classification.py --write to refresh "
            "generated active-CI entries after manifest edits."
        ),
        "generated_active_ci": [
            {"path": path, "basis": active[path]} for path in sorted(active)
        ],
        "explicit": {
            path: explicit[path] for path in sorted(explicit)
        },
    }
    return json.dumps(document, indent=2) + "\n", []


def check_manifest(root: pathlib.Path) -> list[str]:
    document = load_manifest(root)
    try:
        explicit = validate_explicit(document.get("explicit"))
        text, problems = build_manifest_text(root, explicit)
        if problems:
            return problems
        expected = json.loads(text)
    except ValueError as error:
        return [str(error)]
    stored_active = document.get("generated_active_ci")
    if not isinstance(stored_active, list):
        return ["manifest 'generated_active_ci' must be a list"]
    stored_paths: dict[str, object] = {}
    problems: list[str] = []
    for entry in stored_active:
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            problems.append(
                "manifest generated_active_ci entries must be objects with a string path"
            )
            continue
        path = entry["path"]
        if path in stored_paths:
            problems.append(f"duplicate generated_active_ci entry: {path}")
            continue
        stored_paths[path] = entry.get("basis")
    expected_paths = {
        entry["path"]: entry["basis"]
        for entry in expected["generated_active_ci"]
    }
    missing = sorted(set(expected_paths) - set(stored_paths))
    stale = sorted(set(stored_paths) - set(expected_paths))
    changed = sorted(
        path
        for path in set(expected_paths) & set(stored_paths)
        if expected_paths[path] != stored_paths[path]
    )
    if missing:
        problems.append(
            "generated_active_ci is missing workflow-derived entries "
            "(run --write):\n" + "\n".join(f"  {path}" for path in missing)
        )
    if stale:
        problems.append(
            "generated_active_ci has stale entries not derived from workflows "
            "(run --write):\n" + "\n".join(f"  {path}" for path in stale)
        )
    if changed:
        problems.append(
            "generated_active_ci basis is stale (run --write):\n"
            + "\n".join(f"  {path}" for path in changed)
        )
    return problems


def write_manifest(root: pathlib.Path) -> None:
    manifest_path = root / MANIFEST_RELATIVE_PATH
    explicit: dict[str, dict[str, str]] = {}
    if manifest_path.exists():
        try:
            explicit = validate_explicit(load_manifest(root).get("explicit"))
        except ValueError as error:
            raise ValueError(str(error)) from error
    text, problems = build_manifest_text(root, explicit)
    if problems:
        raise ValueError("\n".join(problems))
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(text, encoding="utf-8")


def run_self_test() -> None:
    with tempfile.TemporaryDirectory(prefix="o3k-script-class.") as tmp:
        root = pathlib.Path(tmp)
        (root / ".github" / "workflows").mkdir(parents=True)
        (root / "tests").mkdir()
        (root / "scripts").mkdir()
        (root / "tests" / "campaign").mkdir()
        (root / "scripts" / "fixtures").mkdir()
        (root / ".github" / "workflows" / "ci.yml").write_text(
            "env:\n"
            "  HELPER_SCRIPT: scripts/helper.py\n"
            "steps:\n"
            "  # workflow comment mentions tests/commented.sh\n"
            "  - run: bash tests/active.sh\n"
            "  - run: python3 scripts/helper.py\n"
            "  - run: python3 tests/dynamic_loader.py\n"
            "  - run: |\n"
            "      # block comment mentions tests/commented-inline.sh\n"
            "      bash tests/active.sh  # tests/commented-inline.sh\n"
            "      for file in tests/glob-*.sh; do bash \"$file\"; done\n",
            encoding="utf-8",
        )
        (root / "tests" / "active.sh").write_text(
            "#!/usr/bin/env bash\n"
            "bash scripts/nested.sh\n"
            "# bash tests/commented.sh\n"
            "echo \"bash tests/printed.sh\"\n"
            "printf '%s\\n' 'tests/printed.sh'\n"
            "CAMPAIGN_DIR=\"$REPO_ROOT/tests/campaign\"\n"
            "for helper in loop-one.sh loop-two.sh; do\n"
            "  bash \"tests/$helper\"\n"
            "done\n"
            "source \"$(dirname \"$0\")/sibling.sh\"\n"
            "validator=\"$REPO_ROOT/scripts/assigned.py\"\n"
            "python3 \"$validator\"\n"
            "substituted=\"$(bash \"$REPO_ROOT/scripts/substituted.sh\")\"\n"
            "python3 - <<'PY'\n"
            "from heredoc_helper import value\n"
            "print(value)\n"
            "PY\n"
            "for artifact in config-env.sh; do\n"
            "  cp \"$ROOT_DIR/packaging/$artifact\" \"$DEST/\"\n"
            "done\n"
            "cp \"$REPO_ROOT/scripts/fixtures\"/*.json \"$DEST/\"\n"
            "bash tests/active.sh  # tests/commented-inline.sh\n",
            encoding="utf-8",
        )
        (root / "scripts" / "nested.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        (root / "scripts" / "assigned.py").write_text(
            "#!/usr/bin/env python3\n", encoding="utf-8"
        )
        (root / "scripts" / "substituted.sh").write_text(
            "#!/bin/sh\n", encoding="utf-8"
        )
        (root / "scripts" / "heredoc_helper.py").write_text(
            "value = 1\n", encoding="utf-8"
        )
        (root / "tests" / "config-env.sh").write_text(
            "#!/bin/sh\n", encoding="utf-8"
        )
        (root / "scripts" / "helper.py").write_text(
            "from localmod import value\n"
            "print('python3 scripts/maintainability-inventory.py')\n"
            "print(\"tests/printed.py\")\n"
            "assert 'tests/commented.sh' in 'source'\n"
            "DATA = ['tests/manifest-entry.json']\n"
            "print(value)\n",
            encoding="utf-8",
        )
        (root / "scripts" / "localmod.py").write_text("value = 1\n", encoding="utf-8")
        (root / "tests" / "dynamic_loader.py").write_text(
            "import importlib.util\n"
            "import os\n"
            "import pathlib\n"
            "import subprocess\n"
            "import subprocess as sp\n"
            "import sys\n"
            "from os import system as run_shell\n"
            "from pathlib import Path\n"
            "SCRIPT = (Path(__file__).resolve().parents[1] / \"scripts\"\n"
            "          / \"dynamic-target.py\")\n"
            "SPACED_FILE = Path(\"tests/helper file.sh\")\n"
            "SPACED_JOINED = Path(\"tests\") / \"helper file.sh\"\n"
            "ABS_NEGATIVE = (Path(\"/tmp/campaign\").parent / \"scripts\"\n"
            "                / \"negative-abs-target.py\")\n"
            "INT_NEGATIVE = 1 / \"scripts/negative-int-target.py\"\n"
            "ARGV_PARENTS = (Path(sys.argv[1]).parents[2]\n"
            "                / \"scripts/argv-parent-target.py\")\n"
            "ARGV_CHAIN = (pathlib.Path(sys.argv[1]).parent.parent\n"
            "              / \"tests/argv-chain-target.sh\")\n"
            "class Loader:\n"
            "    def __init__(self):\n"
            "        self.repo = Path(__file__).resolve().parents[1]\n"
            "    def attribute_reference(self):\n"
            "        return self.repo / \"scripts/attribute-target.py\"\n"
            "SPEC = importlib.util.spec_from_file_location(\"dynamic_target\", SCRIPT)\n"
            "MODULE = importlib.util.module_from_spec(SPEC)\n"
            "SPEC.loader.exec_module(MODULE)\n"
            "subprocess.run(\"bash tests/shell-command.sh\", shell=True)\n"
            "subprocess.run(args=\"bash tests/keyword-resource.sh\", shell=True)\n"
            "os.system(\"bash tests/system-resource.sh\")\n"
            "os.system(command=\"bash tests/system-keyword-resource.sh\")\n"
            "os.popen(\"bash tests/popen-resource.sh\")\n"
            "os.popen(cmd=\"bash tests/popen-keyword-resource.sh\")\n"
            "sp.call(\"bash tests/alias-resource.sh\")\n"
            "run_shell(\"bash tests/system-alias-resource.sh\")\n"
            "print(\"bash tests/printed-command.sh\")\n"
            "assert \"bash tests/assert-command.sh\" in \"source\"\n",
            encoding="utf-8",
        )
        (root / "scripts" / "dynamic-target.py").write_text(
            "value = 1\n", encoding="utf-8"
        )
        (root / "scripts" / "negative-abs-target.py").write_text(
            "value = 1\n", encoding="utf-8"
        )
        (root / "scripts" / "negative-int-target.py").write_text(
            "value = 1\n", encoding="utf-8"
        )
        (root / "scripts" / "argv-parent-target.py").write_text(
            "value = 1\n", encoding="utf-8"
        )
        (root / "scripts" / "attribute-target.py").write_text(
            "value = 1\n", encoding="utf-8"
        )
        for fixture_name in (
            "shell-command.sh",
            "keyword-resource.sh",
            "system-resource.sh",
            "system-keyword-resource.sh",
            "popen-resource.sh",
            "popen-keyword-resource.sh",
            "alias-resource.sh",
            "system-alias-resource.sh",
            "helper file.sh",
            "printed-command.sh",
            "assert-command.sh",
            "argv-chain-target.sh",
        ):
            (root / "tests" / fixture_name).write_text(
                "#!/bin/sh\n", encoding="utf-8"
            )
        (root / "tests" / "loop-one.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        (root / "tests" / "loop-two.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        (root / "tests" / "glob-one.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        (root / "tests" / "glob-two.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        (root / "tests" / "sibling.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        (root / "tests" / "commented.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        (root / "tests" / "commented-inline.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        (root / "tests" / "printed.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        (root / "tests" / "printed.py").write_text("#!/usr/bin/env python3\n", encoding="utf-8")
        (root / "tests" / "manifest-entry.json").write_text("{}\n", encoding="utf-8")
        (root / "tests" / "historical.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        (root / "scripts" / "evidence.py").write_text("#!/usr/bin/env python3\n", encoding="utf-8")
        (root / "scripts" / ("maintainability-" + "inventory.py")).write_text(
            "#!/usr/bin/env python3\n", encoding="utf-8"
        )
        (root / "tests" / "fixture.json").write_text("{}\n", encoding="utf-8")
        (root / "scripts" / "fixtures" / "one.json").write_text("{}\n", encoding="utf-8")
        (root / "scripts" / "fixtures" / "two.json").write_text("{}\n", encoding="utf-8")
        (root / "tests" / "campaign" / "provision.sh").write_text(
            "#!/bin/sh\n", encoding="utf-8"
        )
        inventory_fixture = "scripts/" + "maintainability-inventory.py"
        config_env_fixture = "tests/" + "config-env.sh"
        explicit = {
            "tests/commented.sh": {
                "classification": "historical",
                "reason": "self-test comment-only reference",
            },
            "tests/commented-inline.sh": {
                "classification": "historical",
                "reason": "self-test inline-comment reference",
            },
            "tests/printed.sh": {
                "classification": "evidence-only",
                "reason": "self-test shell print-string reference",
            },
            "tests/printed.py": {
                "classification": "evidence-only",
                "reason": "self-test Python print-string reference",
            },
            "tests/printed-command.sh": {
                "classification": "evidence-only",
                "reason": "self-test Python print shell-command message false positive",
            },
            "tests/assert-command.sh": {
                "classification": "evidence-only",
                "reason": "self-test Python assert shell-command message false positive",
            },
            "tests/historical.sh": {
                "classification": "historical",
                "reason": "self-test historical entry",
            },
            "scripts/evidence.py": {
                "classification": "evidence-only",
                "reason": "self-test evidence validator",
            },
            "scripts/negative-abs-target.py": {
                "classification": "evidence-only",
                "reason": "self-test absolute path parent chain must not resolve",
            },
            "scripts/negative-int-target.py": {
                "classification": "evidence-only",
                "reason": "self-test non-path division string must not resolve",
            },
            inventory_fixture: {
                "classification": "evidence-only",
                "reason": "self-test printed-message false positive",
            },
            "tests/fixture.json": {
                "classification": "evidence-only",
                "reason": "self-test fixture",
            },
            config_env_fixture: {
                "classification": "evidence-only",
                "reason": "self-test loop-prefix collision must not expand",
            },
            "tests/campaign/provision.sh": {
                "classification": "evidence-only",
                "reason": "self-test bare-directory mention must not expand",
            },
        }
        # Initial write fails until explicit entries exist in the manifest.
        manifest_path = root / MANIFEST_RELATIVE_PATH
        manifest_path.parent.mkdir(parents=True)
        manifest_path.write_text(
            json.dumps({"schema": SCHEMA, "generated_active_ci": [], "explicit": explicit}),
            encoding="utf-8",
        )
        write_manifest(root)
        assert not check_manifest(root), "self-test valid manifest failed"
        document = json.loads(manifest_path.read_text(encoding="utf-8"))
        active_paths = {
            entry["path"] for entry in document["generated_active_ci"]
        }
        assert {
            "tests/loop-one.sh",
            "tests/loop-two.sh",
            "tests/glob-one.sh",
            "tests/glob-two.sh",
            "tests/sibling.sh",
            "tests/manifest-entry.json",
            "scripts/fixtures/one.json",
            "scripts/fixtures/two.json",
            "scripts/localmod.py",
            "scripts/nested.sh",
            "scripts/assigned.py",
            "scripts/substituted.sh",
            "scripts/heredoc_helper.py",
            "scripts/dynamic-target.py",
            "scripts/argv-parent-target.py",
            "scripts/attribute-target.py",
            "tests/shell-command.sh",
            "tests/argv-chain-target.sh",
            "tests/helper file.sh",
            "tests/keyword-resource.sh",
            "tests/system-resource.sh",
            "tests/system-keyword-resource.sh",
            "tests/popen-resource.sh",
            "tests/popen-keyword-resource.sh",
            "tests/alias-resource.sh",
            "tests/system-alias-resource.sh",
        } <= active_paths, active_paths
        active_bases = {
            entry["path"]: entry["basis"]
            for entry in document["generated_active_ci"]
        }
        for path in (
            "scripts/dynamic-target.py",
            "scripts/argv-parent-target.py",
            "scripts/attribute-target.py",
            "tests/helper file.sh",
            "tests/shell-command.sh",
            "tests/argv-chain-target.sh",
            "tests/keyword-resource.sh",
            "tests/system-resource.sh",
            "tests/system-keyword-resource.sh",
            "tests/popen-resource.sh",
            "tests/popen-keyword-resource.sh",
            "tests/alias-resource.sh",
            "tests/system-alias-resource.sh",
        ):
            assert active_bases[path] == (
                "referenced-by:tests/dynamic_loader.py"
            ), (path, active_bases.get(path))
        assert {
            "tests/commented.sh",
            "tests/commented-inline.sh",
            "tests/printed.sh",
            "tests/printed.py",
            "tests/printed-command.sh",
            "tests/assert-command.sh",
            "scripts/negative-abs-target.py",
            "scripts/negative-int-target.py",
            inventory_fixture,
            "tests/campaign/provision.sh",
            config_env_fixture,
        }.isdisjoint(active_paths), active_paths

        # A new unclassified entry must fail both check and write.
        (root / "tests" / "new-unclassified.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        assert check_manifest(root), "unclassified new entry unexpectedly passed"
        try:
            write_manifest(root)
        except ValueError:
            pass
        else:
            raise AssertionError("--write accepted unclassified entry")
        (root / "tests" / "new-unclassified.sh").unlink()

        # A new workflow-referenced entry is missing until --write refreshes.
        (root / "tests" / "new-active.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        (root / ".github" / "workflows" / "ci.yml").write_text(
            "steps:\n"
            "  - run: bash tests/active.sh\n"
            "  - run: python3 scripts/helper.py\n"
            "  - run: python3 tests/dynamic_loader.py\n"
            "  - run: bash tests/new-active.sh\n"
            "  - run: |\n"
            "      for file in tests/glob-*.sh; do bash \"$file\"; done\n",
            encoding="utf-8",
        )
        assert check_manifest(root), "new workflow reference was not detected"
        write_manifest(root)
        assert not check_manifest(root), "manifest did not refresh active entry"

        # Explicit entries cannot conflict with active-CI or be malformed.
        document = json.loads(manifest_path.read_text(encoding="utf-8"))
        document["explicit"]["tests/active.sh"] = {
            "classification": "historical",
            "reason": "conflict",
        }
        manifest_path.write_text(json.dumps(document), encoding="utf-8")
        assert check_manifest(root), "active/explicit conflict unexpectedly passed"

        document = json.loads(json.dumps({
            "schema": SCHEMA,
            "generated_active_ci": document["generated_active_ci"],
            "explicit": explicit,
        }))
        document["explicit"]["tests/historical.sh"]["classification"] = "unknown"
        manifest_path.write_text(json.dumps(document), encoding="utf-8")
        assert check_manifest(root), "invalid explicit classification unexpectedly passed"

        document["explicit"]["tests/historical.sh"]["classification"] = "historical"
        document["explicit"]["tests/historical.sh"]["reason"] = " "
        manifest_path.write_text(json.dumps(document), encoding="utf-8")
        assert check_manifest(root), "empty explicit reason unexpectedly passed"

        # Stale generated active entries fail.
        manifest_path.write_text(
            json.dumps({
                "schema": SCHEMA,
                "generated_active_ci": [],
                "explicit": explicit,
            }),
            encoding="utf-8",
        )
        write_manifest(root)
        document = json.loads(manifest_path.read_text(encoding="utf-8"))
        document["generated_active_ci"] = document["generated_active_ci"][:-1]
        manifest_path.write_text(json.dumps(document), encoding="utf-8")
        assert check_manifest(root), "stale active inventory unexpectedly passed"
    print("tests/scripts classification guard self-test passed.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=".", help="Repository root")
    parser.add_argument(
        "--write",
        action="store_true",
        help="Regenerate active-CI entries while preserving explicit classifications",
    )
    parser.add_argument(
        "--self-test", action="store_true", help="Run deterministic negative fixture"
    )
    args = parser.parse_args()
    if args.self_test:
        run_self_test()
        return 0
    root = pathlib.Path(args.root).resolve()
    try:
        if args.write:
            write_manifest(root)
            print(f"Updated {MANIFEST_RELATIVE_PATH.as_posix()}.")
            return 0
        problems = check_manifest(root)
    except ValueError as error:
        print(f"Classification check failed: {error}", file=sys.stderr)
        return 1
    if problems:
        print("tests/scripts classification check failed:", file=sys.stderr)
        for problem in problems:
            print(f"  {problem}", file=sys.stderr)
        return 1
    document = load_manifest(root)
    explicit = document["explicit"]
    counts = {"active-ci": len(document["generated_active_ci"]), "evidence-only": 0, "historical": 0}
    for record in explicit.values():
        counts[record["classification"]] += 1
    print(
        "tests/scripts classification check passed: "
        f"{counts['active-ci']} active-CI, "
        f"{counts['evidence-only']} evidence-only, "
        f"{counts['historical']} historical."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

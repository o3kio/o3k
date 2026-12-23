#!/usr/bin/env python3
"""Build the deterministic offline MkDocs Material documentation site.

The repository Markdown sources remain the single source of truth. This script
creates a temporary staging directory that mirrors existing repository paths,
maps the non-normative site-home page to ``index.md``, generates minimal
directory index pages for collection directories that lack both ``README.md``
and ``index.md``, runs ``mkdocs build --strict`` offline against the pinned
dependencies, and optionally stages DOCS.5 generated outputs.

No repository source file is edited or moved. Build output belongs under
``target/`` and is excluded from commits.

Usage:
    python3 scripts/docs/build-site.py [--output target/docs-site]
        [--base-path /] [--generated-dir target/docs-generated]
        [--digest-manifest PATH]
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import os
import pathlib
import posixpath
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.parse

from site_paths import normalize_base_path

EXCLUDED_PARTS = {
    ".git",
    ".worktrees",
    ".venv",
    "__pycache__",
    "node_modules",
    "target",
}
ROOT_FILES = (
    "README.md",
    "AGENTS.md",
    "CLAUDE.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "LICENSE",
    "NOTICE",
)
BASE_DIRECTORIES = ("docs", "contracts", "proto", "compatibility", "brand")
PROMPT_ROOT = "docs/prompts"
EVIDENCE_ROOT = "docs/evidence"
EVIDENCE_LANDING_SOURCE = "docs/evidence/README.md"
HOME_SOURCE = "docs/documentation/site-home.md"
ROOT_README = "README.md"
ROOT_README_STAGED = "repository-README.md"
GENERATED_OUTPUT_ALLOWLIST = (
    "docs-index.json",
    "llms.txt",
    "llms-full.txt",
)
GENERATED_SOURCE_DIR = "docs/generated"


def is_generated_source_path(rel: str) -> bool:
    return rel == GENERATED_SOURCE_DIR or rel.startswith(
        GENERATED_SOURCE_DIR + "/"
    )
REMOTE_IMG_TAG_RE = re.compile(
    r"<img\b(?P<attrs>[^>]*)\bsrc=(?P<quote>[\"'])https?://[^>]*>",
    re.IGNORECASE,
)
ALT_RE = re.compile(r"\balt=(?P<quote>[\"'])(?P<alt>[^\"']*)(?P=quote)", re.IGNORECASE)
REMOTE_SOURCE_TAG_RE = re.compile(
    r"<source\b[^>]*(?:src|srcset)=[\"']https?://[^>]*>",
    re.IGNORECASE,
)
REMOTE_MD_IMAGE_RE = re.compile(r"!\[([^\]]*)\]\(https?://[^)\s]+(?:\s+[^)]*)?\)")


def load_link_checker(root: pathlib.Path):
    checker_path = root / "scripts" / "check-markdown-links.py"
    spec = importlib.util.spec_from_file_location(
        "o3k_check_markdown_links", checker_path
    )
    if spec is None or spec.loader is None:
        raise SystemExit(f"Unable to load {checker_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def strip_angle(destination: str) -> str:
    destination = destination.strip()
    if destination.startswith("<") and destination.endswith(">"):
        return destination[1:-1]
    return destination


def is_external(destination: str) -> bool:
    lowered = destination.lower()
    return (
        lowered.startswith(
            (
                "http://",
                "https://",
                "mailto:",
                "ftp://",
                "ftps://",
                "tel:",
                "data:",
                "javascript:",
            )
        )
        or destination.startswith("//")
    )


def resolve_repository_target(
    root: pathlib.Path, source_rel: str, destination: str
) -> tuple[str, bool] | None:
    """Resolve a local Markdown destination to (repo-relative path, is_dir).

    Path containment and symlink checks run on the lexical path before any
    resolution so a symlinked link target cannot be dereferenced silently.
    """
    destination = strip_angle(destination)
    if not destination or destination.startswith("#") or is_external(destination):
        return None
    path_part, _, _ = destination.partition("#")
    path_part = path_part.partition("?")[0]
    path_part = urllib.parse.unquote(path_part)
    if not path_part:
        return None
    root_resolved = root.resolve()
    stack: list[str] = []
    if not path_part.startswith("/"):
        for part in pathlib.PurePosixPath(source_rel).parent.parts:
            if part in ("", "."):
                continue
            stack.append(part)
            current = root_resolved.joinpath(*stack)
            if current.is_symlink():
                raise SystemExit(
                    "Refusing to stage source symlink: "
                    f"{pathlib.PurePosixPath(*stack).as_posix()}"
                )
    for part in path_part.lstrip("/").split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if not stack:
                return None
            stack.pop()
            continue
        stack.append(part)
        current = root_resolved.joinpath(*stack)
        if current.is_symlink():
            raise SystemExit(
                "Refusing to stage source symlink: "
                f"{pathlib.PurePosixPath(*stack).as_posix()}"
            )
    candidate = root_resolved.joinpath(*stack)
    target_rel = pathlib.PurePosixPath(*stack).as_posix() if stack else ""
    if any(part in EXCLUDED_PARTS for part in pathlib.PurePosixPath(target_rel).parts):
        return None
    return target_rel, candidate.is_dir()


def iter_markdown_destinations(checker, text: str):
    """Yield raw local-capable destinations from visible Markdown positions."""
    lines = list(checker.iter_visible_lines(text))
    definition_lines: set[int] = set()
    for line_number, line, in_fence in lines:
        if in_fence:
            continue
        definition = checker.DEFINITION_RE.match(line)
        if not definition or definition.group(1).startswith("^"):
            continue
        destination = checker.parse_definition_destination(definition.group(2))
        if destination is None:
            continue
        definition_lines.add(line_number)
        yield destination
    for line_number, line, in_fence in lines:
        if in_fence or line_number in definition_lines:
            continue
        visible = checker.blank_inline_code(line)
        yield from checker.find_inline_destinations(visible)
    visible_text = "\n".join(
        "" if in_fence else checker.blank_inline_code(line)
        for _, line, in_fence in lines
    )
    for _, attribute, value in checker.iter_html_attributes(visible_text):
        if attribute in {"href", "src"}:
            yield value


def find_symlink_component(
    root: pathlib.Path, relative: pathlib.PurePath | pathlib.Path
) -> str | None:
    """Return the repo-relative path of the first symlink component, if any."""
    current = root
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            return current.relative_to(root).as_posix()
    return None


def path_has_symlink(path: pathlib.Path) -> bool:
    """Return True if path or any existing ancestor component is a symlink."""
    try:
        candidates = (path, *path.parents)
        return any(candidate.is_symlink() for candidate in candidates)
    except OSError:
        return True


def validate_safe_destination(
    raw_path: pathlib.Path,
    *,
    root: pathlib.Path,
    label: str,
) -> tuple[pathlib.Path, bool]:
    """Resolve a writable path and require it under target/ or a temp dir.

    Returns ``(resolved_path, under_repository_target)``. Symlinked components
    are refused rather than followed so callers can make deletion/overwrite
    decisions against the exact validated path. Paths inside the repository
    tree must remain under target/ even when TMPDIR overlaps the checkout.
    """
    candidate = raw_path if raw_path.is_absolute() else root / raw_path
    lexical = pathlib.Path(os.path.normpath(str(candidate)))
    if path_has_symlink(lexical):
        raise SystemExit(f"Refusing {label} with symlinked path: {lexical}")
    resolved = lexical.resolve()
    root_resolved = root.resolve()
    target_root = (root_resolved / "target").resolve()
    temp_root = pathlib.Path(tempfile.gettempdir()).resolve()
    under_target = target_root in resolved.parents
    under_temp = temp_root in resolved.parents
    inside_repo = resolved == root_resolved or root_resolved in resolved.parents
    if inside_repo and not under_target:
        raise SystemExit(
            f"Refusing {label} inside repository tree outside target/: {resolved}"
        )
    if not (under_target or under_temp):
        raise SystemExit(
            f"Refusing {label} outside repository target/ or temporary "
            f"directory: {resolved}"
        )
    return resolved, under_target


def prepare_output_directory(output: pathlib.Path, *, under_target: bool) -> None:
    """Remove a previous build output without deleting arbitrary paths.

    Repository target/ output directories may be replaced recursively. External
    temporary output directories may only be removed when empty; non-empty
    external paths are refused rather than deleted.
    """
    if not output.exists():
        return
    if not output.is_dir():
        raise SystemExit(f"Refusing site output path that is not a directory: {output}")
    if under_target:
        shutil.rmtree(output)
        return
    try:
        next(output.iterdir())
    except StopIteration:
        output.rmdir()
        return
    raise SystemExit(
        "Refusing to delete non-empty external site output directory: "
        f"{output}; use a new or empty temporary directory"
    )


def ensure_safe_source_file(root: pathlib.Path, source_rel: str) -> pathlib.Path:
    """Return a regular in-repository source path, refusing any symlink."""
    root_resolved = root.resolve()
    relative = pathlib.PurePosixPath(source_rel)
    symlink_rel = find_symlink_component(root_resolved, relative)
    if symlink_rel is not None:
        raise SystemExit(f"Refusing to stage source symlink: {symlink_rel}")
    source = root_resolved / source_rel
    if not source.is_file():
        return source
    resolved = source.resolve()
    if resolved != source or root_resolved not in resolved.parents:
        raise SystemExit(
            f"Refusing to stage source outside repository: {relative.as_posix()}"
        )
    return source


def copy_file(source: pathlib.Path, destination: pathlib.Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, destination)


def staged_path_for(rel: str, mapping: dict[str, str]) -> str:
    return mapping.get(rel, rel)


def is_prompt_landing_source(rel: str) -> bool:
    """Return True for labeled prompt-set directory landing pages only."""
    parts = pathlib.PurePosixPath(rel).parts
    if len(parts) == 3 and parts[:2] == ("docs", "prompts"):
        return parts[2] == "README.md"
    if len(parts) == 4 and parts[:2] == ("docs", "prompts"):
        return parts[3] == "README.md"
    return False


def is_prompt_body_source(rel: str) -> bool:
    """Return True for Markdown prompt bodies excluded from the static site."""
    parts = pathlib.PurePosixPath(rel).parts
    if len(parts) < 3 or parts[:2] != ("docs", "prompts"):
        return False
    if not parts[-1].endswith(".md"):
        return False
    return not is_prompt_landing_source(rel)


def is_evidence_landing_source(rel: str) -> bool:
    """Return True only for the docs/evidence boundary landing page."""
    return rel == EVIDENCE_LANDING_SOURCE


def is_excluded_evidence_source(rel: str) -> bool:
    """Return True for raw docs/evidence paths excluded from the static site."""
    if rel == EVIDENCE_ROOT or rel.startswith(EVIDENCE_ROOT + "/"):
        return not is_evidence_landing_source(rel)
    return False


def evidence_landing_source_rel(root: pathlib.Path, source_rel: str) -> str:
    """Map an excluded raw evidence path to the boundary landing page."""
    relative = pathlib.PurePosixPath(EVIDENCE_LANDING_SOURCE)
    symlink_rel = find_symlink_component(root.resolve(), relative)
    if symlink_rel is not None:
        raise SystemExit(f"Refusing to stage source symlink: {symlink_rel}")
    if not (root.resolve() / EVIDENCE_LANDING_SOURCE).is_file():
        raise SystemExit(
            "Refusing excluded evidence path without boundary landing page: "
            f"{source_rel}"
        )
    return EVIDENCE_LANDING_SOURCE


def prompt_landing_source_rel(root: pathlib.Path, source_rel: str) -> str:
    """Map an excluded prompt body to its labeled prompt-set landing page."""
    parts = pathlib.PurePosixPath(source_rel).parts
    candidates: list[str] = []
    if len(parts) >= 4:
        candidates.append(
            pathlib.PurePosixPath(*parts[:3], "README.md").as_posix()
        )
    candidates.append(f"{PROMPT_ROOT}/README.md")
    root_resolved = root.resolve()
    for candidate in candidates:
        relative = pathlib.PurePosixPath(candidate)
        symlink_rel = find_symlink_component(root_resolved, relative)
        if symlink_rel is not None:
            raise SystemExit(f"Refusing to stage source symlink: {symlink_rel}")
        if (root_resolved / candidate).is_file():
            return candidate
    raise SystemExit(
        f"Refusing prompt body without labeled landing page: {source_rel}"
    )


def replace_destination(line: str, old: str, new: str) -> str:
    if old == new or old not in line:
        return line
    replacements = (
        (f"({old})", f"({new})"),
        (f"(<{old}>)", f"(<{new}>)"),
        (f'href="{old}"', f'href="{new}"'),
        (f"href='{old}'", f"href='{new}'"),
        (f'src="{old}"', f'src="{new}"'),
        (f"src='{old}'", f"src='{new}'"),
        (f"]: {old}", f"]: {new}"),
        (f"]:{old}", f"]:{new}"),
    )
    for before, after in replacements:
        line = line.replace(before, after)
    return line


def rewrite_markdown(
    checker,
    root: pathlib.Path,
    text: str,
    source_rel: str,
    staged_rel: str,
    mapping: dict[str, str],
    *,
    rebase_all: bool,
) -> str:
    source_dir = posixpath.dirname(source_rel)
    staged_dir = posixpath.dirname(staged_rel)

    def compute_new(destination: str) -> str | None:
        resolved = resolve_repository_target(root, source_rel, destination)
        if resolved is None:
            return None
        target_rel, is_dir = resolved
        prompt_body = is_prompt_body_source(target_rel)
        evidence_excluded = is_excluded_evidence_source(target_rel)
        if (
            not rebase_all
            and target_rel not in mapping
            and not prompt_body
            and not evidence_excluded
        ):
            return None
        if prompt_body:
            staged_target = prompt_landing_source_rel(root, target_rel)
        elif evidence_excluded:
            staged_target = evidence_landing_source_rel(root, target_rel)
        else:
            staged_target = staged_path_for(target_rel, mapping)
        has_fragment = "#" in destination
        path_part, hash_mark, fragment = destination.partition("#")
        query_mark = "?"
        if query_mark in path_part:
            path_part, _, query = path_part.partition("?")
            query_mark = "?" + query
        else:
            query_mark = ""
        if is_dir and not path_part.endswith("/"):
            # Leave directory-form destinations without a trailing slash as
            # directory paths; MkDocs resolves them against generated indexes.
            pass
        if path_part.startswith("/"):
            new_path = "/" + staged_target
        else:
            new_path = posixpath.relpath(staged_target, start=staged_dir or ".")
            if (
                path_part.endswith("/")
                and is_dir
                and not evidence_excluded
                and not new_path.endswith("/")
            ):
                new_path += "/"
        if staged_target == ".":
            new_path = "./"
        return f"{new_path}{query_mark}{hash_mark}{fragment}"

    output: list[str] = []
    fence_char: str | None = None
    fence_len = 0
    for raw_line in text.splitlines(keepends=True):
        newline = ""
        if raw_line.endswith("\r\n"):
            line, newline = raw_line[:-2], "\r\n"
        elif raw_line.endswith("\n"):
            line, newline = raw_line[:-1], "\n"
        else:
            line = raw_line
        stripped = line.lstrip()
        fence = checker.FENCE_RE.match(stripped)
        if fence:
            marker = fence.group(1)
            rest = fence.group(2)
            if fence_char is None:
                if not (marker[0] == "`" and "`" in rest):
                    fence_char = marker[0]
                    fence_len = len(marker)
            elif (
                marker[0] == fence_char
                and len(marker) >= fence_len
                and rest.strip() == ""
            ):
                fence_char = None
                fence_len = 0
            output.append(line + newline)
            continue
        if fence_char is not None:
            output.append(line + newline)
            continue
        destinations: list[str] = []
        definition = checker.DEFINITION_RE.match(line)
        if definition and not definition.group(1).startswith("^"):
            parsed = checker.parse_definition_destination(definition.group(2))
            if parsed:
                destinations.append(parsed)
        visible = checker.blank_inline_code(line)
        destinations.extend(checker.find_inline_destinations(visible))
        for _, attribute, value in checker.iter_html_attributes(visible):
            if attribute in {"href", "src"}:
                destinations.append(value)
        for destination in dict.fromkeys(destinations):
            new = compute_new(destination)
            if new is not None:
                line = replace_destination(line, destination, new)
        output.append(line + newline)
    return "".join(output)


def rewrite_directory_links(checker, stage: pathlib.Path) -> int:
    """Point staged directory links at their staged index/README page.

    MkDocs leaves directory-form links unresolved in strict validation even
    when an index page exists. Rewriting only the staged copy removes that
    warning while preserving the built directory URL.
    """
    stage_resolved = stage.resolve()
    rewritten_count = 0
    for md_file in sorted(
        stage.rglob("*.md"), key=lambda p: p.relative_to(stage).as_posix()
    ):
        relative = md_file.relative_to(stage)
        if any(part in EXCLUDED_PARTS for part in relative.parts):
            continue
        text = md_file.read_text(encoding="utf-8", errors="replace")
        own_dir_rel = md_file.parent.resolve().relative_to(stage_resolved).as_posix()
        own_dir = "" if own_dir_rel == "." else own_dir_rel

        def compute_new(destination: str) -> str | None:
            destination = strip_angle(destination)
            if not destination or destination.startswith("#") or is_external(destination):
                return None
            path_part, hash_mark, fragment = destination.partition("#")
            if "?" in path_part:
                path_part, _, query = path_part.partition("?")
                query_suffix = "?" + query
            else:
                query_suffix = ""
            if not path_part or path_part.startswith("/"):
                return None
            decoded = urllib.parse.unquote(path_part)
            candidate = (md_file.parent / decoded).resolve()
            if candidate == stage_resolved or stage_resolved not in candidate.parents:
                return None
            if not candidate.is_dir():
                return None
            for index_name in ("index.md", "README.md"):
                index = candidate / index_name
                if not index.is_file():
                    continue
                target_rel = index.relative_to(stage_resolved).as_posix()
                new_path = posixpath.relpath(target_rel, start=own_dir or ".")
                return f"{new_path}{query_suffix}{hash_mark}{fragment}"
            return None

        output: list[str] = []
        fence_char: str | None = None
        fence_len = 0
        for raw_line in text.splitlines(keepends=True):
            newline = ""
            if raw_line.endswith("\r\n"):
                line, newline = raw_line[:-2], "\r\n"
            elif raw_line.endswith("\n"):
                line, newline = raw_line[:-1], "\n"
            else:
                line = raw_line
            stripped = line.lstrip()
            fence = checker.FENCE_RE.match(stripped)
            if fence:
                marker = fence.group(1)
                rest = fence.group(2)
                if fence_char is None:
                    if not (marker[0] == "`" and "`" in rest):
                        fence_char = marker[0]
                        fence_len = len(marker)
                elif (
                    marker[0] == fence_char
                    and len(marker) >= fence_len
                    and rest.strip() == ""
                ):
                    fence_char = None
                    fence_len = 0
                output.append(line + newline)
                continue
            if fence_char is not None:
                output.append(line + newline)
                continue
            destinations: list[str] = []
            definition = checker.DEFINITION_RE.match(line)
            if definition and not definition.group(1).startswith("^"):
                parsed = checker.parse_definition_destination(definition.group(2))
                if parsed:
                    destinations.append(parsed)
            visible = checker.blank_inline_code(line)
            destinations.extend(checker.find_inline_destinations(visible))
            for _, attribute, value in checker.iter_html_attributes(visible):
                if attribute in {"href", "src"}:
                    destinations.append(value)
            for destination in dict.fromkeys(destinations):
                new = compute_new(destination)
                if new is not None:
                    line = replace_destination(line, destination, new)
                    rewritten_count += 1
            output.append(line + newline)
        md_file.write_text("".join(output), encoding="utf-8")
    return rewritten_count


def sanitize_remote_media(text: str) -> tuple[str, int]:
    """Replace remote media embeds with deterministic text placeholders."""
    count = 0

    def replace_img(match: re.Match[str]) -> str:
        nonlocal count
        count += 1
        alt_match = ALT_RE.search(match.group("attrs"))
        alt = alt_match.group("alt") if alt_match else "remote image"
        return f"**{alt}** (remote image omitted from offline site)"

    text = REMOTE_IMG_TAG_RE.sub(replace_img, text)
    text, source_count = REMOTE_SOURCE_TAG_RE.subn(
        "(remote media omitted from offline site)", text
    )
    count += source_count
    text, image_count = REMOTE_MD_IMAGE_RE.subn(
        lambda match: (
            f"**{match.group(1) or 'remote image'}** "
            "(remote image omitted from offline site)"
        ),
        text,
    )
    count += image_count
    return text, count


HTML_ASSET_ATTR_RE = re.compile(
    r"(\b(?:src|srcset)=)(?P<quote>[\"'])(?P<value>[^\"']*)(?P=quote)",
    re.IGNORECASE,
)


def prefix_relative_html_assets(text: str, prefix: str) -> str:
    """Fix raw HTML asset paths on a root page moved into a directory URL.

    MkDocs rewrites Markdown links/images for a page moved from README.md to
    repository-README.md, but raw HTML <picture>/<img> attributes in the staged
    copy are emitted unchanged. Prefix local paths with the output-directory
    depth so the static asset still resolves offline.
    """

    def local(url: str) -> bool:
        value = url.strip()
        if not value or value.startswith(("#", "/", "../", "./")):
            return False
        return not is_external(value)

    def replace_attr(match: re.Match[str]) -> str:
        attr = match.group(1)
        quote = match.group("quote")
        value = match.group("value")
        if attr.lower().startswith("srcset"):
            candidates = []
            for candidate in value.split(","):
                candidate = candidate.strip()
                if not candidate:
                    continue
                url, *descriptor = candidate.split()
                if local(url):
                    url = prefix + url
                candidates.append(" ".join([url, *descriptor]))
            new_value = ", ".join(candidates)
        elif local(value):
            new_value = prefix + value
        else:
            return match.group(0)
        return f"{attr}{quote}{new_value}{quote}"

    return HTML_ASSET_ATTR_RE.sub(replace_attr, text)


def first_heading(text: str, fallback: str) -> str:
    for line in text.splitlines():
        if line.startswith("# "):
            return line[2:].strip() or fallback
    return fallback


def generate_directory_indexes(
    stage: pathlib.Path, linked_dirs: set[str]
) -> list[str]:
    """Generate deterministic index.md pages for linked/markdown collections."""
    staged_dirs: set[str] = set()
    for md_file in stage.rglob("*.md"):
        relative = md_file.relative_to(stage)
        if any(part in EXCLUDED_PARTS for part in relative.parts):
            continue
        parent = relative.parent.as_posix()
        staged_dirs.add("" if parent == "." else parent)
    for linked in sorted(linked_dirs):
        if linked == "" or not (stage / linked).is_dir():
            continue
        staged_dirs.add(linked)

    generated: list[str] = []
    for directory in sorted(staged_dirs):
        directory_path = stage if directory == "" else stage / directory
        if not directory_path.is_dir():
            continue
        if (directory_path / "README.md").exists() or (
            directory_path / "index.md"
        ).exists():
            continue
        entries = sorted(
            (path for path in directory_path.iterdir() if path.is_file()),
            key=lambda p: p.name,
        )
        markdown_entries = [path for path in entries if path.suffix == ".md"]
        if not markdown_entries and directory not in linked_dirs:
            continue
        lines = [
            f"# Directory index: {directory or 'repository root'}",
            "",
            "This generated directory index is a build-time navigation projection",
            "of existing repository files. It is not an authority source.",
            "",
        ]
        if entries:
            for entry in entries:
                if entry.name == "index.md":
                    continue
                if entry.suffix == ".md":
                    title = first_heading(
                        entry.read_text(encoding="utf-8", errors="replace"),
                        entry.stem,
                    )
                else:
                    title = entry.name
                lines.append(f"- [{title}]({entry.name})")
        else:
            lines.append("No files are present in this directory.")
        (directory_path / "index.md").write_text(
            "\n".join(lines) + "\n", encoding="utf-8"
        )
        rel = (pathlib.PurePosixPath(directory) / "index.md").as_posix()
        if directory == "":
            rel = "index.md"
        generated.append(rel)
    return generated


def build_site_url(origin: str, base_path: str) -> str:
    origin = origin.rstrip("/")
    if base_path == "/":
        return origin + "/"
    return origin + base_path


def load_generated_export_module(root: pathlib.Path):
    module_path = root / "scripts" / "docs" / "generate-exports.py"
    spec = importlib.util.spec_from_file_location(
        "o3k_generate_exports_build_site", module_path
    )
    if spec is None or spec.loader is None:
        raise SystemExit(f"Unable to load {module_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def stage_docs5_outputs(
    generated_dir: pathlib.Path,
    output: pathlib.Path,
    *,
    root: pathlib.Path | None = None,
) -> list[str]:
    if not generated_dir.exists():
        return []
    if not generated_dir.is_dir():
        raise SystemExit(
            f"DOCS.5 generated-output hook path is not a directory: {generated_dir}"
        )
    if root is None:
        root = pathlib.Path(__file__).resolve().parents[2]
    export_module = None
    staged: list[str] = []
    for entry in sorted(generated_dir.iterdir(), key=lambda p: p.name):
        if entry.is_symlink() or not entry.is_file():
            raise SystemExit(
                f"DOCS.5 generated-output hook accepts regular files only: {entry.name}"
            )
        if entry.name not in GENERATED_OUTPUT_ALLOWLIST:
            raise SystemExit(
                "DOCS.5 generated-output hook rejected unexpected file "
                f"'{entry.name}'; allowed: {', '.join(GENERATED_OUTPUT_ALLOWLIST)}"
            )
        target = output / entry.name
        if target.is_symlink() or (target.exists() and not target.is_file()):
            raise SystemExit(
                f"DOCS.5 generated-output hook target is not a regular file: {entry.name}"
            )
        if entry.name in {"llms.txt", "llms-full.txt"}:
            if export_module is None:
                export_module = load_generated_export_module(root)
            try:
                published = export_module.rewrite_generated_export_for_published_site(
                    entry.name, entry.read_bytes()
                )
            except (OSError, ValueError) as error:
                raise SystemExit(
                    f"DOCS.5 generated-output hook refused {entry.name}: {error}"
                )
            target.write_bytes(published)
        else:
            shutil.copyfile(entry, target)
        staged.append(entry.name)
    return staged


def validate_digest_manifest(
    raw_path: pathlib.Path,
    *,
    root: pathlib.Path,
    output: pathlib.Path,
) -> pathlib.Path:
    manifest, under_target = validate_safe_destination(
        raw_path, root=root, label="digest manifest"
    )
    if manifest == output or output in manifest.parents:
        raise SystemExit(
            "Refusing digest manifest inside the built site output directory: "
            f"{manifest}"
        )
    if manifest.exists():
        if not manifest.is_file():
            raise SystemExit(
                f"Refusing digest manifest path that is not a regular file: {manifest}"
            )
        if not under_target:
            raise SystemExit(
                "Refusing to overwrite existing digest manifest outside "
                f"repository target/: {manifest}"
            )
    return manifest


def write_digest_manifest(output: pathlib.Path, manifest: pathlib.Path) -> None:
    lines: list[str] = []
    for path in sorted(
        (item for item in output.rglob("*") if item.is_file()),
        key=lambda p: p.relative_to(output).as_posix(),
    ):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        lines.append(f"{digest}  {path.relative_to(output).as_posix()}")
    manifest.parent.mkdir(parents=True, exist_ok=True)
    manifest.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        default=str(pathlib.Path(__file__).resolve().parents[2]),
        help="Repository root (default: inferred from script path)",
    )
    parser.add_argument(
        "--output",
        default="target/docs-site",
        help="Output site directory (default: target/docs-site)",
    )
    parser.add_argument(
        "--base-path",
        default=None,
        help="Static hosting base path, for example /o3k/ (default: /)",
    )
    parser.add_argument(
        "--site-origin",
        default="https://docs.o3k.invalid",
        help="Origin used with --base-path to compute MkDocs site_url",
    )
    parser.add_argument(
        "--generated-dir",
        default="target/docs-generated",
        help=(
            "Optional DOCS.5 generated-output staging directory; only "
            + ", ".join(GENERATED_OUTPUT_ALLOWLIST)
            + " are accepted"
        ),
    )
    parser.add_argument(
        "--digest-manifest",
        default=None,
        help="Write a sorted sha256 manifest of the built site to this path",
    )
    args = parser.parse_args()

    root = pathlib.Path(args.root).resolve()
    if not (root / "mkdocs.yml").is_file():
        print(f"mkdocs.yml not found under {root}", file=sys.stderr)
        return 1
    output, output_under_target = validate_safe_destination(
        pathlib.Path(args.output), root=root, label="site output"
    )
    manifest_path: pathlib.Path | None = None
    if args.digest_manifest:
        manifest_path = validate_digest_manifest(
            pathlib.Path(args.digest_manifest), root=root, output=output
        )
    generated_dir, _ = validate_safe_destination(
        pathlib.Path(args.generated_dir),
        root=root,
        label="DOCS.5 generated-output directory",
    )

    try:
        if args.base_path is not None:
            base_path = normalize_base_path(args.base_path)
            site_url = build_site_url(args.site_origin, base_path)
        else:
            raw_site_url = os.environ.get("O3K_DOCS_SITE_URL")
            if raw_site_url:
                parsed = urllib.parse.urlsplit(raw_site_url)
                if parsed.query or parsed.fragment:
                    raise ValueError(
                        "site URL must not include a query string or fragment"
                    )
                base_path = normalize_base_path(parsed.path or "/")
                site_url = urllib.parse.urlunsplit(
                    (
                        parsed.scheme,
                        parsed.netloc,
                        base_path,
                        "",
                        "",
                    )
                )
            else:
                base_path = "/"
                site_url = build_site_url(args.site_origin, base_path)
    except ValueError as error:
        print(f"Invalid documentation site base path: {error}", file=sys.stderr)
        return 1
    if not site_url.endswith("/"):
        site_url += "/"

    checker = load_link_checker(root)
    mapping = {
        ROOT_README: ROOT_README_STAGED,
        HOME_SOURCE: "index.md",
    }

    prepare_output_directory(output, under_target=output_under_target)

    with tempfile.TemporaryDirectory(prefix="o3k-docs-stage-") as tmp:
        stage = pathlib.Path(tmp) / "src"
        stage.mkdir()

        copied: dict[str, str] = {}  # staged rel -> source rel
        source_for_staged: dict[str, str] = {}
        linked_dirs: set[str] = set()
        queue: list[tuple[str, str]] = []  # (source_rel, staged_rel)

        def copy_mapped(source_rel: str) -> None:
            if is_generated_source_path(source_rel):
                raise SystemExit(
                    "Refusing to stage generated DOCS.5 source path directly: "
                    f"{source_rel}; generated exports are staged at the site root"
                )
            source = ensure_safe_source_file(root, source_rel)
            if not source.is_file():
                return
            if is_prompt_body_source(source_rel):
                prompt_landing_source_rel(root, source_rel)
                return
            if is_excluded_evidence_source(source_rel):
                evidence_landing_source_rel(root, source_rel)
                return
            staged_rel = staged_path_for(source_rel, mapping)
            if source_rel in copied:
                return
            copy_file(source, stage / staged_rel)
            copied[source_rel] = staged_rel
            source_for_staged[staged_rel] = source_rel
            if source_rel.endswith(".md"):
                queue.append((source_rel, staged_rel))

        for name in ROOT_FILES:
            copy_mapped(name)
        for directory in BASE_DIRECTORIES:
            base = root / directory
            if base.is_symlink():
                raise SystemExit(f"Refusing to stage symlinked source directory: {directory}")
            if not base.exists():
                continue
            for path in sorted(base.rglob("*"), key=lambda p: p.as_posix()):
                if path.is_symlink():
                    raise SystemExit(
                        "Refusing to stage source symlink: "
                        f"{path.relative_to(root).as_posix()}"
                    )
                if not path.is_file():
                    continue
                relative = path.relative_to(root).as_posix()
                if is_generated_source_path(relative):
                    continue
                if any(part in EXCLUDED_PARTS for part in relative.split("/")):
                    continue
                copy_mapped(relative)

        # Discover local files/directories referenced from staged Markdown.
        scanned_sources: set[str] = set()
        while queue:
            source_rel, staged_rel = queue.pop(0)
            if source_rel in scanned_sources:
                continue
            scanned_sources.add(source_rel)
            source_file = root / source_rel
            text = source_file.read_text(encoding="utf-8", errors="replace")
            for destination in iter_markdown_destinations(checker, text):
                resolved = resolve_repository_target(root, source_rel, destination)
                if resolved is None:
                    continue
                target_rel, is_dir = resolved
                if is_excluded_evidence_source(target_rel):
                    # Excluded raw evidence must never be re-added through
                    # linked-file discovery; staged Markdown links are rewritten
                    # to the boundary landing page instead.
                    continue
                if is_dir:
                    if target_rel == "":
                        linked_dirs.add("")
                        continue
                    linked_dirs.add(target_rel)
                    target_path = root / target_rel
                    if target_path.is_symlink():
                        raise SystemExit(
                            f"Refusing to stage source symlink: {target_rel}"
                        )
                    for child in sorted(
                        target_path.rglob("*"), key=lambda p: p.as_posix()
                    ):
                        if child.is_symlink():
                            raise SystemExit(
                                "Refusing to stage source symlink: "
                                f"{child.relative_to(root).as_posix()}"
                            )
                        if not child.is_file():
                            continue
                        child_rel = child.relative_to(root).as_posix()
                        if is_generated_source_path(child_rel):
                            continue
                        if any(
                            part in EXCLUDED_PARTS
                            for part in child_rel.split("/")
                        ):
                            continue
                        copy_mapped(child_rel)
                    if target_rel.endswith(".md"):
                        copy_mapped(target_rel)
                else:
                    copy_mapped(target_rel)

        # Rewrite mapped/re-based Markdown links in the staged tree.
        for staged_rel, source_rel in sorted(source_for_staged.items()):
            if not staged_rel.endswith(".md"):
                continue
            staged_file = stage / staged_rel
            text = staged_file.read_text(encoding="utf-8", errors="replace")
            text = rewrite_markdown(
                checker,
                root,
                text,
                source_rel,
                staged_rel,
                mapping,
                rebase_all=(source_rel == HOME_SOURCE),
            )
            if source_rel == ROOT_README:
                text, count = sanitize_remote_media(text)
                text = prefix_relative_html_assets(text, "../")
                if count:
                    print(
                        "Offline staging replaced "
                        f"{count} remote media embed(s) in {source_rel} with text placeholders."
                    )
            staged_file.write_text(text, encoding="utf-8")

        generated_indexes = generate_directory_indexes(stage, linked_dirs)
        rewritten_directory_links = rewrite_directory_links(checker, stage)

        # Copy any staged hidden files (MkDocs excludes dot-paths from normal
        # page/static processing) into the final site after the build.
        hidden_staged = sorted(
            pathlib.PurePosixPath(rel)
            for rel in source_for_staged
            if any(part.startswith(".") for part in pathlib.PurePosixPath(rel).parts)
        )

        env = os.environ.copy()
        env.update(
            {
                "NO_MKDOCS_2_WARNING": "1",
                "O3K_DOCS_STAGE_DIR": str(stage),
                "O3K_DOCS_SITE_DIR": str(output),
                "O3K_DOCS_SITE_URL": site_url,
                "PYTHONHASHSEED": "0",
                "TZ": "UTC",
                "LC_ALL": "C.UTF-8",
                "LANG": "C.UTF-8",
            }
        )
        command = [
            sys.executable,
            "-m",
            "mkdocs",
            "build",
            "--strict",
            "--clean",
            "--quiet",
            "-f",
            str(root / "mkdocs.yml"),
        ]
        result = subprocess.run(command, cwd=root, env=env, check=False)
        if result.returncode != 0:
            print(
                "MkDocs build failed. Ensure the pinned dependencies are installed:\n"
                "  python3 -m pip install --require-hashes --no-deps "
                "-r docs/documentation/requirements-site.txt",
                file=sys.stderr,
            )
            return result.returncode

        for rel in hidden_staged:
            source = stage / rel
            destination = output / rel
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, destination)

        try:
            generated_outputs = stage_docs5_outputs(
                generated_dir, output, root=root
            )
        except SystemExit as error:
            print(str(error), file=sys.stderr)
            return 1

        if manifest_path is not None:
            write_digest_manifest(output, manifest_path)

        try:
            display_output = output.relative_to(root).as_posix()
        except ValueError:
            display_output = output.as_posix()
        print(
            "Built offline documentation site: "
            f"{display_output} "
            f"(base_path={base_path}, site_url={site_url}, "
            f"generated_indexes={len(generated_indexes)}, "
            f"rewritten_directory_links={rewritten_directory_links}, "
            f"staged_docs5_outputs={', '.join(generated_outputs) or 'none'})"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())

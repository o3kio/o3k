#!/usr/bin/env python3
"""Deterministic Markdown intra-repository link checker.

Checks local file links, images, Markdown reference-style links/definitions,
HTML ``href``/``src`` attributes, and GitHub-compatible Markdown heading anchors
in every repository Markdown file. External URLs, mailto/tel links,
same-document fragments, and links inside fenced (including blockquote-prefixed
fences) or inline code are ignored.

Usage:
    python3 scripts/check-markdown-links.py [--root REPO_ROOT]
    python3 scripts/check-markdown-links.py --self-test
"""

from __future__ import annotations

import argparse
import html
import pathlib
import re
import sys
import tempfile
import urllib.parse

EXCLUDED_DIRS = {
    ".git",
    ".venv",
    ".worktrees",
    "__pycache__",
    "node_modules",
    "target",
}
EXTERNAL_PREFIXES = (
    "http://",
    "https://",
    "mailto:",
    "ftp://",
    "ftps://",
    "tel:",
    "data:",
)
INLINE_CODE_RE = re.compile(r"(`+)[^`\n]*?\1")
BLOCKQUOTE_PREFIX_RE = re.compile(r"^(?:[ \t]{0,3}>[ \t]?)+")
FENCE_RE = re.compile(r"^(`{3,}|~{3,})(.*)$")
HEADING_RE = re.compile(r"^[ ]{0,3}(#{1,6})(?:[ \t]+(.*?))?[ \t]*$")
DEFINITION_RE = re.compile(r"^[ ]{0,3}\[([^\]]+)\]:[ \t]*(.*)$")


def strip_blockquote_prefix(line: str) -> str:
    return BLOCKQUOTE_PREFIX_RE.sub("", line, count=1)


def iter_visible_lines(text: str):
    """Yield ``(line_number, blockquote-stripped line, in_fence)``."""
    fence_char: str | None = None
    fence_len = 0
    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        line = strip_blockquote_prefix(raw_line)
        stripped = line.lstrip()
        fence = FENCE_RE.match(stripped)
        if fence:
            marker = fence.group(1)
            rest = fence.group(2)
            if fence_char is None:
                if not (marker[0] == "`" and "`" in rest):
                    fence_char = marker[0]
                    fence_len = len(marker)
                    yield line_number, line, True
                    continue
            elif (
                marker[0] == fence_char
                and len(marker) >= fence_len
                and rest.strip() == ""
            ):
                fence_char = None
                fence_len = 0
                yield line_number, line, True
                continue
        if fence_char is not None:
            yield line_number, line, True
            continue
        yield line_number, line, False


def blank_inline_code(line: str) -> str:
    return INLINE_CODE_RE.sub(lambda match: " " * len(match.group(0)), line)


def iter_html_tags(text: str):
    """Yield ``(start_index, tag)`` for HTML tags, quote-aware."""
    index = 0
    length = len(text)
    while index < length:
        if text.startswith("<!--", index):
            end = text.find("-->", index + 4)
            if end == -1:
                return
            index = end + 3
            continue
        if (
            text[index] == "<"
            and index + 1 < length
            and text[index + 1].isascii()
            and text[index + 1].isalpha()
        ):
            quote: str | None = None
            cursor = index + 1
            while cursor < length:
                char = text[cursor]
                if quote is not None:
                    if char == quote:
                        quote = None
                    cursor += 1
                    continue
                if char in {'"', "'"}:
                    quote = char
                    cursor += 1
                    continue
                if char == ">":
                    yield index, text[index:cursor + 1]
                    index = cursor + 1
                    break
                cursor += 1
            else:
                return
            continue
        index += 1


def iter_tag_attributes(tag: str):
    """Yield ``(attribute_name, value)`` from a single HTML tag."""
    index = 1
    length = len(tag)
    while index < length and tag[index] not in " \t\r\n/>":
        index += 1
    while index < length - 1:
        while index < length and tag[index] in " \t\r\n/":
            index += 1
        if index >= length - 1 or tag[index] == ">":
            return
        name_start = index
        while index < length and tag[index] not in " \t\r\n=/>":
            index += 1
        name = tag[name_start:index].lower()
        while index < length and tag[index] in " \t\r\n":
            index += 1
        if index >= length or tag[index] != "=":
            continue
        index += 1
        while index < length and tag[index] in " \t\r\n":
            index += 1
        if index < length and tag[index] in {'"', "'"}:
            quote = tag[index]
            index += 1
            value_start = index
            while index < length and tag[index] != quote:
                index += 1
            value = tag[value_start:index]
            if index < length:
                index += 1
        else:
            value_start = index
            while index < length and tag[index] not in " \t\r\n>":
                index += 1
            value = tag[value_start:index]
        if name:
            yield name, value


def iter_html_attributes(text: str):
    """Yield ``(line_number, attribute_name, value)`` for HTML tags."""
    for start, tag in iter_html_tags(text):
        line_number = text.count("\n", 0, start) + 1
        for name, value in iter_tag_attributes(tag):
            yield line_number, name, value


def heading_plain_text(raw: str) -> str:
    text = raw.strip()
    text = re.sub(
        r"(`+)(.+?)\1",
        lambda match: match.group(2).strip(),
        text,
    )
    text = simplify_markdown_links(text)
    text = re.sub(r"<[^>]+>", "", text)
    text = html.unescape(text)
    text = re.sub(r"~~(.*?)~~", r"\1", text)
    text = re.sub(r"(\*\*|__)(.*?)\1", r"\2", text)
    text = re.sub(
        r"(?<!\w)([*_])(?=\S)(.*?)(?<=\S)\1(?!\w)",
        r"\2",
        text,
    )
    return text


def slugify(text: str) -> str:
    """Generate a GitHub-compatible Markdown heading slug."""
    slug = heading_plain_text(text).lower().strip()
    slug = re.sub(r"[^\w\s-]", "", slug)
    slug = re.sub(r"\s", "-", slug)
    return slug


def markdown_anchors(path: pathlib.Path) -> set[str]:
    text = path.read_text(encoding="utf-8", errors="replace")
    anchors: set[str] = set()
    heading_slugs: set[str] = set()
    slug_counts: dict[str, int] = {}
    lines = list(iter_visible_lines(text))
    visible_text = "\n".join(
        "" if in_fence else blank_inline_code(line)
        for _, line, in_fence in lines
    )
    for _, attribute, value in iter_html_attributes(visible_text):
        if attribute in {"id", "name"} and value:
            anchors.add(value)
    for _, line, in_fence in lines:
        if in_fence:
            continue
        heading = HEADING_RE.match(line)
        if not heading:
            continue
        raw = heading.group(2) or ""
        raw = re.sub(r"[ \t]+#+[ \t]*$", "", raw).strip()
        slug = slugify(raw)
        if not slug:
            continue
        count = slug_counts.get(slug, 0)
        candidate = slug if count == 0 else f"{slug}-{count}"
        while candidate in heading_slugs:
            count += 1
            candidate = f"{slug}-{count}"
        slug_counts[slug] = count + 1
        heading_slugs.add(candidate)
        anchors.add(candidate)
    return anchors


def normalize_label(label: str) -> str:
    return re.sub(r"\s+", " ", label.strip()).casefold()


def parse_definition_destination(content: str) -> str | None:
    content = content.strip()
    if not content:
        return None
    if content.startswith("<"):
        chars: list[str] = []
        index = 1
        while index < len(content):
            char = content[index]
            if char == "\\" and index + 1 < len(content):
                chars.append(content[index + 1])
                index += 2
                continue
            if char == ">":
                destination = "".join(chars)
                return destination or None
            chars.append(char)
            index += 1
        return None
    chars = []
    depth = 0
    index = 0
    while index < len(content):
        char = content[index]
        if char == "\\" and index + 1 < len(content):
            chars.append(content[index + 1])
            index += 2
            continue
        if char.isspace():
            break
        if char == "(":
            depth += 1
        elif char == ")":
            if depth == 0:
                return None
            depth -= 1
        chars.append(char)
        index += 1
    if depth != 0:
        return None
    destination = "".join(chars)
    return destination or None


def find_matching_bracket(line: str, open_index: int) -> int | None:
    depth = 0
    index = open_index
    while index < len(line):
        char = line[index]
        if char == "\\" and index + 1 < len(line):
            index += 2
            continue
        if char == "[":
            depth += 1
        elif char == "]":
            depth -= 1
            if depth == 0:
                return index
        index += 1
    return None


def parse_inline_destination(
    line: str, start: int
) -> tuple[str, int] | None:
    """Parse an inline link destination/title after ``](``."""
    index = start
    while index < len(line) and line[index] in " \t":
        index += 1
    if index >= len(line):
        return None
    if line[index] == "<":
        chars: list[str] = []
        index += 1
        while index < len(line):
            char = line[index]
            if char == "\\" and index + 1 < len(line):
                chars.append(line[index + 1])
                index += 2
                continue
            if char == ">":
                index += 1
                break
            if char == "<":
                return None
            chars.append(char)
            index += 1
        else:
            return None
        destination = "".join(chars)
    else:
        chars = []
        depth = 0
        while index < len(line):
            char = line[index]
            if char == "\\" and index + 1 < len(line):
                chars.append(line[index + 1])
                index += 2
                continue
            if char == "(":
                depth += 1
                chars.append(char)
                index += 1
                continue
            if char == ")":
                if depth == 0:
                    return "".join(chars), index + 1
                depth -= 1
                chars.append(char)
                index += 1
                continue
            if char in " \t":
                break
            chars.append(char)
            index += 1
        else:
            return None
        destination = "".join(chars)
    while index < len(line) and line[index] in " \t":
        index += 1
    if index < len(line) and line[index] == ")":
        return destination, index + 1
    if index >= len(line):
        return None
    delimiter = line[index]
    if delimiter in {'"', "'"}:
        index += 1
        while index < len(line):
            char = line[index]
            if char == "\\" and index + 1 < len(line):
                index += 2
                continue
            if char == delimiter:
                index += 1
                break
            index += 1
        else:
            return None
    elif delimiter == "(":
        index += 1
        depth = 1
        while index < len(line):
            char = line[index]
            if char == "\\" and index + 1 < len(line):
                index += 2
                continue
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0:
                    index += 1
                    break
            index += 1
        else:
            return None
    else:
        return None
    while index < len(line) and line[index] in " \t":
        index += 1
    if index < len(line) and line[index] == ")":
        return destination, index + 1
    return None


def simplify_markdown_links(text: str) -> str:
    """Replace Markdown links/images with their display labels."""
    output: list[str] = []
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if char == "\\" and index + 1 < length:
            output.append(text[index + 1])
            index += 2
            continue
        if char == "!" and index + 1 < length and text[index + 1] == "[":
            open_index = index + 1
        elif char == "[":
            open_index = index
        else:
            output.append(char)
            index += 1
            continue
        close_index = find_matching_bracket(text, open_index)
        if close_index is None:
            output.append(char)
            index += 1
            continue
        after = close_index + 1
        label = simplify_markdown_links(text[open_index + 1:close_index])
        if after < length and text[after] == "(":
            parsed = parse_inline_destination(text, after + 1)
            if parsed is not None:
                _, end_index = parsed
                output.append(label)
                index = end_index
                continue
        if after < length and text[after] == "[":
            second_close = find_matching_bracket(text, after)
            if second_close is not None:
                output.append(label)
                index = second_close + 1
                continue
        output.append(char)
        index += 1
    return "".join(output)


def find_inline_destinations(line: str) -> list[str]:
    """Return destinations of inline Markdown links/images on a line."""
    destinations: list[str] = []
    index = 0
    length = len(line)
    while index < length:
        char = line[index]
        if char == "\\" and index + 1 < length:
            index += 2
            continue
        if char == "!" and index + 1 < length and line[index + 1] == "[":
            open_index = index + 1
        elif char == "[":
            open_index = index
        else:
            index += 1
            continue
        close_index = find_matching_bracket(line, open_index)
        if close_index is None:
            index = open_index + 1
            continue
        after = close_index + 1
        if after < length and line[after] == "(":
            parsed = parse_inline_destination(line, after + 1)
            if parsed is not None:
                destination, end_index = parsed
                destinations.append(destination)
                destinations.extend(
                    find_inline_destinations(line[open_index + 1:close_index])
                )
                index = end_index
                continue
            index = open_index + 1
            continue
        if after < length and line[after] == "[":
            second_close = find_matching_bracket(line, after)
            if second_close is not None:
                destinations.extend(
                    find_inline_destinations(line[open_index + 1:close_index])
                )
                index = second_close + 1
                continue
            index = open_index + 1
            continue
        destinations.extend(
            find_inline_destinations(line[open_index + 1:close_index])
        )
        index = close_index + 1
    return destinations


def iter_markdown_files(root: pathlib.Path) -> list[pathlib.Path]:
    files: list[pathlib.Path] = []
    for path in root.rglob("*.md"):
        relative = path.relative_to(root)
        if any(part in EXCLUDED_DIRS for part in relative.parts):
            continue
        if path.is_file():
            files.append(path)
    return sorted(files, key=lambda p: p.relative_to(root).as_posix())


def check_destination(
    root: pathlib.Path,
    md_file: pathlib.Path,
    line_number: int,
    destination: str,
    anchor_cache: dict[pathlib.Path, set[str]],
    errors: list[str],
) -> None:
    rel_md = md_file.relative_to(root).as_posix()
    destination = destination.strip()
    if not destination:
        return
    if destination.startswith("#"):
        if len(destination) > 1:
            anchor = urllib.parse.unquote(destination[1:])
            anchors = anchor_cache.setdefault(
                md_file, markdown_anchors(md_file)
            )
            if anchor not in anchors:
                errors.append(
                    f"{rel_md}:{line_number}: broken anchor '{destination}'"
                )
        return
    lowered = destination.lower()
    if lowered.startswith(EXTERNAL_PREFIXES) or destination.startswith("//"):
        return
    if destination.startswith("<") and destination.endswith(">"):
        destination = destination[1:-1]
    path_part, _, raw_fragment = destination.partition("#")
    path_part = urllib.parse.unquote(path_part)
    fragment = urllib.parse.unquote(raw_fragment)
    if not path_part:
        return
    if path_part.startswith("/"):
        target_path = (root / path_part.lstrip("/")).resolve()
    else:
        target_path = (md_file.parent / path_part).resolve()
    if target_path != root and root not in target_path.parents:
        errors.append(
            f"{rel_md}:{line_number}: link escapes repository '{destination}'"
        )
        return
    if not target_path.exists():
        errors.append(
            f"{rel_md}:{line_number}: broken link '{destination}' "
            f"(target missing: {target_path.relative_to(root).as_posix()})"
        )
        return
    if (
        fragment
        and target_path.is_file()
        and target_path.suffix.lower() == ".md"
    ):
        anchors = anchor_cache.setdefault(
            target_path, markdown_anchors(target_path)
        )
        if fragment not in anchors:
            errors.append(
                f"{rel_md}:{line_number}: broken anchor '{destination}' "
                f"(anchor '{fragment}' not found in "
                f"{target_path.relative_to(root).as_posix()})"
            )


def check_repository(root: pathlib.Path) -> list[str]:
    root = root.resolve()
    errors: list[str] = []
    anchor_cache: dict[pathlib.Path, set[str]] = {}
    for md_file in iter_markdown_files(root):
        text = md_file.read_text(encoding="utf-8", errors="replace")
        lines = list(iter_visible_lines(text))
        definition_lines: set[int] = set()
        for line_number, line, in_fence in lines:
            if in_fence:
                continue
            definition = DEFINITION_RE.match(line)
            if not definition:
                continue
            if definition.group(1).startswith("^"):
                # Footnote definition, not a Markdown link reference definition.
                continue
            destination = parse_definition_destination(
                definition.group(2)
            )
            if destination is None:
                continue
            definition_lines.add(line_number)
            check_destination(
                root,
                md_file,
                line_number,
                destination,
                anchor_cache,
                errors,
            )
        for line_number, line, in_fence in lines:
            if in_fence or line_number in definition_lines:
                continue
            visible = blank_inline_code(line)
            for destination in find_inline_destinations(visible):
                check_destination(
                    root,
                    md_file,
                    line_number,
                    destination,
                    anchor_cache,
                    errors,
                )
        visible_text = "\n".join(
            "" if in_fence else blank_inline_code(line)
            for _, line, in_fence in lines
        )
        for line_number, attribute, value in iter_html_attributes(visible_text):
            if attribute in {"href", "src"}:
                check_destination(
                    root,
                    md_file,
                    line_number,
                    value,
                    anchor_cache,
                    errors,
                )
    return errors


def run_self_test() -> None:
    with tempfile.TemporaryDirectory(prefix="o3k-link-check.") as tmp:
        root = pathlib.Path(tmp)
        (root / "docs" / "nested").mkdir(parents=True)
        (root / "docs" / "nested dir").mkdir()
        (root / "docs" / "spec.md").write_text(
            "# Main Title\n\n"
            "## A Section\n\n"
            "## Foo_Bar\n\n"
            "## Duplicate\n\n"
            "## Duplicate\n\n"
            "## API: `Foo` & Bar\n\n"
            "## See [link](path(1).md)\n\n"
            "<a id=\"explicit-anchor\"></a>\n",
            encoding="utf-8",
        )
        (root / "docs" / "path(1).md").write_text(
            "# Parens\n", encoding="utf-8"
        )
        (root / "docs" / "nested dir" / "space.md").write_text(
            "# Space\n", encoding="utf-8"
        )
        (root / "docs" / "nested" / "image.md").write_text(
            "# Image\n\n[Back](../spec.md#a-section)\n", encoding="utf-8"
        )
        (root / "docs" / "README.md").write_text(
            "# Docs\n\n"
            "[Spec](spec.md#a-section)\n"
            "[Explicit](spec.md#explicit-anchor)\n"
            "[Local](#docs)\n"
            "[Image](nested/image.md)\n"
            "[External](https://example.invalid/no-check)\n"
            "[Directory](nested)\n"
            "[Balanced](path(1).md)\n"
            "[Optional title](spec.md \"Title (with parens)\")\n"
            "[Optional single title](spec.md 'Title')\n"
            "[Optional paren title](spec.md (Title))\n"
            "[Angle destination](<nested dir/space.md>)\n"
            "[Reference][ref-label]\n"
            "[Collapsed][]\n"
            "[Shortcut]\n"
            "![Reference image][img-ref]\n"
            "[Github duplicate](spec.md#duplicate-1)\n"
            "[Github punctuation](spec.md#api-foo--bar)\n"
            "[Github underscore](spec.md#foo_bar)\n"
            "[Balanced heading link](spec.md#see-link)\n"
            "[![Nested valid image](nested/image.md)](spec.md)\n"
            "\\[Escaped bracket is not a link](missing-escaped.md)\n"
            "<a href=\"spec.md#a-section\">HTML anchor</a>\n"
            "<img src=\"nested/image.md\" alt=\"HTML image\">\n"
            "<a title=\"x > y\" href=\"spec.md#a-section\">HTML title greater-than</a>\n"
            "<a\n href=\"spec.md#a-section\">HTML multiline</a>\n\n"
            "[ref-label]: spec.md#a-section\n"
            "[collapsed]: nested/image.md \"Collapsed title\"\n"
            "[shortcut]: <nested dir/space.md> 'Space title'\n"
            "[img-ref]: nested/image.md\n"
            "[unused-ref]: spec.md#explicit-anchor\n"
            "[Literal][undefined-label] is not a defined reference.\n"
            "Footnote reference.[^footnote]\n\n"
            "[^footnote]: This is a footnote.\n\n"
            "```md\n[Ignored](missing.md)\n```\n\n"
            "> ```md\n> [Ignored blockquote](missing-blockquote.md)\n> ```\n\n"
            "Inline `[Ignored](missing-inline.md)` and "
            "`<a href=\"missing-html.md\">` are ignored.\n",
            encoding="utf-8",
        )
        valid = check_repository(root)
        assert not valid, f"valid fixture unexpectedly failed: {valid}"

        cases = {
            "missing file": "[Broken](missing.md)\n",
            "missing anchor": "[Broken](spec.md#does-not-exist)\n",
            "same-file missing anchor": "[Broken](#does-not-exist)\n",
            "escapes repository": "[Outside](../../../outside.md)\n",
            "broken reference definition": (
                "[Ref][broken-ref]\n\n"
                "[broken-ref]: missing-reference.md\n"
            ),
            "broken reference definition with title": (
                "[broken-ref-title]: missing-reference-title.md \"Title\"\n"
            ),
            "broken missing file with title": (
                "[Broken](missing-title.md \"Title (with parens)\")\n"
            ),
            "broken balanced destination": (
                "[Broken](missing(1).md)\n"
            ),
            "broken HTML href": (
                "<a href=\"missing-html.md\">Broken</a>\n"
            ),
            "broken HTML src": (
                "<img src=\"missing-image.md\" alt=\"Broken\">\n"
            ),
            "broken HTML href anchor": (
                "<a href=\"spec.md#missing-html-anchor\">Broken</a>\n"
            ),
            "non-GitHub raw heading anchor": (
                "[Legacy raw](spec.md#a%20section)\n"
            ),
            "non-GitHub legacy underscore anchor": (
                "[Legacy underscore](spec.md#foo-bar)\n"
            ),
            "non-GitHub case-insensitive anchor": (
                "[Case](spec.md#A-Section)\n"
            ),
            "nested image link missing inner destination": (
                "[![alt](missing-nested.png)](spec.md)\n"
            ),
            "HTML href after quoted greater-than": (
                "<a title=\"x > y\" href=\"missing-html-after-gt.md\">Broken</a>\n"
            ),
            "multiline HTML href": (
                "<a\n href=\"missing-html-multiline.md\">Broken</a>\n"
            ),
        }
        for label, body in cases.items():
            (root / "docs" / "broken.md").write_text(
                "# Broken\n\n" + body, encoding="utf-8"
            )
            errors = check_repository(root)
            assert errors, f"self-test failed to reject {label}"
        (root / "docs" / "broken.md").unlink()

        # A repository root nested below an excluded directory name must still
        # be scanned; only paths relative to the root are excluded.
        for excluded_parent in ("target", ".worktrees"):
            nested_root = root / excluded_parent / "nested-repo"
            (nested_root / "docs").mkdir(parents=True)
            (nested_root / "docs" / "broken.md").write_text(
                "# Broken\n\n[Missing](missing.md)\n", encoding="utf-8"
            )
            nested_files = iter_markdown_files(nested_root)
            assert nested_files, (
                f"nested root under {excluded_parent} produced no Markdown files"
            )
            assert check_repository(nested_root), (
                f"nested root under {excluded_parent} failed to detect broken link"
            )
    print("Markdown link checker self-test passed.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=".", help="Repository root")
    parser.add_argument(
        "--self-test", action="store_true", help="Run deterministic negative fixture"
    )
    args = parser.parse_args()
    if args.self_test:
        run_self_test()
        return 0
    root = pathlib.Path(args.root).resolve()
    errors = check_repository(root)
    if errors:
        print("Broken intra-repository Markdown links detected:", file=sys.stderr)
        for error in errors:
            print(f"  {error}", file=sys.stderr)
        return 1
    count = len(iter_markdown_files(root))
    print(f"Markdown link check passed: {count} Markdown files, 0 broken links.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

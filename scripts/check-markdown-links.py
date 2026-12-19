#!/usr/bin/env python3
"""Deterministic Markdown intra-repository link checker.

Checks local file links, images, and Markdown heading anchors in every
repository Markdown file. External URLs, mailto/tel links, same-document
fragments, and links inside fenced or inline code are ignored.

Usage:
    python3 scripts/check-markdown-links.py [--root REPO_ROOT]
    python3 scripts/check-markdown-links.py --self-test
"""

from __future__ import annotations

import argparse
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
INLINE_LINK_RE = re.compile(r"!?\[[^\]\n]*\]\(([^)\n]+)\)")
INLINE_CODE_RE = re.compile(r"(`+)[^`\n]*?\1")
HEADING_RE = re.compile(r"^#{1,6}\s+(.*?)\s*#*\s*$")
HTML_ANCHOR_RE = re.compile(
    r"<(?:a\b[^>]*\b(?:id|name)|[A-Za-z][^>]*\bid)\s*=\s*[\"']([^\"']+)[\"']",
    re.IGNORECASE,
)


def slugify(text: str) -> str:
    """Approximate GitHub heading slug generation deterministically."""
    text = re.sub(r"<[^>]+>", "", text)
    text = re.sub(r"[`*~]", "", text)
    text = text.strip().lower()
    text = re.sub(r"[^\w\s-]", "", text)
    text = re.sub(r"\s", "-", text)
    return text


def legacy_slugify(text: str) -> str:
    """Slug form historically accepted by validate-adr-index.py."""
    text = text.strip().lower()
    text = re.sub(r"[^\w\s-]", "", text)
    text = re.sub(r"[\s_]+", "-", text)
    return text.strip("-")


def markdown_anchors(path: pathlib.Path) -> set[str]:
    text = path.read_text(encoding="utf-8", errors="replace")
    anchors: set[str] = set()
    slug_counts: dict[str, int] = {}
    fence_char: str | None = None
    fence_len = 0
    for line in text.splitlines():
        stripped = line.lstrip()
        fence = re.match(r"^(`{3,}|~{3,})", stripped)
        if fence:
            marker = fence.group(1)
            if fence_char is None:
                fence_char = marker[0]
                fence_len = len(marker)
            elif marker[0] == fence_char and len(marker) >= fence_len:
                fence_char = None
                fence_len = 0
            continue
        if fence_char is not None:
            continue
        for anchor in HTML_ANCHOR_RE.findall(line):
            anchors.add(anchor)
        heading = HEADING_RE.match(line)
        if not heading:
            continue
        raw = heading.group(1).strip()
        slug = slugify(raw)
        count = slug_counts.get(slug, 0)
        slug_counts[slug] = count + 1
        anchors.add(slug if count == 0 else f"{slug}-{count}")
        anchors.add(legacy_slugify(raw))
        anchors.add(raw.lower())
    return anchors


def parse_destination(content: str) -> str:
    content = content.strip()
    if content.startswith("<"):
        end = content.find(">")
        return content[1:end] if end != -1 else content[1:]
    return content.split()[0]


def iter_markdown_files(root: pathlib.Path) -> list[pathlib.Path]:
    files: list[pathlib.Path] = []
    for path in root.rglob("*.md"):
        if any(part in EXCLUDED_DIRS for part in path.parts):
            continue
        if path.is_file():
            files.append(path)
    return sorted(files, key=lambda p: p.relative_to(root).as_posix())


def check_repository(root: pathlib.Path) -> list[str]:
    root = root.resolve()
    errors: list[str] = []
    anchor_cache: dict[pathlib.Path, set[str]] = {}
    for md_file in iter_markdown_files(root):
        rel_md = md_file.relative_to(root).as_posix()
        lines = md_file.read_text(encoding="utf-8", errors="replace").splitlines()
        fence_char: str | None = None
        fence_len = 0
        for line_number, line in enumerate(lines, start=1):
            stripped = line.lstrip()
            fence = re.match(r"^(`{3,}|~{3,})", stripped)
            if fence:
                marker = fence.group(1)
                if fence_char is None:
                    fence_char = marker[0]
                    fence_len = len(marker)
                elif marker[0] == fence_char and len(marker) >= fence_len:
                    fence_char = None
                    fence_len = 0
                continue
            if fence_char is not None:
                continue
            visible = INLINE_CODE_RE.sub("", line)
            for match in INLINE_LINK_RE.finditer(visible):
                destination = parse_destination(match.group(1))
                if not destination or destination.startswith("#"):
                    if destination.startswith("#") and len(destination) > 1:
                        anchor = urllib.parse.unquote(destination[1:])
                        target_path = md_file
                        anchors = anchor_cache.setdefault(
                            target_path, markdown_anchors(target_path)
                        )
                        if anchor not in anchors and anchor.lower() not in {
                            a.lower() for a in anchors
                        }:
                            errors.append(
                                f"{rel_md}:{line_number}: broken anchor '{destination}'"
                            )
                    continue
                lowered = destination.lower()
                if lowered.startswith(EXTERNAL_PREFIXES) or destination.startswith("//"):
                    continue
                if destination.startswith("<") and destination.endswith(">"):
                    destination = destination[1:-1]
                path_part, _, raw_fragment = destination.partition("#")
                path_part = urllib.parse.unquote(path_part)
                fragment = urllib.parse.unquote(raw_fragment)
                if path_part.startswith("/"):
                    target_path = (root / path_part.lstrip("/")).resolve()
                else:
                    target_path = (md_file.parent / path_part).resolve()
                if target_path != root and root not in target_path.parents:
                    errors.append(
                        f"{rel_md}:{line_number}: link escapes repository '{destination}'"
                    )
                    continue
                if not target_path.exists():
                    errors.append(
                        f"{rel_md}:{line_number}: broken link '{destination}' "
                        f"(target missing: {target_path.relative_to(root).as_posix()})"
                    )
                    continue
                if fragment and target_path.is_file() and target_path.suffix == ".md":
                    anchors = anchor_cache.setdefault(
                        target_path, markdown_anchors(target_path)
                    )
                    if fragment not in anchors and fragment.lower() not in {
                        a.lower() for a in anchors
                    }:
                        errors.append(
                            f"{rel_md}:{line_number}: broken anchor '{destination}' "
                            f"(anchor '{fragment}' not found in "
                            f"{target_path.relative_to(root).as_posix()})"
                        )
    return errors


def run_self_test() -> None:
    with tempfile.TemporaryDirectory(prefix="o3k-link-check.") as tmp:
        root = pathlib.Path(tmp)
        (root / "docs" / "nested").mkdir(parents=True)
        (root / "docs" / "spec.md").write_text(
            "# Main Title\n\n## A Section\n\n<a id=\"explicit-anchor\"></a>\n",
            encoding="utf-8",
        )
        (root / "docs" / "README.md").write_text(
            "# Docs\n\n"
            "[Spec](spec.md#a-section)\n"
            "[Explicit](spec.md#explicit-anchor)\n"
            "[Local](#docs)\n"
            "[Image](nested/image.md)\n"
            "[External](https://example.invalid/no-check)\n"
            "[Directory](nested)\n\n"
            "```md\n[Ignored](missing.md)\n```\n\n"
            "Inline `[Ignored](missing-inline.md)` is ignored.\n",
            encoding="utf-8",
        )
        (root / "docs" / "nested" / "image.md").write_text(
            "# Image\n\n[Back](../spec.md#a-section)\n", encoding="utf-8"
        )
        valid = check_repository(root)
        assert not valid, f"valid fixture unexpectedly failed: {valid}"

        cases = {
            "missing file": "[Broken](missing.md)\n",
            "missing anchor": "[Broken](spec.md#does-not-exist)\n",
            "same-file missing anchor": "[Broken](#does-not-exist)\n",
            "escapes repository": "[Outside](../../../outside.md)\n",
        }
        for label, body in cases.items():
            (root / "docs" / "broken.md").write_text(
                "# Broken\n\n" + body, encoding="utf-8"
            )
            errors = check_repository(root)
            assert errors, f"self-test failed to reject {label}"
        (root / "docs" / "broken.md").unlink()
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

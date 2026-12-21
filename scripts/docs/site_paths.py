"""Shared documentation-site base-path validation and resolution helpers."""

from __future__ import annotations

import pathlib
import urllib.parse

HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


def _has_control_or_space(value: str) -> bool:
    return any(
        ord(char) < 0x20 or ord(char) == 0x7F or char.isspace()
        for char in value
    )


def _valid_base_path_segment(segment: str) -> bool:
    if not segment or segment in {".", ".."}:
        return False
    if _has_control_or_space(segment):
        return False
    if any(char in "\\?#" for char in segment):
        return False
    index = 0
    while index < len(segment):
        if segment[index] == "%":
            if (
                index + 2 >= len(segment)
                or segment[index + 1] not in HEX_DIGITS
                or segment[index + 2] not in HEX_DIGITS
            ):
                return False
            index += 3
            continue
        index += 1
    try:
        decoded = urllib.parse.unquote(segment, errors="strict")
    except UnicodeDecodeError:
        return False
    if not decoded or decoded in {".", ".."}:
        return False
    if _has_control_or_space(decoded):
        return False
    if any(char in "/\\?#" for char in decoded):
        return False
    return True


BASE_PATH_SAFE = "-._~"


def normalize_base_path(raw: str) -> str:
    """Validate and normalize a static-hosting base path to ``/path/`` form.

    Each validated path segment is decoded for canonical validation and then
    re-encoded with RFC 3986 unreserved characters only, so the returned path is
    safe to embed in a ``site_url`` while matching decoded URL paths during
    built-site containment checks.
    """
    if not isinstance(raw, str):
        raise ValueError("base path must be a string")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in raw):
        raise ValueError("base path must not contain control characters")
    if any(char.isspace() for char in raw):
        raise ValueError("base path must not contain whitespace")
    if any(char in "\\?#" for char in raw):
        raise ValueError(
            "base path must not contain backslashes, query strings, or fragments"
        )
    if not raw or raw == "/":
        return "/"
    path = raw if raw.startswith("/") else "/" + raw
    if "//" in path:
        raise ValueError("base path must not contain empty path segments")
    if path.endswith("/"):
        path = path[:-1]
    segments = path[1:].split("/")
    canonical_segments: list[str] = []
    for segment in segments:
        if not _valid_base_path_segment(segment):
            raise ValueError(f"invalid base path segment: {segment!r}")
        decoded = urllib.parse.unquote(segment, errors="strict")
        canonical_segments.append(
            urllib.parse.quote(decoded, safe=BASE_PATH_SAFE, encoding="utf-8")
        )
    return "/" + "/".join(canonical_segments) + "/"


def _decoded_base_path(base_path: str) -> str:
    if base_path == "/":
        return "/"
    if not base_path.startswith("/") or not base_path.endswith("/"):
        raise ValueError("base path must be normalized before resolution")
    segments = base_path[1:-1].split("/")
    decoded_segments: list[str] = []
    for segment in segments:
        if not _valid_base_path_segment(segment):
            raise ValueError(f"invalid base path segment: {segment!r}")
        try:
            decoded = urllib.parse.unquote(segment, errors="strict")
        except UnicodeDecodeError as error:
            raise ValueError(f"invalid base path segment: {segment!r}") from error
        decoded_segments.append(decoded)
    return "/" + "/".join(decoded_segments) + "/"


def root_relative_site_path(decoded_path: str, base_path: str) -> str | None:
    """Map a decoded root-relative URL path into the configured site root.

    Returns a site-root-relative path (possibly empty) or ``None`` when the URL
    path is outside the configured base path. ``base_path`` must already be
    normalized by :func:`normalize_base_path`; its percent-encoded segments are
    decoded before comparison with the already-decoded URL path.
    """
    if not decoded_path.startswith("/"):
        raise ValueError("root-relative URL path must start with '/'")
    decoded_base = _decoded_base_path(base_path)
    if decoded_base == "/":
        return decoded_path.lstrip("/")
    if not decoded_path.startswith(decoded_base):
        return None
    return decoded_path[len(decoded_base) :].lstrip("/")


ROOT_README_SOURCE = "README.md"
ROOT_README_STAGED = "repository-README.md"
HOME_SOURCE = "docs/documentation/site-home.md"


def published_site_path_for_source(rel: str) -> str:
    """Return the deterministic published site-root-relative path for a source.

    Markdown sources follow build-site.py's MkDocs directory-URL mapping;
    non-Markdown sources are published at their repository-relative path.
    """
    if rel == ROOT_README_SOURCE:
        staged = ROOT_README_STAGED
    elif rel == HOME_SOURCE:
        staged = "index.md"
    else:
        staged = rel
    if not staged.endswith(".md"):
        return staged
    pure = pathlib.PurePosixPath(staged)
    if pure.name.lower() == "readme.md" or pure.name == "index.md":
        parent = pure.parent.as_posix()
        return "index.html" if parent == "." else f"{parent}/index.html"
    return pure.with_suffix("").as_posix() + "/index.html"


def published_site_path_for_directory(rel: str) -> str:
    """Return the published site-root-relative index path for a source directory."""
    normalized = rel.strip("/")
    return "index.html" if not normalized else f"{normalized}/index.html"

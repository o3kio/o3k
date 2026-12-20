"""Shared documentation-site base-path validation and resolution helpers."""

from __future__ import annotations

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


def normalize_base_path(raw: str) -> str:
    """Validate and normalize a static-hosting base path to ``/path/`` form."""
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
    for segment in segments:
        if not _valid_base_path_segment(segment):
            raise ValueError(f"invalid base path segment: {segment!r}")
    return "/" + "/".join(segments) + "/"


def root_relative_site_path(decoded_path: str, base_path: str) -> str | None:
    """Map a decoded root-relative URL path into the configured site root.

    Returns a site-root-relative path (possibly empty) or ``None`` when the URL
    path is outside the configured base path. ``base_path`` must already be
    normalized by :func:`normalize_base_path`.
    """
    if not decoded_path.startswith("/"):
        raise ValueError("root-relative URL path must start with '/'")
    if base_path != "/" and (
        not base_path.startswith("/") or not base_path.endswith("/")
    ):
        raise ValueError("base path must be normalized before resolution")
    if base_path == "/":
        return decoded_path.lstrip("/")
    if not decoded_path.startswith(base_path):
        return None
    return decoded_path[len(base_path) :].lstrip("/")

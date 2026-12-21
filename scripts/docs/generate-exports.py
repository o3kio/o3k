#!/usr/bin/env python3
"""Generate deterministic DOCS.5 documentation exports.

The repository Markdown sources remain the single source of truth. This script
reads explicit metadata blocks from source pages plus the checked-in
``scripts/docs/exports-manifest.json`` allowlist and emits:

- ``docs-index.json`` — machine-readable, source-linked metadata projection;
- ``llms.txt`` — bounded curated index with canonical agent pointers;
- ``llms-full.txt`` — optional bounded concatenation of explicitly allowlisted
  public explanatory pages (disabled or omitted when not configured).

Generated outputs are deterministic projections, never authority. They are
published at the static-site root through ``scripts/docs/build-site.py
--generated-dir`` and a reviewed copy is committed under ``docs/generated/``
so CI can regenerate into a temporary directory and fail on any byte diff.

Usage:
    python3 scripts/docs/generate-exports.py --output-dir target/docs-generated
    python3 scripts/docs/generate-exports.py --check
    python3 scripts/docs/generate-exports.py --self-test
"""

from __future__ import annotations

import argparse
import html
import importlib.util
import ipaddress
import json
import pathlib
import posixpath
import re
import shutil
import sys
import tempfile
import unicodedata
import urllib.parse
from typing import Any, NoReturn

from site_paths import (
    published_site_path_for_directory,
    published_site_path_for_source,
)

SCHEMA = "o3k.docs-exports-manifest.v1"
INDEX_SCHEMA = "o3k.docs-index.v1"
GENERATOR_REL = "scripts/docs/generate-exports.py"
MANIFEST_REL = "scripts/docs/exports-manifest.json"
COMMITTED_GENERATED_DIR = "docs/generated"
OUTPUT_NAMES = ("docs-index.json", "llms.txt", "llms-full.txt")

AUDIENCES = frozenset(
    {
        "tenant",
        "operator/admin",
        "deployer/SRE",
        "contributor",
        "service-developer",
        "architect/security-reviewer",
        "api-terraform-openstack-compatibility-user",
        "agent/LLM",
    }
)
TYPES = frozenset(
    {
        "concept",
        "guide",
        "architecture-summary",
        "decision-record",
        "spec",
        "contract",
        "compatibility-profile",
        "evidence-record",
        "historical-record",
        "index/projection",
    }
)
AUTHORITIES = frozenset(
    {"normative", "governance", "explanatory", "evidence", "historical"}
)
LIFECYCLES = frozenset({"current", "proposed", "historical", "superseded"})
CLAIM_SCOPES = frozenset({"current", "future", "evidence"})
DOMAINS = frozenset(
    {
        "cloud-kernel",
        "compatibility",
        "deployment",
        "governance",
        "identity",
        "service-registry",
        "compute",
        "network",
        "storage",
        "operations",
    }
)
SERVICES = frozenset(
    {
        "cloud-kernel",
        "identity",
        "service-registry",
        "compute",
        "placement",
        "network",
        "storage",
        "operations",
        "installer",
        "compatibility",
        "control-plane",
    }
)
PROMPT_LANDING_PAGES = frozenset(
    {
        "docs/prompts/README.md",
        "docs/prompts/p12-iam/README.md",
        "docs/prompts/p14/README.md",
        "docs/prompts/p15/README.md",
    }
)
FORBIDDEN_EXPORT_PREFIXES = (
    "docs/evidence/",
    "docs/releases/",
    "docs/archive/",
)
LLMS_FULL_FORBIDDEN_PREFIXES = (
    "docs/adr/",
    "docs/specs/",
    "docs/evidence/",
    "docs/releases/",
    "docs/archive/",
    "docs/prompts/",
    "docs/plan/",
    "docs/plans/",
    "contracts/",
    "compatibility/",
)
REQUIRED_POINTER_PATHS = ("AGENTS.md", "docs/NORMATIVE_SOURCES.md")
INDEX_TOP_LEVEL_FIELDS = frozenset(
    {
        "schema",
        "generated_projection",
        "warning",
        "source_of_truth",
        "generator",
        "manifest",
        "entry_count",
        "entries",
    }
)
INDEX_ENTRY_FIELDS = frozenset(
    {
        "title",
        "canonical_path",
        "source_path",
        "canonical_site_path",
        "audience",
        "type",
        "authority",
        "lifecycle",
        "claim_scope",
        "domain",
        "service",
        "related_adrs",
        "related_specs",
        "related_contracts",
        "profile",
        "provenance",
    }
)
PROVENANCE_FIELDS = frozenset(
    {
        "metadata_source",
        "classification_basis",
        "source_status",
        "authority_map_listing",
        "source_kind",
    }
)
CLASSIFICATION_BASES = frozenset(
    {
        "accepted-authority-record",
        "source-status-proposed-not-normative",
        "source-status-superseded-not-current",
        "historical-or-evidence-class",
        "page-metadata",
        "manifest-explicit",
    }
)
METADATA_REQUIRED_FIELDS = (
    "title",
    "canonical_path",
    "audience",
    "type",
    "authority",
    "lifecycle",
    "claim_scope",
    "domain",
    "service",
    "related_adrs",
    "related_specs",
    "related_contracts",
)
METADATA_OPTIONAL_FIELDS = ("profile",)
METADATA_ALLOWED_FIELDS = frozenset(
    METADATA_REQUIRED_FIELDS + METADATA_OPTIONAL_FIELDS
)
METADATA_LIST_FIELDS = frozenset(
    {
        "audience",
        "domain",
        "service",
        "related_adrs",
        "related_specs",
        "related_contracts",
    }
)
MANIFEST_TOP_LEVEL_FIELDS = frozenset(
    {
        "schema",
        "projection_warning",
        "required_pointers",
        "limits",
        "index",
        "llms_txt",
        "llms_full",
    }
)
LIMIT_FIELDS = frozenset(
    {"llms_txt_max_bytes", "llms_txt_max_entries", "llms_full_max_bytes"}
)
PAGE_METADATA_HEADER = '!!! info "Page metadata"'
CHINESE_COLON = "\uff1a"
_PROMPT_PATH_TOKEN_RE = re.compile(
    r"docs[ \t]*/[ \t]*prompts[ \t]*/[ \t]*(?P<rest>[^\s`\"'<>]*)",
    re.IGNORECASE,
)
_PROMPT_README_LANDING_RE = re.compile(
    r"^(?P<prefix>(?:[A-Za-z0-9][A-Za-z0-9_-]*/)*)README\.md(?P<tail>.*)$",
    re.IGNORECASE,
)
_PROMPT_BODY_EXTENSION_RE = re.compile(
    r"\.(?:md|txt|json|ya?ml)",
    re.IGNORECASE,
)
_README_LANDING_TAIL_PUNCTUATION = frozenset(
    ".,;:!?…()[]{}>\"'`*"
)

FORBIDDEN_CONTENT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "private key marker",
        re.compile(
            r"-----BEGIN[A-Z0-9 -]*PRIVATE KEY(?: BLOCK)?-----",
            re.IGNORECASE,
        ),
    ),
    (
        "OpenStack credential assignment",
        re.compile(
            r"(?<![A-Za-z0-9_])OS_[A-Z0-9_]+\s*=\s*\S+",
            re.IGNORECASE,
        ),
    ),
    (
        "credential file content marker",
        re.compile(r"\bclouds\s*:", re.IGNORECASE),
    ),
    (
        "credential assignment",
        re.compile(
            r"\b(?:password|passwd|secret|token|private[_-]?key|auth[_-]?token|"
            r"api[_-]?key|access[_-]?key)\s*(?:\s*:\s*=|\s*:=|\s*=|\s*:)\s*"
            r"[\"']?[^\s]{3,}",
            re.IGNORECASE,
        ),
    ),
    (
        "access token marker",
        re.compile(
            r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
            r"glpat-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|"
            r"xox[baprs]-[A-Za-z0-9-]{10,}|"
            r"sk-(?:proj-)?[A-Za-z0-9_-]{20,})\b",
            re.IGNORECASE,
        ),
    ),
    (
        "authorization bearer marker",
        re.compile(
            r"\bauthorization\s*:\s*(?:bearer|basic)\s+\S+",
            re.IGNORECASE,
        ),
    ),
    (
        "bearer token marker",
        re.compile(
            r"\bbearer\s+[A-Za-z0-9._~+/=-]{20,}\b",
            re.IGNORECASE,
        ),
    ),
    (
        "JWT token marker",
        re.compile(
            r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
            re.IGNORECASE,
        ),
    ),
    (
        "absolute host path",
        re.compile(
            r"(?:^|[^A-Za-z0-9_])/(?:home|users|root|tmp|etc|var|run|opt|srv|"
            r"mnt|proc|sys|dev|usr|workspace|private)/[A-Za-z0-9._-]+",
            re.IGNORECASE,
        ),
    ),
    (
        "absolute Windows host path",
        re.compile(
            r"\b[A-Za-z]:\\(?:Users|Documents and Settings|Windows)\\[^\\\s]+",
            re.IGNORECASE,
        ),
    ),
    (
        "private or loopback address",
        re.compile(
            r"\b(?:localhost|127\.0\.0\.1|0\.0\.0\.0|169\.254\.\d{1,3}\.\d{1,3}|"
            r"10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
            r"192\.168\.\d{1,3}\.\d{1,3}|"
            r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b"
            r"|(?<![0-9a-f:])::1(?![0-9a-f])"
            r"|\b0(?::0){6}:1\b"
            r"|\b(?:fc|fd)[0-9a-f]{2}:[0-9a-f:]*\b"
            r"|\bfe80:[0-9a-f:]*\b",
            re.IGNORECASE,
        ),
    ),
    (
        "private hostname",
        re.compile(
            r"\b[A-Za-z0-9-]+\.(?:internal|local|localdomain|lan|corp|home|"
            r"home\.arpa|intranet)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "personal email address",
        re.compile(
            r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
            re.IGNORECASE,
        ),
    ),
    (
        "chain-of-thought or reasoning trace marker",
        re.compile(
            r"\b(?:chain[- ]of[- ]thought|reasoning[_ -]?trace|"
            r"internal[_ ]reasoning|model[_ ]reasoning|scratchpad)\b\s*[:"
            + CHINESE_COLON
            + r"\-]",
            re.IGNORECASE,
        ),
    ),
    (
        "chain-of-thought heading",
        re.compile(
            r"(?m)^[ \t]{0,3}#{1,6}[ \t]+.*\b(?:chain[-_ ]of[-_ ]thought|"
            r"reasoning[_ -]?trace|internal[_ ]reasoning|"
            r"model[_ ]reasoning|scratchpad)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "chain-of-thought standalone label",
        re.compile(
            r"(?m)^[ \t]*(?:chain[-_ ]of[-_ ]thought|reasoning[_ -]?trace|"
            r"internal[_ ]reasoning|model[_ ]reasoning|scratchpad)"
            r"[ \t]*(?:[:：" + CHINESE_COLON + r"\-]|$)",
            re.IGNORECASE,
        ),
    ),
    (
        "reasoning tag marker",
        re.compile(
            r"<\s*/?\s*(?:think|thinking|reasoning)\b[^>]*>",
            re.IGNORECASE,
        ),
    ),
    (
        "raw evidence or provider payload marker",
        re.compile(
            r"\b(?:raw[_ -]?evidence|unredacted[_ -]?provider[_ -]?"
            r"payload|provider[_ -]?payload[_ -]?dump|journal[_ -]?output[_ -]?dump)"
            r"\b\s*[:=]\s*\S",
            re.IGNORECASE,
        ),
    ),
    (
        "raw log line",
        re.compile(
            r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?"
            r"(?:Z|[+-]\d{2}:?\d{2})?\s+"
            r"(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|INFO|WARN|WARNING|"
            r"ERROR|DEBUG|FATAL|TRACE)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "raw HTTP request/response log line",
        re.compile(
            r"\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+/[^\s]*\s+"
            r"HTTP/\d(?:\.\d)?\b",
            re.IGNORECASE,
        ),
    ),
)

# Additional high-risk variants that remain risky after Markdown/URL
# normalization (for example truncated key headers, spaced credential keys,
# IPv6 private ranges, and shell home paths).
FORBIDDEN_CONTENT_PATTERNS += (
    (
        "private key marker variant",
        re.compile(r"-----[ \t]*begin[a-z0-9 -]*private[ \t]+key", re.IGNORECASE),
    ),
    (
        "OpenStack credential variable variant",
        re.compile(
            r"(?<![a-z0-9])os[\s_-]+(?:user|username|password|passwd|project|"
            r"tenant|auth|token|secret|region|endpoint|identity|domain|"
            r"interface|cloud)[a-z0-9_]*\s*[:=]\s*\S+",
            re.IGNORECASE,
        ),
    ),
    (
        "absolute home path",
        re.compile(r"(?:^|[\s`\"'(])~/[A-Za-z0-9._-]+"),
    ),
    (
        "private IPv6 range",
        re.compile(r"(?<![0-9a-f:])(?:fc|fd)[0-9a-f]{2}:[0-9a-f:]+", re.IGNORECASE),
    ),
    (
        "private key marker markdown variant",
        re.compile(
            r"begin[\s_-]*(?:rsa|ec|dsa|openssh|encrypted)?[\s_-]*"
            r"private[\s_-]*key",
            re.IGNORECASE,
        ),
    ),
)

STATUS_RE = re.compile(r"^Status:\s*(.+)$", re.MULTILINE | re.IGNORECASE)
H1_RE = re.compile(r"^#\s+(.+?)\s*$", re.MULTILINE)
ADR_TOKEN_RE = re.compile(r"^ADR-(\d{4})$")
SPEC_TOKEN_RE = re.compile(r"^SPEC-(\d{4})$")


def fail(message: str) -> NoReturn:
    raise ValueError(message)


def ensure_text(value: Any, label: str, *, nonempty: bool = True) -> str:
    if not isinstance(value, str):
        fail(f"{label} must be a string")
    stripped = value.strip()
    if nonempty and not stripped:
        fail(f"{label} must not be empty")
    if "\r" in stripped or "\x00" in stripped:
        fail(f"{label} contains forbidden control characters")
    return stripped


def ensure_string_list(value: Any, label: str, *, allowed: frozenset[str] | None = None) -> list[str]:
    if not isinstance(value, list):
        fail(f"{label} must be a JSON array of strings")
    items: list[str] = []
    for item in value:
        text = ensure_text(item, f"{label} item")
        if allowed is not None and text not in allowed:
            fail(f"{label} contains unknown controlled value {text!r}")
        items.append(text)
    if len(set(items)) != len(items):
        fail(f"{label} contains duplicate values")
    return sorted(items)


def parse_csv_list(value: str, label: str) -> list[str]:
    if not value.strip():
        return []
    items = [item.strip() for item in value.split(",")]
    if any(not item for item in items):
        fail(f"{label} contains an empty list item")
    if len(set(items)) != len(items):
        fail(f"{label} contains duplicate list items")
    return items


def normalize_rel_path(value: Any, label: str) -> str:
    text = ensure_text(value, label)
    if "\\" in text:
        fail(f"{label} must use forward slashes: {text!r}")
    pure = pathlib.PurePosixPath(text)
    if pure.is_absolute() or text.startswith("/"):
        fail(f"{label} must be repository-relative: {text!r}")
    if any(part in ("", ".", "..") for part in pure.parts):
        fail(f"{label} must be a normalized repository-relative path: {text!r}")
    if pure.as_posix() != text:
        fail(f"{label} must be a normalized repository-relative path: {text!r}")
    return text


def ensure_source_file(root: pathlib.Path, rel: str, label: str) -> pathlib.Path:
    root_resolved = root.resolve()
    path = root_resolved / rel
    current = root_resolved
    for part in pathlib.PurePosixPath(rel).parts:
        current = current / part
        if current.is_symlink():
            fail(f"{label} traverses symlinked source path: {rel}")
    try:
        resolved = path.resolve()
    except OSError as error:
        fail(f"{label} cannot resolve {rel}: {error}")
    if resolved != path or root_resolved not in resolved.parents:
        fail(f"{label} resolves outside repository: {rel}")
    if not resolved.is_file():
        fail(f"{label} does not resolve to a regular file: {rel}")
    return resolved


def parse_page_metadata_lines(text: str, rel: str) -> dict[str, str] | None:
    lines = text.splitlines()
    starts = [
        index
        for index, line in enumerate(lines)
        if line.strip() == PAGE_METADATA_HEADER
    ]
    if not starts:
        return None
    if len(starts) > 1:
        fail(f"{rel}: multiple Page metadata blocks found")
    start = starts[0]
    fields: dict[str, str] = {}
    index = start + 1
    while index < len(lines):
        line = lines[index]
        if not line.strip():
            break
        if not line.startswith("    "):
            break
        stripped = line[4:].strip()
        if not stripped.startswith("- "):
            fail(f"{rel}: malformed Page metadata line: {line.strip()!r}")
        body = stripped[2:].strip()
        if ":" not in body:
            fail(f"{rel}: malformed Page metadata line missing ':': {body!r}")
        key, value = body.split(":", 1)
        key = key.strip()
        value = value.strip()
        if key in fields:
            fail(f"{rel}: duplicate Page metadata field {key!r}")
        if key not in METADATA_ALLOWED_FIELDS:
            fail(f"{rel}: unknown Page metadata field {key!r}")
        fields[key] = value
        index += 1
    missing = [field for field in METADATA_REQUIRED_FIELDS if field not in fields]
    if missing:
        fail(f"{rel}: missing required Page metadata field(s): {', '.join(missing)}")
    return fields


def normalize_metadata(
    raw: dict[str, Any],
    *,
    rel: str,
    metadata_source: str,
) -> dict[str, Any]:
    unknown = sorted(set(raw) - METADATA_ALLOWED_FIELDS)
    if unknown:
        fail(f"{rel}: unknown metadata field(s): {', '.join(unknown)}")
    missing = [field for field in METADATA_REQUIRED_FIELDS if field not in raw]
    if missing:
        fail(f"{rel}: missing required metadata field(s): {', '.join(missing)}")

    title = ensure_text(raw["title"], f"{rel}.title")
    canonical_path = ensure_text(raw["canonical_path"], f"{rel}.canonical_path")
    if canonical_path != rel:
        fail(
            f"{rel}: canonical_path {canonical_path!r} must match source path"
        )

    def list_value(field: str, allowed: frozenset[str] | None = None) -> list[str]:
        value = raw[field]
        if metadata_source == "page-metadata":
            if not isinstance(value, str):
                fail(f"{rel}.{field} must be text in Page metadata")
            parsed = parse_csv_list(value, f"{rel}.{field}")
            if allowed is not None:
                invalid = [item for item in parsed if item not in allowed]
                if invalid:
                    fail(
                        f"{rel}.{field} contains unknown controlled value(s): "
                        + ", ".join(sorted(invalid))
                    )
            return sorted(parsed)
        return ensure_string_list(value, f"{rel}.{field}", allowed=allowed)

    audience = list_value("audience", AUDIENCES)
    if not audience:
        fail(f"{rel}.audience must list at least one audience")
    domain = list_value("domain", DOMAINS)
    if not domain:
        fail(f"{rel}.domain must list at least one controlled domain")
    service = list_value("service", SERVICES)
    if not service:
        fail(f"{rel}.service must list at least one controlled service")
    related_adrs = list_value("related_adrs")
    related_specs = list_value("related_specs")
    related_contracts = list_value("related_contracts")

    type_value = ensure_text(raw["type"], f"{rel}.type")
    if type_value not in TYPES:
        fail(f"{rel}.type has unknown controlled value {type_value!r}")
    authority = ensure_text(raw["authority"], f"{rel}.authority")
    if authority not in AUTHORITIES:
        fail(f"{rel}.authority has unknown controlled value {authority!r}")
    lifecycle = ensure_text(raw["lifecycle"], f"{rel}.lifecycle")
    if lifecycle not in LIFECYCLES:
        fail(f"{rel}.lifecycle has unknown controlled value {lifecycle!r}")
    claim_scope = ensure_text(raw["claim_scope"], f"{rel}.claim_scope")
    if claim_scope not in CLAIM_SCOPES:
        fail(f"{rel}.claim_scope has unknown controlled value {claim_scope!r}")

    profile_value = raw.get("profile")
    if profile_value is not None:
        profile = ensure_text(profile_value, f"{rel}.profile")
    else:
        profile = None

    return {
        "title": title,
        "canonical_path": rel,
        "audience": audience,
        "type": type_value,
        "authority": authority,
        "lifecycle": lifecycle,
        "claim_scope": claim_scope,
        "domain": domain,
        "service": service,
        "related_adrs": related_adrs,
        "related_specs": related_specs,
        "related_contracts": related_contracts,
        "profile": profile,
        "metadata_source": metadata_source,
    }


def validate_export_path(
    rel: str,
    *,
    context: str,
    for_llms_full: bool = False,
) -> None:
    if not rel.endswith(".md"):
        fail(f"{context}: export entries must be Markdown source files: {rel}")
    if rel.startswith("docs/prompts/"):
        if for_llms_full:
            fail(f"{context}: prompt paths are forbidden in llms-full: {rel}")
        if rel not in PROMPT_LANDING_PAGES:
            fail(f"{context}: prompt body path is forbidden: {rel}")
    for prefix in FORBIDDEN_EXPORT_PREFIXES:
        if rel.startswith(prefix):
            fail(f"{context}: forbidden raw evidence/release/archive path: {rel}")
    if for_llms_full:
        # The non-normative specification index is a stable landing page, not
        # an ADR/SPEC body; individual authority bodies remain link-only.
        if rel != "docs/specs/index.md":
            for prefix in LLMS_FULL_FORBIDDEN_PREFIXES:
                if rel.startswith(prefix):
                    fail(
                        f"{context}: link-only/adr/spec/prompt body path is forbidden "
                        f"in llms-full: {rel}"
                    )


def source_status(root: pathlib.Path, rel: str) -> tuple[str | None, str | None]:
    if not (
        rel.startswith("docs/adr/ADR-")
        or rel.startswith("docs/specs/SPEC-")
        or rel.startswith("contracts/")
    ):
        return None, None
    text = (root / rel).read_text(encoding="utf-8")
    match = STATUS_RE.search(text)
    if not match:
        return None, None
    raw = match.group(1).strip()
    first = raw.replace("—", " ").replace("–", " ").split()[0].rstrip(".,;:").lower()
    if first in {"accepted", "accept"} or first.startswith("normative"):
        status_class = "accepted"
    elif first in {"proposed", "proposal", "draft"}:
        status_class = "proposed"
    elif first in {"superseded", "supersede"}:
        status_class = "superseded"
    elif first == "rejected":
        status_class = "rejected"
    else:
        status_class = "unknown"
    return raw, status_class


def load_normative_map_paths(root: pathlib.Path) -> set[str]:
    path = root / "docs" / "NORMATIVE_SOURCES.md"
    if not path.is_file():
        fail("docs/NORMATIVE_SOURCES.md is missing")
    text = path.read_text(encoding="utf-8")
    return set(re.findall(r"`([^`]+)`", text))


def validate_authority_classification(
    *,
    root: pathlib.Path,
    rel: str,
    metadata: dict[str, Any],
) -> tuple[str | None, str | None, str]:
    raw_status, status_class = source_status(root, rel)
    authority = metadata["authority"]
    lifecycle = metadata["lifecycle"]
    claim_scope = metadata["claim_scope"]

    is_adr = rel.startswith("docs/adr/ADR-") and rel.endswith(".md")
    is_spec = rel.startswith("docs/specs/SPEC-") and rel.endswith(".md")
    is_contract = rel.startswith("contracts/") and rel.endswith(".md")

    if authority == "normative":
        if not (is_adr or is_spec or is_contract):
            fail(
                f"{rel}: only accepted authority-record sources may be marked "
                "normative"
            )
        if status_class != "accepted":
            fail(
                f"{rel}: invalid normative promotion; source status is "
                f"{raw_status or 'missing'!r}"
            )
        if metadata["type"] not in {"decision-record", "spec", "contract"}:
            fail(
                f"{rel}: normative entries must use decision-record, spec, or "
                "contract type"
            )

    if is_adr or is_spec or is_contract:
        if status_class == "proposed":
            if authority == "normative":
                fail(
                    f"{rel}: invalid normative promotion of proposed source "
                    f"(status {raw_status!r})"
                )
            if authority != "explanatory":
                fail(
                    f"{rel}: proposed source must be classified explanatory, "
                    f"not {authority!r}"
                )
            if lifecycle != "proposed" or claim_scope != "future":
                fail(
                    f"{rel}: proposed source must use lifecycle=proposed and "
                    "claim_scope=future"
                )
        elif status_class == "superseded":
            if authority not in {"historical", "explanatory"}:
                fail(
                    f"{rel}: superseded source must not be normative or "
                    f"governance (got {authority!r})"
                )
            if lifecycle != "superseded":
                fail(f"{rel}: superseded source must use lifecycle=superseded")
        elif status_class in {"rejected", "unknown"}:
            if authority == "normative":
                fail(
                    f"{rel}: source status {raw_status!r} is not normative "
                    "authority"
                )
            if lifecycle == "current":
                fail(
                    f"{rel}: source status {raw_status!r} cannot be lifecycle=current"
                )

    if authority == "normative":
        basis = "accepted-authority-record"
    elif status_class == "proposed":
        basis = "source-status-proposed-not-normative"
    elif status_class == "superseded":
        basis = "source-status-superseded-not-current"
    elif authority == "historical":
        basis = "historical-or-evidence-class"
    elif metadata["metadata_source"] == "page-metadata":
        basis = "page-metadata"
    else:
        basis = "manifest-explicit"
    return raw_status, status_class, basis


def validate_related_paths(
    root: pathlib.Path | None,
    metadata: dict[str, Any],
) -> None:
    rel = metadata["canonical_path"]
    for adr in metadata["related_adrs"]:
        if not ADR_TOKEN_RE.fullmatch(adr):
            fail(f"{rel}: related_adrs contains invalid ADR id {adr!r}")
        if root is not None:
            matches = sorted((root / "docs" / "adr").glob(f"{adr}-*.md"))
            if len(matches) != 1:
                fail(
                    f"{rel}: related_adrs path does not resolve uniquely: {adr} "
                    f"({len(matches)} matches)"
                )
    for spec in metadata["related_specs"]:
        if not SPEC_TOKEN_RE.fullmatch(spec):
            fail(f"{rel}: related_specs contains invalid SPEC id {spec!r}")
        if root is not None:
            matches = sorted((root / "docs" / "specs").glob(f"{spec}-*.md"))
            if len(matches) != 1:
                fail(
                    f"{rel}: related_specs path does not resolve uniquely: {spec} "
                    f"({len(matches)} matches)"
                )
    for contract in metadata["related_contracts"]:
        normalized = normalize_rel_path(contract, f"{rel}.related_contracts")
        if root is not None:
            ensure_source_file(root, normalized, f"{rel}.related_contracts")


def build_entry(
    root: pathlib.Path,
    rel: str,
    metadata: dict[str, Any],
    *,
    normative_map_paths: set[str],
    require_h1_match: bool,
) -> dict[str, Any]:
    ensure_source_file(root, rel, f"{rel} source")
    if require_h1_match:
        text = (root / rel).read_text(encoding="utf-8")
        match = H1_RE.search(text)
        if not match:
            fail(f"{rel}: source Markdown is missing an H1 title for manifest metadata")
        h1 = match.group(1).strip()
        if h1 != metadata["title"]:
            fail(
                f"{rel}: manifest title {metadata['title']!r} does not match "
                f"source H1 {h1!r}"
            )
    raw_status, _status_class, basis = validate_authority_classification(
        root=root, rel=rel, metadata=metadata
    )
    validate_related_paths(root, metadata)
    entry = {
        "title": metadata["title"],
        "canonical_path": rel,
        "source_path": rel,
        "canonical_site_path": published_site_path_for_source(rel),
        "audience": metadata["audience"],
        "type": metadata["type"],
        "authority": metadata["authority"],
        "lifecycle": metadata["lifecycle"],
        "claim_scope": metadata["claim_scope"],
        "domain": metadata["domain"],
        "service": metadata["service"],
        "related_adrs": metadata["related_adrs"],
        "related_specs": metadata["related_specs"],
        "related_contracts": metadata["related_contracts"],
        "profile": metadata["profile"],
        "provenance": {
            "metadata_source": metadata["metadata_source"],
            "classification_basis": basis,
            "source_status": raw_status,
            "authority_map_listing": (
                "listed" if rel in normative_map_paths else "not-listed"
            ),
            "source_kind": (
                "adr"
                if rel.startswith("docs/adr/ADR-")
                else "spec"
                if rel.startswith("docs/specs/SPEC-")
                else "contract"
                if rel.startswith("contracts/")
                else "markdown"
            ),
        },
    }
    return entry


def load_manifest(root: pathlib.Path, manifest_path: pathlib.Path) -> dict[str, Any]:
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        fail(f"cannot read exports manifest {manifest_path}: {error}")
    if not isinstance(manifest, dict):
        fail("exports manifest must be a JSON object")
    unknown = sorted(set(manifest) - MANIFEST_TOP_LEVEL_FIELDS)
    if unknown:
        fail(f"manifest has unknown top-level field(s): {', '.join(unknown)}")
    missing = sorted(MANIFEST_TOP_LEVEL_FIELDS - set(manifest))
    if missing:
        fail(f"manifest is missing required top-level field(s): {', '.join(missing)}")
    if manifest["schema"] != SCHEMA:
        fail(f"manifest schema must be {SCHEMA!r}")

    warning = ensure_text(manifest["projection_warning"], "manifest.projection_warning")
    lowered = warning.lower()
    if "generated projection" not in lowered or "not normative authority" not in lowered:
        fail(
            "manifest.projection_warning must explicitly state generated projection "
            "and non-authority"
        )
    for pointer in REQUIRED_POINTER_PATHS:
        if pointer not in warning:
            fail(
                f"manifest.projection_warning must name required pointer {pointer}"
            )

    pointers = manifest["required_pointers"]
    if not isinstance(pointers, list) or len(pointers) != len(REQUIRED_POINTER_PATHS):
        fail("manifest.required_pointers must list exactly the two required pointers")
    seen_pointers: list[str] = []
    for index, pointer in enumerate(pointers):
        if not isinstance(pointer, dict):
            fail(f"manifest.required_pointers[{index}] must be an object")
        if set(pointer) != {"path", "description"}:
            fail(
                f"manifest.required_pointers[{index}] must contain exactly path and description"
            )
        path = normalize_rel_path(pointer["path"], f"manifest.required_pointers[{index}].path")
        ensure_text(pointer["description"], f"manifest.required_pointers[{index}].description")
        ensure_source_file(root, path, "manifest.required_pointers path")
        seen_pointers.append(path)
    if sorted(seen_pointers) != sorted(REQUIRED_POINTER_PATHS):
        fail(
            "manifest.required_pointers must be exactly AGENTS.md and "
            "docs/NORMATIVE_SOURCES.md"
        )

    limits = manifest["limits"]
    if not isinstance(limits, dict):
        fail("manifest.limits must be an object")
    if set(limits) != LIMIT_FIELDS:
        fail(f"manifest.limits must contain exactly {sorted(LIMIT_FIELDS)}")
    for key in sorted(LIMIT_FIELDS):
        value = limits[key]
        if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
            fail(f"manifest.limits.{key} must be a positive integer")

    index_obj = manifest["index"]
    if not isinstance(index_obj, dict):
        fail("manifest.index must be an object")
    if set(index_obj) != {"metadata_pages", "manifest_entries"}:
        fail("manifest.index must contain exactly metadata_pages and manifest_entries")
    if not isinstance(index_obj["metadata_pages"], list):
        fail("manifest.index.metadata_pages must be a list")
    if not isinstance(index_obj["manifest_entries"], list):
        fail("manifest.index.manifest_entries must be a list")

    llms_txt = manifest["llms_txt"]
    if not isinstance(llms_txt, dict) or set(llms_txt) != {"entries"}:
        fail("manifest.llms_txt must contain exactly entries")
    if not isinstance(llms_txt["entries"], list):
        fail("manifest.llms_txt.entries must be a list")

    llms_full = manifest["llms_full"]
    if not isinstance(llms_full, dict) or set(llms_full) != {"enabled", "entries"}:
        fail("manifest.llms_full must contain exactly enabled and entries")
    if not isinstance(llms_full["enabled"], bool):
        fail("manifest.llms_full.enabled must be a boolean")
    if not isinstance(llms_full["entries"], list):
        fail("manifest.llms_full.entries must be a list")
    if not llms_full["enabled"] and llms_full["entries"]:
        fail(
            "manifest.llms_full.entries must be empty when llms-full is disabled"
        )
    if llms_full["enabled"] and not llms_full["entries"]:
        fail(
            "manifest.llms_full.entries must be non-empty when llms-full is enabled"
        )
    return manifest


EXTERNAL_LINK_PREFIXES = (
    "http://",
    "https://",
    "mailto:",
    "ftp://",
    "ftps://",
    "tel:",
    "data:",
    "javascript:",
)
_MARKDOWN_CHECKER: Any = None
GENERATED_SOURCE_DIR = "docs/generated"
GENERATED_DOCUMENT_REL = "docs/generated/llms.txt"


def load_markdown_checker():
    global _MARKDOWN_CHECKER
    if _MARKDOWN_CHECKER is not None:
        return _MARKDOWN_CHECKER
    checker_path = (
        pathlib.Path(__file__).resolve().parent.parent / "check-markdown-links.py"
    )
    spec = importlib.util.spec_from_file_location(
        "o3k_generate_exports_markdown_links", checker_path
    )
    if spec is None or spec.loader is None:
        fail(f"cannot load Markdown link parser: {checker_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    _MARKDOWN_CHECKER = module
    return module


def is_external_destination(destination: str) -> bool:
    stripped = destination.strip()
    if not stripped:
        return False
    if stripped.startswith("//"):
        return True
    return stripped.lower().startswith(EXTERNAL_LINK_PREFIXES)


def strip_angle_destination(destination: str) -> str:
    stripped = destination.strip()
    if stripped.startswith("<") and stripped.endswith(">"):
        return stripped[1:-1].strip()
    return stripped


def split_link_destination(destination: str) -> tuple[str, str, str, str, str]:
    """Split a destination into path, query marker, query, hash marker, fragment."""
    raw = strip_angle_destination(destination)
    path_part, hash_mark, fragment = raw.partition("#")
    path_part, query_mark, query = path_part.partition("?")
    return path_part, query_mark, query, hash_mark, fragment


def normalize_scan_text(text: str) -> tuple[str, str, str]:
    """Return decoded, Markdown/URL-normalized, and aggressive scan variants.

    Normalization decodes percent/HTML encodings, applies Unicode NFKC, removes
    zero-width/format characters, unifies backslashes, removes inline HTML tags
    (so tag-split tokens rejoin), strips common Markdown emphasis/code/heading
    syntax while preserving line boundaries, removes whitespace around path
    separators, collapses repeated slashes and horizontal whitespace, and
    produces an aggressive variant that treats underscores as spaces. The
    decoded pre-tag-stripping variant is also returned so reasoning-tag markers
    such as HTML-encoded ``<think>`` are not erased before scanning.
    """
    value = text
    for _ in range(3):
        decoded = html.unescape(urllib.parse.unquote(value))
        if decoded == value:
            break
        value = decoded
    value = unicodedata.normalize("NFKC", value)
    value = "".join(
        char for char in value if unicodedata.category(char) != "Cf"
    )
    value = value.replace("\\", "/")
    decoded_pre_tag = value.casefold()

    def normalize_line(line: str) -> str:
        stripped = line.lstrip()
        if re.match(r"^(?:`{3,}|~{3,})", stripped):
            return ""
        line = re.sub(r"^[ \t]*(?:>[ \t]?)+", "", line)
        line = re.sub(r"^[ \t]*(?:[-+*]|\d+\.)[ \t]+", "", line)
        line = line.casefold()
        line = re.sub(r"<[^<>\n]+>", "", line)
        line = line.replace("`", "").replace("*", "").replace("~", "")
        line = re.sub(r"[ \t]+", " ", line)
        line = re.sub(r"[ \t]*/[ \t]*", "/", line)
        line = re.sub(r"/{2,}", "/", line)
        return line.strip()

    normalized_lines = [normalize_line(line) for line in value.splitlines()]
    normalized = "\n".join(normalized_lines)
    aggressive = "\n".join(
        re.sub(r"[ \t]+", " ", line.replace("_", " ")).strip()
        for line in normalized_lines
    )
    return decoded_pre_tag, normalized, aggressive


_IPV4_PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
    )
)
_IPV6_PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in ("fc00::/7", "fe80::/10", "fec0::/10")
)
_IPV6_ZONE = r"%[A-Za-z0-9_.-]+"
_IPV6_BRACKET_RE = re.compile(
    rf"\[(?P<bracket>[0-9A-Fa-f:.]+(?:{_IPV6_ZONE})?)\]"
)
_IPV6_RUN_RE = re.compile(
    rf"(?<![0-9A-Za-z])(?P<run>"
    rf"(?:[0-9A-Fa-f][0-9A-Fa-f:.]*|::[0-9A-Fa-f:.]*)"
    rf"(?:{_IPV6_ZONE})?)"
)
_IPV6_MAX_LITERAL_LENGTH = 45


def _forbidden_ip_literal(candidate: str) -> str | None:
    try:
        address = ipaddress.ip_address(candidate.split("%", 1)[0])
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv4Address):
        if (
            address.is_loopback
            or address.is_link_local
            or address.is_unspecified
            or any(address in network for network in _IPV4_PRIVATE_NETWORKS)
        ):
            return str(address)
        return None
    mapped = address.ipv4_mapped
    if mapped is not None:
        if (
            mapped.is_loopback
            or mapped.is_link_local
            or mapped.is_unspecified
            or any(mapped in network for network in _IPV4_PRIVATE_NETWORKS)
        ):
            return str(address)
    if (
        address.is_loopback
        or address.is_link_local
        or address.is_unspecified
    ):
        return str(address)
    if any(address in network for network in _IPV6_PRIVATE_NETWORKS):
        return str(address)
    return None


def _parse_ipv6_literal(candidate: str) -> ipaddress.IPv6Address | None:
    try:
        address = ipaddress.ip_address(candidate.split("%", 1)[0])
    except ValueError:
        return None
    return address if isinstance(address, ipaddress.IPv6Address) else None


def _find_forbidden_ipv6_in_run(run: str) -> str | None:
    base = run.split("%", 1)[0]
    if ":" not in base:
        return None
    if _parse_ipv6_literal(base) is not None:
        return _forbidden_ip_literal(base)
    index = 0
    length = len(base)
    while index < length:
        found = False
        max_end = min(length, index + _IPV6_MAX_LITERAL_LENGTH)
        for end in range(max_end, index, -1):
            candidate = base[index:end]
            if candidate.count(":") < 2:
                continue
            if _parse_ipv6_literal(candidate) is None:
                continue
            forbidden = _forbidden_ip_literal(candidate)
            if forbidden is not None:
                return forbidden
            index = end
            found = True
            break
        if not found:
            index += 1
    return None


def find_forbidden_ip_literal(text: str) -> str | None:
    for match in _IPV6_BRACKET_RE.finditer(text):
        forbidden = _forbidden_ip_literal(match.group("bracket"))
        if forbidden is not None:
            return forbidden
    for match in _IPV6_RUN_RE.finditer(text):
        forbidden = _find_forbidden_ipv6_in_run(match.group("run"))
        if forbidden is not None:
            return forbidden
    return None


def _is_prompt_readme_landing(rest: str) -> bool:
    match = _PROMPT_README_LANDING_RE.match(rest)
    if match is None:
        return False
    prefix = match.group("prefix")
    if _PROMPT_BODY_EXTENSION_RE.search(prefix):
        return False
    segments = [segment for segment in prefix.split("/") if segment]
    if any(segment.casefold() == "readme" for segment in segments):
        return False
    return all(
        char in _README_LANDING_TAIL_PUNCTUATION
        for char in match.group("tail")
    )


def find_forbidden_prompt_path(text: str) -> str | None:
    for match in _PROMPT_PATH_TOKEN_RE.finditer(text):
        rest = match.group("rest")
        if not rest:
            continue
        if _is_prompt_readme_landing(rest):
            continue
        if _PROMPT_BODY_EXTENSION_RE.search(rest):
            return match.group(0).strip()
    return None


def scan_forbidden_variants(name: str, text: str) -> None:
    variants = (text, *normalize_scan_text(text))
    for candidate in variants:
        for label, pattern in FORBIDDEN_CONTENT_PATTERNS:
            match = pattern.search(candidate)
            if match:
                fail(
                    f"{name} contains forbidden content ({label}): "
                    f"{match.group(0).strip()[:80]!r}"
                )
        forbidden_prompt = find_forbidden_prompt_path(candidate)
        if forbidden_prompt is not None:
            fail(
                f"{name} contains forbidden content (prompt body path): "
                f"{forbidden_prompt[:80]!r}"
            )
        forbidden_ip = find_forbidden_ip_literal(candidate)
        if forbidden_ip is not None:
            fail(
                f"{name} contains forbidden content (private or loopback "
                f"address): {forbidden_ip!r}"
            )

def resolve_repository_link(
    root: pathlib.Path,
    source_rel: str,
    destination: str,
) -> tuple[str, bool, str, str, str, str]:
    path_part, query_mark, query, hash_mark, fragment = split_link_destination(
        destination
    )
    decoded_path = urllib.parse.unquote(path_part)
    root_resolved = root.resolve()
    stack: list[str] = []
    if not decoded_path:
        target_rel = source_rel
        stack = list(pathlib.PurePosixPath(source_rel).parts)
    else:
        if decoded_path.startswith("/"):
            raw_parts = decoded_path.lstrip("/").split("/")
        else:
            stack = [
                part
                for part in pathlib.PurePosixPath(source_rel).parent.parts
                if part not in ("", ".")
            ]
            raw_parts = decoded_path.split("/")
        for part in raw_parts:
            if part in ("", "."):
                continue
            if part == "..":
                if not stack:
                    fail(
                        f"{source_rel}: local link escapes repository: "
                        f"{destination!r}"
                    )
                stack.pop()
                continue
            stack.append(part)
        target_rel = "/".join(stack)
    current = root_resolved
    if target_rel:
        for part in pathlib.PurePosixPath(target_rel).parts:
            current = current / part
            if current.is_symlink():
                fail(
                    f"{source_rel}: local link traverses symlink: "
                    f"{destination!r}"
                )
    target = current
    if not target.exists():
        fail(
            f"{source_rel}: local link target does not resolve in repository: "
            f"{destination!r}"
        )
    if target.is_dir():
        is_dir = True
    elif target.is_file():
        is_dir = False
    else:
        fail(
            f"{source_rel}: local link target is not a regular file or "
            f"directory: {destination!r}"
        )
    return target_rel, is_dir, query_mark, query, hash_mark, fragment


def validate_link_target_not_prompt_body(
    source_rel: str,
    target_rel: str,
    is_dir: bool,
    destination: str,
) -> None:
    if not target_rel.startswith("docs/prompts/"):
        return
    if is_dir:
        if f"{target_rel.rstrip('/')}/README.md" not in PROMPT_LANDING_PAGES:
            fail(
                f"{source_rel}: link targets forbidden prompt body directory: "
                f"{destination!r}"
            )
        return
    if target_rel not in PROMPT_LANDING_PAGES:
        fail(
            f"{source_rel}: link targets forbidden prompt body: "
            f"{destination!r}"
        )


def canonical_source_link_target(
    source_rel: str,
    target_rel: str,
    is_dir: bool,
    destination: str,
) -> str:
    if is_dir:
        if not target_rel:
            fail(
                f"{source_rel}: local link targets repository root directory: "
                f"{destination!r}"
            )
        return target_rel.rstrip("/") + "/"
    pure = pathlib.PurePosixPath(target_rel)
    if target_rel != "README.md" and (
        pure.name.lower() == "readme.md" or pure.name == "index.md"
    ):
        parent = pure.parent.as_posix()
        if parent != ".":
            return parent + "/"
    return target_rel


def generated_source_relative_link(target_rel: str, *, is_dir: bool) -> str:
    """Return a link target relative to the committed docs/generated files."""
    normalized = target_rel.strip("/")
    if not normalized:
        fail("generated export link target must not be repository root")
    parts = normalized.split("/")
    if (
        normalized.startswith("/")
        or any(part in ("", ".", "..") for part in parts)
    ):
        fail(f"generated export link target is not normalized: {target_rel!r}")
    if normalized == GENERATED_SOURCE_DIR or normalized.startswith(
        GENERATED_SOURCE_DIR + "/"
    ):
        fail(f"generated export link target must not target docs/generated: {target_rel!r}")
    relative = posixpath.relpath(normalized, GENERATED_SOURCE_DIR)
    if relative in {".", ".."} and not is_dir:
        fail(f"generated export link target escapes or equals docs/generated: {target_rel!r}")
    if relative == ".":
        fail(f"generated export link target equals docs/generated: {target_rel!r}")
    return relative.rstrip("/") + ("/" if is_dir else "")


def normalize_source_link_destination(
    root: pathlib.Path,
    source_rel: str,
    destination: str,
) -> str | None:
    stripped = destination.strip()
    if not stripped or is_external_destination(stripped):
        return None
    (
        target_rel,
        is_dir,
        query_mark,
        query,
        hash_mark,
        fragment,
    ) = resolve_repository_link(root, source_rel, stripped)
    validate_link_target_not_prompt_body(
        source_rel, target_rel, is_dir, stripped
    )
    canonical = canonical_source_link_target(
        source_rel, target_rel, is_dir, stripped
    )
    linked_dir = canonical.endswith("/")
    link_target = generated_source_relative_link(
        canonical.rstrip("/"), is_dir=linked_dir
    )
    return (
        f"{link_target}{query_mark}{query}{hash_mark}{fragment}"
    )


def committed_source_link_for_entry(rel: str) -> str:
    canonical = canonical_source_link_target(rel, rel, False, rel)
    return generated_source_relative_link(
        canonical.rstrip("/"), is_dir=canonical.endswith("/")
    )


def replace_markdown_destination(line: str, old: str, new: str) -> str:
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


def rewrite_markdown_destinations(text: str, transform) -> str:
    checker = load_markdown_checker()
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
            new = transform(destination)
            if new is not None and new != destination:
                line = replace_markdown_destination(line, destination, new)
        output.append(line + newline)
    return "".join(output)


def published_site_destination(destination: str) -> str | None:
    """Rewrite a docs/generated-relative link to its published site path."""
    stripped = strip_angle_destination(destination)
    if not stripped or is_external_destination(stripped) or stripped.startswith("#"):
        return None
    path_part, query_mark, query, hash_mark, fragment = split_link_destination(
        stripped
    )
    decoded_path = urllib.parse.unquote(path_part)
    if not decoded_path or decoded_path.startswith("/"):
        fail(
            "generated export local link must be relative to docs/generated: "
            f"{stripped!r}"
        )
    if decoded_path.startswith("#"):
        fail(f"generated export local link has no target path: {stripped!r}")
    is_dir = decoded_path.endswith("/")
    normalized = posixpath.normpath(
        posixpath.join(GENERATED_SOURCE_DIR, decoded_path)
    )
    if (
        normalized in {".", ".."}
        or normalized.startswith("../")
        or normalized.startswith("/")
    ):
        fail(
            "generated export local link escapes the repository from "
            f"docs/generated: {stripped!r}"
        )
    if normalized == GENERATED_SOURCE_DIR or normalized.startswith(
        GENERATED_SOURCE_DIR + "/"
    ):
        fail(
            "generated export local link must not target docs/generated: "
            f"{stripped!r}"
        )
    if is_dir:
        published = published_site_path_for_directory(normalized)
    else:
        published = published_site_path_for_source(normalized)
    return (
        f"{published}{query_mark}{query}{hash_mark}{fragment}"
    )


def rewrite_generated_export_for_published_site(name: str, payload: bytes) -> bytes:
    """Return the staged published bytes for a generated DOCS.5 export.

    ``docs-index.json`` already carries canonical site paths and is copied
    unchanged. Markdown/text exports keep source-valid links in the committed
    ``docs/generated/`` projection; the build-site staging hook rewrites those
    links to site-root-relative published paths for both root and base-path
    builds.
    """
    if name not in OUTPUT_NAMES:
        fail(f"unexpected generated output file: {name}")
    if name == "docs-index.json":
        return payload
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError as error:
        fail(f"{name} is not valid UTF-8: {error}")
    rewritten = rewrite_markdown_destinations(text, published_site_destination)
    return rewritten.encode("utf-8")


def iter_markdown_link_destinations(text: str):
    checker = load_markdown_checker()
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
        for destination in checker.find_inline_destinations(visible):
            yield destination
    visible_text = "\n".join(
        "" if in_fence else checker.blank_inline_code(line)
        for _, line, in_fence in lines
    )
    for _line_number, attribute, value in checker.iter_html_attributes(
        visible_text
    ):
        if attribute in {"href", "src"}:
            yield value


def validate_source_export_links(
    outputs: dict[str, bytes],
    root: pathlib.Path,
) -> None:
    for name in ("llms.txt", "llms-full.txt"):
        if name not in outputs:
            continue
        text = outputs[name].decode("utf-8")
        for destination in iter_markdown_link_destinations(text):
            stripped = strip_angle_destination(destination)
            if not stripped or is_external_destination(stripped):
                continue
            if stripped.startswith("#"):
                fail(
                    f"{name} contains unresolved same-document link: "
                    f"{stripped!r}"
                )
            path_part, _query_mark, _query, _hash_mark, _fragment = (
                split_link_destination(stripped)
            )
            if path_part.startswith("/"):
                fail(
                    f"{name} local link must be relative to docs/generated: "
                    f"{stripped!r}"
                )
            try:
                (
                    target_rel,
                    is_dir,
                    _query_mark,
                    _query,
                    _hash_mark,
                    _fragment,
                ) = resolve_repository_link(
                    root, GENERATED_DOCUMENT_REL, stripped
                )
            except ValueError as error:
                fail(
                    f"{name} local link does not resolve from docs/generated: "
                    f"{stripped!r} ({error})"
                )
            if not target_rel:
                fail(
                    f"{name} local link targets repository root directory: "
                    f"{stripped!r}"
                )
            validate_link_target_not_prompt_body(
                GENERATED_DOCUMENT_REL, target_rel, is_dir, stripped
            )

def scan_forbidden_content(name: str, text: str) -> None:
    scan_forbidden_variants(name, text)


def build_index_entries(
    root: pathlib.Path,
    manifest: dict[str, Any],
) -> dict[str, dict[str, Any]]:
    normative_map_paths = load_normative_map_paths(root)
    index_obj = manifest["index"]
    entries_by_path: dict[str, dict[str, Any]] = {}
    metadata_page_paths: list[str] = []

    for index, raw_path in enumerate(index_obj["metadata_pages"]):
        rel = normalize_rel_path(raw_path, f"manifest.index.metadata_pages[{index}]")
        if rel in entries_by_path or rel in metadata_page_paths:
            fail(f"manifest.index contains duplicate entry: {rel}")
        validate_export_path(rel, context="manifest.index.metadata_pages")
        source = ensure_source_file(root, rel, "indexed metadata page")
        text = source.read_text(encoding="utf-8")
        raw_metadata = parse_page_metadata_lines(text, rel)
        if raw_metadata is None:
            fail(
                f"{rel}: listed in manifest.index.metadata_pages but has no "
                "Page metadata block"
            )
        metadata = normalize_metadata(
            raw_metadata, rel=rel, metadata_source="page-metadata"
        )
        entry = build_entry(
            root,
            rel,
            metadata,
            normative_map_paths=normative_map_paths,
            require_h1_match=False,
        )
        entries_by_path[rel] = entry
        metadata_page_paths.append(rel)

    manifest_entry_paths: list[str] = []
    for index, raw_entry in enumerate(index_obj["manifest_entries"]):
        if not isinstance(raw_entry, dict):
            fail(f"manifest.index.manifest_entries[{index}] must be an object")
        if "canonical_path" not in raw_entry:
            fail(
                f"manifest.index.manifest_entries[{index}] is missing canonical_path"
            )
        rel = normalize_rel_path(
            raw_entry["canonical_path"],
            f"manifest.index.manifest_entries[{index}].canonical_path",
        )
        if rel in entries_by_path or rel in manifest_entry_paths:
            fail(f"manifest.index contains duplicate entry: {rel}")
        validate_export_path(rel, context="manifest.index.manifest_entries")
        metadata = normalize_metadata(
            raw_entry,
            rel=rel,
            metadata_source="exports-manifest",
        )
        entry = build_entry(
            root,
            rel,
            metadata,
            normative_map_paths=normative_map_paths,
            require_h1_match=True,
        )
        entries_by_path[rel] = entry
        manifest_entry_paths.append(rel)

    # Fail closed if a new source page adds Page metadata without joining the
    # explicit allowlist; the generated projection must never silently drift.
    discovered_metadata_pages: set[str] = set()
    for path in sorted((root / "docs").rglob("*.md"), key=lambda p: p.as_posix()):
        rel = path.relative_to(root).as_posix()
        if rel.startswith("docs/generated/"):
            continue
        if any(part in {"target", ".git"} for part in rel.split("/")):
            continue
        if PAGE_METADATA_HEADER in path.read_text(encoding="utf-8", errors="ignore"):
            discovered_metadata_pages.add(rel)
    unlisted = sorted(discovered_metadata_pages - set(entries_by_path))
    if unlisted:
        fail(
            "source page(s) carry Page metadata but are not listed in the "
            "exports manifest: " + ", ".join(unlisted)
        )
    return entries_by_path


def select_llms_entries(
    manifest: dict[str, Any],
    entries_by_path: dict[str, dict[str, Any]],
) -> tuple[list[str], list[str], bool]:
    llms_txt_paths: list[str] = []
    for index, raw_path in enumerate(manifest["llms_txt"]["entries"]):
        rel = normalize_rel_path(raw_path, f"manifest.llms_txt.entries[{index}]")
        if rel in llms_txt_paths:
            fail(f"manifest.llms_txt.entries contains duplicate path: {rel}")
        if rel not in entries_by_path:
            fail(
                f"manifest.llms_txt.entries path is not in docs-index entries: {rel}"
            )
        llms_txt_paths.append(rel)

    llms_full_enabled = manifest["llms_full"]["enabled"]
    llms_full_paths: list[str] = []
    for index, raw_path in enumerate(manifest["llms_full"]["entries"]):
        rel = normalize_rel_path(raw_path, f"manifest.llms_full.entries[{index}]")
        if rel in llms_full_paths:
            fail(f"manifest.llms_full.entries contains duplicate path: {rel}")
        validate_export_path(
            rel, context="manifest.llms_full.entries", for_llms_full=True
        )
        if rel not in entries_by_path:
            fail(
                f"manifest.llms_full.entries path is not in docs-index entries: {rel}"
            )
        entry = entries_by_path[rel]
        if entry["authority"] != "explanatory":
            fail(
                f"llms-full entry must be explanatory public guidance, not "
                f"{entry['authority']}: {rel}"
            )
        if entry["lifecycle"] != "current":
            fail(f"llms-full entry must lifecycle=current: {rel}")
        if entry["claim_scope"] != "current":
            fail(
                f"llms-full entry must have current claim_scope, not "
                f"{entry['claim_scope']}: {rel}"
            )
        llms_full_paths.append(rel)
    return llms_txt_paths, llms_full_paths, llms_full_enabled


def render_generated_outputs(
    root: pathlib.Path,
    manifest: dict[str, Any],
    entries_by_path: dict[str, dict[str, Any]],
    llms_txt_paths: list[str],
    llms_full_paths: list[str],
    llms_full_enabled: bool,
    *,
    link_layout: str = "source",
) -> dict[str, bytes]:
    entries = [entries_by_path[path] for path in sorted(entries_by_path)]
    warning = manifest["projection_warning"]

    docs_index = {
        "schema": INDEX_SCHEMA,
        "generated_projection": True,
        "warning": warning,
        "source_of_truth": {
            "agent_contract": "AGENTS.md",
            "normative_sources": "docs/NORMATIVE_SOURCES.md",
        },
        "generator": GENERATOR_REL,
        "manifest": MANIFEST_REL,
        "entry_count": len(entries),
        "entries": entries,
    }
    docs_index_bytes = (
        json.dumps(docs_index, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    ).encode("utf-8")

    pointer_lines = [
        f"- `{pointer['path']}` — {pointer['description']}"
        for pointer in sorted(
            manifest["required_pointers"], key=lambda item: item["path"]
        )
    ]
    llms_lines = [
        "# O3K documentation index for LLM and coding agents",
        "",
        f"> {warning}",
        "",
        "## Canonical pointers",
        "",
        *pointer_lines,
        "",
        "## Curated documentation index",
        "",
    ]
    for rel in sorted(llms_txt_paths):
        entry = entries_by_path[rel]
        llms_lines.append(
            f"- [{entry['title']}]({committed_source_link_for_entry(rel)}) — "
            f"authority={entry['authority']}; "
            f"lifecycle={entry['lifecycle']}; claim_scope={entry['claim_scope']}; "
            f"type={entry['type']}; audience={','.join(entry['audience'])}"
        )
    if llms_full_enabled:
        llms_lines.extend(
            [
                "",
                "## Bounded full text",
                "",
                "- `llms-full.txt` — bounded concatenation of explicitly "
                "allowlisted public explanatory pages.",
            ]
        )
    llms_lines.append("")
    llms_txt_bytes = "\n".join(llms_lines).encode("utf-8")

    outputs: dict[str, bytes] = {
        "docs-index.json": docs_index_bytes,
        "llms.txt": llms_txt_bytes,
    }

    if llms_full_enabled:
        full_lines = [
            "# O3K bounded documentation projection",
            "",
            f"> {warning}",
            "",
            "This bounded export contains only explicitly allowlisted public",
            "explanatory pages. It links to and never replaces accepted ADRs,",
            "specifications, contracts, or governed claim records.",
            "",
        ]
        for rel in sorted(llms_full_paths):
            entry = entries_by_path[rel]
            source = (root / rel).read_text(encoding="utf-8")
            if "\r" in source:
                source = source.replace("\r\n", "\n").replace("\r", "\n")
            source = rewrite_markdown_destinations(
                source,
                lambda destination, source_rel=rel: normalize_source_link_destination(
                    root, source_rel, destination
                ),
            )
            if not source.endswith("\n"):
                source += "\n"
            full_lines.extend(
                [
                    "=" * 78,
                    f"SOURCE: {rel}",
                    f"TITLE: {entry['title']}",
                    f"AUTHORITY: {entry['authority']}; "
                    f"LIFECYCLE: {entry['lifecycle']}; "
                    f"CLAIM_SCOPE: {entry['claim_scope']}; "
                    f"TYPE: {entry['type']}",
                    "=" * 78,
                    "",
                    source.rstrip("\n"),
                    "",
                ]
            )
        outputs["llms-full.txt"] = "\n".join(full_lines).encode("utf-8")

    if link_layout == "published":
        outputs["llms.txt"] = rewrite_generated_export_for_published_site(
            "llms.txt", outputs["llms.txt"]
        )
        if "llms-full.txt" in outputs:
            outputs["llms-full.txt"] = rewrite_generated_export_for_published_site(
                "llms-full.txt", outputs["llms-full.txt"]
            )
    elif link_layout != "source":
        fail(f"unknown generated export link layout: {link_layout}")
    return outputs


def build_outputs(
    root: pathlib.Path,
    manifest_path: pathlib.Path,
) -> dict[str, bytes]:
    root = root.resolve()
    if not manifest_path.is_absolute():
        manifest_path = root / manifest_path
    manifest = load_manifest(root, manifest_path)
    entries_by_path = build_index_entries(root, manifest)
    llms_txt_paths, llms_full_paths, llms_full_enabled = select_llms_entries(
        manifest, entries_by_path
    )
    outputs = render_generated_outputs(
        root,
        manifest,
        entries_by_path,
        llms_txt_paths,
        llms_full_paths,
        llms_full_enabled,
    )

    limits = manifest["limits"]
    if len(outputs["llms.txt"]) > limits["llms_txt_max_bytes"]:
        fail(
            "llms.txt exceeds hard byte budget: "
            f"{len(outputs['llms.txt'])} > {limits['llms_txt_max_bytes']}"
        )
    llms_txt_entries = len(llms_txt_paths) + len(manifest["required_pointers"])
    if llms_txt_entries > limits["llms_txt_max_entries"]:
        fail(
            "llms.txt exceeds maximum entry count: "
            f"{llms_txt_entries} > {limits['llms_txt_max_entries']}"
        )
    if llms_full_enabled and len(outputs["llms-full.txt"]) > limits["llms_full_max_bytes"]:
        fail(
            "llms-full.txt exceeds hard byte budget: "
            f"{len(outputs['llms-full.txt'])} > {limits['llms_full_max_bytes']}"
        )

    validate_generated_outputs(
        outputs,
        limits=limits,
        root=root,
        llms_full_enabled=llms_full_enabled,
        manifest=manifest,
    )
    return outputs


def _validate_generated_limits(limits: Any) -> dict[str, int]:
    if not isinstance(limits, dict):
        fail("generated export limits must be an object")
    if set(limits) != LIMIT_FIELDS:
        fail(
            f"generated export limits must contain exactly {sorted(LIMIT_FIELDS)}"
        )
    for key in sorted(LIMIT_FIELDS):
        value = limits[key]
        if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
            fail(f"generated export limits.{key} must be a positive integer")
    return limits


def _count_llms_txt_entries(text: str) -> int:
    count = 0
    for line in text.splitlines():
        if line.startswith("- ["):
            count += 1
        elif re.match(r"^- `(?:AGENTS\.md|docs/NORMATIVE_SOURCES\.md)` ", line):
            count += 1
    return count


def _expected_source_kind(canonical_path: str) -> str:
    if canonical_path.startswith("docs/adr/ADR-") and canonical_path.endswith(".md"):
        return "adr"
    if canonical_path.startswith("docs/specs/SPEC-") and canonical_path.endswith(".md"):
        return "spec"
    if canonical_path.startswith("contracts/"):
        return "contract"
    return "markdown"


def _validate_manifest_truth(
    *,
    root: pathlib.Path,
    manifest: dict[str, Any],
    payloads: dict[str, bytes],
    payload_entries: dict[str, dict[str, Any]],
    llms_full_enabled: bool | None,
    link_layout: str,
) -> None:
    expected_entries = build_index_entries(root, manifest)
    llms_txt_paths, llms_full_paths, manifest_full_enabled = select_llms_entries(
        manifest, expected_entries
    )
    if llms_full_enabled is not None and llms_full_enabled != manifest_full_enabled:
        fail("generated export llms-full enabled state does not match manifest")

    expected_paths = set(expected_entries)
    payload_paths = set(payload_entries)
    missing = sorted(expected_paths - payload_paths)
    if missing:
        fail(
            "docs-index.json is missing committed manifest/source allowlisted "
            "entry(ies): " + ", ".join(missing)
        )
    extra = sorted(payload_paths - expected_paths)
    if extra:
        fail(
            "docs-index.json contains entry(ies) not in the committed "
            "manifest/source allowlist: " + ", ".join(extra)
        )

    for canonical in sorted(payload_paths):
        entry = payload_entries[canonical]
        expected = expected_entries[canonical]
        validate_authority_classification(
            root=root,
            rel=canonical,
            metadata={
                "canonical_path": canonical,
                "authority": entry["authority"],
                "lifecycle": entry["lifecycle"],
                "claim_scope": entry["claim_scope"],
                "type": entry["type"],
                "metadata_source": entry["provenance"]["metadata_source"],
            },
        )
        differing = [
            field
            for field in sorted(INDEX_ENTRY_FIELDS)
            if entry.get(field) != expected.get(field)
        ]
        if differing:
            fail(
                f"docs-index.json entry {canonical!r} does not match committed "
                "manifest/source truth (fields: " + ", ".join(differing) + ")"
            )
        if entry != expected:
            fail(
                f"docs-index.json entry {canonical!r} does not match committed "
                "manifest/source truth"
            )

    expected_outputs = render_generated_outputs(
        root,
        manifest,
        expected_entries,
        llms_txt_paths,
        llms_full_paths,
        manifest_full_enabled,
        link_layout=link_layout,
    )
    if payloads["docs-index.json"] != expected_outputs["docs-index.json"]:
        fail(
            "docs-index.json does not match committed manifest/source truth "
            "and deterministic projection"
        )
    if payloads["llms.txt"] != expected_outputs["llms.txt"]:
        fail(
            "llms.txt does not match committed manifest/source allowlist and "
            "docs-index.json entries"
        )
    if manifest_full_enabled:
        if "llms-full.txt" not in payloads:
            fail("llms-full is enabled but llms-full.txt is missing")
        if payloads["llms-full.txt"] != expected_outputs["llms-full.txt"]:
            fail(
                "llms-full.txt does not match committed manifest/source "
                "allowlist"
            )


def validate_generated_outputs(
    payloads: dict[str, bytes],
    *,
    limits: dict[str, int] | None = None,
    root: pathlib.Path | None = None,
    llms_full_enabled: bool | None = None,
    link_layout: str = "source",
    manifest: dict[str, Any] | None = None,
    manifest_path: pathlib.Path | None = None,
) -> None:
    """Validate generated output files independently of repository sources.

    This is shared with the built-site checker so a generated projection that
    is seeded, truncated, hand-edited, or publishes forbidden content fails
    closed in both source generation and the built static site. In ``source``
    link layout (the committed ``docs/generated/`` projection), local export
    links must be repository-source-relative; built-site checks use
    ``published`` layout and resolve rewritten site paths against the built
    site separately.

    When a repository ``root`` or explicit manifest context is supplied, every
    index entry is verified against the committed manifest allowlist and
    source metadata/authority truth, and ``llms.txt``/``llms-full.txt`` are
    verified against the manifest selections and deterministic rendered bytes.
    """
    if link_layout not in {"source", "published"}:
        fail(f"unknown generated export link layout: {link_layout}")
    if manifest is None and root is not None:
        resolved_manifest_path = (
            manifest_path
            if manifest_path is not None
            else root / MANIFEST_REL
        )
        if not resolved_manifest_path.is_absolute():
            resolved_manifest_path = root / resolved_manifest_path
        manifest = load_manifest(root, resolved_manifest_path)
    if manifest is not None:
        manifest_enabled = manifest["llms_full"]["enabled"]
        if llms_full_enabled is None:
            llms_full_enabled = manifest_enabled
        elif llms_full_enabled != manifest_enabled:
            fail("generated export llms-full enabled state does not match manifest")

    unknown = sorted(set(payloads) - set(OUTPUT_NAMES))
    if unknown:
        fail(f"generated outputs contain unexpected file(s): {', '.join(unknown)}")
    if not payloads:
        fail("no generated DOCS.5 outputs to validate")
    missing_core = [
        name for name in ("docs-index.json", "llms.txt") if name not in payloads
    ]
    if missing_core:
        fail(
            "generated outputs must include both docs-index.json and llms.txt"
        )
    if llms_full_enabled is True and "llms-full.txt" not in payloads:
        fail("llms-full is enabled but llms-full.txt is missing")
    if llms_full_enabled is False and "llms-full.txt" in payloads:
        fail("llms-full.txt is present but llms-full is disabled")

    decoded: dict[str, str] = {}
    for name in sorted(payloads):
        try:
            text = payloads[name].decode("utf-8")
        except UnicodeDecodeError as error:
            fail(f"{name} is not valid UTF-8: {error}")
        if "\r" in text or "\x00" in text:
            fail(f"{name} contains forbidden CR or NUL bytes")
        if not text.endswith("\n"):
            fail(f"{name} must end with a single LF newline")
        scan_forbidden_content(name, text)
        decoded[name] = text

    if limits is not None:
        checked_limits = _validate_generated_limits(limits)
        if len(payloads["llms.txt"]) > checked_limits["llms_txt_max_bytes"]:
            fail(
                "llms.txt exceeds hard byte budget: "
                f"{len(payloads['llms.txt'])} > "
                f"{checked_limits['llms_txt_max_bytes']}"
            )
        llms_entries = _count_llms_txt_entries(decoded["llms.txt"])
        if llms_entries > checked_limits["llms_txt_max_entries"]:
            fail(
                "llms.txt exceeds maximum entry count: "
                f"{llms_entries} > {checked_limits['llms_txt_max_entries']}"
            )
        if "llms-full.txt" in payloads and len(payloads["llms-full.txt"]) > checked_limits[
            "llms_full_max_bytes"
        ]:
            fail(
                "llms-full.txt exceeds hard byte budget: "
                f"{len(payloads['llms-full.txt'])} > "
                f"{checked_limits['llms_full_max_bytes']}"
            )

    parsed_entries_by_path: dict[str, dict[str, Any]] | None = None
    if "docs-index.json" in decoded:
        try:
            index = json.loads(decoded["docs-index.json"])
        except json.JSONDecodeError as error:
            fail(f"docs-index.json is not valid JSON: {error}")
        if not isinstance(index, dict):
            fail("docs-index.json must be a JSON object")
        unknown_fields = sorted(set(index) - INDEX_TOP_LEVEL_FIELDS)
        if unknown_fields:
            fail(
                "docs-index.json contains unknown top-level field(s): "
                + ", ".join(unknown_fields)
            )
        missing_fields = sorted(INDEX_TOP_LEVEL_FIELDS - set(index))
        if missing_fields:
            fail(
                "docs-index.json missing required top-level field(s): "
                + ", ".join(missing_fields)
            )
        if index.get("schema") != INDEX_SCHEMA:
            fail(f"docs-index.json schema must be {INDEX_SCHEMA!r}")
        if index.get("generated_projection") is not True:
            fail("docs-index.json must set generated_projection=true")
        if index.get("generator") != GENERATOR_REL:
            fail(f"docs-index.json generator must be {GENERATOR_REL!r}")
        if index.get("manifest") != MANIFEST_REL:
            fail(f"docs-index.json manifest must be {MANIFEST_REL!r}")
        warning = index.get("warning")
        if not isinstance(warning, str):
            fail("docs-index.json warning must be a string")
        lowered = warning.lower()
        if "generated projection" not in lowered or "not normative authority" not in lowered:
            fail("docs-index.json warning must state generated projection and non-authority")
        for pointer in REQUIRED_POINTER_PATHS:
            if pointer not in warning:
                fail(f"docs-index.json warning must name required pointer {pointer}")
        source_of_truth = index.get("source_of_truth")
        if source_of_truth != {
            "agent_contract": "AGENTS.md",
            "normative_sources": "docs/NORMATIVE_SOURCES.md",
        }:
            fail("docs-index.json source_of_truth pointers are invalid")
        entries = index.get("entries")
        if not isinstance(entries, list) or not entries:
            fail("docs-index.json entries must be a non-empty list")
        if index.get("entry_count") != len(entries):
            fail("docs-index.json entry_count does not match entries length")

        paths: list[str] = []
        parsed_entries_by_path = {}
        for position, entry in enumerate(entries):
            label = f"docs-index.json entries[{position}]"
            if not isinstance(entry, dict):
                fail(f"{label} must be an object")
            if "audience_type" in entry:
                fail(f"{label} must not emit audience_type alias")
            unknown_fields = sorted(set(entry) - INDEX_ENTRY_FIELDS)
            if unknown_fields:
                fail(
                    f"{label} contains unknown field(s): "
                    + ", ".join(unknown_fields)
                )
            missing_fields = sorted(INDEX_ENTRY_FIELDS - set(entry))
            if missing_fields:
                fail(
                    f"{label} missing required field(s): "
                    + ", ".join(missing_fields)
                )

            def checked_list(field: str, *, allowed: frozenset[str] | None = None) -> list[str]:
                value = entry[field]
                if not isinstance(value, list):
                    fail(f"{label}.{field} must be a list")
                items: list[str] = []
                for item in value:
                    if not isinstance(item, str) or not item.strip():
                        fail(f"{label}.{field} items must be non-empty strings")
                    if allowed is not None and item not in allowed:
                        fail(f"{label}.{field} contains unknown controlled value {item!r}")
                    items.append(item)
                if len(set(items)) != len(items):
                    fail(f"{label}.{field} contains duplicate values")
                if items != sorted(items):
                    fail(f"{label}.{field} must be sorted")
                return items

            ensure_text(entry["title"], f"{label}.title")
            canonical = normalize_rel_path(entry["canonical_path"], f"{label}.canonical_path")
            source_path = normalize_rel_path(entry["source_path"], f"{label}.source_path")
            if canonical != source_path:
                fail(f"{label}: source_path must equal canonical_path")
            canonical_site_path = normalize_rel_path(
                entry["canonical_site_path"], f"{label}.canonical_site_path"
            )
            expected_site_path = published_site_path_for_source(canonical)
            if canonical_site_path != expected_site_path:
                fail(
                    f"{label}.canonical_site_path {canonical_site_path!r} does not "
                    f"match published site path {expected_site_path!r}"
                )
            validate_export_path(canonical, context=label)
            audiences = checked_list("audience", allowed=AUDIENCES)
            if not audiences:
                fail(f"{label}.audience must not be empty")
            entry_type = ensure_text(entry["type"], f"{label}.type")
            if entry_type not in TYPES:
                fail(f"{label}.type contains unknown controlled value {entry_type!r}")
            authority = ensure_text(entry["authority"], f"{label}.authority")
            if authority not in AUTHORITIES:
                fail(f"{label}.authority contains unknown controlled value {authority!r}")
            lifecycle = ensure_text(entry["lifecycle"], f"{label}.lifecycle")
            if lifecycle not in LIFECYCLES:
                fail(f"{label}.lifecycle contains unknown controlled value {lifecycle!r}")
            claim_scope = ensure_text(entry["claim_scope"], f"{label}.claim_scope")
            if claim_scope not in CLAIM_SCOPES:
                fail(f"{label}.claim_scope contains unknown controlled value {claim_scope!r}")
            domains = checked_list("domain", allowed=DOMAINS)
            services = checked_list("service", allowed=SERVICES)
            if not domains or not services:
                fail(f"{label}.domain and .service must not be empty")
            related_adrs = checked_list("related_adrs")
            related_specs = checked_list("related_specs")
            related_contracts = checked_list("related_contracts")
            validate_related_paths(
                root,
                {
                    "canonical_path": canonical,
                    "related_adrs": related_adrs,
                    "related_specs": related_specs,
                    "related_contracts": related_contracts,
                },
            )
            if entry["profile"] is not None:
                if not isinstance(entry["profile"], str) or not entry["profile"].strip():
                    fail(f"{label}.profile must be null or a non-empty string")
                ensure_text(entry["profile"], f"{label}.profile")
            provenance = entry["provenance"]
            if not isinstance(provenance, dict):
                fail(f"{label}.provenance must be an object")
            unknown_provenance = sorted(set(provenance) - PROVENANCE_FIELDS)
            if unknown_provenance:
                fail(
                    f"{label}.provenance contains unknown field(s): "
                    + ", ".join(unknown_provenance)
                )
            missing_provenance = sorted(PROVENANCE_FIELDS - set(provenance))
            if missing_provenance:
                fail(
                    f"{label}.provenance missing required field(s): "
                    + ", ".join(missing_provenance)
                )
            if provenance["metadata_source"] not in {"page-metadata", "exports-manifest"}:
                fail(f"{label}.provenance.metadata_source is invalid")
            if provenance["classification_basis"] not in CLASSIFICATION_BASES:
                fail(
                    f"{label}.provenance.classification_basis is invalid: "
                    f"{provenance['classification_basis']!r}"
                )
            source_status_value = provenance["source_status"]
            if source_status_value is not None:
                ensure_text(source_status_value, f"{label}.provenance.source_status")
            if provenance["authority_map_listing"] not in {"listed", "not-listed"}:
                fail(f"{label}.provenance.authority_map_listing is invalid")
            expected_source_kind = _expected_source_kind(canonical)
            if provenance["source_kind"] != expected_source_kind:
                fail(
                    f"{label}.provenance.source_kind must be "
                    f"{expected_source_kind!r} for {canonical}"
                )
            if authority == "normative" and entry_type not in {
                "decision-record",
                "spec",
                "contract",
            }:
                fail(f"{label}: normative entries must use authority-record types")
            if lifecycle == "proposed":
                if authority != "explanatory" or claim_scope != "future":
                    fail(
                        f"{label}: proposed entries must be explanatory with "
                        "claim_scope=future"
                    )
            paths.append(canonical)
            parsed_entries_by_path[canonical] = entry
        if paths != sorted(paths) or len(set(paths)) != len(paths):
            fail("docs-index.json entries must be uniquely sorted by canonical_path")

    for name in ("llms.txt", "llms-full.txt"):
        if name not in decoded:
            continue
        text = decoded[name]
        lowered = text.lower()
        if "generated projection" not in lowered or "not normative authority" not in lowered:
            fail(f"{name} must carry the generated-projection non-authority warning")
        for pointer in REQUIRED_POINTER_PATHS:
            if pointer not in text:
                fail(f"{name} must include required pointer {pointer}")

    if link_layout == "source" and root is not None:
        validate_source_export_links(payloads, root)
    if (
        root is not None
        and manifest is not None
        and parsed_entries_by_path is not None
    ):
        _validate_manifest_truth(
            root=root,
            manifest=manifest,
            payloads=payloads,
            payload_entries=parsed_entries_by_path,
            llms_full_enabled=llms_full_enabled,
            link_layout=link_layout,
        )

def _reject_unexpected_output_entries(
    directory: pathlib.Path,
    *,
    label: str,
) -> None:
    if not directory.is_dir():
        return
    for entry in sorted(directory.iterdir(), key=lambda p: p.name):
        if entry.name not in OUTPUT_NAMES:
            fail(
                f"{label} contains unexpected generated output entry: "
                f"{entry.name}"
            )
        if entry.is_symlink() or not entry.is_file():
            fail(f"{label} entry is not a regular file: {entry.name}")


def write_outputs(
    output_dir: pathlib.Path,
    outputs: dict[str, bytes],
    *,
    llms_full_enabled: bool,
) -> None:
    resolved = output_dir if output_dir.is_absolute() else pathlib.Path.cwd() / output_dir
    if resolved.is_symlink():
        fail(f"refusing symlinked output directory: {resolved}")
    resolved.mkdir(parents=True, exist_ok=True)
    _reject_unexpected_output_entries(resolved, label="generated output directory")
    for name in OUTPUT_NAMES:
        target = resolved / name
        if name in outputs:
            if target.is_symlink() or (target.exists() and not target.is_file()):
                fail(f"refusing non-regular output path: {target}")
            target.write_bytes(outputs[name])
        elif name == "llms-full.txt" and not llms_full_enabled:
            if target.is_symlink():
                fail(f"refusing symlinked stale output path: {target}")
            if target.exists():
                if not target.is_file():
                    fail(f"refusing non-regular stale output path: {target}")
                target.unlink()


def check_outputs(
    compare_dir: pathlib.Path,
    outputs: dict[str, bytes],
    *,
    llms_full_enabled: bool,
    label: str = "committed generated exports",
) -> None:
    resolved = compare_dir if compare_dir.is_absolute() else pathlib.Path.cwd() / compare_dir
    if resolved.is_symlink() or not resolved.is_dir():
        fail(f"{label} directory is missing or not a directory: {resolved}")
    _reject_unexpected_output_entries(resolved, label=label)
    for name in OUTPUT_NAMES:
        path = resolved / name
        if name in outputs:
            if path.is_symlink() or not path.is_file():
                fail(f"{label} is missing regular file: {name}")
            if path.read_bytes() != outputs[name]:
                fail(
                    f"stale generated output {name}: {label} differs from fresh "
                    "generation; regenerate with scripts/docs/generate-exports.py"
                )
        elif name == "llms-full.txt" and not llms_full_enabled and path.exists():
            fail(
                f"stale generated output {name}: llms-full is disabled but file "
                f"exists in {label}"
            )


def write_fixture(root: pathlib.Path, *, llms_full_enabled: bool = True, max_full_bytes: int = 20000) -> pathlib.Path:
    files = {
        "AGENTS.md": "# AGENTS fixture\n\nMandatory agent contract.\n",
        "docs/NORMATIVE_SOURCES.md": (
            "# Normative sources\n\n"
            "| Subject | Source |\n| --- | --- |\n"
            "| Fixture authority | `docs/specs/SPEC-0001-accepted.md` |\n"
        ),
        "docs/adr/ADR-0001-accepted.md": (
            "# ADR-0001 — Accepted fixture decision\n\nStatus: Accepted\n"
            "Affected-services: governance\n\nDecision body.\n"
        ),
        "docs/adr/ADR-0002-proposed.md": (
            "# ADR-0002 — Proposed fixture decision\n\nStatus: Proposed\n"
            "Affected-services: governance\n\nProposed body.\n"
        ),
        "docs/specs/SPEC-0001-accepted.md": (
            "# SPEC-0001 — Accepted fixture specification\n\nStatus: Accepted\n\n"
            "Specification body.\n"
        ),
        "docs/specs/SPEC-0002-proposed.md": (
            "# SPEC-0002 — Proposed fixture specification\n\n"
            "Status: Proposed — not normative until approval\n\nProposed body.\n"
        ),
        "contracts/example.md": (
            "# Example contract\n\nStatus: Proposed\n\nExample body.\n"
        ),
        "docs/concepts/safe.md": (
            "# Safe concept\n\n"
            "!!! info \"Page metadata\"\n"
            "    - title: Safe concept\n"
            "    - canonical_path: docs/concepts/safe.md\n"
            "    - authority: explanatory\n"
            "    - lifecycle: current\n"
            "    - claim_scope: current\n"
            "    - audience: contributor, agent/LLM\n"
            "    - type: concept\n"
            "    - domain: governance\n"
            "    - service: cloud-kernel\n"
            "    - related_adrs: ADR-0001\n"
            "    - related_specs: SPEC-0001\n"
            "    - related_contracts: contracts/example.md\n"
            "    - profile: all profiles\n\n"
            "Safe concept body with [AGENTS](../../AGENTS.md).\n"
        ),
        "docs/evidence/raw.md": "# Raw evidence\n\nRAW_EVIDENCE_LOG_DUMP\n",
        "docs/archive/old.md": "# Archived page\n\nOld body.\n",
        "docs/releases/v0.md": "# Release notes\n\nRelease body.\n",
        "docs/prompts/README.md": (
            "# Prompt landing\n\nPrompt landing page; not an export payload.\n"
        ),
        "docs/prompts/p14/README.md": "# P14 landing\n\nLanding body.\n",
        "docs/prompts/p14/body.md": "# P14 prompt body\n\nSecret prompt body.\n",
    }
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    manifest: dict[str, Any] = {
        "schema": SCHEMA,
        "projection_warning": (
            "Generated projection of fixture sources. Not normative authority. "
            "Canonical pointers: AGENTS.md and docs/NORMATIVE_SOURCES.md."
        ),
        "required_pointers": [
            {
                "path": "AGENTS.md",
                "description": "mandatory fixture agent contract",
            },
            {
                "path": "docs/NORMATIVE_SOURCES.md",
                "description": "fixture normative source ownership",
            },
        ],
        "limits": {
            "llms_txt_max_bytes": 20000,
            "llms_txt_max_entries": 30,
            "llms_full_max_bytes": max_full_bytes,
        },
        "index": {
            "metadata_pages": ["docs/concepts/safe.md"],
            "manifest_entries": [
                {
                    "canonical_path": "AGENTS.md",
                    "title": "AGENTS fixture",
                    "audience": ["contributor", "agent/LLM"],
                    "type": "contract",
                    "authority": "governance",
                    "lifecycle": "current",
                    "claim_scope": "current",
                    "domain": ["governance"],
                    "service": ["cloud-kernel"],
                    "related_adrs": ["ADR-0001"],
                    "related_specs": ["SPEC-0001"],
                    "related_contracts": ["contracts/example.md"],
                    "profile": "all profiles",
                },
                {
                    "canonical_path": "docs/specs/SPEC-0001-accepted.md",
                    "title": "SPEC-0001 — Accepted fixture specification",
                    "audience": ["architect/security-reviewer"],
                    "type": "spec",
                    "authority": "normative",
                    "lifecycle": "current",
                    "claim_scope": "current",
                    "domain": ["governance"],
                    "service": ["cloud-kernel"],
                    "related_adrs": ["ADR-0001"],
                    "related_specs": [],
                    "related_contracts": ["contracts/example.md"],
                    "profile": "all profiles",
                },
                {
                    "canonical_path": "docs/specs/SPEC-0002-proposed.md",
                    "title": "SPEC-0002 — Proposed fixture specification",
                    "audience": ["architect/security-reviewer"],
                    "type": "spec",
                    "authority": "explanatory",
                    "lifecycle": "proposed",
                    "claim_scope": "future",
                    "domain": ["governance"],
                    "service": ["cloud-kernel"],
                    "related_adrs": ["ADR-0001"],
                    "related_specs": [],
                    "related_contracts": [],
                    "profile": "all profiles",
                },
            ],
        },
        "llms_txt": {
            "entries": [
                "AGENTS.md",
                "docs/specs/SPEC-0001-accepted.md",
                "docs/specs/SPEC-0002-proposed.md",
                "docs/concepts/safe.md",
            ]
        },
        "llms_full": {
            "enabled": llms_full_enabled,
            "entries": ["docs/concepts/safe.md"] if llms_full_enabled else [],
        },
    }
    manifest_path = root / MANIFEST_REL
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return manifest_path


def expect_failure(label: str, callback) -> None:
    try:
        callback()
    except ValueError:
        return
    raise AssertionError(f"self-test negative case unexpectedly passed: {label}")


def run_self_test() -> int:
    with tempfile.TemporaryDirectory(prefix="o3k-docs-exports-") as tmp:
        temp = pathlib.Path(tmp)

        # Positive enabled/disabled cases and deterministic bytes.
        enabled_root = temp / "enabled"
        enabled_manifest = write_fixture(enabled_root, llms_full_enabled=True)
        first = build_outputs(enabled_root, enabled_manifest)
        second = build_outputs(enabled_root, enabled_manifest)
        assert first == second, "enabled generation is not deterministic"
        assert set(first) == set(OUTPUT_NAMES)
        index = json.loads(first["docs-index.json"].decode("utf-8"))
        assert index["generated_projection"] is True
        assert "AGENTS.md" in first["llms.txt"].decode("utf-8")
        assert "docs/NORMATIVE_SOURCES.md" in first["llms.txt"].decode("utf-8")
        assert all("audience_type" not in entry for entry in index["entries"])
        assert all("canonical_site_path" in entry for entry in index["entries"])
        by_path = {entry["canonical_path"]: entry for entry in index["entries"]}
        assert by_path["docs/concepts/safe.md"]["canonical_site_path"] == (
            "docs/concepts/safe/index.html"
        )
        assert "(../../AGENTS.md)" in first["llms.txt"].decode("utf-8")
        assert "(../../AGENTS.md)" in first["llms-full.txt"].decode("utf-8")
        assert "(../concepts/safe.md)" in first["llms.txt"].decode("utf-8")
        assert "(../specs/SPEC-0001-accepted.md)" in first["llms.txt"].decode("utf-8")
        published_llms = rewrite_generated_export_for_published_site(
            "llms.txt", first["llms.txt"]
        )
        published_full = rewrite_generated_export_for_published_site(
            "llms-full.txt", first["llms-full.txt"]
        )
        assert "(AGENTS/index.html)" in published_llms.decode("utf-8")
        assert "(AGENTS/index.html)" in published_full.decode("utf-8")
        assert "](../" not in published_llms.decode("utf-8")
        assert "](../" not in published_full.decode("utf-8")
        assert rewrite_generated_export_for_published_site(
            "docs-index.json", first["docs-index.json"]
        ) == first["docs-index.json"]
        proposed = {
            entry["canonical_path"]: entry for entry in index["entries"]
        }["docs/specs/SPEC-0002-proposed.md"]
        assert proposed["authority"] == "explanatory"
        assert proposed["lifecycle"] == "proposed"
        assert proposed["claim_scope"] == "future"

        disabled_root = temp / "disabled"
        disabled_manifest = write_fixture(disabled_root, llms_full_enabled=False)
        disabled_outputs = build_outputs(disabled_root, disabled_manifest)
        assert set(disabled_outputs) == {"docs-index.json", "llms.txt"}
        assert "llms-full.txt" not in "".join(
            line for line in disabled_outputs["llms.txt"].decode("utf-8").splitlines()
            if "Bounded full text" in line
        )

        # Disabled manifest with lingering full-text entries fails closed.
        def disabled_with_entries():
            root = temp / "disabled-entries"
            manifest_path = write_fixture(root, llms_full_enabled=False)
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["llms_full"]["entries"] = ["docs/concepts/safe.md"]
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            build_outputs(root, manifest_path)

        expect_failure("disabled llms-full with entries", disabled_with_entries)

        # Output writing and stale-output detection.
        out_dir = temp / "out"
        write_outputs(out_dir, first, llms_full_enabled=True)
        check_outputs(out_dir, first, llms_full_enabled=True)
        (out_dir / "llms.txt").write_text("stale\n", encoding="utf-8")
        expect_failure(
            "stale generated output",
            lambda: check_outputs(out_dir, first, llms_full_enabled=True),
        )
        write_outputs(out_dir, disabled_outputs, llms_full_enabled=False)
        assert not (out_dir / "llms-full.txt").exists()
        check_outputs(out_dir, disabled_outputs, llms_full_enabled=False)
        extra_output = out_dir / "unexpected.txt"
        extra_output.write_text("stale\n", encoding="utf-8")
        expect_failure(
            "unexpected generated output entry check",
            lambda: check_outputs(
                out_dir, disabled_outputs, llms_full_enabled=False
            ),
        )
        expect_failure(
            "unexpected generated output entry write",
            lambda: write_outputs(
                out_dir, disabled_outputs, llms_full_enabled=False
            ),
        )
        assert extra_output.exists()
        extra_output.unlink()
        check_outputs(out_dir, disabled_outputs, llms_full_enabled=False)

        def mutate_manifest(label: str, mutate) -> None:
            root = temp / f"mutate-{label}"
            manifest_path = write_fixture(root)
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            mutate(manifest, root)
            manifest_path.write_text(
                json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            expect_failure(
                label,
                lambda: build_outputs(root, manifest_path),
            )

        def missing_metadata(manifest, root):
            del manifest["index"]["manifest_entries"][0]["audience"]

        mutate_manifest("missing required metadata", missing_metadata)

        def unknown_metadata(manifest, root):
            manifest["index"]["manifest_entries"][0]["audience_type"] = "guide"

        mutate_manifest("unknown metadata field", unknown_metadata)

        def invalid_normative(manifest, root):
            for entry in manifest["index"]["manifest_entries"]:
                if entry["canonical_path"] == "docs/specs/SPEC-0002-proposed.md":
                    entry["authority"] = "normative"
                    entry["lifecycle"] = "current"
                    entry["claim_scope"] = "current"

        mutate_manifest("invalid normative promotion", invalid_normative)

        def unresolved_related(manifest, root):
            manifest["index"]["manifest_entries"][0]["related_specs"] = ["SPEC-9999"]

        mutate_manifest("unresolved related path", unresolved_related)

        def forbidden_prompt_body(manifest, root):
            manifest["llms_full"]["entries"].append("docs/prompts/p14/body.md")

        mutate_manifest("prompt body inclusion", forbidden_prompt_body)

        def forbidden_evidence(manifest, root):
            manifest["index"]["manifest_entries"].append(
                {
                    "canonical_path": "docs/evidence/raw.md",
                    "title": "Raw evidence",
                    "audience": ["contributor"],
                    "type": "evidence-record",
                    "authority": "evidence",
                    "lifecycle": "current",
                    "claim_scope": "evidence",
                    "domain": ["governance"],
                    "service": ["cloud-kernel"],
                    "related_adrs": [],
                    "related_specs": [],
                    "related_contracts": [],
                    "profile": "none",
                }
            )

        mutate_manifest("raw evidence path inclusion", forbidden_evidence)

        def oversized_budget(manifest, root):
            manifest["limits"]["llms_full_max_bytes"] = 10

        mutate_manifest("oversized llms-full budget", oversized_budget)

        def secret_content(manifest, root):
            secret = root / "docs/concepts/safe.md"
            secret.write_text(
                secret.read_text(encoding="utf-8")
                + "\n-----BEGIN PRIVATE KEY-----\nsecret\n",
                encoding="utf-8",
            )

        mutate_manifest("secret content inclusion", secret_content)

        def cot_content(manifest, root):
            page = root / "docs/concepts/safe.md"
            page.write_text(
                page.read_text(encoding="utf-8")
                + "\nchain-of-thought: hidden reasoning trace\n",
                encoding="utf-8",
            )

        mutate_manifest("chain-of-thought content inclusion", cot_content)

        def absolute_path_content(manifest, root):
            page = root / "docs/concepts/safe.md"
            page.write_text(
                page.read_text(encoding="utf-8")
                + "\nSee /home/alice/private/config.\n",
                encoding="utf-8",
            )

        mutate_manifest("absolute path content inclusion", absolute_path_content)

        def email_content(manifest, root):
            page = root / "docs/concepts/safe.md"
            page.write_text(
                page.read_text(encoding="utf-8")
                + "\nContact alice@example.org for details.\n",
                encoding="utf-8",
            )

        mutate_manifest("personal data content inclusion", email_content)

        forbidden_variants = (
            ("rsa key lowercase", "-----begin rsa private key-----"),
            ("inline os password", "Run `OS_PASSWORD=fixture-secret` now."),
            (
                "clouds inline comment password",
                "clouds: # production\n  password: fixture-secret",
            ),
            ("bold cot", "**Chain-of-thought:** hidden reasoning"),
            ("underscored cot heading", "## Chain_of_thought"),
            ("double slash prompt path", "docs//prompts/p14/body.md"),
            ("encoded prompt path", "docs/%70rompts/p14/body.md"),
            ("workspace absolute path", "/workspace/project/private"),
            ("usr local absolute path", "/usr/local/bin/o3k"),
            ("ipv6 loopback url", "http://[::1]:5000/v3"),
            ("ipv6 compressed loopback url", "http://[0::1]:5000/v3"),
            (
                "ipv6 expanded loopback url",
                "http://[0000:0000:0000:0000:0000:0000:0000:0001]:5000/v3",
            ),
            ("ipv6 ipv4-mapped loopback url", "http://[::ffff:7f00:1]:5000/v3"),
            ("bare compressed fe80 literal", "connect fe80:: now"),
            ("bare compressed fec0 literal", "connect fec0:: now"),
            ("bare scoped fe80 literal", "connect fe80::%eth0 now"),
            ("bare unspecified ipv6 literal", "bind :: now"),
            ("bracketed unspecified ipv6 literal", "bind [::] now"),
            (
                "bracketed scoped fe80 literal",
                "connect [fe80::%eth0] now",
            ),
            (
                "bare fe80 literal before sentence period",
                "The link-local prefix is fe80::.",
            ),
            (
                "bare fec0 literal before sentence period",
                "The fixed prefix is fec0::.",
            ),
            ("bare unspecified literal before sentence period", "Bind to ::."),
            ("label separator before bare fe80 literal", "IPv6:fe80::"),
            (
                "label separator before bare fe80 literal with period",
                "IPv6:fe80::.",
            ),
            ("bare fe80 literal after leading colon", ":fe80::"),
            (
                "bare fe80 literal before period-attached word",
                "fe80::.Next",
            ),
            (
                "unspecified literal before period-attached word",
                "Bind to ::.Then",
            ),
            ("bare fe80 literal before period digit", "fe80::.9"),
            ("bare fe80 literal before dotted digit", "fe80::1.5"),
            ("bare fec0 literal before period digit", "fec0::.0"),
            ("bare unspecified literal before period digit", "Bind to ::.1"),
            ("bare unspecified literal before period digits", "Bind to ::.123"),
            ("bare fe80 literal before period alphanumeric", "fe80::.9abc"),
            ("bare fe80 literal before extra colon", "fe80::: now"),
            ("bare ipv4-mapped private literal", "connect ::ffff:192.168.1.5 now"),
            ("bearer header", "Authorization: Bearer fixture-token-value"),
            (
                "alphabetic bearer token",
                "Bearer abcdefghijklmnopqrstuvwxyz",
            ),
            (
                "github fine-grained token",
                "github_pat_11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz",
            ),
            ("gitlab personal access token", "glpat-abcdefghijklmnopqrst"),
            ("openai project token", "sk-proj-abcdefghijklmnopqrstuvwxyz"),
            ("colon-equals password assignment", "password := hunter2"),
            (
                "spaced prompt path leading separator",
                "docs / prompts / p14 / body.md",
            ),
            (
                "spaced prompt path middle separator",
                "docs/prompts / p14/body.md",
            ),
            (
                "spaced prompt path final separator",
                "docs/prompts/p14 / body.md",
            ),
            ("wbr split prompt path", "docs/pr<wbr>ompts/p14/body.md"),
            (
                "prompt path with parenthesized filename",
                "docs/prompts/p14/body(1).md",
            ),
            (
                "spaced prompt path with parenthesized filename",
                "docs / prompts / p14 / body(1).md",
            ),
            (
                "prompt body path with sentence period",
                "See docs/prompts/p14/body(1).md.",
            ),
            (
                "prompt README path continuation is still body-like",
                "docs/prompts/p14/README.md.bak.",
            ),
            (
                "prompt README underscore continuation",
                "docs/prompts/p14/README.md_foo",
            ),
            (
                "prompt README alphanumeric continuation",
                "docs/prompts/p14/README.md1",
            ),
            (
                "spaced prompt README underscore continuation",
                "docs / prompts / p14 / README.md_foo",
            ),
            (
                "prompt README-named directory with body path",
                "docs/prompts/p14/README.md/body.md",
            ),
            (
                "prompt README parenthesized continuation",
                "docs/prompts/p14/README.md(1).md",
            ),
            (
                "spaced prompt README parenthesized continuation",
                "docs / prompts / p14 / README.md(1).md",
            ),
            (
                "prompt README dot subpath continuation",
                "docs/prompts/p14/README.md./body.md",
            ),
            (
                "prompt README dash subpath continuation",
                "docs/prompts/p14/README.md-/body.md",
            ),
            (
                "prompt README ellipsis subpath continuation",
                "docs/prompts/p14/README.md.../body.md",
            ),
            (
                "prompt body markdown digit continuation",
                "docs/prompts/p14/body.md1",
            ),
            (
                "prompt body json digit continuation",
                "docs/prompts/p14/body.json1",
            ),
            (
                "prompt body uppercase markdown digit continuation",
                "docs/prompts/p14/body.MD1",
            ),
            (
                "prompt body underscore continuation",
                "docs/prompts/p14/body.md_foo",
            ),
            (
                "prompt body uppercase extension",
                "docs/prompts/p14/BODY.MD",
            ),
            (
                "prompt README uppercase extension digit continuation",
                "docs/prompts/p14/README.MD1",
            ),
            (
                "prompt body segment before landing README",
                "docs/prompts/p14/body.md/README.md",
            ),
            (
                "prompt README segment before body segment and landing README",
                "docs/prompts/p14/README.md/body.md/README.md",
            ),
            (
                "prompt README continuation before body and landing README",
                "docs/prompts/p14/README.md./body.md/README.md",
            ),
            (
                "prompt README digit continuation before landing README",
                "docs/prompts/p14/README.md1/README.md",
            ),
            (
                "prompt body traversal before landing README",
                "docs/prompts/p14/body.md/../README.md",
            ),
            (
                "prompt traversal before landing README",
                "docs/prompts/p14/../README.md",
            ),
            (
                "prompt JSON body segment before landing README",
                "docs/prompts/p14/body.json/README.md",
            ),
            (
                "prompt README underscore segment before landing README",
                "docs/prompts/p14/README.md_foo/README.md",
            ),
            (
                "prompt README directory segment before landing README",
                "docs/prompts/p14/README/README.md",
            ),
            (
                "spaced prompt body segment before landing README",
                "docs / prompts / p14 / body.md / README.md",
            ),
            (
                "markdown link prompt body label before relative landing",
                "[docs/prompts/p14/body.md](p14/README.md)",
            ),
            (
                "markdown link prompt landing label before relative body",
                "[docs/prompts/p14/README.md](p14/body.md)",
            ),
            (
                "html-encoded reasoning tag",
                "&lt;think&gt;hidden reasoning&lt;/think&gt;",
            ),
            (
                "numeric-encoded reasoning tag",
                "&#60;think&#62;hidden reasoning&#60;/think&#62;",
            ),
            (
                "raw log line",
                "2026-01-02T03:04:05Z INFO request completed",
            ),
        )
        for variant_label, variant_text in forbidden_variants:
            def forbidden_variant(
                manifest,
                root,
                *,
                suffix=variant_text,
            ):
                page = root / "docs/concepts/safe.md"
                page.write_text(
                    page.read_text(encoding="utf-8") + "\n" + suffix + "\n",
                    encoding="utf-8",
                )

            mutate_manifest(
                f"forbidden content variant: {variant_label}",
                forbidden_variant,
            )

        for safe_text in (
            "docs/prompts/README.md",
            "docs/prompts/p12-iam/README.md",
            "docs/prompts/p14/README.md",
            "docs/prompts/p15/README.md",
            "docs/prompts/README.md.",
            "docs/prompts/p14/README.md.",
            "docs/prompts/README.md…",
            "docs/prompts/p14/README.md…",
            "See docs/prompts/README.md...",
            "See `docs/prompts/p14/README.md`.",
            "See [P14 prompts](docs/prompts/p14/README.md).",
            "**docs/prompts/p14/README.md**",
            "Use docs / concepts / overview.md geometry",
            "http://[2001:db8::1]/",
            "The token 1:fe80:: is another address",
            "The global address dead:beef::1 is documentation-only",
            "The documentation prefix 2001:db8::1.5 is public",
            "The public mapped address ::ffff:8.8.8.8 is a literal",
            "Time 12:34:56",
            "Bearer token guidance",
            "password policy guidance",
        ):
            scan_forbidden_content("fixture safe content", safe_text)

        for forbidden_prompt_text in (
            "docs/prompts/p14/body.md",
            "docs/prompts/p14/README.md_foo",
            "docs/prompts/p14/README.md(1).md",
            "docs/prompts/p14/README.md./body.md",
            "docs/prompts/p14/README.md-/body.md",
            "docs/prompts/p14/README.md.../body.md",
            "docs/prompts/p14/body.md1",
            "docs/prompts/p14/body.json1",
            "docs/prompts/p14/body.MD1",
            "docs/prompts/p14/body.md/README.md",
            "docs/prompts/p14/README.md/body.md/README.md",
            "docs/prompts/p14/README.md./body.md/README.md",
            "docs/prompts/p14/README.md1/README.md",
            "docs/prompts/p14/body.md/../README.md",
            "docs/prompts/p14/../README.md",
            "[docs/prompts/p14/body.md](p14/README.md)",
            "[docs/prompts/p14/README.md](p14/body.md)",
        ):
            assert find_forbidden_prompt_path(forbidden_prompt_text) is not None, (
                f"forbidden prompt path not detected: {forbidden_prompt_text!r}"
            )
        for safe_prompt_text in (
            "docs/prompts/README.md",
            "docs/prompts/p12-iam/README.md",
            "docs/prompts/p14/README.md",
            "docs/prompts/p15/README.md",
            "See docs/prompts/README.md.",
            "See docs/prompts/p14/README.md…",
            "See `docs/prompts/p14/README.md`.",
            "See [P14 prompts](docs/prompts/p14/README.md).",
            "Use docs / concepts / overview.md geometry",
        ):
            assert find_forbidden_prompt_path(safe_prompt_text) is None, (
                f"safe prompt landing rejected: {safe_prompt_text!r}"
            )

        for forbidden_ip_text in (
            "x fe80:: y",
            "x fec0:: y",
            "x fe80::%eth0 y",
            "x :: y",
            "x [::] y",
            "x [fe80::%eth0] y",
            "The link-local prefix is fe80::.",
            "The fixed prefix is fec0::.",
            "Bind to ::.",
            "IPv6:fe80::",
            "IPv6:fe80::.",
            "x :fe80:: y",
            "fe80::.Next",
            "::.Then",
            "fe80::.9",
            "fe80::1.5",
            "::.1",
            "fec0::.0",
            "fe80::.9abc",
            "Bind to ::.123",
            "fe80::: now",
            "x ::ffff:192.168.1.5 y",
        ):
            assert find_forbidden_ip_literal(forbidden_ip_text) is not None, (
                f"forbidden IPv6 literal not detected: {forbidden_ip_text!r}"
            )
        for safe_ip_text in (
            "http://[2001:db8::1]/",
            "Time 12:34:56",
            "x 1:fe80:: y",
            "x dead:beef::1 y",
            "x 2001:db8::1.5 y",
            "x ::ffff:8.8.8.8 y",
        ):
            assert find_forbidden_ip_literal(safe_ip_text) is None, (
                f"safe IP-like text rejected: {safe_ip_text!r}"
            )

        def missing_page_metadata(manifest, root):
            page = root / "docs/concepts/safe.md"
            page.write_text("# Safe concept\n\nNo metadata here.\n", encoding="utf-8")

        mutate_manifest("missing page metadata block", missing_page_metadata)

        def unknown_page_metadata(manifest, root):
            page = root / "docs/concepts/safe.md"
            text = page.read_text(encoding="utf-8")
            page.write_text(
                text.replace(
                    "    - profile: all profiles\n",
                    "    - profile: all profiles\n    - unexpected: value\n",
                    1,
                ),
                encoding="utf-8",
            )

        mutate_manifest("unknown page metadata field", unknown_page_metadata)

        def unlisted_metadata_page(manifest, root):
            extra = root / "docs/concepts/unlisted.md"
            extra.write_text(
                "# Unlisted\n\n"
                "!!! info \"Page metadata\"\n"
                "    - title: Unlisted\n"
                "    - canonical_path: docs/concepts/unlisted.md\n"
                "    - authority: explanatory\n"
                "    - lifecycle: current\n"
                "    - claim_scope: current\n"
                "    - audience: contributor\n"
                "    - type: concept\n"
                "    - domain: governance\n"
                "    - service: cloud-kernel\n"
                "    - related_adrs: \n"
                "    - related_specs: \n"
                "    - related_contracts: \n"
                "    - profile: all profiles\n\nBody.\n",
                encoding="utf-8",
            )

        mutate_manifest("unlisted metadata page", unlisted_metadata_page)

        fixture_limits = {
            "llms_txt_max_bytes": 20000,
            "llms_txt_max_entries": 30,
            "llms_full_max_bytes": 20000,
        }

        def expect_payload_failure(label: str, mutate) -> None:
            payloads = dict(first)
            mutate(payloads)
            expect_failure(
                label,
                lambda: validate_generated_outputs(
                    payloads,
                    limits=fixture_limits,
                    root=enabled_root,
                    llms_full_enabled=True,
                ),
            )

        def mutate_index_payload(mutate) -> None:
            def apply(payloads):
                index_data = json.loads(
                    payloads["docs-index.json"].decode("utf-8")
                )
                mutate(index_data)
                payloads["docs-index.json"] = (
                    json.dumps(
                        index_data,
                        indent=2,
                        sort_keys=True,
                        ensure_ascii=False,
                    )
                    + "\n"
                ).encode("utf-8")

            return apply

        expect_payload_failure(
            "validator unknown top-level field",
            mutate_index_payload(
                lambda data: data.__setitem__("unexpected_top_level", True)
            ),
        )
        expect_payload_failure(
            "validator unknown entry field",
            mutate_index_payload(
                lambda data: data["entries"][0].__setitem__(
                    "unexpected_entry_field", "value"
                )
            ),
        )
        expect_payload_failure(
            "validator unknown provenance field",
            mutate_index_payload(
                lambda data: data["entries"][0]["provenance"].__setitem__(
                    "unexpected_provenance_field", "value"
                )
            ),
        )
        expect_payload_failure(
            "validator unresolved contract",
            mutate_index_payload(
                lambda data: data["entries"][0].__setitem__(
                    "related_contracts", ["contracts/nope.md"]
                )
            ),
        )
        expect_payload_failure(
            "validator unresolved adr",
            mutate_index_payload(
                lambda data: data["entries"][0].__setitem__(
                    "related_adrs", ["ADR-9999"]
                )
            ),
        )
        expect_payload_failure(
            "validator malformed adr token",
            mutate_index_payload(
                lambda data: data["entries"][0].__setitem__(
                    "related_adrs", ["ADR-99"]
                )
            ),
        )
        expect_payload_failure(
            "validator unnormalized contract",
            mutate_index_payload(
                lambda data: data["entries"][0].__setitem__(
                    "related_contracts", ["contracts/../AGENTS.md"]
                )
            ),
        )
        expect_payload_failure(
            "validator bad canonical site path",
            mutate_index_payload(
                lambda data: data["entries"][0].__setitem__(
                    "canonical_site_path", "docs/concepts/other/index.html"
                )
            ),
        )

        def llms_full_alone(payloads):
            payloads.pop("docs-index.json", None)
            payloads.pop("llms.txt", None)

        expect_payload_failure("validator llms-full alone", llms_full_alone)

        def oversized_full_payload(payloads):
            payloads["llms-full.txt"] = (
                payloads["llms-full.txt"]
                + b"over-budget filler line\n" * 1000
            )

        expect_payload_failure(
            "validator oversized llms-full", oversized_full_payload
        )

        def broken_source_link(payloads):
            payloads["llms.txt"] = (
                payloads["llms.txt"]
                + b"- [Broken](../docs/concepts/missing.md)\n"
            )

        expect_payload_failure(
            "validator broken source link", broken_source_link
        )

        def promote_proposed_spec(data):
            for entry in data["entries"]:
                if entry["canonical_path"] == "docs/specs/SPEC-0002-proposed.md":
                    entry["authority"] = "normative"
                    entry["lifecycle"] = "current"
                    entry["claim_scope"] = "current"

        expect_payload_failure(
            "validator promoted proposed SPEC",
            mutate_index_payload(promote_proposed_spec),
        )

        def promote_non_authority_page(data):
            for entry in data["entries"]:
                if entry["canonical_path"] == "docs/concepts/safe.md":
                    entry["authority"] = "normative"
                    entry["type"] = "decision-record"

        expect_payload_failure(
            "validator promoted non-authority page",
            mutate_index_payload(promote_non_authority_page),
        )

        def normative_provenance_mismatch(data):
            for entry in data["entries"]:
                if entry["canonical_path"] == "docs/specs/SPEC-0001-accepted.md":
                    entry["provenance"]["metadata_source"] = "page-metadata"
                    entry["provenance"]["source_status"] = None
                    entry["provenance"]["authority_map_listing"] = "not-listed"

        expect_payload_failure(
            "validator normative provenance mismatch",
            mutate_index_payload(normative_provenance_mismatch),
        )

        def drop_index_entry(data):
            data["entries"] = [
                entry
                for entry in data["entries"]
                if entry["canonical_path"] != "docs/concepts/safe.md"
            ]
            data["entry_count"] = len(data["entries"])

        expect_payload_failure(
            "validator dropped index entry with unchanged llms",
            mutate_index_payload(drop_index_entry),
        )

        def truncated_llms(payloads):
            payloads["llms.txt"] = (
                "# O3K documentation index for LLM and coding agents\n\n"
                "> Generated projection of fixture sources. Not normative "
                "authority. Canonical pointers: AGENTS.md and "
                "docs/NORMATIVE_SOURCES.md.\n\n"
                "## Canonical pointers\n\n"
                "- `AGENTS.md` — mandatory fixture agent contract\n"
                "- `docs/NORMATIVE_SOURCES.md` — fixture normative source ownership\n\n"
                "## Curated documentation index\n"
            ).encode("utf-8")

        expect_payload_failure(
            "validator truncated llms warning and pointers only", truncated_llms
        )

        for field, fabricated_value in (
            ("title", "Fabricated fixture title"),
            ("audience", ["agent/LLM"]),
            ("domain", ["deployment"]),
            ("service", ["installer"]),
            ("claim_scope", "future"),
        ):
            def fabricated_metadata(
                data,
                *,
                field=field,
                fabricated_value=fabricated_value,
            ):
                data["entries"][0][field] = fabricated_value

            expect_payload_failure(
                f"validator fabricated metadata field {field}",
                mutate_index_payload(fabricated_metadata),
            )

        def substitute_readme_entry(data):
            entry = data["entries"][0]
            entry["canonical_path"] = "README.md"
            entry["source_path"] = "README.md"
            entry["canonical_site_path"] = "repository-README/index.html"
            entry["title"] = "README"

        expect_payload_failure(
            "validator non-allowlisted README substitution",
            mutate_index_payload(substitute_readme_entry),
        )

    print("generate-exports.py self-test passed")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        default=str(pathlib.Path(__file__).resolve().parents[2]),
        help="Repository root (default: inferred from script path)",
    )
    parser.add_argument(
        "--manifest",
        default=MANIFEST_REL,
        help=f"Exports manifest path relative to root (default: {MANIFEST_REL})",
    )
    parser.add_argument(
        "--output-dir",
        default="target/docs-generated",
        help="Directory for generated outputs (default: target/docs-generated)",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Regenerate in memory and verify --compare-dir matches byte-for-byte",
    )
    parser.add_argument(
        "--compare-dir",
        default=COMMITTED_GENERATED_DIR,
        help=(
            "Committed generated projection directory for --check "
            f"(default: {COMMITTED_GENERATED_DIR})"
        ),
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run positive/negative fixture self-tests and exit",
    )
    args = parser.parse_args()
    if args.self_test:
        try:
            return run_self_test()
        except ValueError as error:
            print(f"generate-exports.py self-test failed: {error}", file=sys.stderr)
            return 1

    root = pathlib.Path(args.root).resolve()
    manifest_path = pathlib.Path(args.manifest)
    if not manifest_path.is_absolute():
        manifest_path = root / manifest_path
    try:
        outputs = build_outputs(root, manifest_path)
        manifest = load_manifest(root, manifest_path)
        llms_full_enabled = manifest["llms_full"]["enabled"]
        if args.check:
            check_outputs(
                pathlib.Path(args.compare_dir)
                if pathlib.Path(args.compare_dir).is_absolute()
                else root / args.compare_dir,
                outputs,
                llms_full_enabled=llms_full_enabled,
            )
            print(
                "Generated exports are fresh: "
                + ", ".join(sorted(outputs))
            )
        else:
            output_dir = pathlib.Path(args.output_dir)
            if not output_dir.is_absolute():
                output_dir = root / output_dir
            write_outputs(
                output_dir,
                outputs,
                llms_full_enabled=llms_full_enabled,
            )
            print(
                "Generated DOCS.5 exports: "
                + ", ".join(sorted(outputs))
                + ("" if llms_full_enabled else " (llms-full disabled)")
            )
    except ValueError as error:
        print(f"generate-exports.py: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

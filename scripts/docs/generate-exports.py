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
import json
import pathlib
import re
import shutil
import sys
import tempfile
from typing import Any, NoReturn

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

FORBIDDEN_CONTENT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "private key marker",
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    ),
    (
        "OpenStack credential assignment",
        re.compile(r"(?m)^\s*(?:export\s+)?OS_[A-Z0-9_]+=\S+"),
    ),
    (
        "credential file content marker",
        re.compile(r"(?m)^\s*clouds:\s*$"),
    ),
    (
        "credential assignment",
        re.compile(
            r"(?im)^\s*(?:password|secret|token|private[_-]?key|auth_token)"
            r"\s*[:=]\s*[\"']?[A-Za-z0-9+/=_.-]{8,}"
        ),
    ),
    (
        "access token marker",
        re.compile(
            r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|"
            r"xox[baprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9]{20,})\b"
        ),
    ),
    (
        "absolute host path",
        re.compile(
            r"(?:^|[^A-Za-z0-9_])/(?:home|Users|root|tmp|etc|var|run|opt|srv|"
            r"mnt|proc|sys|dev)/[A-Za-z0-9._-]+"
        ),
    ),
    (
        "absolute Windows host path",
        re.compile(r"\b[A-Za-z]:\\(?:Users|Documents and Settings)\\", re.IGNORECASE),
    ),
    (
        "private or loopback address",
        re.compile(
            r"\b(?:localhost|127\.0\.0\.1|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
            r"192\.168\.\d{1,3}\.\d{1,3}|"
            r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b",
            re.IGNORECASE,
        ),
    ),
    (
        "private hostname",
        re.compile(
            r"\b[A-Za-z0-9-]+\.(?:internal|local|localdomain|lan|corp|home|"
            r"intranet)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "personal email address",
        re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    ),
    (
        "prompt body path",
        re.compile(
            r"docs/prompts/(?!README\.md(?:[`)\s\"']|$))"
            r"(?![A-Za-z0-9_.-]+/README\.md(?:[`)\s\"']|$))"
            r"(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+\.md\b"
        ),
    ),
    (
        "chain-of-thought or reasoning trace marker",
        re.compile(
            r"(?im)(?:^|\n)\s*(?:chain[- ]of[- ]thought|reasoning[_ -]?trace|"
            r"internal[_ ]reasoning|model[_ ]reasoning|scratchpad)\s*[:"
            + CHINESE_COLON
            + r"-]"
        ),
    ),
    (
        "reasoning tag marker",
        re.compile(r"(?i)<\s*/?\s*(?:think|thinking|reasoning)\b[^>]*>"),
    ),
    (
        "raw evidence or provider payload marker",
        re.compile(
            r"(?im)(?:^|\n)\s*(?:raw[_ -]?evidence|unredacted[_ -]?provider[_ -]?"
            r"payload|provider[_ -]?payload[_ -]?dump|journal[_ -]?output[_ -]?dump)"
            r"\s*:\s*\S"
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


def validate_related_paths(root: pathlib.Path, metadata: dict[str, Any]) -> None:
    rel = metadata["canonical_path"]
    for adr in metadata["related_adrs"]:
        if not ADR_TOKEN_RE.fullmatch(adr):
            fail(f"{rel}: related_adrs contains invalid ADR id {adr!r}")
        matches = sorted((root / "docs" / "adr").glob(f"{adr}-*.md"))
        if len(matches) != 1:
            fail(
                f"{rel}: related_adrs path does not resolve uniquely: {adr} "
                f"({len(matches)} matches)"
            )
    for spec in metadata["related_specs"]:
        if not SPEC_TOKEN_RE.fullmatch(spec):
            fail(f"{rel}: related_specs contains invalid SPEC id {spec!r}")
        matches = sorted((root / "docs" / "specs").glob(f"{spec}-*.md"))
        if len(matches) != 1:
            fail(
                f"{rel}: related_specs path does not resolve uniquely: {spec} "
                f"({len(matches)} matches)"
            )
    for contract in metadata["related_contracts"]:
        normalized = normalize_rel_path(contract, f"{rel}.related_contracts")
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


def scan_forbidden_content(name: str, text: str) -> None:
    for label, pattern in FORBIDDEN_CONTENT_PATTERNS:
        match = pattern.search(text)
        if match:
            fail(
                f"{name} contains forbidden content ({label}): "
                f"{match.group(0).strip()[:80]!r}"
            )


def build_outputs(
    root: pathlib.Path,
    manifest_path: pathlib.Path,
) -> dict[str, bytes]:
    root = root.resolve()
    if not manifest_path.is_absolute():
        manifest_path = root / manifest_path
    manifest = load_manifest(root, manifest_path)
    normative_map_paths = load_normative_map_paths(root)

    index_obj = manifest["index"]
    entries_by_path: dict[str, dict[str, Any]] = {}
    metadata_page_paths: list[str] = []

    for index, raw_path in enumerate(index_obj["metadata_pages"]):
        rel = normalize_rel_path(raw_path, f"manifest.index.metadata_pages[{index}]")
        if rel in entries_by_path or rel in metadata_page_paths:
            fail(f"manifest.index contains duplicate entry: {rel}")
        validate_export_path(rel, context="manifest.index.metadata_pages")
        validate_export_path(rel, context="manifest.index.metadata_pages", for_llms_full=False)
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
            f"- [{entry['title']}]({rel}) — authority={entry['authority']}; "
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

    validate_generated_outputs(outputs)
    return outputs


def validate_generated_outputs(payloads: dict[str, bytes]) -> None:
    """Validate generated output files independently of repository sources.

    This is shared with the built-site checker so a generated projection that
    is seeded, truncated, hand-edited, or publishes forbidden content fails
    closed in both source generation and the built static site.
    """
    unknown = sorted(set(payloads) - set(OUTPUT_NAMES))
    if unknown:
        fail(f"generated outputs contain unexpected file(s): {', '.join(unknown)}")
    if ("docs-index.json" in payloads) != ("llms.txt" in payloads):
        fail("generated outputs must include both docs-index.json and llms.txt")
    if not payloads:
        fail("no generated DOCS.5 outputs to validate")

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

    if "docs-index.json" in decoded:
        try:
            index = json.loads(decoded["docs-index.json"])
        except json.JSONDecodeError as error:
            fail(f"docs-index.json is not valid JSON: {error}")
        if not isinstance(index, dict):
            fail("docs-index.json must be a JSON object")
        if index.get("schema") != INDEX_SCHEMA:
            fail(f"docs-index.json schema must be {INDEX_SCHEMA!r}")
        if index.get("generated_projection") is not True:
            fail("docs-index.json must set generated_projection=true")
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
        for position, entry in enumerate(entries):
            label = f"docs-index.json entries[{position}]"
            if not isinstance(entry, dict):
                fail(f"{label} must be an object")
            required_fields = {
                "title",
                "canonical_path",
                "source_path",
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
            missing = sorted(required_fields - set(entry))
            if missing:
                fail(f"{label} missing required field(s): {', '.join(missing)}")
            if "audience_type" in entry:
                fail(f"{label} must not emit audience_type alias")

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
            checked_list("related_adrs")
            checked_list("related_specs")
            checked_list("related_contracts")
            if entry["profile"] is not None and (
                not isinstance(entry["profile"], str) or not entry["profile"].strip()
            ):
                fail(f"{label}.profile must be null or a non-empty string")
            provenance = entry["provenance"]
            if not isinstance(provenance, dict):
                fail(f"{label}.provenance must be an object")
            if provenance.get("metadata_source") not in {"page-metadata", "exports-manifest"}:
                fail(f"{label}.provenance.metadata_source is invalid")
            if not isinstance(provenance.get("classification_basis"), str):
                fail(f"{label}.provenance.classification_basis missing")
            if provenance.get("source_kind") not in {"adr", "spec", "contract", "markdown"}:
                fail(f"{label}.provenance.source_kind is invalid")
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
            "Safe concept body.\n"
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

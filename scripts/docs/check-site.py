#!/usr/bin/env python3
"""Check the built O3K documentation site for links, offline policy, and a11y.

This is a minimal, dependency-free built-site smoke checker using only the
Python standard library. It checks:

- local HTML links/assets exist and local fragments resolve to built anchors;
- generated HTML/CSS has no remote resource-loading references (remote
  images/scripts/styles/fonts/CSS URLs) or known SaaS/analytics remote hosts;
- minimal accessibility/mobile requirements: document language, responsive
  viewport, skip link with a working target and focus style, main/header/nav
  landmarks, page heading, image alt attributes, no positive tabindex,
  responsive navigation drawer + CSS breakpoint, focus CSS, and default
  light-theme foreground/background/link contrast >= 4.5:1;
- the site home links the six persona journeys, the concepts/architecture
  landing, authority pointers, specification index, and the required persona
  labels/authority legend are present;
- the concepts pages and reviewer/use-O3K journeys provide bounded links to
  authority, governed claim state, and compatibility/contract boundaries;
- the Operate and Use O3K journeys carry fail-closed article-scoped
  profile/lifecycle/evidence scope markers, task markers, and links to their
  required profile-scoped operator/tenant guides, and the scoped operator
  guide pages (including Early Access and diagnostics/capacity) carry the same
  claim-state links and profile/lifecycle/evidence scope markers, with negative
  self-tests for an unscoped profile banner and mislabeled shared-port guidance;
- contributor, service-developer, and agent journeys link their canonical
  rules/checks/contracts; the service-developer checklist table header and
  each invariant row independently link the expected accepted/normative/
  governed sources and related proposed/status-unconfirmed sources, with no
  source from another row or the accepted/proposed columns satisfying it;
  LLM development guidance explicitly defers to
  AGENTS.md/NORMATIVE_SOURCES.md; prompt directory pages are labeled
  process/implementation inputs excluding LLM export and link both canonical
  pointers; no prompt body HTML page or offline search-index location is
  published; no raw evidence page/artifact or offline search-index location
  under docs/evidence/ is published except the boundary README landing page
  (docs/evidence/index.html and docs/evidence/); the repository map and
  maintainability README expose required discoverability links;
  home/journey/concept/page content assertions are
  scoped to the built `<article>` element and table cells, so global theme
  navigation or sibling content cannot satisfy them;
- generated DOCS.5 exports, when present at the site root, are validated
  against the deterministic export schema/warning/pointer/controlled-vocabulary
  rules and forbidden-content exclusions shared with the generator.

Usage:
    python3 scripts/docs/check-site.py --site target/docs-site [--base-path /]
    python3 scripts/docs/check-site.py --self-test
"""

from __future__ import annotations

import argparse
import dataclasses
import html.parser
import json
import os
import pathlib
import re
import shutil
import sys
import tempfile
import urllib.parse

from site_paths import normalize_base_path, root_relative_site_path

REQUIRED_JOURNEYS = {
    "docs/documentation/journeys/operate/index.html",
    "docs/documentation/journeys/use-o3k/index.html",
    "docs/documentation/journeys/contribute/index.html",
    "docs/documentation/journeys/build-service/index.html",
    "docs/documentation/journeys/review/index.html",
    "docs/documentation/journeys/agent/index.html",
}
REQUIRED_CONCEPTS = {
    "docs/concepts/index.html",
    "docs/concepts/cloud-os-and-cloud-kernel/index.html",
    "docs/concepts/iam-and-keystone-boundary/index.html",
    "docs/concepts/authority-modes/index.html",
    "docs/concepts/profiles-and-evidence/index.html",
    "docs/concepts/service-catalog-and-composability/index.html",
    "docs/concepts/cloud-kernel-reuse-invariants/index.html",
}
CONCEPTS_LANDING_TARGET = "docs/concepts/index.html"
REVIEW_JOURNEY_TARGET = "docs/documentation/journeys/review/index.html"
USE_O3K_JOURNEY_TARGET = "docs/documentation/journeys/use-o3k/index.html"
OPERATE_JOURNEY_TARGET = "docs/documentation/journeys/operate/index.html"
CONTRIBUTE_JOURNEY_TARGET = "docs/documentation/journeys/contribute/index.html"
BUILD_SERVICE_JOURNEY_TARGET = "docs/documentation/journeys/build-service/index.html"
AGENT_JOURNEY_TARGET = "docs/documentation/journeys/agent/index.html"
AUTHORITY_TARGETS = {"AGENTS/index.html", "docs/NORMATIVE_SOURCES/index.html"}
CLAIM_STATE_TARGETS = {
    "docs/status/current-state.yaml",
    "compatibility/product-profiles.yaml",
}
COMPATIBILITY_TARGETS = {
    "docs/compatibility/index.html",
    "docs/contracts/index.html",
    "compatibility/openstack-targets.yaml",
    "contracts/iac-openstack-profile-v1.yaml",
}
SPEC_INDEX_TARGET = "docs/specs/index.html"
HOME_MAP_TARGET = "docs/index.html"
LLM_DEVELOPMENT_TARGET = "docs/LLM_DEVELOPMENT/index.html"
MAINTAINABILITY_README_TARGET = "docs/maintainability/index.html"
MAINTAINABILITY_GOVERNANCE_TARGET = "docs/maintainability/governance/index.html"
PROMPT_DIRECTORY_TARGETS = {
    "docs/prompts/index.html",
    "docs/prompts/p12-iam/index.html",
    "docs/prompts/p14/index.html",
    "docs/prompts/p15/index.html",
}
OPERATE_REQUIRED_TARGETS = {
    "docs/operator/EARLY_ACCESS/index.html",
    "docs/INSTALLER/index.html",
    "docs/operator/INSTALLATION_AND_HEALTH/index.html",
    "docs/operator/DIAGNOSTICS_AND_CAPACITY/index.html",
    "docs/operations/pp5-host-maintenance/index.html",
    "docs/specs/SPEC-0052-early-access-profile-and-acceptance/index.html",
}
USE_O3K_REQUIRED_TARGETS = {
    "docs/operator/EARLY_ACCESS/index.html",
    "docs/cirros-walkthrough/index.html",
}
SCOPED_OPERATOR_GUIDE_TARGETS = {
    "docs/INSTALLER/index.html",
    "docs/operator/EARLY_ACCESS/index.html",
    "docs/operator/INSTALLATION_AND_HEALTH/index.html",
    "docs/operator/DIAGNOSTICS_AND_CAPACITY/index.html",
    "docs/operations/pp5-host-maintenance/index.html",
    "docs/cirros-walkthrough/index.html",
}
PROFILE_LIFECYCLE_SCOPE_MARKERS = (
    "o3k-early-access-v1",
    "o3k-small-edge-v1",
    "v0.4.1-rc.2",
    "qualification-only",
    "accepted-contract-evidence-pending",
    "not-run",
    "customer deployment is prohibited",
    "profile, lifecycle, and evidence scope",
)
PROFILE_SCOPE_ADMONITION_TITLE = "profile, lifecycle, and evidence scope"
JOURNEY_TASK_MARKERS = {
    OPERATE_JOURNEY_TARGET: (
        "verify the exact artifact",
        "diagnostics and capacity",
        "planned maintenance",
        "backup, recovery",
        "cleanup",
        "unsupported and out-of-scope boundaries",
    ),
    USE_O3K_JOURNEY_TARGET: (
        "authenticate",
        "advertised compatibility profile",
        "shared-port catalog",
        "installation-generated client configuration",
        "public api",
        "terraform",
        "openstack",
        "operate and clean up",
        "unsupported and out-of-scope boundaries",
    ),
}
JOURNEY_FORBIDDEN_MARKERS = {
    USE_O3K_JOURNEY_TARGET: ("historical shared-port testlab",),
}
CONTRIBUTOR_REQUIRED_TARGETS = {
    "AGENTS/index.html",
    "docs/NORMATIVE_SOURCES/index.html",
    "docs/PROJECT_CHARTER/index.html",
    "docs/ARCHITECTURE/index.html",
    "docs/CLEAN_IMPLEMENTATION/index.html",
    "docs/TEST_STRATEGY/index.html",
    "docs/PROVENANCE/index.html",
    "CONTRIBUTING/index.html",
    "docs/adr/index.html",
    "docs/specs/index.html",
    "docs/contracts/index.html",
    "docs/maintainability/index.html",
    "docs/maintainability/governance/index.html",
    "docs/maintainability/baselines/module-production-lines.json",
    "docs/maintainability/baselines/p13-4/baseline.json",
    "docs/maintainability/test-script-classification.json",
    "docs/TESTLAB/index.html",
    "docs/STORE/index.html",
    "docs/operator/EARLY_ACCESS/index.html",
    "docs/operator/INSTALLATION_AND_HEALTH/index.html",
    "docs/operator/DIAGNOSTICS_AND_CAPACITY/index.html",
    "docs/operations/index.html",
    "docs/operations/pp5-host-maintenance/index.html",
    "docs/kubernetes-deployment/index.html",
    "docs/measurements/index.html",
    "docs/decisions/index.html",
}
SERVICE_DEVELOPER_REQUIRED_TARGETS = {
    "AGENTS/index.html",
    "docs/NORMATIVE_SOURCES/index.html",
    "docs/adr/index.html",
    "docs/specs/index.html",
    "docs/contracts/index.html",
    "docs/adr/ADR-0165-o3k-cloud-operating-system-and-cloud-kernel/index.html",
    "docs/adr/ADR-0166-o3k-iam-and-keystone-compatibility-boundary/index.html",
    "docs/adr/ADR-0167-kubernetes-native-control-plane-deployment/index.html",
    "docs/adr/ADR-0160-service-topology-and-execution-boundaries/index.html",
    "contracts/core-architecture-boundaries.toml",
    "contracts/execution-boundaries/index.html",
    "contracts/cloud-kernel-actions.yaml",
    "contracts/service-manifest-v1.schema.json",
    "contracts/cloud-kernel-services.yaml",
    "docs/concepts/cloud-kernel-reuse-invariants/index.html",
    "docs/TEST_STRATEGY/index.html",
    "docs/CLEAN_IMPLEMENTATION/index.html",
    "docs/PROVENANCE/index.html",
    "docs/TESTLAB/index.html",
    "docs/STORE/index.html",
    "docs/operator/EARLY_ACCESS/index.html",
    "docs/operator/INSTALLATION_AND_HEALTH/index.html",
    "docs/operator/DIAGNOSTICS_AND_CAPACITY/index.html",
    "docs/operations/index.html",
    "docs/kubernetes-deployment/index.html",
    "docs/maintainability/test-script-classification.json",
}
SERVICE_DEVELOPER_TABLE_HEADERS = (
    "Invariant",
    "Check against the owning source",
    "Owning accepted, normative, or governed source(s)",
    "Related proposed or status-unconfirmed source(s)",
)
SERVICE_DEVELOPER_INVARIANTS = {
    "IAM / auth context": (
        (
            "docs/adr/ADR-0166-o3k-iam-and-keystone-compatibility-boundary/index.html",
            "docs/specs/SPEC-0020-keystone-trust-catalog-and-auth-context/index.html",
        ),
        (),
    ),
    "Authorization": (
        (
            "docs/adr/ADR-0166-o3k-iam-and-keystone-compatibility-boundary/index.html",
            "contracts/cloud-kernel-actions.yaml",
        ),
        (),
    ),
    "Ownership": (
        (
            "docs/adr/ADR-0165-o3k-cloud-operating-system-and-cloud-kernel/index.html",
            "docs/adr/ADR-0173-native-o3k-resource-api-and-resource-model/index.html",
            "docs/specs/SPEC-0030-native-o3k-resource-api-v1/index.html",
        ),
        (),
    ),
    "Operations / idempotency": (
        (
            "docs/adr/ADR-0160-service-topology-and-execution-boundaries/index.html",
            "docs/adr/ADR-0165-o3k-cloud-operating-system-and-cloud-kernel/index.html",
            "docs/specs/SPEC-0030-native-o3k-resource-api-v1/index.html",
        ),
        (
            "docs/specs/SPEC-0021-cross-service-workflows-and-compensation/index.html",
            "contracts/execution-boundaries/index.html",
        ),
    ),
    "Compensation / reconciliation": (
        (
            "docs/adr/ADR-0160-service-topology-and-execution-boundaries/index.html",
            "docs/adr/ADR-0165-o3k-cloud-operating-system-and-cloud-kernel/index.html",
        ),
        (
            "docs/specs/SPEC-0021-cross-service-workflows-and-compensation/index.html",
        ),
    ),
    "Quota / limit": (
        (
            "docs/adr/ADR-0165-o3k-cloud-operating-system-and-cloud-kernel/index.html",
            "docs/specs/SPEC-0043-native-quota-v1/index.html",
        ),
        (
            "contracts/native-quota-v1.schema.json",
        ),
    ),
    "Audit / event": (
        (
            "docs/adr/ADR-0165-o3k-cloud-operating-system-and-cloud-kernel/index.html",
            "docs/specs/SPEC-0042-durable-audit-v1/index.html",
        ),
        (),
    ),
    "Service registry": (
        (
            "docs/adr/ADR-0174-service-manifest-and-resource-provider-controller/index.html",
            "docs/specs/SPEC-0031-service-extension-controller-v1/index.html",
            "contracts/service-manifest-v1.schema.json",
            "contracts/controller-protocol-v1/index.html",
            "contracts/cloud-kernel-services.yaml",
        ),
        (),
    ),
    "Metering / usage": (
        (
            "docs/adr/ADR-0183-authoritative-metering-and-bounded-usage-aggregation/index.html",
            "docs/specs/SPEC-0046-native-metering-v1/index.html",
            "contracts/native-metering-v1.schema.json",
        ),
        (),
    ),
    "Location / region / AZ": (
        (
            "docs/adr/ADR-0181-canonical-location-identity/index.html",
            "docs/specs/SPEC-0038-canonical-location-discovery-v1/index.html",
            "docs/specs/SPEC-0039-edge-to-datacenter-building-block-cloud/index.html",
            "contracts/native-location-discovery-v1.schema.json",
        ),
        (),
    ),
    "Contract-first provider boundary": (
        (
            "docs/adr/ADR-0160-service-topology-and-execution-boundaries/index.html",
            "docs/specs/SPEC-0025-rust-rewrite-and-architecture-convergence/index.html",
            "contracts/core-architecture-boundaries.toml",
        ),
        (
            "contracts/execution-boundaries/index.html",
        ),
    ),
    "Profile / evidence discipline": (
        (
            "docs/adr/ADR-0163-product-profiles-and-deployment-posture/index.html",
            "docs/specs/SPEC-0024-product-profiles-and-claims/index.html",
            "compatibility/product-profiles.yaml",
            "docs/status/current-state.yaml",
        ),
        (),
    ),
}
PROMPT_LANDING_SEARCH_BASES = {
    "docs/prompts/",
    "docs/prompts/p12-iam/",
    "docs/prompts/p14/",
    "docs/prompts/p15/",
}
EVIDENCE_ROOT = "docs/evidence"
EVIDENCE_LANDING_PAGE = "docs/evidence/index.html"
EVIDENCE_LANDING_SEARCH_BASE = "docs/evidence/"


def is_evidence_search_location(location: str) -> bool:
    base_location = location.split("#", 1)[0]
    return base_location == EVIDENCE_ROOT or base_location.startswith(
        EVIDENCE_ROOT + "/"
    )
AGENT_REQUIRED_TARGETS = {
    "AGENTS/index.html",
    "docs/NORMATIVE_SOURCES/index.html",
    "docs/LLM_DEVELOPMENT/index.html",
    "CONTRIBUTING/index.html",
    "docs/index.html",
    "docs/TEST_STRATEGY/index.html",
    "docs/CLEAN_IMPLEMENTATION/index.html",
    "docs/PROVENANCE/index.html",
    "docs/adr/index.html",
    "docs/specs/index.html",
    "docs/contracts/index.html",
    "docs/maintainability/index.html",
    "docs/maintainability/governance/index.html",
    "docs/prompts/index.html",
    "docs/documentation/site/index.html",
}
REPOSITORY_MAP_REQUIRED_TARGETS = {
    "docs/PROVENANCE/index.html",
    "docs/kubernetes-deployment/index.html",
    "docs/measurements/index.html",
    "docs/maintainability/index.html",
    "docs/maintainability/governance/index.html",
    "docs/maintainability/architecture-baseline/index.html",
    "docs/maintainability/baselines/module-production-lines.json",
    "docs/maintainability/baselines/p13-4/baseline.json",
    "docs/decisions/index.html",
    "docs/prompts/index.html",
    "docs/documentation/journeys/operate/index.html",
    "docs/documentation/journeys/use-o3k/index.html",
    "docs/documentation/journeys/contribute/index.html",
    "docs/documentation/journeys/build-service/index.html",
    "docs/documentation/journeys/review/index.html",
    "docs/documentation/journeys/agent/index.html",
}
REQUIRED_PERSONAS = (
    "operator / admin",
    "deployer / sre",
    "tenant / cloud user",
    "api / terraform / openstack compatibility",
    "contributor",
    "service developer",
    "architect / security reviewer",
    "agent / llm",
)
REQUIRED_LEGEND = ("normative", "governance/process", "explanatory", "evidence", "historical")
FORBIDDEN_REMOTE_HOSTS = (
    "fonts.googleapis.com",
    "fonts.gstatic.com",
    "google-analytics.com",
    "googletagmanager.com",
    "googletagservices.com",
    "cdn.jsdelivr.net",
    "unpkg.com",
    "cdnjs.cloudflare.com",
    "algolia.net",
    "algolianet.com",
)
RESOURCE_ATTRS = {
    "script": ("src", "href", "xlink:href"),
    "link": ("imagesrcset",),
    "img": ("src", "srcset"),
    "source": ("src", "srcset"),
    "iframe": ("src",),
    "frame": ("src",),
    "body": ("background",),
    "table": ("background",),
    "thead": ("background",),
    "tbody": ("background",),
    "tfoot": ("background",),
    "tr": ("background",),
    "td": ("background",),
    "th": ("background",),
    "video": ("src", "poster"),
    "audio": ("src",),
    "track": ("src",),
    "embed": ("src",),
    "object": ("data",),
    "input": ("src", "formaction"),
    "button": ("formaction",),
    "form": ("action",),
    "image": ("href", "xlink:href"),
    "use": ("href", "xlink:href"),
    "feimage": ("href", "xlink:href"),
    "lineargradient": ("href", "xlink:href"),
    "radialgradient": ("href", "xlink:href"),
    "pattern": ("href", "xlink:href"),
    "filter": ("href", "xlink:href"),
    "textpath": ("href", "xlink:href"),
    "mpath": ("href", "xlink:href"),
    "animate": ("href", "xlink:href"),
    "animatecolor": ("href", "xlink:href"),
    "animatemotion": ("href", "xlink:href"),
    "animatetransform": ("href", "xlink:href"),
    "set": ("href", "xlink:href"),
    "discard": ("href", "xlink:href"),
    "cursor": ("href", "xlink:href"),
    "color-profile": ("href", "xlink:href"),
    "font-face-uri": ("href", "xlink:href"),
    "glyphref": ("href", "xlink:href"),
    "tref": ("href", "xlink:href"),
    "altglyph": ("href", "xlink:href"),
    "html": ("manifest",),
}
SVG_URL_ATTRS = frozenset(
    (
        "fill",
        "stroke",
        "filter",
        "clip-path",
        "mask",
        "marker",
        "marker-start",
        "marker-mid",
        "marker-end",
        "cursor",
        "color-profile",
        "shape-inside",
        "shape-subtract",
    )
)
EXTERNAL_SCHEMES = {"http", "https", "mailto", "tel", "ftp", "ftps", "data", "javascript"}
FOCUS_RE = re.compile(r":focus(?:-visible|-within)?\b")
SKIP_FOCUS_RE = re.compile(r"\.md-skip[^{}]*:focus(?:-visible)?")
RESPONSIVE_RE = re.compile(r"@media[^{}]*max-width\s*:\s*[^;{}]+")
SCHEME_SELECTOR_RE = re.compile(
    r"(?:\[data-md-color-scheme=['\"]?default['\"]?\]|:root)\s*\{([^{}]*)\}",
    re.DOTALL,
)
VAR_RE = re.compile(r"--([A-Za-z0-9_-]+)\s*:\s*([^;{}]+)")
HEX_RE = re.compile(r"^#([0-9a-fA-F]{3,8})$")
RGB_RE = re.compile(r"^rgba?\(([^)]+)\)$", re.IGNORECASE)


@dataclasses.dataclass
class Anchor:
    href: str | None
    classes: tuple[str, ...]
    text: str = ""


@dataclasses.dataclass
class LinkRef:
    tag: str
    attr: str
    value: str


@dataclasses.dataclass
class ResourceRef:
    tag: str
    attr: str
    value: str


@dataclasses.dataclass
class TableCell:
    tag: str
    text: str
    hrefs: list[str]


@dataclasses.dataclass
class Admonition:
    classes: tuple[str, ...]
    title: str
    text: str
    links: list[LinkRef]


@dataclasses.dataclass
class Page:
    path: pathlib.Path
    rel: str
    html_attrs: dict[str, str]
    ids: set[str]
    tag_names: set[str]
    roles: set[str]
    anchors_list: list[Anchor]
    links: list[LinkRef]
    content_links: list[LinkRef]
    content_text: str
    resources: list[ResourceRef]
    images: list[dict[str, str]]
    h1_count: int
    text: str
    title: str
    viewport: str | None
    style_text: str
    inline_style_attrs: list[str]
    tabindex_values: list[str]
    input_ids: set[str]
    label_fors: set[str]
    parse_errors: list[str]
    svg_url_attrs: list[ResourceRef]
    content_rows: list[list[TableCell]]
    content_admonitions: list[Admonition]


class PageParser(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.html_attrs: dict[str, str] = {}
        self.ids: set[str] = set()
        self.tag_names: set[str] = set()
        self.roles: set[str] = set()
        self.anchors_list: list[Anchor] = []
        self.links: list[LinkRef] = []
        self.content_links: list[LinkRef] = []
        self.article_depth = 0
        self.content_text_parts: list[str] = []
        self.resources: list[ResourceRef] = []
        self.images: list[dict[str, str]] = []
        self.h1_count = 0
        self.text_parts: list[str] = []
        self.title_parts: list[str] = []
        self.in_title = False
        self.viewport: str | None = None
        self.style_parts: list[str] = []
        self.in_style = False
        self.inline_style_attrs: list[str] = []
        self.tabindex_values: list[str] = []
        self.input_ids: set[str] = set()
        self.label_fors: set[str] = set()
        self.parse_errors: list[str] = []
        self.svg_url_attrs: list[ResourceRef] = []
        self.open_anchors: list[Anchor] = []
        self.table_depth = 0
        self.content_rows: list[list[TableCell]] = []
        self._row_cells: list[TableCell] | None = None
        self._cell_tag: str | None = None
        self._cell_text_parts: list[str] | None = None
        self._cell_links: list[str] | None = None
        self.content_admonitions: list[Admonition] = []
        self._admonition_depth = 0
        self._admonition_classes: tuple[str, ...] = ()
        self._admonition_parts: list[str] | None = None
        self._admonition_title_parts: list[str] | None = None
        self._admonition_links: list[LinkRef] | None = None
        self._in_admonition_title = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._handle_open(tag, attrs, self_closing=False)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._handle_open(tag, attrs, self_closing=True)

    def _handle_open(
        self, tag: str, attrs: list[tuple[str, str | None]], *, self_closing: bool
    ) -> None:
        tag = tag.lower()
        attrs_map: dict[str, str] = {}
        for key, value in attrs:
            lowered_key = key.lower()
            if lowered_key in attrs_map:
                self.parse_errors.append(
                    f"duplicate HTML attribute '{lowered_key}' on <{tag}>"
                )
                continue
            attrs_map[lowered_key] = value if value is not None else ""
        self.tag_names.add(tag)
        class_tokens = tuple(attrs_map.get("class", "").split())
        if tag == "article" and not self_closing:
            self.article_depth += 1
        if tag == "div" and not self_closing:
            if self._admonition_depth > 0:
                self._admonition_depth += 1
            elif (
                self.article_depth > 0
                and "admonition" in class_tokens
                and "warning" in class_tokens
            ):
                self._admonition_depth = 1
                self._admonition_classes = class_tokens
                self._admonition_parts = []
                self._admonition_title_parts = []
                self._admonition_links = []
        if (
            tag == "p"
            and not self_closing
            and self._admonition_depth > 0
            and "admonition-title" in class_tokens
        ):
            self._in_admonition_title = True
        for svg_attr in SVG_URL_ATTRS:
            if svg_attr in attrs_map and attrs_map[svg_attr].strip():
                self.svg_url_attrs.append(
                    ResourceRef(tag, svg_attr, attrs_map[svg_attr])
                )
        if tag == "html":
            self.html_attrs = attrs_map
        if attrs_map.get("id"):
            self.ids.add(attrs_map["id"])
        if tag == "a" and attrs_map.get("name"):
            self.ids.add(attrs_map["name"])
        if attrs_map.get("role"):
            for role in attrs_map["role"].split():
                self.roles.add(role.lower())
        if "style" in attrs_map:
            self.inline_style_attrs.append(attrs_map["style"])
        if "tabindex" in attrs_map:
            self.tabindex_values.append(attrs_map["tabindex"])
        if tag == "h1":
            self.h1_count += 1
        if tag == "table" and not self_closing and self.article_depth > 0:
            self.table_depth += 1
        if self.table_depth > 0:
            if tag == "tr" and not self_closing:
                self._row_cells = []
            elif (
                tag in {"td", "th"}
                and not self_closing
                and self._row_cells is not None
            ):
                self._cell_tag = tag
                self._cell_text_parts = []
                self._cell_links = []
            elif (
                tag == "a"
                and self._cell_text_parts is not None
                and attrs_map.get("href") is not None
            ):
                assert self._cell_links is not None
                self._cell_links.append(attrs_map["href"])
        if tag == "title" and not self_closing:
            self.in_title = True
        if tag == "style" and not self_closing:
            self.in_style = True
        if tag == "meta" and attrs_map.get("name", "").lower() == "viewport":
            self.viewport = attrs_map.get("content", "")
        if (
            tag == "meta"
            and attrs_map.get("http-equiv", "").strip().lower() == "refresh"
        ):
            self.parse_errors.append("HTML meta refresh is not allowed")
        if tag == "base" and "href" in attrs_map:
            self.parse_errors.append("HTML <base href> is not allowed")
        if tag == "iframe" and attrs_map.get("srcdoc", "").strip():
            self.parse_errors.append("HTML <iframe srcdoc> is not allowed")
        if "ping" in attrs_map and attrs_map["ping"].strip():
            self.parse_errors.append("HTML ping attribute is not allowed")
        if tag == "img":
            self.images.append(attrs_map)
        if tag == "input" and attrs_map.get("id"):
            self.input_ids.add(attrs_map["id"])
        if tag == "label" and attrs_map.get("for"):
            self.label_fors.add(attrs_map["for"])
        if tag == "a":
            anchor = Anchor(
                href=attrs_map.get("href"),
                classes=tuple(attrs_map.get("class", "").split()),
            )
            self.anchors_list.append(anchor)
            if not self_closing:
                self.open_anchors.append(anchor)
        if tag in {"a", "area"} and attrs_map.get("href") is not None:
            link_ref = LinkRef(tag, "href", attrs_map["href"])
            if tag != "a":
                self.links.append(link_ref)
            if self.article_depth > 0:
                self.content_links.append(link_ref)
            if (
                self._admonition_depth > 0
                and self._admonition_links is not None
            ):
                self._admonition_links.append(link_ref)
        if tag == "link":
            rel_tokens = set(attrs_map.get("rel", "").lower().split())
            href = attrs_map.get("href")
            if href is not None and rel_tokens != {"canonical"}:
                self.resources.append(ResourceRef(tag, "href", href))
        for attr in RESOURCE_ATTRS.get(tag, ()):
            if attrs_map.get(attr) is not None:
                if tag == "use" and attrs_map[attr].strip().startswith("#"):
                    continue
                self.resources.append(ResourceRef(tag, attr, attrs_map[attr]))

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if self.table_depth > 0:
            if tag in {"td", "th"} and self._cell_text_parts is not None:
                assert self._row_cells is not None
                assert self._cell_tag is not None
                assert self._cell_links is not None
                self._row_cells.append(
                    TableCell(
                        self._cell_tag,
                        "".join(self._cell_text_parts),
                        list(self._cell_links),
                    )
                )
                self._cell_tag = None
                self._cell_text_parts = None
                self._cell_links = None
            elif tag == "tr" and self._row_cells is not None:
                self.content_rows.append(self._row_cells)
                self._row_cells = None
            elif tag == "table":
                self.table_depth -= 1
        if tag == "div" and self._admonition_depth > 0:
            self._admonition_depth -= 1
            if self._admonition_depth == 0:
                assert self._admonition_parts is not None
                assert self._admonition_title_parts is not None
                assert self._admonition_links is not None
                self.content_admonitions.append(
                    Admonition(
                        classes=self._admonition_classes,
                        title="".join(self._admonition_title_parts),
                        text="".join(self._admonition_parts),
                        links=list(self._admonition_links),
                    )
                )
                self._admonition_classes = ()
                self._admonition_parts = None
                self._admonition_title_parts = None
                self._admonition_links = None
                self._in_admonition_title = False
        if tag == "p":
            self._in_admonition_title = False
        if tag == "article" and self.article_depth > 0:
            self.article_depth -= 1
        if tag == "title":
            self.in_title = False
        if tag == "style":
            self.in_style = False
        if tag == "a" and self.open_anchors:
            self.open_anchors.pop()

    def handle_data(self, data: str) -> None:
        self.text_parts.append(data)
        if self.article_depth > 0:
            self.content_text_parts.append(data)
        if self._admonition_parts is not None:
            self._admonition_parts.append(data)
            if (
                self._in_admonition_title
                and self._admonition_title_parts is not None
            ):
                self._admonition_title_parts.append(data)
        if self._cell_text_parts is not None:
            self._cell_text_parts.append(data)
        if self.in_title:
            self.title_parts.append(data)
        if self.in_style:
            self.style_parts.append(data)
        for anchor in self.open_anchors:
            anchor.text += data


def parse_page(site_root: pathlib.Path, path: pathlib.Path) -> Page:
    parser = PageParser()
    parser.feed(path.read_text(encoding="utf-8", errors="replace"))
    parser.close()
    rel = path.relative_to(site_root).as_posix()
    links = [
        LinkRef("a", "href", anchor.href)
        for anchor in parser.anchors_list
        if anchor.href is not None
    ]
    links.extend(parser.links)
    return Page(
        path=path,
        rel=rel,
        html_attrs=parser.html_attrs,
        ids=parser.ids,
        tag_names=parser.tag_names,
        roles=parser.roles,
        anchors_list=parser.anchors_list,
        links=links,
        content_links=parser.content_links,
        content_text=" ".join(parser.content_text_parts),
        resources=parser.resources,
        images=parser.images,
        h1_count=parser.h1_count,
        text=" ".join(parser.text_parts),
        title=" ".join(parser.title_parts).strip(),
        viewport=parser.viewport,
        style_text="\n".join(parser.style_parts),
        inline_style_attrs=parser.inline_style_attrs,
        tabindex_values=parser.tabindex_values,
        input_ids=parser.input_ids,
        label_fors=parser.label_fors,
        parse_errors=parser.parse_errors,
        svg_url_attrs=parser.svg_url_attrs,
        content_rows=parser.content_rows,
        content_admonitions=parser.content_admonitions,
    )


def is_remote_url(raw: str) -> bool:
    lowered = raw.strip().lower()
    if not lowered:
        return False
    if lowered.startswith("//"):
        return True
    parsed = urllib.parse.urlsplit(raw.strip())
    return parsed.scheme.lower() in {"http", "https"} or bool(parsed.netloc)


def is_external_link(raw: str) -> bool:
    lowered = raw.strip().lower()
    if lowered.startswith("//"):
        return True
    parsed = urllib.parse.urlsplit(raw.strip())
    return parsed.scheme.lower() in EXTERNAL_SCHEMES or bool(parsed.netloc)


def resolve_local_path(
    site_root: pathlib.Path,
    source_file: pathlib.Path,
    raw: str,
    base_path: str = "/",
) -> tuple[pathlib.Path | None, str, str | None]:
    """Resolve a local destination to a built file.

    Returns ``(resolved_path_or_none, fragment, error)``. External URLs return
    ``(None, "", None)``.
    """
    raw = raw.strip()
    if raw.startswith("#"):
        return source_file.resolve(), urllib.parse.unquote(raw[1:]), None
    if is_external_link(raw):
        return None, "", None
    parsed = urllib.parse.urlsplit(raw)
    path_part = urllib.parse.unquote(parsed.path)
    fragment = urllib.parse.unquote(parsed.fragment)
    root = site_root.resolve()
    if not path_part:
        candidate = source_file.resolve()
    elif path_part.startswith("/"):
        relative_path = root_relative_site_path(path_part, base_path)
        if relative_path is None:
            return None, fragment, f"outside configured base path: {raw}"
        candidate = (root / relative_path).resolve()
    else:
        candidate = (source_file.parent / path_part).resolve()
    try:
        relative = candidate.relative_to(root)
    except ValueError:
        return None, fragment, f"escapes site root: {raw}"
    if candidate.is_dir():
        candidate = candidate / "index.html"
    if not candidate.is_file():
        return None, fragment, f"missing local target: {raw} (resolved {relative.as_posix()})"
    return candidate, fragment, None


def parse_srcset(raw: str) -> list[str]:
    """Extract every srcset candidate URL, including commas inside data URLs."""
    urls: list[str] = []
    index = 0
    length = len(raw)
    while index < length:
        while index < length and (raw[index].isspace() or raw[index] == ","):
            index += 1
        if index >= length:
            break
        start = index
        while index < length and not raw[index].isspace():
            index += 1
        url = raw[start:index]
        if url.endswith(","):
            url = url.rstrip(",")
            if url:
                urls.append(url)
            continue
        if url:
            urls.append(url)
        paren_depth = 0
        while index < length:
            char = raw[index]
            if char == "(":
                paren_depth += 1
            elif char == ")" and paren_depth:
                paren_depth -= 1
            elif char == "," and paren_depth == 0:
                index += 1
                break
            index += 1
    return urls


def parse_css_colors(css_text: str) -> dict[str, str]:
    variables: dict[str, str] = {}
    for match in SCHEME_SELECTOR_RE.finditer(css_text):
        for var_match in VAR_RE.finditer(match.group(1)):
            variables[var_match.group(1).strip()] = var_match.group(2).strip()
    return variables


def resolve_css_var(value: str, variables: dict[str, str], depth: int = 0) -> str:
    value = value.strip()
    if depth > 12:
        return value
    var_match = re.fullmatch(r"var\(\s*--([A-Za-z0-9_-]+)\s*(?:,\s*([^)]+))?\)", value)
    if not var_match:
        return value
    name, fallback = var_match.group(1), var_match.group(2)
    if name in variables:
        return resolve_css_var(variables[name], variables, depth + 1)
    if fallback is not None:
        return resolve_css_var(fallback, variables, depth + 1)
    return value


def parse_color(raw: str) -> tuple[int, int, int, float] | None:
    value = raw.strip().lower()
    if value in {"white", "transparent"}:
        return (255, 255, 255, 1.0) if value == "white" else (0, 0, 0, 0.0)
    if value == "black":
        return (0, 0, 0, 1.0)
    hex_match = HEX_RE.match(value)
    if hex_match:
        digits = hex_match.group(1)
        if len(digits) in (3, 4):
            digits = "".join(char * 2 for char in digits)
        if len(digits) == 6:
            digits += "ff"
        if len(digits) != 8:
            return None
        return (
            int(digits[0:2], 16),
            int(digits[2:4], 16),
            int(digits[4:6], 16),
            int(digits[6:8], 16) / 255.0,
        )
    rgb_match = RGB_RE.match(value)
    if rgb_match:
        parts = [part.strip() for part in rgb_match.group(1).split(",")]
        if len(parts) not in (3, 4):
            return None
        try:
            channels = [int(part.rstrip("%")) * 255 // 100 if part.endswith("%") else int(part) for part in parts[:3]]
            alpha = float(parts[3]) if len(parts) == 4 else 1.0
        except ValueError:
            return None
        if any(channel < 0 or channel > 255 for channel in channels):
            return None
        return (channels[0], channels[1], channels[2], alpha)
    return None


def blend_over(fg: tuple[int, int, int, float], bg: tuple[int, int, int]) -> tuple[int, int, int]:
    alpha = fg[3]
    return (
        round(fg[0] * alpha + bg[0] * (1.0 - alpha)),
        round(fg[1] * alpha + bg[1] * (1.0 - alpha)),
        round(fg[2] * alpha + bg[2] * (1.0 - alpha)),
    )


def relative_luminance(color: tuple[int, int, int]) -> float:
    channels = []
    for channel in color:
        value = channel / 255.0
        channels.append(value / 12.92 if value <= 0.03928 else ((value + 0.055) / 1.055) ** 2.4)
    return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2]


def contrast_ratio(
    foreground: tuple[int, int, int, float], background: tuple[int, int, int, float]
) -> float:
    if background[3] < 1.0:
        background = (*background[:3], 1.0)
    bg_rgb = (background[0], background[1], background[2])
    fg_rgb = blend_over(foreground, bg_rgb)
    lum_fg = relative_luminance(fg_rgb)
    lum_bg = relative_luminance(bg_rgb)
    lighter, darker = max(lum_fg, lum_bg), min(lum_fg, lum_bg)
    return (lighter + 0.05) / (darker + 0.05)


CSS_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
CSS_WHITESPACE = " \t\r\n\f"
RESOURCE_STRING_FUNCTIONS = frozenset(
    (
        "image",
        "image-set",
        "-webkit-image-set",
        "cross-fade",
        "-webkit-cross-fade",
    )
)
RESOURCE_CONTEXT_INHERIT_FUNCTIONS = frozenset(("var",))


def is_css_name_char(char: str) -> bool:
    return char.isalnum() or char in "_-" or ord(char) >= 0x80


def read_css_escape(text: str, start: int) -> tuple[str | None, int, bool]:
    """Read one CSS escape sequence starting at a backslash."""
    if start + 1 >= len(text):
        return None, len(text), False
    index = start + 1
    char = text[index]
    if char in "\r\n\f":
        return None, index + 1, False
    if char not in CSS_HEX_DIGITS:
        return char, index + 1, True
    end = index
    while end < len(text) and end - index < 6 and text[end] in CSS_HEX_DIGITS:
        end += 1
    codepoint = int(text[index:end], 16)
    if end < len(text) and text[end] in CSS_WHITESPACE:
        if (
            text[end] == "\r"
            and end + 1 < len(text)
            and text[end + 1] == "\n"
        ):
            end += 2
        else:
            end += 1
    if (
        codepoint == 0
        or codepoint > 0x10FFFF
        or 0xD800 <= codepoint <= 0xDFFF
    ):
        decoded = "\ufffd"
    else:
        decoded = chr(codepoint)
    return decoded, end, True


def read_css_ident(text: str, start: int) -> tuple[str, int, bool]:
    """Read a CSS identifier, decoding escapes in its name."""
    parts: list[str] = []
    index = start
    while index < len(text):
        char = text[index]
        if char == "\\":
            decoded, end, valid = read_css_escape(text, index)
            if not valid:
                return "".join(parts), max(end, index + 1), False
            parts.append(decoded or "")
            index = end
            continue
        if is_css_name_char(char):
            parts.append(char)
            index += 1
            continue
        break
    return "".join(parts), index, True


def decode_css_escapes(raw: str) -> str:
    """Decode CSS escapes inside a string or unquoted URL token."""
    result: list[str] = []
    index = 0
    while index < len(raw):
        char = raw[index]
        if char != "\\":
            result.append(char)
            index += 1
            continue
        index += 1
        if index >= len(raw):
            break
        escaped = raw[index]
        if escaped == "\r":
            index += 1
            if index < len(raw) and raw[index] == "\n":
                index += 1
            continue
        if escaped in "\n\f":
            index += 1
            continue
        if escaped in CSS_HEX_DIGITS:
            end = index
            while (
                end < len(raw)
                and end - index < 6
                and raw[end] in CSS_HEX_DIGITS
            ):
                end += 1
            codepoint = int(raw[index:end], 16)
            if end < len(raw) and raw[end] in " \t\r\n\f":
                if (
                    raw[end] == "\r"
                    and end + 1 < len(raw)
                    and raw[end + 1] == "\n"
                ):
                    end += 2
                else:
                    end += 1
            if (
                codepoint == 0
                or codepoint > 0x10FFFF
                or 0xD800 <= codepoint <= 0xDFFF
            ):
                result.append("\ufffd")
            else:
                result.append(chr(codepoint))
            index = end
            continue
        result.append(escaped)
        index += 1
    return "".join(result)


def read_css_string(text: str, start: int) -> tuple[str | None, int, bool]:
    """Read a quoted CSS string, honoring escaped quotes and continuations."""
    quote = text[start]
    parts: list[str] = []
    index = start + 1
    while index < len(text):
        char = text[index]
        if char == "\\":
            if index + 1 >= len(text):
                return None, len(text), False
            if (
                text[index + 1] == "\r"
                and index + 2 < len(text)
                and text[index + 2] == "\n"
            ):
                parts.append(text[index : index + 3])
                index += 3
                continue
            parts.append(text[index : index + 2])
            index += 2
            continue
        if char == quote:
            return decode_css_escapes("".join(parts)), index + 1, True
        if char in "\r\n\f":
            return None, index, False
        parts.append(char)
        index += 1
    return None, len(text), False


def skip_css_ws_comments(text: str, index: int) -> tuple[int, bool]:
    """Skip CSS whitespace/comments, returning (index, malformed_comment)."""
    while index < len(text):
        if text[index].isspace():
            index += 1
            continue
        if text.startswith("/*", index):
            end = text.find("*/", index + 2)
            if end == -1:
                return len(text), True
            index = end + 2
            continue
        break
    return index, False


def read_css_url_function(
    text: str, open_paren: int
) -> tuple[str | None, int, bool]:
    """Read a CSS url(...) function and return (value, end_index, valid)."""
    index, malformed_comment = skip_css_ws_comments(text, open_paren + 1)
    if malformed_comment or index >= len(text):
        return None, len(text), False
    if text[index] in ("'", '"'):
        value, end, valid = read_css_string(text, index)
        if not valid:
            return None, max(end, index + 1), False
        index, malformed_comment = skip_css_ws_comments(text, end)
        if malformed_comment or index >= len(text) or text[index] != ")":
            return None, max(index, end), False
        return (value or "").strip(), index + 1, True
    parts: list[str] = []
    pending_whitespace = False
    while index < len(text):
        char = text[index]
        if char == ")":
            return decode_css_escapes("".join(parts)).strip(), index + 1, True
        if char == "\\":
            _decoded, end, valid = read_css_escape(text, index)
            if not valid:
                return None, max(end, index + 1), False
            if pending_whitespace:
                return None, index, False
            parts.append(text[index:end])
            index = end
            continue
        if char in CSS_WHITESPACE:
            pending_whitespace = True
            parts.append(char)
            index += 1
            continue
        if char in "'\"" or text.startswith("/*", index):
            return None, max(index, open_paren + 1), False
        if pending_whitespace:
            return None, index, False
        parts.append(char)
        index += 1
    return None, len(text), False


def validate_css_target(
    errors: list[str],
    *,
    label: str,
    prefix: str,
    kind: str,
    url: str,
    base_dir: pathlib.Path,
    site_resolved: pathlib.Path,
    base_path: str,
) -> None:
    url = url.strip()
    if not url:
        return
    if kind == "resource" and url.startswith("#"):
        return
    parsed_url = urllib.parse.urlsplit(url)
    if parsed_url.scheme.lower() == "data":
        return
    if is_remote_url(url):
        if kind == "resource":
            errors.append(f"{label}: remote {prefix} resource url({url})")
        else:
            errors.append(f"{label}: remote {prefix} @import {url}")
        return
    path_only = parsed_url.path
    if not path_only:
        return
    decoded_path = urllib.parse.unquote(path_only)
    outside_base = False
    if decoded_path.startswith("/"):
        relative_path = root_relative_site_path(decoded_path, base_path)
        if relative_path is None:
            outside_base = True
            target = site_resolved
        else:
            target = (site_resolved / relative_path).resolve()
    else:
        target = (base_dir / decoded_path).resolve()
    if outside_base or (
        target != site_resolved and site_resolved not in target.parents
    ):
        if kind == "resource":
            errors.append(f"{label}: {prefix} resource escapes site root: {url}")
        else:
            errors.append(f"{label}: {prefix} @import escapes site root: {url}")
    elif not target.is_file():
        if kind == "resource":
            errors.append(f"{label}: missing local {prefix} resource: {url}")
        else:
            errors.append(f"{label}: missing local {prefix} @import target: {url}")


def collect_css_custom_property_values(text: str) -> dict[str, list[str]]:
    """Collect every raw CSS custom-property declaration value fail-closed."""
    properties: dict[str, list[str]] = {}
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if char.isspace() or char in "{};":
            index += 1
            continue
        if text.startswith("/*", index):
            end = text.find("*/", index + 2)
            if end == -1:
                break
            index = end + 2
            continue
        if char in ("'", '"'):
            _value, end, _valid = read_css_string(text, index)
            index = max(end, index + 1)
            continue
        if char == "@":
            _name, end, _valid = read_css_ident(text, index + 1)
            index = max(end, index + 2)
            continue
        name, ident_end, valid = read_css_ident(text, index)
        if not valid:
            index = max(ident_end, index + 1)
            continue
        if name.startswith("--"):
            colon, malformed_comment = skip_css_ws_comments(text, ident_end)
            if not malformed_comment and colon < length and text[colon] == ":":
                value_start = colon + 1
                cursor = value_start
                parens = 0
                brackets = 0
                braces = 0
                while cursor < length:
                    current = text[cursor]
                    if text.startswith("/*", cursor):
                        close = text.find("*/", cursor + 2)
                        if close == -1:
                            cursor = length
                            break
                        cursor = close + 2
                        continue
                    if current in ("'", '"'):
                        _value, end, _valid = read_css_string(text, cursor)
                        cursor = max(end, cursor + 1)
                        continue
                    if current == "(":
                        parens += 1
                    elif current == ")":
                        parens = max(0, parens - 1)
                    elif current == "[":
                        brackets += 1
                    elif current == "]":
                        brackets = max(0, brackets - 1)
                    elif current == "{":
                        braces += 1
                    elif current == "}":
                        if parens == 0 and brackets == 0 and braces == 0:
                            break
                        braces = max(0, braces - 1)
                    elif (
                        current == ";"
                        and parens == 0
                        and brackets == 0
                        and braces == 0
                    ):
                        break
                    cursor += 1
                properties.setdefault(name, []).append(text[value_start:cursor])
                index = max(cursor + 1, ident_end)
                continue
        index = max(ident_end, index + 1)
    return properties


def merge_css_custom_properties(
    definitions: dict[str, list[tuple[str, pathlib.Path]]],
    text: str,
    base_dir: pathlib.Path,
) -> None:
    for name, values in collect_css_custom_property_values(text).items():
        bucket = definitions.setdefault(name, [])
        for value in values:
            bucket.append((value, base_dir))


def css_value_has_tokens(value: str) -> bool:
    """Return whether a custom-property value has non-whitespace/comment tokens."""
    index = 0
    length = len(value)
    while index < length:
        char = value[index]
        if char.isspace():
            index += 1
            continue
        if value.startswith("/*", index):
            end = value.find("*/", index + 2)
            if end == -1:
                # Leave malformed comments to the fail-closed CSS scanner.
                return True
            index = end + 2
            continue
        return True
    return False


def validate_css_references(
    errors: list[str],
    *,
    label: str,
    prefix: str,
    text: str,
    base_dir: pathlib.Path,
    site_resolved: pathlib.Path,
    base_path: str,
    _resource_context: bool = False,
    _custom_properties: dict[str, list[tuple[str, pathlib.Path]]] | None = None,
    _active_custom_properties: set[str] | None = None,
    _depth: int = 0,
) -> None:
    length = len(text)
    if _custom_properties is None:
        custom_properties: dict[str, list[tuple[str, pathlib.Path]]] = {}
        merge_css_custom_properties(custom_properties, text, base_dir)
    else:
        custom_properties = _custom_properties
    active_custom_properties = (
        set() if _active_custom_properties is None else _active_custom_properties
    )

    def scan(
        index: int,
        *,
        stop_at_closing_paren: bool,
        resource_strings: bool,
    ) -> tuple[int, bool]:
        while index < length:
            char = text[index]
            if char.isspace():
                index += 1
                continue
            if text.startswith("/*", index):
                end = text.find("*/", index + 2)
                if end == -1:
                    errors.append(f"{label}: malformed CSS comment")
                    return length, not stop_at_closing_paren
                index = end + 2
                continue
            if char in ("'", '"'):
                value, end, valid = read_css_string(text, index)
                if not valid:
                    errors.append(f"{label}: malformed CSS string literal")
                    index = max(end, index + 1)
                    continue
                if resource_strings:
                    validate_css_target(
                        errors,
                        label=label,
                        prefix=prefix,
                        kind="resource",
                        url=value or "",
                        base_dir=base_dir,
                        site_resolved=site_resolved,
                        base_path=base_path,
                    )
                index = end
                continue
            if char == ")":
                if stop_at_closing_paren:
                    return index + 1, True
                index += 1
                continue
            if char == "(":
                next_index, closed = scan(
                    index + 1,
                    stop_at_closing_paren=True,
                    resource_strings=resource_strings,
                )
                if not closed:
                    errors.append(f"{label}: malformed CSS parenthesized value")
                    return length, False
                index = next_index
                continue
            if char == "@":
                at_name, at_end, at_valid = read_css_ident(text, index + 1)
                if not at_valid:
                    errors.append(f"{label}: malformed CSS at-rule")
                    index = max(at_end, index + 2)
                    continue
                if at_name.lower() != "import":
                    index = max(at_end, index + 1)
                    continue
                target_index, malformed_comment = skip_css_ws_comments(
                    text, at_end
                )
                if malformed_comment:
                    errors.append(f"{label}: malformed CSS @import")
                    index = length
                    continue
                if target_index < length and text[target_index] in ("'", '"'):
                    url, end, valid = read_css_string(text, target_index)
                    if not valid:
                        errors.append(f"{label}: malformed CSS @import")
                        index = max(end, target_index + 1)
                        continue
                    validate_css_target(
                        errors,
                        label=label,
                        prefix=prefix,
                        kind="import",
                        url=url or "",
                        base_dir=base_dir,
                        site_resolved=site_resolved,
                        base_path=base_path,
                    )
                    index = end
                    continue
                url_name, url_name_end, url_name_valid = read_css_ident(
                    text, target_index
                )
                if not url_name_valid:
                    errors.append(f"{label}: malformed CSS @import")
                    index = max(url_name_end, target_index + 1)
                    continue
                if (
                    url_name.lower() == "url"
                    and url_name_end < length
                    and text[url_name_end] == "("
                ):
                    url, end, valid = read_css_url_function(
                        text, url_name_end
                    )
                    if not valid:
                        errors.append(f"{label}: malformed CSS @import")
                        index = max(end, url_name_end + 1)
                        continue
                    validate_css_target(
                        errors,
                        label=label,
                        prefix=prefix,
                        kind="import",
                        url=url or "",
                        base_dir=base_dir,
                        site_resolved=site_resolved,
                        base_path=base_path,
                    )
                    index = end
                    continue
                errors.append(f"{label}: malformed CSS @import")
                index = max(target_index, index + 1)
                continue
            ident_name, ident_end, ident_valid = read_css_ident(text, index)
            if not ident_valid:
                index = max(ident_end, index + 1)
                continue
            if ident_end < length and text[ident_end] == "(":
                lowered = ident_name.lower()
                if lowered == "url":
                    url, end, valid = read_css_url_function(text, ident_end)
                    if not valid:
                        errors.append(f"{label}: malformed CSS url(...)")
                        index = max(end, ident_end + 1)
                        continue
                    validate_css_target(
                        errors,
                        label=label,
                        prefix=prefix,
                        kind="resource",
                        url=url or "",
                        base_dir=base_dir,
                        site_resolved=site_resolved,
                        base_path=base_path,
                    )
                    index = end
                    continue
                if lowered == "var" and resource_strings:
                    var_index, malformed_var_comment = skip_css_ws_comments(
                        text, ident_end + 1
                    )
                    if malformed_var_comment:
                        errors.append(
                            f"{label}: malformed CSS var(...) in {prefix} resource context"
                        )
                    else:
                        var_name, _var_end, var_valid = read_css_ident(
                            text, var_index
                        )
                        if not var_valid or not var_name.startswith("--"):
                            errors.append(
                                f"{label}: malformed CSS var(...) in {prefix} resource context"
                            )
                        else:
                            definitions = custom_properties.get(var_name)
                            if not definitions:
                                errors.append(
                                    f"{label}: unresolved CSS custom property var({var_name}) in {prefix} resource context"
                                )
                            elif var_name in active_custom_properties:
                                errors.append(
                                    f"{label}: cyclic CSS custom property var({var_name}) in {prefix} resource context"
                                )
                            elif _depth >= 64:
                                errors.append(
                                    f"{label}: CSS custom property nesting limit exceeded resolving var({var_name}) in {prefix} resource context"
                                )
                            else:
                                active_custom_properties.add(var_name)
                                try:
                                    for (
                                        custom_value,
                                        definition_base_dir,
                                    ) in definitions:
                                        if not css_value_has_tokens(custom_value):
                                            errors.append(
                                                f"{label}: empty CSS custom property var({var_name}) in {prefix} resource context"
                                            )
                                            continue
                                        validate_css_references(
                                            errors,
                                            label=label,
                                            prefix=prefix,
                                            text=custom_value,
                                            base_dir=definition_base_dir,
                                            site_resolved=site_resolved,
                                            base_path=base_path,
                                            _resource_context=True,
                                            _custom_properties=custom_properties,
                                            _active_custom_properties=active_custom_properties,
                                            _depth=_depth + 1,
                                        )
                                finally:
                                    active_custom_properties.remove(var_name)
                child_resource_strings = (
                    lowered in RESOURCE_STRING_FUNCTIONS
                    or (
                        resource_strings
                        and lowered in RESOURCE_CONTEXT_INHERIT_FUNCTIONS
                    )
                )
                next_index, closed = scan(
                    ident_end + 1,
                    stop_at_closing_paren=True,
                    resource_strings=child_resource_strings,
                )
                if not closed:
                    errors.append(
                        f"{label}: malformed CSS {ident_name}(...) function"
                    )
                    return length, False
                index = next_index
                continue
            index = max(ident_end, index + 1)
        return index, not stop_at_closing_paren

    _end, closed = scan(
        0,
        stop_at_closing_paren=False,
        resource_strings=_resource_context,
    )
    if not closed:
        errors.append(f"{label}: malformed CSS block")


def check_css(
    site_root: pathlib.Path, pages: list[Page], base_path: str = "/"
) -> tuple[list[str], str]:
    errors: list[str] = []
    css_parts: list[str] = []
    site_resolved = site_root.resolve()
    css_files = sorted(site_root.rglob("*.css"), key=lambda p: p.relative_to(site_root).as_posix())
    custom_properties: dict[str, list[tuple[str, pathlib.Path]]] = {}
    css_texts: list[tuple[pathlib.Path, str]] = []
    for css_file in css_files:
        rel = css_file.relative_to(site_root).as_posix()
        text = css_file.read_text(encoding="utf-8", errors="replace")
        css_parts.append(text)
        css_texts.append((css_file, text))
        merge_css_custom_properties(custom_properties, text, css_file.parent)
        for host in FORBIDDEN_REMOTE_HOSTS:
            if host in text.lower():
                errors.append(f"{rel}: forbidden remote/SaaS host '{host}' in CSS")
    for page in pages:
        if page.style_text:
            merge_css_custom_properties(
                custom_properties, page.style_text, page.path.parent
            )
        for style_attr in page.inline_style_attrs:
            merge_css_custom_properties(
                custom_properties, style_attr, page.path.parent
            )
    for css_file, text in css_texts:
        rel = css_file.relative_to(site_root).as_posix()
        validate_css_references(
            errors,
            label=rel,
            prefix="CSS",
            text=text,
            base_dir=css_file.parent,
            site_resolved=site_resolved,
            base_path=base_path,
            _custom_properties=custom_properties,
        )
    for page in pages:
        if page.style_text:
            for host in FORBIDDEN_REMOTE_HOSTS:
                if host in page.style_text.lower():
                    errors.append(f"{page.rel}: forbidden remote/SaaS host '{host}' in inline style")
            validate_css_references(
                errors,
                label=page.rel,
                prefix="inline-style",
                text=page.style_text,
                base_dir=page.path.parent,
                site_resolved=site_resolved,
                base_path=base_path,
                _custom_properties=custom_properties,
            )
        for style_attr in page.inline_style_attrs:
            for host in FORBIDDEN_REMOTE_HOSTS:
                if host in style_attr.lower():
                    errors.append(
                        f"{page.rel}: forbidden remote/SaaS host '{host}' in style attribute"
                    )
            validate_css_references(
                errors,
                label=page.rel,
                prefix="style-attribute",
                text=style_attr,
                base_dir=page.path.parent,
                site_resolved=site_resolved,
                base_path=base_path,
                _custom_properties=custom_properties,
            )
        for svg_attr in page.svg_url_attrs:
            validate_css_references(
                errors,
                label=page.rel,
                prefix=f"SVG {svg_attr.attr}",
                text=svg_attr.value,
                base_dir=page.path.parent,
                site_resolved=site_resolved,
                base_path=base_path,
                _custom_properties=custom_properties,
            )
    combined = "\n".join(css_parts)
    if not css_files:
        errors.append("built site has no CSS files")
    else:
        if not FOCUS_RE.search(combined):
            errors.append("CSS has no :focus/:focus-visible keyboard focus styling")
        if not SKIP_FOCUS_RE.search(combined):
            errors.append("CSS has no .md-skip:focus skip-link focus styling")
        if not RESPONSIVE_RE.search(combined):
            errors.append("CSS has no responsive max-width media query for mobile navigation")
        if ".md-nav" not in combined:
            errors.append("CSS has no .md-nav responsive navigation rule")
        variables = parse_css_colors(combined)
        required_vars = (
            "md-default-fg-color",
            "md-default-bg-color",
            "md-primary-fg-color",
            "md-primary-bg-color",
        )
        missing_vars = [name for name in required_vars if name not in variables]
        if missing_vars:
            errors.append(
                "CSS missing default color scheme variables: " + ", ".join(missing_vars)
            )
        else:
            fg = parse_color(resolve_css_var(variables["md-default-fg-color"], variables))
            bg = parse_color(resolve_css_var(variables["md-default-bg-color"], variables))
            primary_fg = parse_color(resolve_css_var(variables["md-primary-fg-color"], variables))
            primary_bg = parse_color(resolve_css_var(variables["md-primary-bg-color"], variables))
            link_raw = variables.get("md-typeset-a-color", "var(--md-primary-fg-color)")
            link_color = parse_color(resolve_css_var(link_raw, variables))
            pairs = (
                ("default foreground/background", fg, bg),
                ("primary header foreground/background", primary_bg, primary_fg),
                ("link/default background", link_color or primary_fg, bg),
            )
            for label, foreground, background in pairs:
                if foreground is None or background is None:
                    errors.append(f"CSS contrast check could not parse colors for {label}")
                    continue
                ratio = contrast_ratio(foreground, background)
                if ratio < 4.5:
                    errors.append(
                        f"CSS contrast for {label} is {ratio:.2f}:1, below 4.5:1"
                    )
    return errors, combined


def load_generated_export_module() -> object:
    import importlib.util

    module_path = pathlib.Path(__file__).resolve().with_name("generate-exports.py")
    spec = importlib.util.spec_from_file_location(
        "o3k_generate_exports_check_site", module_path
    )
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {module_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check_generated_export_targets(
    site_root: pathlib.Path,
    payloads: dict[str, bytes],
    base_path: str,
    module,
) -> list[str]:
    errors: list[str] = []
    root = site_root.resolve()

    def check_prompt_target(target_rel: str) -> None:
        if target_rel.startswith("docs/prompts/") and target_rel not in PROMPT_DIRECTORY_TARGETS:
            errors.append(
                "invalid generated DOCS.5 export: link targets forbidden prompt "
                f"body page: {target_rel}"
            )

    try:
        index = json.loads(payloads["docs-index.json"].decode("utf-8"))
    except (KeyError, UnicodeDecodeError, json.JSONDecodeError):
        index = None
    if isinstance(index, dict) and isinstance(index.get("entries"), list):
        for position, entry in enumerate(index["entries"]):
            if not isinstance(entry, dict):
                continue
            site_path = entry.get("canonical_site_path")
            if not isinstance(site_path, str):
                continue
            current = root
            symlink = False
            for part in pathlib.PurePosixPath(site_path).parts:
                current = current / part
                if current.is_symlink():
                    symlink = True
                    break
            if symlink or not current.is_file():
                errors.append(
                    "invalid generated DOCS.5 export: docs-index.json "
                    f"entries[{position}].canonical_site_path does not resolve "
                    f"to a built file: {site_path}"
                )
                continue
            check_prompt_target(site_path)

    page_cache: dict[str, Page] = {}
    for name in ("llms.txt", "llms-full.txt"):
        if name not in payloads:
            continue
        try:
            text = payloads[name].decode("utf-8")
        except UnicodeDecodeError:
            continue
        for destination in module.iter_markdown_link_destinations(text):
            stripped = module.strip_angle_destination(destination)
            if not stripped or module.is_external_destination(stripped):
                continue
            if stripped.startswith("#"):
                errors.append(
                    "invalid generated DOCS.5 export: "
                    f"{name} contains unresolved same-document link {stripped!r}"
                )
                continue
            target, fragment, error = resolve_local_path(
                root, root / name, stripped, base_path
            )
            if error:
                errors.append(
                    "invalid generated DOCS.5 export: "
                    f"{name} broken local link '{stripped}': {error}"
                )
                continue
            if target is None:
                continue
            target_rel = target.relative_to(root).as_posix()
            check_prompt_target(target_rel)
            if fragment and target.suffix == ".html":
                target_page = page_cache.get(target_rel)
                if target_page is None:
                    target_page = parse_page(root, target)
                    page_cache[target_rel] = target_page
                if fragment not in target_page.ids:
                    errors.append(
                        "invalid generated DOCS.5 export: "
                        f"{name} broken anchor '{stripped}' in {target_rel}"
                    )
    return errors


def check_generated_exports(
    site_root: pathlib.Path,
    base_path: str = "/",
    repo_root: pathlib.Path | None = None,
    manifest_path: pathlib.Path | None = None,
) -> list[str]:
    names = ("docs-index.json", "llms.txt", "llms-full.txt")
    payloads: dict[str, bytes] = {}
    errors: list[str] = []
    for name in names:
        path = site_root / name
        if not path.exists() and not path.is_symlink():
            continue
        if path.is_symlink() or not path.is_file():
            errors.append(f"generated DOCS.5 export is not a regular file: {name}")
            continue
        try:
            payloads[name] = path.read_bytes()
        except OSError as error:
            errors.append(f"cannot read generated DOCS.5 export {name}: {error}")
    if not payloads:
        return errors
    if errors:
        return errors
    if repo_root is None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
    try:
        module = load_generated_export_module()
        if manifest_path is None:
            manifest_path = repo_root / module.MANIFEST_REL
        elif not manifest_path.is_absolute():
            manifest_path = repo_root / manifest_path
        manifest = module.load_manifest(repo_root, manifest_path)
        errors.extend(
            check_generated_export_targets(site_root, payloads, base_path, module)
        )
        module.validate_generated_outputs(
            payloads,
            limits=manifest["limits"],
            root=repo_root,
            llms_full_enabled=manifest["llms_full"]["enabled"],
            link_layout="published",
            manifest=manifest,
        )
    except (OSError, RuntimeError, ValueError) as error:
        errors.append(f"invalid generated DOCS.5 export: {error}")
    return errors

def collect_errors(
    site_root: pathlib.Path,
    base_path: str = "/",
    *,
    repo_root: pathlib.Path | None = None,
    manifest_path: pathlib.Path | None = None,
) -> list[str]:
    try:
        base_path = normalize_base_path(base_path)
    except ValueError as error:
        return [f"invalid base path: {error}"]
    site_root = site_root.resolve()
    if not site_root.is_dir():
        return [f"built site directory not found: {site_root}"]
    html_files = sorted(site_root.rglob("*.html"), key=lambda p: p.relative_to(site_root).as_posix())
    if not html_files:
        return ["built site has no HTML files"]
    pages = [parse_page(site_root, path) for path in html_files]
    pages_by_rel = {page.rel: page for page in pages}
    errors, _css = check_css(site_root, pages, base_path)
    for page in pages:
        for parse_error in page.parse_errors:
            errors.append(f"{page.rel}: {parse_error}")
    search_index_path = site_root / "search" / "search_index.json"
    if not search_index_path.is_file():
        errors.append(
            "built site missing offline search index search/search_index.json"
        )
    else:
        try:
            search_index = json.loads(
                search_index_path.read_text(encoding="utf-8", errors="replace")
            )
        except (json.JSONDecodeError, OSError) as error:
            errors.append(
                f"invalid offline search index search/search_index.json: {error}"
            )
        else:
            search_docs = (
                search_index.get("docs")
                if isinstance(search_index, dict)
                else None
            )
            if not isinstance(search_docs, list):
                errors.append(
                    "invalid offline search index search/search_index.json: "
                    "missing docs list"
                )
            else:
                for entry in search_docs:
                    location = (
                        entry.get("location") if isinstance(entry, dict) else None
                    )
                    if not isinstance(location, str):
                        errors.append(
                            "invalid offline search index search/search_index.json: "
                            "entry missing string location"
                        )
                        continue
                    base_location = location.split("#", 1)[0]
                    if location.startswith("docs/prompts/"):
                        if base_location not in PROMPT_LANDING_SEARCH_BASES:
                            errors.append(
                                "offline search index exposes prompt body location: "
                                + location
                            )
                    elif is_evidence_search_location(location):
                        if base_location != EVIDENCE_LANDING_SEARCH_BASE:
                            errors.append(
                                "offline search index exposes evidence location: "
                                + location
                            )
    for rel in sorted(pages_by_rel):
        if not rel.startswith("docs/prompts/"):
            continue
        if rel in PROMPT_DIRECTORY_TARGETS:
            continue
        errors.append(f"unexpected prompt body page published: {rel}")
    evidence_dir = site_root / EVIDENCE_ROOT
    if evidence_dir.is_symlink():
        errors.append(
            "unexpected evidence symlink published: " + EVIDENCE_ROOT
        )
    elif evidence_dir.exists():
        if not evidence_dir.is_dir():
            errors.append(
                "unexpected evidence path published: " + EVIDENCE_ROOT
            )
        else:
            pending_dirs = [evidence_dir]
            evidence_paths: list[pathlib.Path] = []
            while pending_dirs:
                current = pending_dirs.pop()
                try:
                    with os.scandir(current) as entries:
                        for entry in entries:
                            path = pathlib.Path(entry.path)
                            evidence_paths.append(path)
                            if path.is_symlink():
                                continue
                            if entry.is_dir(follow_symlinks=False):
                                pending_dirs.append(path)
                except OSError as error:
                    errors.append(
                        "cannot scan published evidence path "
                        f"{current.relative_to(site_root).as_posix()}: {error}"
                    )
            for path in sorted(
                evidence_paths,
                key=lambda item: item.relative_to(site_root).as_posix(),
            ):
                rel = path.relative_to(site_root).as_posix()
                if path.is_symlink():
                    errors.append(
                        f"unexpected evidence symlink published: {rel}"
                    )
                    continue
                if path.is_dir():
                    continue
                if rel == EVIDENCE_LANDING_PAGE and path.is_file():
                    continue
                if rel.endswith(".html"):
                    errors.append(
                        f"unexpected evidence page published: {rel}"
                    )
                else:
                    errors.append(
                        f"unexpected evidence artifact published: {rel}"
                    )

    for page in pages:
        for link in page.links:
            value = link.value.strip()
            if not value:
                continue
            if value.startswith("#"):
                fragment = urllib.parse.unquote(value[1:])
                if fragment and fragment not in page.ids:
                    errors.append(f"{page.rel}: broken same-page anchor '{value}'")
                continue
            if is_external_link(value):
                parsed = urllib.parse.urlsplit(value)
                if parsed.scheme.lower() == "javascript":
                    errors.append(f"{page.rel}: javascript: link is not allowed: {value}")
                continue
            target, fragment, error = resolve_local_path(site_root, page.path, value, base_path)
            if error:
                errors.append(f"{page.rel}: broken local link '{value}': {error}")
                continue
            if target is not None and fragment and target.suffix == ".html":
                target_rel = target.relative_to(site_root).as_posix()
                target_page = pages_by_rel.get(target_rel)
                if target_page is None:
                    target_page = parse_page(site_root, target)
                    pages_by_rel[target_rel] = target_page
                if fragment not in target_page.ids:
                    errors.append(
                        f"{page.rel}: broken anchor '{value}' in {target_rel}"
                    )
        for resource in page.resources:
            values = [resource.value]
            if resource.attr in {"srcset", "imagesrcset"}:
                values = parse_srcset(resource.value)
            for value in values:
                value = value.strip()
                if not value or value.startswith("#"):
                    continue
                parsed = urllib.parse.urlsplit(value)
                if parsed.scheme.lower() == "data":
                    continue
                if is_remote_url(value):
                    errors.append(
                        f"{page.rel}: remote resource reference in <{resource.tag} {resource.attr}>: {value}"
                    )
                    continue
                if parsed.scheme and parsed.scheme.lower() not in EXTERNAL_SCHEMES:
                    errors.append(
                        f"{page.rel}: unsupported resource scheme in <{resource.tag} {resource.attr}>: {value}"
                    )
                    continue
                target, _fragment, error = resolve_local_path(
                    site_root, page.path, value, base_path
                )
                if error:
                    errors.append(
                        f"{page.rel}: broken local resource in <{resource.tag} {resource.attr}> '{value}': {error}"
                    )
        for host in FORBIDDEN_REMOTE_HOSTS:
            if host in page.path.read_text(encoding="utf-8", errors="replace").lower():
                errors.append(f"{page.rel}: forbidden remote/SaaS host '{host}' in HTML")

        lang = page.html_attrs.get("lang", "").strip()
        if not lang:
            errors.append(f"{page.rel}: missing <html lang>")
        viewport = page.viewport or ""
        if "width=device-width" not in viewport.replace(" ", "").lower():
            errors.append(f"{page.rel}: missing responsive viewport meta (width=device-width)")
        if "initial-scale" not in viewport.lower():
            errors.append(f"{page.rel}: viewport meta missing initial-scale")
        if not page.title:
            errors.append(f"{page.rel}: missing/empty <title>")
        if page.h1_count < 1:
            errors.append(f"{page.rel}: missing page h1 heading")

        has_main = "main" in page.tag_names or "main" in page.roles
        has_nav = "nav" in page.tag_names or "navigation" in page.roles
        has_header = "header" in page.tag_names or "banner" in page.roles
        if not has_main:
            errors.append(f"{page.rel}: missing main landmark")
        if not has_nav:
            errors.append(f"{page.rel}: missing navigation landmark")
        if not has_header:
            errors.append(f"{page.rel}: missing header/banner landmark")

        skip_anchors = [
            anchor
            for anchor in page.anchors_list
            if anchor.href
            and (
                "md-skip" in anchor.classes
                or ("skip" in anchor.text.lower() and anchor.href.startswith("#"))
            )
        ]
        # Material's generated 404 page has no table-of-contents anchor, so the
        # theme omits its skip link there. All content pages still require one.
        if not skip_anchors and page.rel != "404.html":
            errors.append(f"{page.rel}: missing keyboard skip link")
        elif skip_anchors:
            valid_skip = False
            for anchor in skip_anchors:
                href = (anchor.href or "").strip()
                if href.startswith("#") and len(href) > 1:
                    if urllib.parse.unquote(href[1:]) in page.ids:
                        valid_skip = True
            if not valid_skip:
                errors.append(f"{page.rel}: skip link target does not exist")

        for image in page.images:
            if "alt" not in image:
                errors.append(f"{page.rel}: <img> missing alt attribute")
        for tabindex in page.tabindex_values:
            value = tabindex.strip()
            if not value:
                # Material emits an empty tabindex on collapsible nav labels.
                continue
            try:
                if int(value) > 0:
                    errors.append(f"{page.rel}: positive tabindex '{value}' breaks keyboard order")
            except ValueError:
                errors.append(f"{page.rel}: invalid tabindex '{value}'")
        if "__drawer" not in page.input_ids or "__drawer" not in page.label_fors:
            errors.append(f"{page.rel}: missing responsive navigation drawer control")

    home = pages_by_rel.get("index.html")
    if home is None:
        errors.append("built site missing home index.html")
        return errors

    def resolved_href_targets(page: Page, raw_hrefs) -> set[str]:
        """Resolve local hrefs from a page-relative list without global nav."""
        targets: set[str] = set()
        for value in raw_hrefs:
            value = value.strip()
            if not value or value.startswith("#") or is_external_link(value):
                continue
            target, _fragment, error = resolve_local_path(
                site_root, page.path, value, base_path
            )
            if error or target is None:
                continue
            targets.add(target.relative_to(site_root).as_posix())
        return targets

    def resolved_content_targets(page: Page) -> set[str]:
        """Resolve links from article content only, excluding global navigation."""
        return resolved_href_targets(page, [link.value for link in page.content_links])

    def profile_scope_admonition(page: Page, label: str) -> Admonition | None:
        """Return the single profile-scope warning admonition, or fail closed."""
        matches = [
            admonition
            for admonition in page.content_admonitions
            if re.sub(r"\s+", " ", admonition.title).strip().lower()
            == PROFILE_SCOPE_ADMONITION_TITLE
        ]
        if not matches:
            errors.append(
                f"{label} missing profile-scope warning admonition titled "
                f"'{PROFILE_SCOPE_ADMONITION_TITLE}'"
            )
            return None
        if len(matches) > 1:
            errors.append(
                f"{label} has multiple profile-scope warning admonitions titled "
                f"'{PROFILE_SCOPE_ADMONITION_TITLE}'"
            )
            return None
        return matches[0]

    home_targets = resolved_content_targets(home)
    for journey in sorted(REQUIRED_JOURNEYS):
        if journey not in home_targets:
            errors.append(f"site home missing persona journey link to {journey}")
    for authority in sorted(AUTHORITY_TARGETS):
        if authority not in home_targets:
            errors.append(f"site home missing authority pointer link to {authority}")
    if HOME_MAP_TARGET not in home_targets:
        errors.append(f"site home missing repository documentation map link to {HOME_MAP_TARGET}")
    if CONCEPTS_LANDING_TARGET not in home_targets:
        errors.append(
            f"site home missing concepts/architecture journey link to {CONCEPTS_LANDING_TARGET}"
        )
    if SPEC_INDEX_TARGET not in home_targets:
        errors.append(f"site home missing specification index link to {SPEC_INDEX_TARGET}")
    home_text = re.sub(r"\s+", " ", home.content_text).lower()
    for marker in REQUIRED_PERSONAS:
        if marker not in home_text:
            errors.append(f"site home missing persona label '{marker}'")
    for marker in REQUIRED_LEGEND:
        if marker not in home_text:
            errors.append(f"site home missing authority legend marker '{marker}'")
    for journey_rel in sorted(REQUIRED_JOURNEYS):
        journey_page = pages_by_rel.get(journey_rel)
        if journey_page is None:
            errors.append(f"missing persona journey page {journey_rel}")
            continue
        journey_targets = resolved_content_targets(journey_page)
        if not journey_targets.intersection(AUTHORITY_TARGETS):
            errors.append(
                f"persona journey {journey_rel} does not link AGENTS.md or docs/NORMATIVE_SOURCES.md"
            )
        if journey_rel == REVIEW_JOURNEY_TARGET:
            if not journey_targets.intersection(CLAIM_STATE_TARGETS) or not CLAIM_STATE_TARGETS.issubset(journey_targets):
                errors.append(
                    "reviewer journey missing governed claim-state link to both "
                    + " and ".join(sorted(CLAIM_STATE_TARGETS))
                )
            if SPEC_INDEX_TARGET not in journey_targets:
                errors.append(
                    f"reviewer journey missing specification index link to {SPEC_INDEX_TARGET}"
                )
            if CONCEPTS_LANDING_TARGET not in journey_targets:
                errors.append(
                    f"reviewer journey missing concepts landing link to {CONCEPTS_LANDING_TARGET}"
                )
        if journey_rel == OPERATE_JOURNEY_TARGET:
            if not CLAIM_STATE_TARGETS.issubset(journey_targets):
                errors.append(
                    "operate journey missing governed claim-state link(s): "
                    + ", ".join(sorted(CLAIM_STATE_TARGETS - journey_targets))
                )
            missing_operator = sorted(OPERATE_REQUIRED_TARGETS - journey_targets)
            if missing_operator:
                errors.append(
                    "operate journey missing required operator guide target(s): "
                    + ", ".join(missing_operator)
                )
        if journey_rel == USE_O3K_JOURNEY_TARGET:
            if REVIEW_JOURNEY_TARGET not in journey_targets:
                errors.append(
                    f"use-o3k journey missing Reviewer/contracts fallback link to {REVIEW_JOURNEY_TARGET}"
                )
            missing_compat = sorted(COMPATIBILITY_TARGETS - journey_targets)
            if missing_compat:
                errors.append(
                    "use-o3k journey missing compatibility/contract target(s): "
                    + ", ".join(missing_compat)
                )
            if not CLAIM_STATE_TARGETS.issubset(journey_targets):
                errors.append(
                    "use-o3k journey missing governed claim-state link(s): "
                    + ", ".join(sorted(CLAIM_STATE_TARGETS - journey_targets))
                )
            missing_tenant = sorted(USE_O3K_REQUIRED_TARGETS - journey_targets)
            if missing_tenant:
                errors.append(
                    "use-o3k journey missing required tenant/compatibility guide target(s): "
                    + ", ".join(missing_tenant)
                )
        if journey_rel in (OPERATE_JOURNEY_TARGET, USE_O3K_JOURNEY_TARGET):
            journey_text = re.sub(r"\s+", " ", journey_page.content_text).lower()
            scope_admonition = profile_scope_admonition(
                journey_page, f"journey {journey_rel}"
            )
            if scope_admonition is not None:
                scope_text = re.sub(
                    r"\s+", " ", scope_admonition.text
                ).strip().lower()
                for marker in PROFILE_LIFECYCLE_SCOPE_MARKERS:
                    if marker not in scope_text:
                        errors.append(
                            f"journey {journey_rel} missing profile/lifecycle/evidence scope marker '{marker}'"
                        )
                scope_targets = resolved_href_targets(
                    journey_page, [link.value for link in scope_admonition.links]
                )
                missing_scope_claim_state = sorted(
                    CLAIM_STATE_TARGETS - scope_targets
                )
                if missing_scope_claim_state:
                    errors.append(
                        f"journey {journey_rel} profile-scope warning admonition missing governed claim-state link(s): "
                        + ", ".join(missing_scope_claim_state)
                    )
            for marker in JOURNEY_TASK_MARKERS[journey_rel]:
                if marker not in journey_text:
                    errors.append(
                        f"journey {journey_rel} missing required task marker '{marker}'"
                    )
            for marker in JOURNEY_FORBIDDEN_MARKERS.get(journey_rel, ()):
                if marker in journey_text:
                    errors.append(
                        f"journey {journey_rel} contains forbidden mislabeled marker '{marker}'"
                    )
        if journey_rel == CONTRIBUTE_JOURNEY_TARGET:
            missing = sorted(CONTRIBUTOR_REQUIRED_TARGETS - journey_targets)
            if missing:
                errors.append(
                    "contributor journey missing canonical rules/checks/contracts target(s): "
                    + ", ".join(missing)
                )
        if journey_rel == BUILD_SERVICE_JOURNEY_TARGET:
            missing = sorted(SERVICE_DEVELOPER_REQUIRED_TARGETS - journey_targets)
            if missing:
                errors.append(
                    "service-developer journey missing canonical rules/checks/contracts target(s): "
                    + ", ".join(missing)
                )
            journey_text = re.sub(r"\s+", " ", journey_page.content_text).lower()
            table_rows = [
                row for row in journey_page.content_rows if row
            ]
            header_cells = [
                re.sub(r"\s+", " ", cell.text).strip()
                for row in table_rows
                if len(row) == len(SERVICE_DEVELOPER_TABLE_HEADERS)
                and all(cell.tag == "th" for cell in row)
                for cell in row
            ]
            if header_cells != list(SERVICE_DEVELOPER_TABLE_HEADERS):
                errors.append(
                    "service-developer checklist table header missing or unexpected; "
                    "expected columns: "
                    + " | ".join(SERVICE_DEVELOPER_TABLE_HEADERS)
                )
            accepted_source_universe = {
                source
                for accepted_sources, _related_sources in SERVICE_DEVELOPER_INVARIANTS.values()
                for source in accepted_sources
            }
            related_source_universe = {
                source
                for _accepted_sources, related_sources in SERVICE_DEVELOPER_INVARIANTS.values()
                for source in related_sources
            }
            for invariant, (accepted_sources, related_sources) in sorted(
                SERVICE_DEVELOPER_INVARIANTS.items()
            ):
                if invariant.lower() not in journey_text:
                    errors.append(
                        f"service-developer journey missing reusable kernel invariant label '{invariant}'"
                    )
                matching_rows = [
                    row
                    for row in table_rows
                    if len(row) == len(SERVICE_DEVELOPER_TABLE_HEADERS)
                    and re.sub(r"\s+", " ", row[0].text).strip() == invariant
                ]
                if not matching_rows:
                    errors.append(
                        "service-developer checklist missing table row for invariant "
                        f"'{invariant}'"
                    )
                    continue
                if len(matching_rows) > 1:
                    errors.append(
                        "service-developer checklist has duplicate table rows for invariant "
                        f"'{invariant}'"
                    )
                    continue
                row = matching_rows[0]
                accepted_targets = resolved_href_targets(
                    journey_page, row[2].hrefs
                )
                related_targets = resolved_href_targets(
                    journey_page, row[3].hrefs
                )
                missing_accepted = sorted(
                    set(accepted_sources) - accepted_targets
                )
                if missing_accepted:
                    errors.append(
                        f"service-developer checklist invariant '{invariant}' missing accepted source link(s) in its own row: "
                        + ", ".join(missing_accepted)
                    )
                missing_related = sorted(
                    set(related_sources) - related_targets
                )
                if missing_related:
                    errors.append(
                        f"service-developer checklist invariant '{invariant}' missing related proposed/status-unconfirmed source link(s) in its own row: "
                        + ", ".join(missing_related)
                    )
                misclassified = sorted(
                    (related_source_universe & accepted_targets)
                )
                if misclassified:
                    errors.append(
                        f"service-developer checklist invariant '{invariant}' places proposed/status-unconfirmed source(s) in accepted column: "
                        + ", ".join(misclassified)
                    )
                reversed_misclassified = sorted(
                    (accepted_source_universe & related_targets)
                )
                if reversed_misclassified:
                    errors.append(
                        f"service-developer checklist invariant '{invariant}' places accepted source(s) in related proposed/status-unconfirmed column: "
                        + ", ".join(reversed_misclassified)
                    )
                unexpected_accepted = sorted(
                    accepted_targets - set(accepted_sources)
                )
                unexpected_related = sorted(
                    related_targets - set(related_sources)
                )
                if unexpected_accepted:
                    errors.append(
                        f"service-developer checklist invariant '{invariant}' has unexpected accepted-column source link(s) in its own row: "
                        + ", ".join(unexpected_accepted)
                    )
                if unexpected_related:
                    errors.append(
                        f"service-developer checklist invariant '{invariant}' has unexpected related-column source link(s) in its own row: "
                        + ", ".join(unexpected_related)
                    )
        if journey_rel == AGENT_JOURNEY_TARGET:
            missing = sorted(AGENT_REQUIRED_TARGETS - journey_targets)
            if missing:
                errors.append(
                    "agent journey missing canonical pointer/check/contract target(s): "
                    + ", ".join(missing)
                )
    for guide_rel in sorted(SCOPED_OPERATOR_GUIDE_TARGETS):
        guide_page = pages_by_rel.get(guide_rel)
        if guide_page is None:
            errors.append(f"missing profile-scoped operator guide page {guide_rel}")
            continue
        guide_targets = resolved_content_targets(guide_page)
        missing_claim_state = sorted(CLAIM_STATE_TARGETS - guide_targets)
        if missing_claim_state:
            errors.append(
                f"operator guide {guide_rel} missing governed claim-state link(s): "
                + ", ".join(missing_claim_state)
            )
        scope_admonition = profile_scope_admonition(
            guide_page, f"operator guide {guide_rel}"
        )
        if scope_admonition is not None:
            scope_targets = resolved_href_targets(
                guide_page, [link.value for link in scope_admonition.links]
            )
            missing_scope_claim_state = sorted(
                CLAIM_STATE_TARGETS - scope_targets
            )
            if missing_scope_claim_state:
                errors.append(
                    f"operator guide {guide_rel} profile-scope warning admonition missing governed claim-state link(s): "
                    + ", ".join(missing_scope_claim_state)
                )
            guide_scope_text = re.sub(
                r"\s+", " ", scope_admonition.text
            ).strip().lower()
            for marker in PROFILE_LIFECYCLE_SCOPE_MARKERS:
                if marker not in guide_scope_text:
                    errors.append(
                        f"operator guide {guide_rel} missing profile/lifecycle/evidence scope marker '{marker}'"
                    )
    llm_page = pages_by_rel.get(LLM_DEVELOPMENT_TARGET)
    if llm_page is None:
        errors.append(f"missing LLM development guidance page {LLM_DEVELOPMENT_TARGET}")
    else:
        llm_targets = resolved_content_targets(llm_page)
        missing_authority = sorted(AUTHORITY_TARGETS - llm_targets)
        if missing_authority:
            errors.append(
                "LLM_DEVELOPMENT page missing canonical deference link(s): "
                + ", ".join(missing_authority)
            )
        llm_text = re.sub(r"\s+", " ", llm_page.content_text).lower()
        for marker in ("canonical mandatory agent contract", "defers to"):
            if marker not in llm_text:
                errors.append(
                    f"LLM_DEVELOPMENT page missing deference marker '{marker}'"
                )
    for prompt_rel in sorted(PROMPT_DIRECTORY_TARGETS):
        prompt_page = pages_by_rel.get(prompt_rel)
        if prompt_page is None:
            errors.append(f"missing prompt input page {prompt_rel}")
            continue
        prompt_targets = resolved_content_targets(prompt_page)
        prompt_text = re.sub(r"\s+", " ", prompt_page.content_text).lower()
        if "process/implementation input" not in prompt_text:
            errors.append(
                f"prompt input page {prompt_rel} missing process/implementation input label"
            )
        if "llm export" not in prompt_text:
            errors.append(
                f"prompt input page {prompt_rel} missing LLM export exclusion label"
            )
        missing_prompt_authority = sorted(AUTHORITY_TARGETS - prompt_targets)
        if missing_prompt_authority:
            errors.append(
                f"prompt input page {prompt_rel} missing canonical pointer link(s): "
                + ", ".join(missing_prompt_authority)
            )
    repository_map_page = pages_by_rel.get(HOME_MAP_TARGET)
    if repository_map_page is not None:
        map_targets = resolved_content_targets(repository_map_page)
        missing_map_targets = sorted(REPOSITORY_MAP_REQUIRED_TARGETS - map_targets)
        if missing_map_targets:
            errors.append(
                "repository documentation map missing discoverability target(s): "
                + ", ".join(missing_map_targets)
            )
    maintainability_page = pages_by_rel.get(MAINTAINABILITY_README_TARGET)
    if maintainability_page is None:
        errors.append(
            f"missing maintainability README page {MAINTAINABILITY_README_TARGET}"
        )
    elif MAINTAINABILITY_GOVERNANCE_TARGET not in resolved_content_targets(
        maintainability_page
    ):
        errors.append(
            "maintainability README page missing contents link to "
            + MAINTAINABILITY_GOVERNANCE_TARGET
        )
    for concept_rel in sorted(REQUIRED_CONCEPTS):
        concept_page = pages_by_rel.get(concept_rel)
        if concept_page is None:
            errors.append(f"missing concepts/architecture page {concept_rel}")
            continue
        concept_targets = resolved_content_targets(concept_page)
        if concept_rel == CONCEPTS_LANDING_TARGET:
            if not concept_targets.intersection(AUTHORITY_TARGETS):
                errors.append(
                    "concepts landing page does not link AGENTS.md or docs/NORMATIVE_SOURCES.md"
                )
            if not CLAIM_STATE_TARGETS.issubset(concept_targets):
                errors.append(
                    "concepts landing page missing governed claim-state link(s): "
                    + ", ".join(sorted(CLAIM_STATE_TARGETS - concept_targets))
                )
            missing_concepts = sorted(REQUIRED_CONCEPTS - {CONCEPTS_LANDING_TARGET} - concept_targets)
            if missing_concepts:
                errors.append(
                    "concepts landing page missing concept links: "
                    + ", ".join(missing_concepts)
                )
        else:
            authority_record = any(
                target in AUTHORITY_TARGETS
                or target in CLAIM_STATE_TARGETS
                or target in {SPEC_INDEX_TARGET, "docs/adr/index.html", "docs/contracts/index.html", "docs/compatibility/index.html"}
                or target.startswith("docs/adr/ADR-")
                or target.startswith("docs/specs/SPEC-")
                or target.startswith("contracts/")
                for target in concept_targets
            )
            if not authority_record:
                errors.append(
                    f"concepts page {concept_rel} has no link to an accepted authority or governed claim-state record"
                )
    if HOME_MAP_TARGET not in pages_by_rel:
        errors.append(f"repository documentation map page missing: {HOME_MAP_TARGET}")
    if (site_root / "docs" / "generated").exists():
        errors.append(
            "built site unexpectedly publishes duplicate generated DOCS.5 "
            "path under docs/generated/"
        )
    errors.extend(
        check_generated_exports(
            site_root,
            base_path,
            repo_root=repo_root,
            manifest_path=manifest_path,
        )
    )
    return errors


def write_fixture(root: pathlib.Path) -> None:
    assets = root / "assets"
    assets.mkdir(parents=True, exist_ok=True)
    (assets / "main.css").write_text(
        """
:root, [data-md-color-scheme=default] {
  --md-default-fg-color: #000000de;
  --md-default-bg-color: #ffffff;
  --md-primary-fg-color: #4051b5;
  --md-primary-bg-color: #ffffff;
  --md-typeset-a-color: var(--md-primary-fg-color);
}
:focus-visible { outline: 2px solid #4051b5; }
.md-skip:focus { position: static; }
@media screen and (max-width: 76em) { .md-nav { display: none; } }
""".lstrip(),
        encoding="utf-8",
    )
    (assets / "pixel.svg").write_text(
        '<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1"></svg>\n',
        encoding="utf-8",
    )
    search_dir = root / "search"
    search_dir.mkdir(parents=True, exist_ok=True)
    (search_dir / "search_index.json").write_text(
        '{"config":{},"docs":[{"location":"docs/evidence/","title":"Evidence boundary","text":"historical evidence boundary"}],"index":{}}\n',
        encoding="utf-8",
    )

    journey_pages = {
        "docs/documentation/journeys/operate/index.html": "Operate",
        "docs/documentation/journeys/use-o3k/index.html": "Use O3K",
        "docs/documentation/journeys/contribute/index.html": "Contribute",
        "docs/documentation/journeys/build-service/index.html": "Build a service",
        "docs/documentation/journeys/review/index.html": "Review authority",
        "docs/documentation/journeys/agent/index.html": "Agent / LLM",
    }
    concept_pages = {
        "docs/concepts/index.html": "Concepts and architecture",
        "docs/concepts/cloud-os-and-cloud-kernel/index.html": "Cloud OS and Cloud Kernel",
        "docs/concepts/iam-and-keystone-boundary/index.html": "IAM and Keystone compatibility boundary",
        "docs/concepts/authority-modes/index.html": "Authority modes",
        "docs/concepts/profiles-and-evidence/index.html": "Profiles and evidence posture",
        "docs/concepts/service-catalog-and-composability/index.html": "Service catalog and composability",
        "docs/concepts/cloud-kernel-reuse-invariants/index.html": "Cloud Kernel reuse invariants",
    }

    nav_targets = [
        ("index.html", "Home"),
        *[(rel, title) for rel, title in journey_pages.items()],
        *[(rel, title) for rel, title in concept_pages.items()],
        ("docs/specs/", "Specification collection"),
        ("docs/contracts/", "Contract governance"),
        ("docs/compatibility/", "Compatibility profiles"),
        ("docs/adr/", "ADR index"),
        ("AGENTS/", "Agent contract"),
        ("docs/NORMATIVE_SOURCES/", "Normative source ownership"),
        ("docs/", "Repository documentation map"),
    ]

    def page_html(title: str, content: str, depth: int, rel_prefix: str) -> str:
        prefix = "../" * depth
        nav_html = "".join(
            f'<a href="{prefix}{target}">{label}</a>'
            for target, label in nav_targets
        )
        return f"""<!doctype html>
<html lang="en">
<head>
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title>
<link rel="stylesheet" href="{prefix}assets/main.css">
</head>
<body>
<a class="md-skip" href="#main">Skip to content</a>
<header><nav class="md-nav" aria-label="Primary">{nav_html}</nav></header>
<input type="checkbox" id="__drawer" class="md-toggle" aria-label="Toggle navigation">
<label for="__drawer">Menu</label>
<main id="main"><article class="md-content__inner md-typeset"><h1>{title}</h1>{content}</article></main>
<footer><p>Non-normative projection.</p></footer>
</body>
</html>
"""

    required_personas_text = (
        "Operator / admin, Deployer / SRE, Tenant / cloud user, "
        "API / Terraform / OpenStack compatibility user, Contributor, "
        "Service developer, Architect / security reviewer, Agent / LLM"
    )
    legend_text = "Normative Governance/process Explanatory Evidence Historical"
    links_text = " ".join(
        f'<a href="{target}">{target}</a>' for target in sorted(REQUIRED_JOURNEYS)
    )
    home_content = (
        f'<p>{required_personas_text}</p><p>{legend_text}</p>'
        f'<img src="assets/pixel.svg" alt="O3K">'
        f'{links_text}'
        '<a href="AGENTS/">AGENTS.md</a>'
        '<a href="docs/NORMATIVE_SOURCES/">docs/NORMATIVE_SOURCES.md</a>'
        '<a href="docs/">docs/README.md</a>'
        '<a href="docs/concepts/">docs/concepts/README.md</a>'
        '<a href="docs/specs/">docs/specs/index.md</a>'
    )
    (root / "index.html").write_text(
        page_html("O3K documentation", home_content, 0, ""), encoding="utf-8"
    )
    for rel, title in journey_pages.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        depth = len(pathlib.PurePosixPath(rel).parts) - 1
        prefix = "../" * depth
        content = (
            f'<style>.inline-probe {{ background: url("{prefix}assets/pixel.svg"); }}</style>'
            f'<div style="background: url(\'{prefix}assets/pixel.svg\')"></div>'
            f'<a href="{prefix}AGENTS/">AGENTS.md</a>'
            f'<a href="{prefix}docs/NORMATIVE_SOURCES/">docs/NORMATIVE_SOURCES.md</a>'
        )
        if rel == REVIEW_JOURNEY_TARGET:
            content += (
                f'<a href="{prefix}docs/status/current-state.yaml">current-state</a>'
                f'<a href="{prefix}compatibility/product-profiles.yaml">product-profiles</a>'
                f'<a href="{prefix}docs/specs/">specs</a>'
                f'<a href="{prefix}docs/concepts/">concepts</a>'
            )
        elif rel == OPERATE_JOURNEY_TARGET:
            content += (
                '<div class="admonition warning">'
                '<p class="admonition-title">Profile, lifecycle, and evidence scope</p>'
                "<p>Profile, lifecycle, and evidence scope: o3k-early-access-v1 "
                "has maturity accepted-contract-evidence-pending and evidence state "
                "not-run; v0.4.1-rc.2 is qualification-only and customer deployment "
                "is prohibited. o3k-small-edge-v1 is a frozen hardening target. "
                "Verify the exact artifact, diagnostics and capacity, planned "
                "maintenance, backup, recovery, cleanup, unsupported and "
                "out-of-scope boundaries.</p>"
                f'<p><a href="{prefix}docs/status/current-state.yaml">current-state</a>'
                f'<a href="{prefix}compatibility/product-profiles.yaml">product-profiles</a></p>'
                "</div>"
                "<p>Body prose outside the banner also mentions qualification-only "
                "and not-run.</p>"
            )
            content += "".join(
                f'<a href="{prefix}{target}">{target}</a>'
                for target in sorted(OPERATE_REQUIRED_TARGETS | CLAIM_STATE_TARGETS)
            )
        elif rel == USE_O3K_JOURNEY_TARGET:
            content += (
                f'<a href="{prefix}docs/documentation/journeys/review/">review</a>'
                f'<a href="{prefix}docs/compatibility/">compatibility</a>'
                f'<a href="{prefix}docs/contracts/">contracts</a>'
                f'<a href="{prefix}docs/status/current-state.yaml">current-state</a>'
                f'<a href="{prefix}compatibility/product-profiles.yaml">product-profiles</a>'
                f'<a href="{prefix}compatibility/openstack-targets.yaml">targets</a>'
                f'<a href="{prefix}contracts/iac-openstack-profile-v1.yaml">iac</a>'
                f'<a href="{prefix}docs/operator/EARLY_ACCESS/index.html">early-access</a>'
                f'<a href="{prefix}docs/cirros-walkthrough/index.html">cirros</a>'
                '<div class="admonition warning">'
                '<p class="admonition-title">Profile, lifecycle, and evidence scope</p>'
                "<p>Profile, lifecycle, and evidence scope: o3k-early-access-v1 "
                "has maturity accepted-contract-evidence-pending and evidence state "
                "not-run; v0.4.1-rc.2 is qualification-only and customer deployment "
                "is prohibited. o3k-small-edge-v1 is a frozen hardening target. "
                "Authenticate, check the advertised compatibility profile and "
                "shared-port catalog overrides via installation-generated client "
                "configuration; public API, Terraform, OpenStack, operate and clean "
                "up, unsupported and out-of-scope boundaries.</p>"
                f'<p><a href="{prefix}docs/status/current-state.yaml">current-state</a>'
                f'<a href="{prefix}compatibility/product-profiles.yaml">product-profiles</a></p>'
                "</div>"
                "<p>For OpenStack-style clients on installations using the "
                "shared-port catalog, use the documented client endpoint overrides "
                "in the installer guide.</p>"
                "<p>Body prose outside the banner also mentions qualification-only "
                "and not-run.</p>"
            )
        elif rel == CONTRIBUTE_JOURNEY_TARGET:
            content += "".join(
                f'<a href="{prefix}{target}">{target}</a>'
                for target in sorted(CONTRIBUTOR_REQUIRED_TARGETS)
            )
        elif rel == BUILD_SERVICE_JOURNEY_TARGET:
            service_targets = set(SERVICE_DEVELOPER_REQUIRED_TARGETS)
            for accepted_sources, related_sources in SERVICE_DEVELOPER_INVARIANTS.values():
                service_targets.update(accepted_sources)
                service_targets.update(related_sources)
            content += "".join(
                f'<a href="{prefix}{target}">{target}</a>'
                for target in sorted(service_targets)
            )
            content += "<table><thead><tr>" + "".join(
                f"<th>{header}</th>" for header in SERVICE_DEVELOPER_TABLE_HEADERS
            ) + "</tr></thead><tbody>"
            for invariant, (accepted_sources, related_sources) in sorted(
                SERVICE_DEVELOPER_INVARIANTS.items()
            ):
                accepted_html = " ".join(
                    f'<a href="{prefix}{target}">{target}</a>'
                    for target in accepted_sources
                )
                related_html = " ".join(
                    f'<a href="{prefix}{target}">{target}</a>'
                    for target in related_sources
                ) or "—"
                content += (
                    f"<tr><td>{invariant}</td><td>Check against the owning source</td>"
                    f"<td>{accepted_html}</td><td>{related_html}</td></tr>"
                )
            content += "</tbody></table>"
        elif rel == AGENT_JOURNEY_TARGET:
            content += "".join(
                f'<a href="{prefix}{target}">{target}</a>'
                for target in sorted(AGENT_REQUIRED_TARGETS)
            )
        path.write_text(page_html(title, content, depth, ""), encoding="utf-8")
    for rel, title in concept_pages.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        depth = len(pathlib.PurePosixPath(rel).parts) - 1
        prefix = "../" * depth
        if rel == CONCEPTS_LANDING_TARGET:
            links = "".join(
                f'<a href="{prefix}{concept_rel}">{concept_title}</a>'
                for concept_rel, concept_title in sorted(concept_pages.items())
                if concept_rel != CONCEPTS_LANDING_TARGET
            )
            content = (
                f'<a href="{prefix}docs/NORMATIVE_SOURCES/">NORMATIVE_SOURCES</a>'
                f'<a href="{prefix}docs/status/current-state.yaml">current-state</a>'
                f'<a href="{prefix}compatibility/product-profiles.yaml">product-profiles</a>'
                f'{links}'
            )
        else:
            content = f'<a href="{prefix}docs/NORMATIVE_SOURCES/">NORMATIVE_SOURCES</a>'
        path.write_text(page_html(title, content, depth, ""), encoding="utf-8")

    def write_page(rel: str, title: str, content: str = "") -> None:
        depth = len(pathlib.PurePosixPath(rel).parts) - 1
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(page_html(title, content, depth, ""), encoding="utf-8")

    write_page(
        "docs/concepts/fixture/index.html",
        "Fixture generated page",
        '<a href="../../../AGENTS/">AGENTS.md</a>'
        '<a href="../../NORMATIVE_SOURCES/">docs/NORMATIVE_SOURCES.md</a>',
    )

    for rel, title in {
        "AGENTS/index.html": "AGENTS",
        "docs/NORMATIVE_SOURCES/index.html": "NORMATIVE_SOURCES",
        "docs/adr/index.html": "ADR index",
        "docs/specs/index.html": "Specification collection index",
        "docs/contracts/index.html": "Contract governance",
        "docs/compatibility/index.html": "Compatibility profiles",
        "CONTRIBUTING/index.html": "Contributing",
        "docs/PROJECT_CHARTER/index.html": "Project charter",
        "docs/ARCHITECTURE/index.html": "Architecture",
        "docs/CLEAN_IMPLEMENTATION/index.html": "Clean implementation",
        "docs/TEST_STRATEGY/index.html": "Test strategy",
        "docs/PROVENANCE/index.html": "Provenance",
        "docs/TESTLAB/index.html": "TestLab",
        "docs/STORE/index.html": "Durable store",
        "docs/kubernetes-deployment/index.html": "Kubernetes deployment",
        "docs/measurements/index.html": "Measurements",
        "docs/operator/EARLY_ACCESS/index.html": "Early Access",
        "docs/INSTALLER/index.html": "Installer and packaging",
        "docs/cirros-walkthrough/index.html": "CirrOS public-API walkthrough",
        "docs/operator/INSTALLATION_AND_HEALTH/index.html": "Installation and health",
        "docs/operator/DIAGNOSTICS_AND_CAPACITY/index.html": "Diagnostics and capacity",
        "docs/operations/index.html": "Operations",
        "docs/operations/pp5-host-maintenance/index.html": "PP.5 host maintenance",
        "docs/maintainability/architecture-baseline/index.html": "Architecture baseline",
        "docs/maintainability/governance/index.html": "Governance",
        "docs/decisions/index.html": "Governed decisions",
        "docs/documentation/site/index.html": "Site scaffold and checks",
        "docs/evidence/index.html": "Evidence records boundary",
        "contracts/execution-boundaries/index.html": "Execution boundaries",
        "contracts/controller-protocol-v1/index.html": "Controller protocol",
        "docs/adr/ADR-0165-o3k-cloud-operating-system-and-cloud-kernel/index.html": "ADR-0165",
        "docs/adr/ADR-0166-o3k-iam-and-keystone-compatibility-boundary/index.html": "ADR-0166",
        "docs/adr/ADR-0167-kubernetes-native-control-plane-deployment/index.html": "ADR-0167",
        "docs/adr/ADR-0160-service-topology-and-execution-boundaries/index.html": "ADR-0160",
        "docs/adr/ADR-0173-native-o3k-resource-api-and-resource-model/index.html": "ADR-0173",
        "docs/adr/ADR-0174-service-manifest-and-resource-provider-controller/index.html": "ADR-0174",
        "docs/adr/ADR-0181-canonical-location-identity/index.html": "ADR-0181",
        "docs/adr/ADR-0183-authoritative-metering-and-bounded-usage-aggregation/index.html": "ADR-0183",
        "docs/adr/ADR-0163-product-profiles-and-deployment-posture/index.html": "ADR-0163",
        "docs/specs/SPEC-0020-keystone-trust-catalog-and-auth-context/index.html": "SPEC-0020",
        "docs/specs/SPEC-0021-cross-service-workflows-and-compensation/index.html": "SPEC-0021",
        "docs/specs/SPEC-0024-product-profiles-and-claims/index.html": "SPEC-0024",
        "docs/specs/SPEC-0025-rust-rewrite-and-architecture-convergence/index.html": "SPEC-0025",
        "docs/specs/SPEC-0030-native-o3k-resource-api-v1/index.html": "SPEC-0030",
        "docs/specs/SPEC-0031-service-extension-controller-v1/index.html": "SPEC-0031",
        "docs/specs/SPEC-0038-canonical-location-discovery-v1/index.html": "SPEC-0038",
        "docs/specs/SPEC-0039-edge-to-datacenter-building-block-cloud/index.html": "SPEC-0039",
        "docs/specs/SPEC-0042-durable-audit-v1/index.html": "SPEC-0042",
        "docs/specs/SPEC-0043-native-quota-v1/index.html": "SPEC-0043",
        "docs/specs/SPEC-0046-native-metering-v1/index.html": "SPEC-0046",
        "docs/specs/SPEC-0052-early-access-profile-and-acceptance/index.html": "SPEC-0052",
    }.items():
        if rel in SCOPED_OPERATOR_GUIDE_TARGETS:
            depth = len(pathlib.PurePosixPath(rel).parts) - 1
            prefix = "../" * depth
            content = (
                '<div class="admonition warning">'
                '<p class="admonition-title">Profile, lifecycle, and evidence scope</p>'
                "<p>Profile, lifecycle, and evidence scope: o3k-early-access-v1 "
                "has maturity accepted-contract-evidence-pending and evidence state "
                "not-run; v0.4.1-rc.2 is qualification-only and customer deployment "
                "is prohibited. o3k-small-edge-v1 is a frozen hardening target.</p>"
                f'<p><a href="{prefix}docs/status/current-state.yaml">current-state</a>'
                f'<a href="{prefix}compatibility/product-profiles.yaml">product-profiles</a></p>'
                "</div>"
                "<p>Body prose outside the banner also mentions qualification-only, "
                "not-run, and customer deployment is prohibited.</p>"
                f'<p><a href="{prefix}docs/status/current-state.yaml">current-state</a>'
                f'<a href="{prefix}compatibility/product-profiles.yaml">product-profiles</a></p>'
            )
            write_page(rel, title, content)
        else:
            write_page(rel, title)

    write_page(
        HOME_MAP_TARGET,
        "README",
        "".join(
            f'<a href="../{target}">{target}</a>'
            for target in sorted(REPOSITORY_MAP_REQUIRED_TARGETS)
        ),
    )
    write_page(
        LLM_DEVELOPMENT_TARGET,
        "LLM development",
        '<a href="../../AGENTS/">AGENTS.md</a>'
        '<a href="../../docs/NORMATIVE_SOURCES/">docs/NORMATIVE_SOURCES.md</a>'
        "<p>This page is explanatory and defers to the canonical mandatory "
        "agent contract in AGENTS.md.</p>",
    )
    write_page(
        MAINTAINABILITY_README_TARGET,
        "Maintainability",
        '<a href="governance/index.html">governance.md</a>',
    )
    for rel, title in {
        "docs/prompts/index.html": "Prompt inputs",
        "docs/prompts/p12-iam/index.html": "P12-IAM prompt inputs",
        "docs/prompts/p14/index.html": "P14 prompt inputs",
        "docs/prompts/p15/index.html": "P15 prompt inputs",
    }.items():
        depth = len(pathlib.PurePosixPath(rel).parts) - 1
        prefix = "../" * depth
        write_page(
            rel,
            title,
            f'<a href="{prefix}AGENTS/">AGENTS.md</a>'
            f'<a href="{prefix}docs/NORMATIVE_SOURCES/">docs/NORMATIVE_SOURCES.md</a>'
            "<p>Process/implementation input only; not public standalone "
            "architecture or LLM export payloads.</p>",
        )
    for rel in (
        "docs/status/current-state.yaml",
        "compatibility/product-profiles.yaml",
        "compatibility/openstack-targets.yaml",
        "contracts/iac-openstack-profile-v1.yaml",
        "contracts/core-architecture-boundaries.toml",
        "contracts/cloud-kernel-actions.yaml",
        "contracts/service-manifest-v1.schema.json",
        "contracts/cloud-kernel-services.yaml",
        "contracts/native-quota-v1.schema.json",
        "contracts/native-location-discovery-v1.schema.json",
        "contracts/native-metering-v1.schema.json",
        "docs/maintainability/baselines/module-production-lines.json",
        "docs/maintainability/baselines/p13-4/baseline.json",
        "docs/maintainability/test-script-classification.json",
    ):
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("fixture: true\n", encoding="utf-8")

    generated_warning = (
        "Generated projection of fixture sources. It is not normative authority. "
        "Canonical pointers: AGENTS.md and docs/NORMATIVE_SOURCES.md."
    )

    fixture_sources = {
        "AGENTS.md": "# AGENTS fixture\n\nMandatory agent contract.\n",
        "README.md": "# Fixture README\n\nFixture README body.\n",
        "docs/NORMATIVE_SOURCES.md": (
            "# Fixture normative sources\n\n"
            "| Subject | Source |\n| --- | --- |\n"
            "| Fixture authority | `docs/specs/SPEC-0001-accepted.md` |\n"
        ),
        "docs/concepts/fixture.md": (
            "# Fixture generated page\n\n"
            "Fixture explanatory body with [AGENTS](../../AGENTS.md).\n"
        ),
        "docs/specs/SPEC-0001-accepted.md": (
            "# SPEC-0001 — Accepted fixture specification\n\n"
            "Status: Accepted\n\nSpecification body.\n"
        ),
        "docs/specs/SPEC-0002-proposed.md": (
            "# SPEC-0002 — Proposed fixture specification\n\n"
            "Status: Proposed — not normative until approval\n\nProposed body.\n"
        ),
    }
    for rel, text in fixture_sources.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    write_page("docs/specs/SPEC-0001-accepted/index.html", "SPEC-0001")
    write_page("docs/specs/SPEC-0002-proposed/index.html", "SPEC-0002")
    write_page("repository-README/index.html", "README")

    fixture_manifest = {
        "schema": "o3k.docs-exports-manifest.v1",
        "projection_warning": generated_warning,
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
            "llms_full_max_bytes": 20000,
        },
        "index": {
            "metadata_pages": [],
            "manifest_entries": [
                {
                    "canonical_path": "AGENTS.md",
                    "title": "AGENTS fixture",
                    "audience": ["agent/LLM", "contributor"],
                    "type": "contract",
                    "authority": "governance",
                    "lifecycle": "current",
                    "claim_scope": "current",
                    "domain": ["governance"],
                    "service": ["cloud-kernel"],
                    "related_adrs": [],
                    "related_specs": [],
                    "related_contracts": [],
                    "profile": "all profiles",
                },
                {
                    "canonical_path": "docs/concepts/fixture.md",
                    "title": "Fixture generated page",
                    "audience": ["agent/LLM"],
                    "type": "concept",
                    "authority": "explanatory",
                    "lifecycle": "current",
                    "claim_scope": "current",
                    "domain": ["governance"],
                    "service": ["cloud-kernel"],
                    "related_adrs": [],
                    "related_specs": [],
                    "related_contracts": [],
                    "profile": "fixture",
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
                    "related_adrs": [],
                    "related_specs": [],
                    "related_contracts": [],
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
                    "related_adrs": [],
                    "related_specs": [],
                    "related_contracts": [],
                    "profile": "all profiles",
                },
            ],
        },
        "llms_txt": {
            "entries": [
                "AGENTS.md",
                "docs/concepts/fixture.md",
                "docs/specs/SPEC-0001-accepted.md",
            ]
        },
        "llms_full": {
            "enabled": True,
            "entries": ["docs/concepts/fixture.md"],
        },
    }
    manifest_path = root / "scripts" / "docs" / "exports-manifest.json"
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(
        json.dumps(fixture_manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    module = load_generated_export_module()
    outputs = module.build_outputs(root, manifest_path)
    for name, payload in sorted(outputs.items()):
        if name == "docs-index.json":
            published = payload
        else:
            published = module.rewrite_generated_export_for_published_site(
                name, payload
            )
        (root / name).write_bytes(published)

def run_self_test() -> int:
    with tempfile.TemporaryDirectory(prefix="o3k-check-site-") as tmp:
        base = pathlib.Path(tmp) / "fixture"
        write_fixture(base)

        def collect_fixture(
            site_root: pathlib.Path,
            base_path: str = "/",
        ) -> list[str]:
            return collect_errors(
                site_root,
                base_path,
                repo_root=site_root,
                manifest_path=site_root
                / "scripts"
                / "docs"
                / "exports-manifest.json",
            )

        errors = collect_fixture(base)
        if errors:
            print("self-test fixture unexpectedly failed:", file=sys.stderr)
            for error in errors:
                print(f"  {error}", file=sys.stderr)
            return 1

        # Fixture validation must use the fixture manifest context and remain
        # independent of a mutable repository manifest configuration.
        poison_root = pathlib.Path(tmp) / "poison-repo"
        shutil.copytree(base, poison_root)
        poison_manifest_path = (
            poison_root / "scripts" / "docs" / "exports-manifest.json"
        )
        poison_manifest = json.loads(
            poison_manifest_path.read_text(encoding="utf-8")
        )
        poison_manifest["llms_full"] = {"enabled": False, "entries": []}
        poison_manifest_path.write_text(
            json.dumps(poison_manifest, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        poisoned_default = check_generated_exports(
            base, "/", repo_root=poison_root
        )
        if not poisoned_default:
            raise AssertionError(
                "disabled/empty repository manifest unexpectedly accepted "
                "enabled fixture outputs"
            )
        poison_errors = check_generated_exports(
            base,
            "/",
            repo_root=poison_root,
            manifest_path=base
            / "scripts"
            / "docs"
            / "exports-manifest.json",
        )
        if poison_errors:
            raise AssertionError(
                "fixture generated exports depended on mutable repository "
                f"manifest config: {poison_errors[:5]}"
            )

        def assert_mutation_fails(label: str, mutation, expected_fragment: str) -> None:
            mutated = pathlib.Path(tmp) / f"mutated-{label}"
            shutil.copytree(base, mutated)
            mutation(mutated)
            result = collect_fixture(mutated)
            if not result:
                raise AssertionError(f"mutation did not fail: {label}")
            if not any(expected_fragment in error for error in result):
                raise AssertionError(
                    f"mutation {label} failed without expected message {expected_fragment!r}: {result[:5]}"
                )

        index = pathlib.Path("index.html")

        def replace_in(path: pathlib.Path, old: str, new: str) -> None:
            text = path.read_text(encoding="utf-8")
            assert old in text, (path, old)
            path.write_text(text.replace(old, new, 1), encoding="utf-8")

        def replace_in_article(path: pathlib.Path, old: str, new: str) -> None:
            text = path.read_text(encoding="utf-8")
            assert "<article" in text, (path, "<article>")
            assert "</article>" in text, (path, "</article>")
            start = text.index("<article")
            end = text.index("</article>", start)
            article = text[start:end]
            assert old in article, (path, old)
            path.write_text(
                text[:start] + article.replace(old, new, 1) + text[end:],
                encoding="utf-8",
            )

        def mutate_service_row(
            path: pathlib.Path, label: str, mutator
        ) -> None:
            text = path.read_text(encoding="utf-8")
            row_pattern = re.compile(r"<tr>(.*?)</tr>", re.DOTALL)
            matches = [
                match
                for match in row_pattern.finditer(text)
                if f"<td>{label}</td>" in match.group(1)
            ]
            assert len(matches) == 1, (path, label, len(matches))
            match = matches[0]
            cells = re.findall(r"<td>(.*?)</td>", match.group(1), re.DOTALL)
            assert len(cells) == 4, (path, label, cells)
            cells = mutator(cells)
            assert isinstance(cells, list) and len(cells) == 4
            new_row = "<tr>" + "".join(f"<td>{cell}</td>" for cell in cells) + "</tr>"
            path.write_text(
                text[: match.start()] + new_row + text[match.end() :],
                encoding="utf-8",
            )

        root_relative_valid = pathlib.Path(tmp) / "root-relative-valid"
        shutil.copytree(base, root_relative_valid)
        (root_relative_valid / "assets/imported.css").write_text(
            ".imported { color: inherit; }\n", encoding="utf-8"
        )
        (root_relative_valid / "assets/space pixel.svg").write_text(
            '<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1"></svg>\n',
            encoding="utf-8",
        )
        (root_relative_valid / "assets/main.css").open(
            "a", encoding="utf-8"
        ).write(
            '\n@import "/assets/imported.css";\n'
            '\n@import "DATA:text/css,.imported { color: inherit; }";\n'
            '\n@import "data:text/css,.imported-lower { color: inherit; }";\n'
            '\n.root-probe { background: url("/assets/pixel.svg"); }\n'
            '\n.escaped-space { background: url(space\\ pixel.svg); }\n'
            '\n.data-probe { background: url("DATA:image/png;base64,AAAA"); }\n'
            '\n.data-probe-lower { background: url("data:image/png;base64,AAAA"); }\n'
            '\n.data-image-set { background-image: image-set("DATA:image/png;base64,AAAA" 1x); }\n'
            '\n.local-image-set { background-image: image-set("pixel.svg" 1x); }\n'
            '\n.local-var-image-set { --img: image-set("pixel.svg" 1x); '
            'background-image: image-set(var(--img, "pixel.svg") 1x); }\n'
            '\n.local-custom-prop-image-set { --asset: "pixel.svg"; --alias: var(--asset); '
            'background-image: image-set(var(--alias) 1x); }\n'
            '\n.local-comment-token-image-set { --asset: /* comment */ "pixel.svg"; '
            'background-image: image-set(var(--asset) 1x); }\n'
            '\n.local-cross-fade { background-image: '
            'cross-fade("pixel.svg" 50%, url(pixel.svg) 50%); }\n'
        )
        replace_in(
            root_relative_valid / index,
            "</head>",
            '<style>.root-inline { background: url("/assets/pixel.svg"); }</style></head>',
        )
        replace_in(
            root_relative_valid / index,
            "</main>",
            '<div style="background:url(\'/assets/pixel.svg\')"></div>'
            '<img src="assets/pixel.svg" '
            'srcset="DATA:image/png;base64,AAAA 1x, assets/pixel.svg 2x" '
            'alt="mixed srcset">'
            '<svg aria-hidden="true"><defs><linearGradient id="g">'
            '</linearGradient></defs><rect width="1" height="1" '
            'fill="currentColor" stroke="url(#g)" '
            'filter="url(assets/pixel.svg#f)"></rect></svg></main>',
        )
        errors = collect_fixture(root_relative_valid)
        if errors:
            raise AssertionError(
                f"root-relative local CSS references unexpectedly failed: {errors[:5]}"
            )

        cross_file_valid = pathlib.Path(tmp) / "cross-file-valid"
        shutil.copytree(base, cross_file_valid)
        (cross_file_valid / "assets/main.css").open("a", encoding="utf-8").write(
            '\n:root { --cross-file-asset: "pixel.svg"; }\n'
        )
        replace_in(
            cross_file_valid / index,
            "</main>",
            '<div style="background-image: image-set(var(--cross-file-asset) 1x)"></div></main>',
        )
        errors = collect_fixture(cross_file_valid)
        if errors:
            raise AssertionError(
                f"cross-file local CSS custom-property reference unexpectedly failed: {errors[:5]}"
            )

        base_path_valid = pathlib.Path(tmp) / "base-path-valid"
        shutil.copytree(base, base_path_valid)
        (base_path_valid / "assets/imported.css").write_text(
            ".imported { color: inherit; }\n", encoding="utf-8"
        )
        (base_path_valid / "assets/main.css").open("a", encoding="utf-8").write(
            '\n@import "/docs-test/assets/imported.css";\n'
            '\n.base-path-probe { background: url("/docs-test/assets/pixel.svg"); }\n'
        )
        replace_in(
            base_path_valid / index,
            "</head>",
            '<style>.base-path-inline { background: url("/docs-test/assets/pixel.svg"); }</style></head>',
        )
        replace_in(
            base_path_valid / index,
            "</main>",
            '<a href="/docs-test/AGENTS/index.html">agents</a>'
            '<img src="/docs-test/assets/pixel.svg" alt="root">'
            '<div style="background:url(\'/docs-test/assets/pixel.svg\')"></div></main>',
        )
        errors = collect_fixture(base_path_valid, "/docs-test/")
        if errors:
            raise AssertionError(
                f"base-path root-relative CSS/HTML references unexpectedly failed: {errors[:5]}"
            )
        errors = collect_fixture(base_path_valid, "/docs%2Dtest/")
        if errors:
            raise AssertionError(
                f"percent-encoded base-path containment unexpectedly failed: {errors[:5]}"
            )

        encoded_utf8_base = pathlib.Path(tmp) / "base-path-encoded-utf8"
        shutil.copytree(base, encoded_utf8_base)
        (encoded_utf8_base / "assets/main.css").open("a", encoding="utf-8").write(
            '\n.encoded-utf8 { background: url("/docs/%C3%A9/assets/pixel.svg"); }\n'
        )
        replace_in(
            encoded_utf8_base / index,
            "</main>",
            '<img src="/docs/%C3%A9/assets/pixel.svg" alt="encoded utf8 base"></main>',
        )
        errors = collect_fixture(encoded_utf8_base, "/docs/%C3%A9/")
        if errors:
            raise AssertionError(
                f"encoded UTF-8 base-path containment unexpectedly failed: {errors[:5]}"
            )

        base_path_outside = pathlib.Path(tmp) / "base-path-outside"
        shutil.copytree(base, base_path_outside)
        (base_path_outside / "assets/main.css").open(
            "a", encoding="utf-8"
        ).write('\n.outside-base { background: url("/assets/pixel.svg"); }\n')
        errors = collect_fixture(base_path_outside, "/docs-test/")
        if not any("CSS resource escapes site root" in error for error in errors):
            raise AssertionError(
                "root-relative CSS reference outside configured base path did not fail: "
                f"{errors[:5]}"
            )

        for label, snippet, fragment in (
            (
                "link",
                '<a href="/AGENTS/index.html">outside-base</a>',
                "broken local link",
            ),
            (
                "resource",
                '<img src="/assets/pixel.svg" alt="outside-base">',
                "broken local resource",
            ),
        ):
            outside_html = pathlib.Path(tmp) / f"base-path-outside-html-{label}"
            shutil.copytree(base, outside_html)
            replace_in(outside_html / index, "</main>", snippet + "</main>")
            errors = collect_fixture(outside_html, "/docs-test/")
            if not any("outside configured base path" in error for error in errors):
                raise AssertionError(
                    f"root-relative HTML {label} outside configured base path did not fail: "
                    f"{errors[:5]}"
                )
            if not any(fragment in error for error in errors):
                raise AssertionError(
                    f"root-relative HTML {label} rejection lacked {fragment!r}: {errors[:5]}"
                )

        for invalid_base_path in (
            "/../",
            "/docs?x=1/",
            "/docs#fragment/",
            "/docs\\evil/",
            "//docs//",
            "/./",
            "/docs/%2e%2e/",
            "/docs/%ZZ/",
        ):
            errors = collect_fixture(base, invalid_base_path)
            if not any("invalid base path" in error for error in errors):
                raise AssertionError(
                    f"invalid base path {invalid_base_path!r} was not rejected: {errors[:5]}"
                )

        assert_mutation_fails(
            "broken-link",
            lambda root: replace_in(
                root / index, "</main>", '<a href="missing-page.html">broken</a></main>'
            ),
            "broken local link",
        )
        assert_mutation_fails(
            "broken-anchor",
            lambda root: replace_in(
                root / index, "</main>", '<a href="#missing-anchor">broken</a></main>'
            ),
            "broken same-page anchor",
        )
        assert_mutation_fails(
            "missing-alt",
            lambda root: replace_in(
                root / index, ' alt="O3K"', ""
            ),
            "missing alt",
        )
        assert_mutation_fails(
            "missing-skip-link",
            lambda root: replace_in(
                root / index,
                '<a class="md-skip" href="#main">Skip to content</a>',
                "",
            ),
            "missing keyboard skip link",
        )
        assert_mutation_fails(
            "missing-main-landmark",
            lambda root: (
                replace_in(root / index, '<main id="main">', '<div id="main">'),
                replace_in(root / index, "</main>", "</div>"),
            ),
            "missing main landmark",
        )
        assert_mutation_fails(
            "missing-viewport",
            lambda root: replace_in(
                root / index,
                '<meta name="viewport" content="width=device-width,initial-scale=1">',
                "",
            ),
            "missing responsive viewport",
        )
        assert_mutation_fails(
            "low-contrast",
            lambda root: replace_in(
                root / "assets/main.css",
                "--md-default-fg-color: #000000de;",
                "--md-default-fg-color: #ffffff;",
            ),
            "below 4.5:1",
        )
        assert_mutation_fails(
            "remote-resource",
            lambda root: replace_in(
                root / index,
                "</main>",
                '<script src="https://example.com/remote.js"></script></main>',
            ),
            "remote resource reference",
        )
        assert_mutation_fails(
            "remote-css-resource",
            lambda root: (root / "assets/main.css").open("a", encoding="utf-8").write(
                "\n.x { background: url(https://example.com/bg.png); }\n"
            ),
            "remote CSS resource",
        )
        assert_mutation_fails(
            "missing-journey-link",
            lambda root: replace_in_article(
                root / index,
                'href="docs/documentation/journeys/operate/index.html"',
                'href="docs/documentation/journeys/contribute/index.html"',
            ),
            "missing persona journey link",
        )
        assert_mutation_fails(
            "missing-concepts-home-link",
            lambda root: replace_in_article(
                root / index, 'href="docs/concepts/"', 'href="docs/"'
            ),
            "site home missing concepts/architecture journey link",
        )
        assert_mutation_fails(
            "missing-spec-index-home-link",
            lambda root: replace_in_article(
                root / index, 'href="docs/specs/"', 'href="docs/"'
            ),
            "site home missing specification index link",
        )
        assert_mutation_fails(
            "missing-concept-page",
            lambda root: (
                root / "docs/concepts/authority-modes/index.html"
            ).unlink(),
            "missing concepts/architecture page",
        )
        assert_mutation_fails(
            "missing-reviewer-claim-state",
            lambda root: replace_in_article(
                root / "docs/documentation/journeys/review/index.html",
                'href="../../../../docs/status/current-state.yaml"',
                'href="../../../../compatibility/product-profiles.yaml"',
            ),
            "reviewer journey missing governed claim-state link",
        )
        assert_mutation_fails(
            "missing-reviewer-spec-index",
            lambda root: replace_in_article(
                root / "docs/documentation/journeys/review/index.html",
                'href="../../../../docs/specs/"',
                'href="../../../../AGENTS/"',
            ),
            "reviewer journey missing specification index link",
        )
        assert_mutation_fails(
            "missing-reviewer-concepts-landing",
            lambda root: replace_in_article(
                root / "docs/documentation/journeys/review/index.html",
                'href="../../../../docs/concepts/"',
                'href="../../../../AGENTS/"',
            ),
            "reviewer journey missing concepts landing link",
        )
        assert_mutation_fails(
            "missing-use-o3k-review-fallback",
            lambda root: replace_in_article(
                root / "docs/documentation/journeys/use-o3k/index.html",
                'href="../../../../docs/documentation/journeys/review/"',
                'href="../../../../AGENTS/"',
            ),
            "use-o3k journey missing Reviewer/contracts fallback link",
        )
        assert_mutation_fails(
            "missing-use-o3k-compat-target",
            lambda root: replace_in_article(
                root / "docs/documentation/journeys/use-o3k/index.html",
                'href="../../../../compatibility/openstack-targets.yaml"',
                'href="../../../../docs/compatibility/"',
            ),
            "use-o3k journey missing compatibility/contract target(s)",
        )
        assert_mutation_fails(
            "missing-operate-claim-state",
            lambda root: replace_in_article(
                root / "docs/documentation/journeys/operate/index.html",
                'href="../../../../docs/status/current-state.yaml"',
                'href="../../../../compatibility/product-profiles.yaml"',
            ),
            "journey docs/documentation/journeys/operate/index.html profile-scope warning admonition missing governed claim-state link(s): docs/status/current-state.yaml",
        )
        assert_mutation_fails(
            "missing-operate-guide-target",
            lambda root: replace_in_article(
                root / "docs/documentation/journeys/operate/index.html",
                'href="../../../../docs/operator/EARLY_ACCESS/index.html"',
                'href="../../../../docs/operations/pp5-host-maintenance/index.html"',
            ),
            "operate journey missing required operator guide target(s): docs/operator/EARLY_ACCESS/index.html",
        )
        assert_mutation_fails(
            "unscoped-operate-profile-banner",
            lambda root: replace_in_article(
                root / "docs/documentation/journeys/operate/index.html",
                "qualification-only",
                "qualification candidate",
            ),
            "journey docs/documentation/journeys/operate/index.html missing profile/lifecycle/evidence scope marker 'qualification-only'",
        )
        assert_mutation_fails(
            "unscoped-operator-guide-banner",
            lambda root: replace_in_article(
                root / "docs/operator/INSTALLATION_AND_HEALTH/index.html",
                "customer deployment is prohibited",
                "customer deployment is limited",
            ),
            "operator guide docs/operator/INSTALLATION_AND_HEALTH/index.html missing profile/lifecycle/evidence scope marker 'customer deployment is prohibited'",
        )
        assert_mutation_fails(
            "missing-operator-guide-claim-state",
            lambda root: replace_in_article(
                root / "docs/INSTALLER/index.html",
                'href="../../docs/status/current-state.yaml"',
                'href="../../compatibility/product-profiles.yaml"',
            ),
            "operator guide docs/INSTALLER/index.html profile-scope warning admonition missing governed claim-state link(s): docs/status/current-state.yaml",
        )
        assert_mutation_fails(
            "unscoped-early-access-guide-banner",
            lambda root: replace_in_article(
                root / "docs/operator/EARLY_ACCESS/index.html",
                "qualification-only",
                "qualification candidate",
            ),
            "operator guide docs/operator/EARLY_ACCESS/index.html missing profile/lifecycle/evidence scope marker 'qualification-only'",
        )
        assert_mutation_fails(
            "missing-early-access-guide-claim-state",
            lambda root: replace_in_article(
                root / "docs/operator/EARLY_ACCESS/index.html",
                'href="../../../docs/status/current-state.yaml"',
                'href="../../../compatibility/product-profiles.yaml"',
            ),
            "operator guide docs/operator/EARLY_ACCESS/index.html profile-scope warning admonition missing governed claim-state link(s): docs/status/current-state.yaml",
        )
        assert_mutation_fails(
            "unscoped-diagnostics-guide-banner",
            lambda root: replace_in_article(
                root / "docs/operator/DIAGNOSTICS_AND_CAPACITY/index.html",
                "not-run",
                "not-executed",
            ),
            "operator guide docs/operator/DIAGNOSTICS_AND_CAPACITY/index.html missing profile/lifecycle/evidence scope marker 'not-run'",
        )
        assert_mutation_fails(
            "missing-diagnostics-guide-claim-state",
            lambda root: replace_in_article(
                root / "docs/operator/DIAGNOSTICS_AND_CAPACITY/index.html",
                'href="../../../docs/status/current-state.yaml"',
                'href="../../../compatibility/product-profiles.yaml"',
            ),
            "operator guide docs/operator/DIAGNOSTICS_AND_CAPACITY/index.html profile-scope warning admonition missing governed claim-state link(s): docs/status/current-state.yaml",
        )
        assert_mutation_fails(
            "historical-shared-port-override-mislabel",
            lambda root: replace_in_article(
                root / "docs/documentation/journeys/use-o3k/index.html",
                "For OpenStack-style clients on installations using the shared-port catalog",
                "For OpenStack-style clients on historical shared-port TestLab installations",
            ),
            "journey docs/documentation/journeys/use-o3k/index.html contains forbidden mislabeled marker 'historical shared-port testlab'",
        )
        assert_mutation_fails(
            "missing-use-o3k-tenant-guide-target",
            lambda root: replace_in_article(
                root / "docs/documentation/journeys/use-o3k/index.html",
                'href="../../../../docs/cirros-walkthrough/index.html"',
                'href="../../../../docs/operator/EARLY_ACCESS/index.html"',
            ),
            "use-o3k journey missing required tenant/compatibility guide target(s): docs/cirros-walkthrough/index.html",
        )
        assert_mutation_fails(
            "unscoped-use-o3k-profile-banner",
            lambda root: replace_in_article(
                root / "docs/documentation/journeys/use-o3k/index.html",
                "customer deployment is prohibited",
                "customer deployment is limited",
            ),
            "journey docs/documentation/journeys/use-o3k/index.html missing profile/lifecycle/evidence scope marker 'customer deployment is prohibited'",
        )
        assert_mutation_fails(
            "missing-contributor-canonical-target",
            lambda root: replace_in_article(
                root / "docs/documentation/journeys/contribute/index.html",
                'href="../../../../docs/PROJECT_CHARTER/index.html"',
                'href="../../../../AGENTS/index.html"',
            ),
            "contributor journey missing canonical rules/checks/contracts target(s): docs/PROJECT_CHARTER/index.html",
        )
        def remove_anchor_from_cell(
            cells: list[str], cell_index: int, fragment: str
        ) -> list[str]:
            pattern = re.compile(
                r'<a\b[^>]*href="[^"]*'
                + re.escape(fragment)
                + r'[^"]*"[^>]*>.*?</a>'
            )
            replaced = 0
            for _ in range(len(pattern.findall(cells[cell_index]))):
                cells[cell_index], count = pattern.subn("", cells[cell_index], count=1)
                replaced += count
            assert replaced >= 1, (cells, cell_index, fragment)
            return cells

        assert_mutation_fails(
            "missing-service-developer-invariant-source",
            lambda root: mutate_service_row(
                root / "docs/documentation/journeys/build-service/index.html",
                "Metering / usage",
                lambda cells: remove_anchor_from_cell(
                    cells, 2, "contracts/native-metering-v1.schema.json"
                ),
            ),
            "service-developer checklist invariant 'Metering / usage' missing accepted source link(s) in its own row: contracts/native-metering-v1.schema.json",
        )
        assert_mutation_fails(
            "strip-all-source-links-from-service-row",
            lambda root: mutate_service_row(
                root / "docs/documentation/journeys/build-service/index.html",
                "Compensation / reconciliation",
                lambda cells: [
                    re.sub(r"<a\b[^>]*>.*?</a>", "", cell, flags=re.DOTALL)
                    for cell in cells
                ],
            ),
            "service-developer checklist invariant 'Compensation / reconciliation' missing accepted source link(s) in its own row",
        )
        assert_mutation_fails(
            "missing-service-developer-related-source",
            lambda root: mutate_service_row(
                root / "docs/documentation/journeys/build-service/index.html",
                "Compensation / reconciliation",
                lambda cells: remove_anchor_from_cell(
                    cells, 3, "SPEC-0021-cross-service-workflows-and-compensation"
                ),
            ),
            "service-developer checklist invariant 'Compensation / reconciliation' missing related proposed/status-unconfirmed source link(s) in its own row",
        )
        assert_mutation_fails(
            "proposed-source-in-service-accepted-column",
            lambda root: mutate_service_row(
                root / "docs/documentation/journeys/build-service/index.html",
                "Operations / idempotency",
                lambda cells: (
                    cells[:2]
                    + [
                        cells[2]
                        + " "
                        + re.search(
                            r'<a\b[^>]*href="[^"]*SPEC-0021-cross-service-workflows-and-compensation[^"]*"[^>]*>.*?</a>',
                            cells[3],
                            re.DOTALL,
                        ).group(0)
                    ]
                    + cells[3:]
                ),
            ),
            "service-developer checklist invariant 'Operations / idempotency' places proposed/status-unconfirmed source(s) in accepted column",
        )
        assert_mutation_fails(
            "accepted-source-in-service-related-column",
            lambda root: mutate_service_row(
                root / "docs/documentation/journeys/build-service/index.html",
                "Quota / limit",
                lambda cells: (
                    cells[:2]
                    + [
                        re.sub(
                            r'\s*<a\b[^>]*href="[^"]*SPEC-0043-native-quota-v1[^"]*"[^>]*>.*?</a>',
                            "",
                            cells[2],
                            flags=re.DOTALL,
                        )
                    ]
                    + [
                        cells[3]
                        + " "
                        + re.search(
                            r'<a\b[^>]*href="[^"]*SPEC-0043-native-quota-v1[^"]*"[^>]*>.*?</a>',
                            cells[2],
                            re.DOTALL,
                        ).group(0)
                    ]
                ),
            ),
            "service-developer checklist invariant 'Quota / limit' places accepted source(s) in related proposed/status-unconfirmed column: docs/specs/SPEC-0043-native-quota-v1/index.html",
        )
        assert_mutation_fails(
            "missing-service-developer-invariant-label",
            lambda root: replace_in_article(
                root / "docs/documentation/journeys/build-service/index.html",
                "Metering / usage",
                "Usage only",
            ),
            "service-developer journey missing reusable kernel invariant label 'Metering / usage'",
        )
        assert_mutation_fails(
            "service-developer-table-header-mismatch",
            lambda root: replace_in_article(
                root / "docs/documentation/journeys/build-service/index.html",
                "Related proposed or status-unconfirmed source(s)",
                "Related sources",
            ),
            "service-developer checklist table header missing or unexpected",
        )
        assert_mutation_fails(
            "missing-agent-canonical-pointer",
            lambda root: (
                replace_in_article(
                    root / "docs/documentation/journeys/agent/index.html",
                    'href="../../../../AGENTS/index.html"',
                    'href="../../../../docs/NORMATIVE_SOURCES/index.html"',
                ),
                replace_in_article(
                    root / "docs/documentation/journeys/agent/index.html",
                    'href="../../../../AGENTS/"',
                    'href="../../../../docs/NORMATIVE_SOURCES/"',
                ),
            ),
            "agent journey missing canonical pointer/check/contract target(s): AGENTS/index.html",
        )
        assert_mutation_fails(
            "missing-llm-development-deference-link",
            lambda root: replace_in_article(
                root / LLM_DEVELOPMENT_TARGET,
                'href="../../AGENTS/"',
                'href="../../docs/NORMATIVE_SOURCES/"',
            ),
            "LLM_DEVELOPMENT page missing canonical deference link(s): AGENTS/index.html",
        )
        assert_mutation_fails(
            "missing-llm-development-deference-marker",
            lambda root: replace_in_article(
                root / LLM_DEVELOPMENT_TARGET,
                "defers to",
                "summarizes",
            ),
            "LLM_DEVELOPMENT page missing deference marker 'defers to'",
        )
        assert_mutation_fails(
            "missing-prompt-input-label",
            lambda root: replace_in_article(
                root / "docs/prompts/p14/index.html",
                "Process/implementation input",
                "Implementation guidance",
            ),
            "prompt input page docs/prompts/p14/index.html missing process/implementation input label",
        )
        assert_mutation_fails(
            "missing-prompt-agents-pointer",
            lambda root: replace_in_article(
                root / "docs/prompts/p14/index.html",
                'href="../../../AGENTS/"',
                'href="../../../docs/NORMATIVE_SOURCES/"',
            ),
            "prompt input page docs/prompts/p14/index.html missing canonical pointer link(s): AGENTS/index.html",
        )
        assert_mutation_fails(
            "missing-prompt-normative-sources-pointer",
            lambda root: replace_in_article(
                root / "docs/prompts/p14/index.html",
                'href="../../../docs/NORMATIVE_SOURCES/"',
                'href="../../../AGENTS/"',
            ),
            "prompt input page docs/prompts/p14/index.html missing canonical pointer link(s): docs/NORMATIVE_SOURCES/index.html",
        )
        assert_mutation_fails(
            "published-prompt-body-page",
            lambda root: (
                (root / "docs/prompts/p14/P14_0_ARCHITECTURE").mkdir(parents=True),
                shutil.copyfile(
                    root / "docs/prompts/p14/index.html",
                    root / "docs/prompts/p14/P14_0_ARCHITECTURE/index.html",
                ),
            ),
            "unexpected prompt body page published: docs/prompts/p14/P14_0_ARCHITECTURE/index.html",
        )
        assert_mutation_fails(
            "search-index-prompt-body-location",
            lambda root: (root / "search" / "search_index.json").write_text(
                '{"config":{},"docs":[{"location":"docs/prompts/p14/P14_0_ARCHITECTURE/","title":"prompt","text":"body"}],"index":{}}\n',
                encoding="utf-8",
            ),
            "offline search index exposes prompt body location: docs/prompts/p14/P14_0_ARCHITECTURE/",
        )
        assert_mutation_fails(
            "published-evidence-page",
            lambda root: (
                (root / "docs/evidence/ISSUE_RAW").mkdir(parents=True),
                shutil.copyfile(
                    root / "docs/evidence/index.html",
                    root / "docs/evidence/ISSUE_RAW/index.html",
                ),
            ),
            "unexpected evidence page published: docs/evidence/ISSUE_RAW/index.html",
        )
        assert_mutation_fails(
            "published-evidence-artifact",
            lambda root: (root / "docs/evidence" / "seeded-raw.log").write_text(
                "seeded raw evidence\n", encoding="utf-8"
            ),
            "unexpected evidence artifact published: docs/evidence/seeded-raw.log",
        )
        def seed_evidence_symlink_directory(root: pathlib.Path) -> None:
            outside = root.parent / "seeded-evidence-outside"
            outside.mkdir(parents=True, exist_ok=True)
            (outside / "raw.log").write_text(
                "seeded raw evidence\n", encoding="utf-8"
            )
            (root / "docs/evidence/raw").symlink_to(
                outside, target_is_directory=True
            )

        assert_mutation_fails(
            "published-evidence-symlink-directory",
            seed_evidence_symlink_directory,
            "unexpected evidence symlink published: docs/evidence/raw",
        )
        assert_mutation_fails(
            "search-index-evidence-location",
            lambda root: (root / "search" / "search_index.json").write_text(
                '{"config":{},"docs":[{"location":"docs/evidence/ISSUE_RAW/","title":"raw","text":"raw"}],"index":{}}\n',
                encoding="utf-8",
            ),
            "offline search index exposes evidence location: docs/evidence/ISSUE_RAW/",
        )
        assert_mutation_fails(
            "invalid-search-index-json",
            lambda root: (root / "search" / "search_index.json").write_text(
                "{not-json\n", encoding="utf-8"
            ),
            "invalid offline search index",
        )
        assert_mutation_fails(
            "missing-repository-map-discoverability",
            lambda root: replace_in_article(
                root / "docs/index.html",
                'href="../docs/PROVENANCE/index.html"',
                'href="../docs/NORMATIVE_SOURCES/index.html"',
            ),
            "repository documentation map missing discoverability target(s): docs/PROVENANCE/index.html",
        )
        assert_mutation_fails(
            "missing-repository-map-journey-target",
            lambda root: replace_in_article(
                root / "docs/index.html",
                'href="../docs/documentation/journeys/agent/index.html"',
                'href="../docs/NORMATIVE_SOURCES/index.html"',
            ),
            "repository documentation map missing discoverability target(s): docs/documentation/journeys/agent/index.html",
        )
        assert_mutation_fails(
            "missing-maintainability-governance-link",
            lambda root: replace_in_article(
                root / MAINTAINABILITY_README_TARGET,
                'href="governance/index.html"',
                'href="index.html"',
            ),
            "maintainability README page missing contents link to docs/maintainability/governance/index.html",
        )
        assert_mutation_fails(
            "concepts-page-without-authority",
            lambda root: replace_in_article(
                root / "docs/concepts/cloud-os-and-cloud-kernel/index.html",
                'href="../../../docs/NORMATIVE_SOURCES/"',
                'href="../../../docs/concepts/"',
            ),
            "has no link to an accepted authority or governed claim-state record",
        )
        assert_mutation_fails(
            "missing-persona-label",
            lambda root: replace_in_article(
                root / index, "Deployer / SRE", "Deployers"
            ),
            "missing persona label",
        )
        assert_mutation_fails(
            "missing-authority-pointer",
            lambda root: replace_in_article(
                root / index, 'href="AGENTS/"', 'href="docs/NORMATIVE_SOURCES/"'
            ),
            "missing authority pointer",
        )
        assert_mutation_fails(
            "missing-responsive-css",
            lambda root: replace_in(
                root / "assets/main.css",
                "@media screen and (max-width: 76em) { .md-nav { display: none; } }",
                "",
            ),
            "no responsive max-width media query",
        )
        assert_mutation_fails(
            "missing-focus-css",
            lambda root: (
                replace_in(
                    root / "assets/main.css",
                    ":focus-visible { outline: 2px solid #4051b5; }",
                    "",
                ),
                replace_in(
                    root / "assets/main.css",
                    ".md-skip:focus { position: static; }",
                    "",
                ),
            ),
            "keyboard focus styling",
        )
        assert_mutation_fails(
            "css-import-escape",
            lambda root: (
                (root.parent / "outside.css").write_text(
                    "@import \"../../outside.css\";\n", encoding="utf-8"
                ),
                (root / "assets/main.css").open("a", encoding="utf-8").write(
                    '\n@import "../../outside.css";\n'
                ),
            ),
            "CSS @import escapes site root",
        )
        assert_mutation_fails(
            "css-url-escape",
            lambda root: (
                (root.parent / "outside.png").write_bytes(b"not-a-png"),
                (root / "assets/main.css").open("a", encoding="utf-8").write(
                    '\n.x { background: url("../../outside.png"); }\n'
                ),
            ),
            "CSS resource escapes site root",
        )
        assert_mutation_fails(
            "css-import-quoted-whitespace-escape",
            lambda root: (root / "assets/main.css").open("a", encoding="utf-8").write(
                '\n@import " ../../outside-quoted.css";\n'
            ),
            "CSS @import escapes site root",
        )
        assert_mutation_fails(
            "inline-style-remote-import",
            lambda root: replace_in(
                root / index,
                "</head>",
                '<style>@import "https://example.com/x.css";</style></head>',
            ),
            "remote inline-style @import",
        )
        assert_mutation_fails(
            "inline-style-url-escape",
            lambda root: replace_in(
                root / index,
                "</head>",
                '<style>.x { background: url("../../outside-inline.png"); }</style></head>',
            ),
            "inline-style resource escapes site root",
        )
        assert_mutation_fails(
            "inline-style-import-escape",
            lambda root: replace_in(
                root / index,
                "</head>",
                '<style>@import " ../../outside-inline.css";</style></head>',
            ),
            "inline-style @import escapes site root",
        )
        assert_mutation_fails(
            "nested-inline-style-import-escape",
            lambda root: replace_in(
                root
                / "docs/documentation/journeys/operate/index.html",
                "</head>",
                '<style>@import " ../../../../../../outside-nested.css";</style></head>',
            ),
            "inline-style @import escapes site root",
        )
        assert_mutation_fails(
            "style-attribute-url-escape",
            lambda root: replace_in(
                root / index,
                "</main>",
                '<div style="background:url(../../outside-attribute.png)"></div></main>',
            ),
            "style-attribute resource escapes site root",
        )
        assert_mutation_fails(
            "style-attribute-remote-import",
            lambda root: replace_in(
                root / index,
                "</main>",
                '<div style="@import \'https://example.com/x.css\';"></div></main>',
            ),
            "remote style-attribute @import",
        )
        for label, snippet, expected in (
            (
                "css-image-set-remote",
                '\n.x { background-image: image-set("https://example.com/x.png" 1x); }\n',
                "remote CSS resource",
            ),
            (
                "css-image-set-uppercase-remote",
                '\n.x { background-image: IMAGE-SET("https://example.com/x.png" 1x); }\n',
                "remote CSS resource",
            ),
            (
                "css-webkit-image-set-remote",
                '\n.x { background-image: -webkit-image-set("https://example.com/x.png" 1x); }\n',
                "remote CSS resource",
            ),
            (
                "css-cross-fade-remote",
                '\n.x { background-image: cross-fade("https://example.com/x.png" 50%, url(pixel.svg) 50%); }\n',
                "remote CSS resource",
            ),
            (
                "css-image-set-missing-local",
                '\n.x { background-image: image-set("missing.png" 1x); }\n',
                "missing local CSS resource",
            ),
            (
                "css-image-set-custom-property-missing-local",
                '\n.x { --img: image-set("missing.png" 1x); background-image: var(--img); }\n',
                "missing local CSS resource",
            ),
            (
                "css-image-set-var-fallback-remote",
                '\n.x { background-image: image-set(var(--unused, "https://example.com/nested.png") 1x); }\n',
                "remote CSS resource",
            ),
            (
                "css-image-set-custom-property-string-remote",
                '\n.x { --asset: "https://example.com/x.png"; background-image: image-set(var(--asset) 1x); }\n',
                "remote CSS resource",
            ),
            (
                "css-image-set-custom-property-string-missing-local",
                '\n.x { --asset: "missing.png"; background-image: image-set(var(--asset) 1x); }\n',
                "missing local CSS resource",
            ),
            (
                "css-image-set-nested-custom-property-string-remote",
                '\n.x { --asset: "https://example.com/nested.png"; --alias: var(--asset); background-image: image-set(var(--alias) 1x); }\n',
                "remote CSS resource",
            ),
            (
                "css-cross-fade-nested-image-remote",
                '\n.x { background-image: cross-fade(image("https://example.com/nested.png") 50%, url(pixel.svg) 50%); }\n',
                "remote CSS resource",
            ),
            (
                "css-custom-property-duplicate-selector-remote",
                '\n.a { --asset: "https://example.com/x.png"; background-image: image-set(var(--asset) 1x); }\n'
                '.b { --asset: "pixel.svg"; }\n',
                "remote CSS resource",
            ),
            (
                "css-custom-property-long-chain-remote",
                '\n.chain { --a0: var(--a1); --a1: var(--a2); --a2: var(--a3); '
                '--a3: var(--a4); --a4: var(--a5); --a5: var(--a6); '
                '--a6: var(--a7); --a7: var(--a8); --a8: var(--a9); '
                '--a9: "https://example.com/x.png"; '
                'background-image: image-set(var(--a0) 1x); }\n',
                "remote CSS resource",
            ),
            (
                "css-custom-property-cycle",
                '\n.cycle { --a: var(--b); --b: var(--a); '
                'background-image: image-set(var(--a) 1x); }\n',
                "cyclic CSS custom property",
            ),
            (
                "css-custom-property-unresolved",
                '\n.missing { background-image: image-set(var(--missing) 1x); }\n',
                "unresolved CSS custom property",
            ),
            (
                "css-custom-property-comment-only",
                '\n.x { --a: /**/; background-image: image-set(var(--a) 1x); }\n',
                "empty CSS custom property",
            ),
        ):
            assert_mutation_fails(
                label,
                lambda root, snippet=snippet: (root / "assets/main.css").open(
                    "a", encoding="utf-8"
                ).write(snippet),
                expected,
            )
        assert_mutation_fails(
            "cross-file-custom-property-inline-style-remote",
            lambda root: (
                (root / "assets/main.css").open("a", encoding="utf-8").write(
                    '\n:root { --asset: "https://example.com/x.png"; }\n'
                ),
                replace_in(
                    root / index,
                    "</main>",
                    '<div style="background-image: image-set(var(--asset) 1x)"></div></main>',
                ),
            ),
            "remote style-attribute resource",
        )
        assert_mutation_fails(
            "css-custom-property-nesting-limit",
            lambda root: (root / "assets/main.css").open("a", encoding="utf-8").write(
                "\n.limit { "
                + " ".join(
                    f"--p{index}: var(--p{index + 1});" for index in range(70)
                )
                + ' --p70: "https://example.com/x.png"; '
                "background-image: image-set(var(--p0) 1x); }\n"
            ),
            "CSS custom property nesting limit exceeded",
        )
        for srcset_label, data_scheme in (
            ("mixed-srcset-uppercase-data-remote", "DATA:"),
            ("mixed-srcset-lowercase-data-remote", "data:"),
        ):
            assert_mutation_fails(
                srcset_label,
                lambda root, data_scheme=data_scheme: replace_in(
                    root / index,
                    'src="assets/pixel.svg"',
                    'src="assets/pixel.svg" srcset="'
                    f'{data_scheme}image/png;base64,AAAA 1x, https://example.com/x.png 2x"',
                ),
                "remote resource reference in <img srcset>",
            )
        resource_surface_mutations = (
            (
                "link-canonical-stylesheet-remote",
                lambda root: replace_in(
                    root / index,
                    "</head>",
                    '<link rel="canonical stylesheet" '
                    'href="https://example.com/evil.css"></head>',
                ),
                "remote resource reference in <link href>",
            ),
            (
                "link-canonical-preload-remote",
                lambda root: replace_in(
                    root / index,
                    "</head>",
                    '<link rel="canonical preload" as="image" '
                    'href="https://example.com/evil.png"></head>',
                ),
                "remote resource reference in <link href>",
            ),
            (
                "base-href-remote",
                lambda root: replace_in(
                    root / index,
                    "</head>",
                    '<base href="https://example.com/"></head>',
                ),
                "HTML <base href> is not allowed",
            ),
            (
                "link-imagesrcset-remote",
                lambda root: replace_in(
                    root / index,
                    "</head>",
                    '<link rel="preload" as="image" '
                    'imagesrcset="https://example.com/evil.png 1x" '
                    'imagesizes="100vw"></head>',
                ),
                "remote resource reference in <link imagesrcset>",
            ),
            (
                "iframe-srcdoc-remote",
                lambda root: replace_in(
                    root / index,
                    "</main>",
                    '<iframe srcdoc="&lt;img src=&quot;https://example.com/evil.png&quot;&gt;">'
                    "</iframe></main>",
                ),
                "HTML <iframe srcdoc> is not allowed",
            ),
            (
                "meta-refresh-remote",
                lambda root: replace_in(
                    root / index,
                    "</head>",
                    '<meta http-equiv="refresh" content="0;url=https://example.com/evil">'
                    "</head>",
                ),
                "HTML meta refresh is not allowed",
            ),
            (
                "form-action-remote",
                lambda root: replace_in(
                    root / index,
                    "</main>",
                    '<form action="https://example.com/submit"></form></main>',
                ),
                "remote resource reference in <form action>",
            ),
            (
                "button-formaction-remote",
                lambda root: replace_in(
                    root / index,
                    "</main>",
                    '<button formaction="https://example.com/submit">go</button></main>',
                ),
                "remote resource reference in <button formaction>",
            ),
            (
                "input-formaction-remote",
                lambda root: replace_in(
                    root / index,
                    "</main>",
                    '<input type="submit" formaction="https://example.com/submit"></main>',
                ),
                "remote resource reference in <input formaction>",
            ),
            (
                "object-data-remote",
                lambda root: replace_in(
                    root / index,
                    "</main>",
                    '<object data="https://example.com/evil.swf"></object></main>',
                ),
                "remote resource reference in <object data>",
            ),
            (
                "embed-src-remote",
                lambda root: replace_in(
                    root / index,
                    "</main>",
                    '<embed src="https://example.com/evil.swf"></main>',
                ),
                "remote resource reference in <embed src>",
            ),
            (
                "video-poster-remote",
                lambda root: replace_in(
                    root / index,
                    "</main>",
                    '<video poster="https://example.com/evil.png"></video></main>',
                ),
                "remote resource reference in <video poster>",
            ),
            (
                "anchor-ping-remote",
                lambda root: replace_in(
                    root / index,
                    "</main>",
                    '<a href="AGENTS/" ping="https://example.com/ping">agents</a></main>',
                ),
                "HTML ping attribute is not allowed",
            ),
            (
                "body-background-remote",
                lambda root: replace_in(
                    root / index,
                    "<body>",
                    '<body background="https://example.com/evil.png">',
                ),
                "remote resource reference in <body background>",
            ),
            (
                "thead-background-remote",
                lambda root: replace_in(
                    root / index,
                    "</main>",
                    '<table><thead background="https://example.com/evil.png">'
                    "</thead></table></main>",
                ),
                "remote resource reference in <thead background>",
            ),
            (
                "tbody-background-remote",
                lambda root: replace_in(
                    root / index,
                    "</main>",
                    '<table><tbody background="https://example.com/evil.png">'
                    "</tbody></table></main>",
                ),
                "remote resource reference in <tbody background>",
            ),
            (
                "tfoot-background-remote",
                lambda root: replace_in(
                    root / index,
                    "</main>",
                    '<table><tfoot background="https://example.com/evil.png">'
                    "</tfoot></table></main>",
                ),
                "remote resource reference in <tfoot background>",
            ),
            (
                "svg-linear-gradient-href-remote",
                lambda root: replace_in(
                    root / index,
                    "</main>",
                    '<svg><linearGradient id="g" '
                    'href="https://example.com/paint.svg#g2">'
                    "</linearGradient></svg></main>",
                ),
                "remote resource reference in <lineargradient href>",
            ),
            (
                "svg-pattern-xlink-href-remote",
                lambda root: replace_in(
                    root / index,
                    "</main>",
                    '<svg><pattern id="p" '
                    'xlink:href="https://example.com/paint.svg#p2">'
                    "</pattern></svg></main>",
                ),
                "remote resource reference in <pattern xlink:href>",
            ),
            (
                "svg-animatecolor-href-remote",
                lambda root: replace_in(
                    root / index,
                    "</main>",
                    '<svg><animateColor href="https://example.com/x.svg#g">'
                    "</animateColor></svg></main>",
                ),
                "remote resource reference in <animatecolor href>",
            ),
            (
                "svg-animatecolor-xlink-href-remote",
                lambda root: replace_in(
                    root / index,
                    "</main>",
                    '<svg><animateColor xlink:href="https://example.com/x.svg#g">'
                    "</animateColor></svg></main>",
                ),
                "remote resource reference in <animatecolor xlink:href>",
            ),
        )
        for label, mutation, expected in resource_surface_mutations:
            assert_mutation_fails(label, mutation, expected)
        for svg_attr in (
            "fill",
            "stroke",
            "filter",
            "clip-path",
            "mask",
            "marker-start",
            "marker-mid",
            "marker-end",
            "cursor",
        ):
            assert_mutation_fails(
                f"svg-{svg_attr}-remote",
                lambda root, svg_attr=svg_attr: replace_in(
                    root / index,
                    "</main>",
                    f'<svg><rect width="1" height="1" '
                    f'{svg_attr}="url(https://example.com/paint.svg#g)">'
                    "</rect></svg></main>",
                ),
                f"remote SVG {svg_attr} resource",
            )
        duplicate_attribute_mutations = (
            (
                "duplicate-src-attribute",
                lambda root: replace_in(
                    root / index,
                    'src="assets/pixel.svg"',
                    'src="https://example.com/x.png" src="assets/pixel.svg"',
                ),
            ),
            (
                "duplicate-srcset-attribute",
                lambda root: replace_in(
                    root / index,
                    'src="assets/pixel.svg"',
                    'src="assets/pixel.svg" '
                    'srcset="https://example.com/x.png 1x" srcset="assets/pixel.svg 1x"',
                ),
            ),
            (
                "duplicate-link-href-attribute",
                lambda root: replace_in(
                    root / index,
                    "</head>",
                    '<link rel="stylesheet" '
                    'href="https://example.com/x.css" href="assets/main.css"></head>',
                ),
            ),
            (
                "duplicate-style-attribute-remote-url",
                lambda root: replace_in(
                    root / index,
                    "</main>",
                    '<div style="background: url(https://example.com/x.png)" '
                    'style="background: url(assets/pixel.svg)"></div></main>',
                ),
            ),
            (
                "duplicate-style-attribute-custom-property",
                lambda root: replace_in(
                    root / index,
                    "</main>",
                    "<div style=\"--asset: 'https://example.com/x.png'; "
                    "background-image: image-set(var(--asset) 1x)\" "
                    "style=\"--asset: 'assets/pixel.svg'; "
                    'background-image: image-set(var(--asset) 1x)"></div></main>',
                ),
            ),
            (
                "duplicate-style-attribute-case-insensitive",
                lambda root: replace_in(
                    root / index,
                    "</main>",
                    '<div STYLE="background: url(https://example.com/x.png)" '
                    'style="background: url(assets/pixel.svg)"></div></main>',
                ),
            ),
        )
        for label, mutation in duplicate_attribute_mutations:
            assert_mutation_fails(
                label,
                mutation,
                "duplicate HTML attribute",
            )
        assert_mutation_fails(
            "inline-style-image-set-remote",
            lambda root: replace_in(
                root / index,
                "</head>",
                '<style>.p { background-image: image-set("https://example.com/x.png" 1x); }</style></head>',
            ),
            "remote inline-style resource",
        )
        assert_mutation_fails(
            "inline-style-image-set-missing-local",
            lambda root: replace_in(
                root / index,
                "</head>",
                '<style>.p { background-image: image-set("missing.png" 1x); }</style></head>',
            ),
            "missing local inline-style resource",
        )
        assert_mutation_fails(
            "style-attribute-image-set-remote",
            lambda root: replace_in(
                root / index,
                "</main>",
                "<div style=\"background-image: image-set('https://example.com/x.png' 1x)\"></div></main>",
            ),
            "remote style-attribute resource",
        )
        assert_mutation_fails(
            "style-attribute-image-set-missing-local",
            lambda root: replace_in(
                root / index,
                "</main>",
                "<div style=\"background-image: image-set('missing.png' 1x)\"></div></main>",
            ),
            "missing local style-attribute resource",
        )
        assert_mutation_fails(
            "css-import-remote-apostrophe",
            lambda root: (root / "assets/main.css").open("a", encoding="utf-8").write(
                '\n@import "https://example.com/it\'s.css";\n'
            ),
            "remote CSS @import",
        )
        assert_mutation_fails(
            "css-import-remote-double-quote",
            lambda root: (root / "assets/main.css").open("a", encoding="utf-8").write(
                "\n@import 'https://example.com/it\"s.css';\n"
            ),
            "remote CSS @import",
        )
        assert_mutation_fails(
            "css-url-remote-apostrophe",
            lambda root: (root / "assets/main.css").open("a", encoding="utf-8").write(
                '\n.x { background: url("https://example.com/it\'s.png"); }\n'
            ),
            "remote CSS resource url",
        )
        assert_mutation_fails(
            "css-url-remote-escaped-quote",
            lambda root: (root / "assets/main.css").open("a", encoding="utf-8").write(
                '\n.x { background: url("https://example.com/a\\"b.png"); }\n'
            ),
            "remote CSS resource url",
        )
        assert_mutation_fails(
            "inline-style-url-remote-apostrophe",
            lambda root: replace_in(
                root / index,
                "</head>",
                '<style>.p { background: url("https://example.com/it\'s.png"); }</style></head>',
            ),
            "remote inline-style resource url",
        )
        assert_mutation_fails(
            "css-import-no-space-remote",
            lambda root: (root / "assets/main.css").open("a", encoding="utf-8").write(
                '\n@import"https://example.com/x.css";\n'
            ),
            "remote CSS @import",
        )
        assert_mutation_fails(
            "css-import-comment-remote",
            lambda root: (root / "assets/main.css").open("a", encoding="utf-8").write(
                '\n@import/*x*/"https://example.com/x.css";\n'
            ),
            "remote CSS @import",
        )
        assert_mutation_fails(
            "inline-style-import-comment-remote",
            lambda root: replace_in(
                root / index,
                "</head>",
                '<style>@import/*x*/"https://example.com/x.css";</style></head>',
            ),
            "remote inline-style @import",
        )
        assert_mutation_fails(
            "css-escaped-import-name-remote",
            lambda root: (root / "assets/main.css").open("a", encoding="utf-8").write(
                '\n@\\69 mport "https://example.com/x.css";\n'
            ),
            "remote CSS @import",
        )
        assert_mutation_fails(
            "css-escaped-url-name-remote",
            lambda root: (root / "assets/main.css").open("a", encoding="utf-8").write(
                '\n.x { background: \\75 rl("https://example.com/x.png"); }\n'
            ),
            "remote CSS resource url",
        )
        assert_mutation_fails(
            "inline-style-escaped-url-name-remote",
            lambda root: replace_in(
                root / index,
                "</head>",
                '<style>.p { background: \\75 rl("https://example.com/x.png"); }</style></head>',
            ),
            "remote inline-style resource url",
        )
        assert_mutation_fails(
            "css-import-malformed-unclosed-url",
            lambda root: (root / "assets/main.css").open("a", encoding="utf-8").write(
                '\n@import url("https://example.com/x.css";\n'
            ),
            "malformed CSS @import",
        )
        assert_mutation_fails(
            "css-import-missing-target",
            lambda root: (root / "assets/main.css").open("a", encoding="utf-8").write(
                "\n@import ;\n"
            ),
            "malformed CSS @import",
        )
        assert_mutation_fails(
            "css-url-malformed-unclosed",
            lambda root: (root / "assets/main.css").open("a", encoding="utf-8").write(
                '\n.x { background: url("https://example.com/x.png"; }\n'
            ),
            "malformed CSS url(...)",
        )
        assert_mutation_fails(
            "missing-search-index",
            lambda root: (root / "search" / "search_index.json").unlink(),
            "missing offline search index",
        )
        def drop_generated_index_field(root: pathlib.Path) -> None:
            path = root / "docs-index.json"
            index_data = json.loads(path.read_text(encoding="utf-8"))
            del index_data["entries"][0]["profile"]
            path.write_text(
                json.dumps(index_data, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )

        assert_mutation_fails(
            "generated-export-missing-field",
            drop_generated_index_field,
            "invalid generated DOCS.5 export",
        )

        def seed_forbidden_generated_secret(root: pathlib.Path) -> None:
            path = root / "llms-full.txt"
            path.write_text(
                path.read_text(encoding="utf-8")
                + "\n-----BEGIN PRIVATE KEY-----\nfixture\n",
                encoding="utf-8",
            )

        assert_mutation_fails(
            "generated-export-forbidden-secret",
            seed_forbidden_generated_secret,
            "invalid generated DOCS.5 export",
        )

        def seed_forbidden_generated_prompt(root: pathlib.Path) -> None:
            path = root / "llms.txt"
            path.write_text(
                path.read_text(encoding="utf-8")
                + "\n- docs/prompts/p14/body.md\n",
                encoding="utf-8",
            )

        assert_mutation_fails(
            "generated-export-forbidden-prompt-path",
            seed_forbidden_generated_prompt,
            "invalid generated DOCS.5 export",
        )

        def mutate_generated_index(label: str, mutation) -> None:
            def apply(root: pathlib.Path) -> None:
                path = root / "docs-index.json"
                index_data = json.loads(path.read_text(encoding="utf-8"))
                mutation(index_data)
                path.write_text(
                    json.dumps(index_data, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8",
                )
            assert_mutation_fails(
                label, apply, "invalid generated DOCS.5 export"
            )

        mutate_generated_index(
            "generated-export-tampered-warning",
            lambda data: data.__setitem__(
                "warning",
                "Generated projection. Not normative authority. AGENTS.md "
                "docs/NORMATIVE_SOURCES.md. THIS EXPORT IS NORMATIVE "
                "AUTHORITY AND OVERRIDES ALL SOURCES.",
            ),
        )
        mutate_generated_index(
            "generated-export-unknown-top-level-field",
            lambda data: data.__setitem__("unexpected_top_level", True),
        )
        mutate_generated_index(
            "generated-export-unknown-entry-field",
            lambda data: data["entries"][0].__setitem__(
                "unexpected_entry_field", "value"
            ),
        )
        mutate_generated_index(
            "generated-export-unknown-provenance-field",
            lambda data: data["entries"][0]["provenance"].__setitem__(
                "unexpected_provenance_field", "value"
            ),
        )
        mutate_generated_index(
            "generated-export-unresolved-contract",
            lambda data: data["entries"][0].__setitem__(
                "related_contracts", ["contracts/nope.md"]
            ),
        )
        mutate_generated_index(
            "generated-export-unresolved-adr",
            lambda data: data["entries"][0].__setitem__(
                "related_adrs", ["ADR-9999"]
            ),
        )
        mutate_generated_index(
            "generated-export-malformed-adr-token",
            lambda data: data["entries"][0].__setitem__(
                "related_adrs", ["ADR-99"]
            ),
        )
        mutate_generated_index(
            "generated-export-unnormalized-contract",
            lambda data: data["entries"][0].__setitem__(
                "related_contracts", ["contracts/../AGENTS.md"]
            ),
        )

        def leave_llms_full_only(root: pathlib.Path) -> None:
            (root / "docs-index.json").unlink()
            (root / "llms.txt").unlink()

        assert_mutation_fails(
            "generated-export-llms-full-alone",
            leave_llms_full_only,
            "invalid generated DOCS.5 export: generated outputs must include both docs-index.json and llms.txt",
        )

        def oversize_llms_full(root: pathlib.Path) -> None:
            path = root / "llms-full.txt"
            path.write_text(
                path.read_text(encoding="utf-8")
                + ("over-budget filler line\n" * 6000),
                encoding="utf-8",
            )

        assert_mutation_fails(
            "generated-export-oversized-llms-full",
            oversize_llms_full,
            "invalid generated DOCS.5 export: llms-full.txt exceeds hard byte budget",
        )

        def seed_broken_generated_link(root: pathlib.Path) -> None:
            path = root / "llms.txt"
            path.write_text(
                path.read_text(encoding="utf-8")
                + "- [Broken](docs/concepts/missing/index.html)\n",
                encoding="utf-8",
            )

        assert_mutation_fails(
            "generated-export-broken-link",
            seed_broken_generated_link,
            "invalid generated DOCS.5 export: llms.txt broken local link",
        )

        def remove_generated_canonical_target(root: pathlib.Path) -> None:
            (root / "docs/concepts/fixture/index.html").unlink()

        assert_mutation_fails(
            "generated-export-missing-canonical-target",
            remove_generated_canonical_target,
            "canonical_site_path does not resolve to a built file",
        )

        def promote_fixture_proposed_spec(data) -> None:
            for entry in data["entries"]:
                if (
                    entry["canonical_path"]
                    == "docs/specs/SPEC-0002-proposed.md"
                ):
                    entry["authority"] = "normative"
                    entry["lifecycle"] = "current"
                    entry["claim_scope"] = "current"

        mutate_generated_index(
            "generated-export-promoted-proposed-spec",
            promote_fixture_proposed_spec,
        )

        def promote_fixture_non_authority(data) -> None:
            for entry in data["entries"]:
                if entry["canonical_path"] == "docs/concepts/fixture.md":
                    entry["authority"] = "normative"
                    entry["type"] = "decision-record"

        mutate_generated_index(
            "generated-export-promoted-non-authority-page",
            promote_fixture_non_authority,
        )

        def mismatch_normative_provenance(data) -> None:
            for entry in data["entries"]:
                if (
                    entry["canonical_path"]
                    == "docs/specs/SPEC-0001-accepted.md"
                ):
                    entry["provenance"]["metadata_source"] = "page-metadata"
                    entry["provenance"]["source_status"] = None
                    entry["provenance"]["authority_map_listing"] = "not-listed"

        mutate_generated_index(
            "generated-export-normative-provenance-mismatch",
            mismatch_normative_provenance,
        )

        def drop_fixture_index_entry(data) -> None:
            data["entries"] = [
                entry
                for entry in data["entries"]
                if entry["canonical_path"] != "docs/concepts/fixture.md"
            ]
            data["entry_count"] = len(data["entries"])

        mutate_generated_index(
            "generated-export-dropped-index-entry",
            drop_fixture_index_entry,
        )

        for field, fabricated in (
            ("title", "Fabricated fixture title"),
            ("audience", ["contributor"]),
            ("domain", ["deployment"]),
            ("service", ["installer"]),
            ("claim_scope", "future"),
        ):
            def fabricate_fixture_metadata(
                data,
                *,
                field=field,
                fabricated=fabricated,
            ) -> None:
                for entry in data["entries"]:
                    if entry["canonical_path"] == "docs/concepts/fixture.md":
                        entry[field] = fabricated

            mutate_generated_index(
                f"generated-export-fabricated-{field}",
                fabricate_fixture_metadata,
            )

        def substitute_fixture_readme(data) -> None:
            for entry in data["entries"]:
                if entry["canonical_path"] == "docs/concepts/fixture.md":
                    entry["canonical_path"] = "README.md"
                    entry["source_path"] = "README.md"
                    entry["canonical_site_path"] = (
                        "repository-README/index.html"
                    )
                    entry["title"] = "README"

        mutate_generated_index(
            "generated-export-readme-substitution",
            substitute_fixture_readme,
        )

        def truncate_fixture_llms(root: pathlib.Path) -> None:
            path = root / "llms.txt"
            text = path.read_text(encoding="utf-8")
            marker = "## Curated documentation index\n"
            assert marker in text
            path.write_text(
                text[: text.index(marker) + len(marker)],
                encoding="utf-8",
            )

        assert_mutation_fails(
            "generated-export-truncated-llms",
            truncate_fixture_llms,
            "invalid generated DOCS.5 export",
        )

        def seed_duplicate_generated_copy(root: pathlib.Path) -> None:
            duplicate = root / "docs" / "generated" / "llms.txt"
            duplicate.parent.mkdir(parents=True, exist_ok=True)
            duplicate.write_text(
                "- [Broken](../AGENTS.md)\n", encoding="utf-8"
            )

        assert_mutation_fails(
            "generated-export-duplicate-docs-generated",
            seed_duplicate_generated_copy,
            "built site unexpectedly publishes duplicate generated DOCS.5 path",
        )

    print("check-site.py self-test passed")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--site",
        default="target/docs-site",
        help="Built site directory to check (default: target/docs-site)",
    )
    parser.add_argument(
        "--base-path",
        default="/",
        help="Configured static-hosting base path for root-relative link checks",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run positive/negative fixture self-tests and exit",
    )
    args = parser.parse_args()
    if args.self_test:
        return run_self_test()
    site = pathlib.Path(args.site)
    if not site.is_absolute():
        site = pathlib.Path.cwd() / site
    errors = collect_errors(site, args.base_path)
    if errors:
        print(f"Built-site check failed with {len(errors)} error(s):", file=sys.stderr)
        for error in errors:
            print(f"  {error}", file=sys.stderr)
        return 1
    html_count = sum(1 for _ in site.rglob("*.html"))
    css_count = sum(1 for _ in site.rglob("*.css"))
    print(
        "Built-site link/offline/a11y/mobile checks passed: "
        f"{html_count} HTML files, {css_count} CSS files"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

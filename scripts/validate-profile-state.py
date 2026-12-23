#!/usr/bin/env python3
"""Fail closed on product-profile and public claim drift.

Governance checks (SPEC-0024, SPEC-0047 section 6, issue #433):

1. the status file records exactly the product profiles registered in
   compatibility/product-profiles.yaml;
2. every profile record has the required field contract;
3. evidence uses the explicit vocabulary (passed/failed/not-executed/
   not-proven) and is profile-scoped;
4. native-rust-testlab isolation: no Cinder/Tempest evidence may appear
   under the native profile, so "passed external Cinder" can never be
   interpreted as native alpha readiness;
5. the explicitly validated governed structured source commits consumed by
   this validator (top-level source_commit, milestones.*.source_commit,
   profiles.*.source_commit, vertical_lifecycle source/last-protected-run/
   completed-evidence-basis commits, and footprint_evidence.source_commit)
   are full 40-character lowercase SHAs that resolve in this repository's git
   history, are not rejected historical candidates, and are ancestors of
   (or equal to) current HEAD;
6. consistency with docs/archive/notes/release-tracker.md: while the tracker remains
   blocked/pending, native-rust-testlab full-profile evidence must not be
   `passed` and its release relevance must not claim readiness;
7. issue #433 claim families are mechanically checked against the governed
   machine-readable inputs:
   - volumev3 is advertised as external-hosted only with passed
     external-service evidence for openstack-service-testbed;
   - advertised Nova microversions never exceed the verified contiguous
     implemented window, except the bounded 2.89 attachment GET deviation;
   - metadata HTTP/API is never claimed while config-drive is the only
     proven mechanism;
   - PostgreSQL support claims require named-profile adapter/conformance
     evidence and cannot contradict explicitly unproven claims;
   - footprint claims reference measured artifacts/budgets or remain
     explicitly unmeasured;
   - README/ROADMAP/E2D/known-limitations claims are cross-checked against
     current-state, product profiles, and compatibility targets/matrix.

Usage:
    python3 scripts/validate-profile-state.py [--root REPO_ROOT]
"""

import argparse
import pathlib
import re
import subprocess
import sys

import yaml


class UniqueKeyLoader(yaml.SafeLoader):
    """Safe YAML loader that rejects duplicate mapping keys."""


def construct_unique_mapping(loader, node, deep=False):
    mapping = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in mapping:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                f"found duplicate key {key!r}",
                key_node.start_mark,
            )
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    construct_unique_mapping,
)

EVIDENCE_STATES = {"passed", "failed", "not-executed", "not-proven"}
REQUIRED_PROFILE_FIELDS = {
    "implementation_state",
    "source_commit",
    "portable_evidence",
    "protected_component_evidence",
    "full_profile_evidence",
    "release_relevance",
    "blockers",
    "next_evidence_action",
    "explicitly_unproven_claims",
}
EVIDENCE_LISTS = (
    "portable_evidence",
    "protected_component_evidence",
    "full_profile_evidence",
)
CLAIM_RECONCILIATION_SOURCES = (
    "README.md",
    "docs/ROADMAP.md",
    "docs/status/current-state.yaml",
    "compatibility/product-profiles.yaml",
    "docs/compatibility/matrix.yaml",
    "docs/architecture/p15-e2d-gap-register.md",
)
NATIVE_PROFILE = "native-rust-testlab"
SERVICE_TESTBED_PROFILE = "openstack-service-testbed"
EARLY_ACCESS_PROFILE = "o3k-early-access-v1"
EARLY_ACCESS_FULL_PROFILE_GATE = "spec-0052-section-8-early-access-gate"
BOUNDED_RECONCILIATION_STATUS = "not-executed"
BOUNDED_E2D_18_STATUS = "PARTIAL"
NATIVE_FORBIDDEN_EVIDENCE = re.compile(r"(?i)cinder|tempest")
RELEASE_READY_CLAIM = re.compile(r"(?i)\brelease[-_ ]?ready\b")

TRACKER_CONTRACT = re.compile(
    r"<!-- tracker-contract\n(?P<body>.*?)\n-->", re.DOTALL
)

FULL_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
# Historical v0.2.0-alpha.1 libvirt candidate permanently rejected by issue #92.
REJECTED_STRUCTURED_COMMITS = {
    "952dcf9c4a1ae958996e4ae9444763e5524eddc5",
}

TARGETS_REL = "compatibility/openstack-targets.yaml"
MATRIX_REL = "docs/compatibility/matrix.yaml"
GAP_REGISTER_REL = "docs/architecture/p15-e2d-gap-register.md"
KNOWN_LIMITATIONS_REL = "docs/releases/v0.2.0-alpha.1-known-limitations.md"

NARROW_NOVA_OPERATIONS = {
    "server_volume_attachments_list",
    "server_volume_attachments_show",
}
NARROW_NOVA_MICROVERSION = "2.89"
NARROW_NOVA_PROFILE = ["openstack-service-testbed"]
NARROW_NOVA_REQUIRED_DEVIATIONS = (
    "advertised nova maximum stays 2.1",
    "406",
    "discovery document stays version/min_version = 2.1",
    "absent from native-rust-testlab",
)

UNMEASURED_FOOTPRINT_CLAIMS = {
    "unmeasured",
    "unmeasured-target-approximately-50mb",
}
POSTGRES_NONCLAIM_POSTURES = {
    "planned",
    "not-proven",
    "unproven",
    "not-claimed",
    "not-supported",
    "unsupported",
    "optional-not-required-for-demo",
    "none",
}

CONFIG_DRIVE_RE = re.compile(r"(?i)\bconfig[\s_-]*drive\b")
METADATA_CLAIM_RE = re.compile(
    r"(?i)(?:\bhttps?\s+metadata(?:\s+(?:service|api|endpoint|server))?"
    r"|\bmetadata[\s_-]*(?:api|https?)(?:[\s_-]*v?\d+)?\b"
    r"|\bmetadata[\s_-]+(?:services?|endpoints?|servers?)\b"
    r"|\bmetadata\b(?=[^.;]{0,60}\b(?:over|via|through|using|with)\s+https?\b))"
)
HTTP_METADATA_EXPLICIT_RE = re.compile(
    r"(?i)(?:\bhttps?\s+metadata(?:\s+(?:service|api|endpoint|server))?"
    r"|\bmetadata[\s_-]*(?:api|https?)(?:[\s_-]*v?\d+)?\b)"
)
METADATA_POSITIVE_AFTER_RE = re.compile(
    r"(?i)^[\s:=-]*"
    r"(?:(?:support|capability|availability|access|usage|endpoint|service|api|"
    r"functionality)\s+)?"
    r"(?:(?:version\s+)?v?\d+(?:\.\d+)*\s+)?"
    r"(?:(?:is|are|was|were|be|been|being|remains?|has\s+been|have\s+been)\s+)?"
    r"(?:(?:a|an|the)\s+)?"
    r"(?:(?:now|currently|still|generally|widely|publicly|fully|already|"
    r"recently|actually|really|officially|natively|directly|explicitly|"
    r"automatically|truly|partially|somewhat|being)\s+){0,2}"
    r"(?:supported|available|implemented|enabled|verified|validated|proven|"
    r"provided|offered|exposed|advertised|published|present|accessible|"
    r"reachable|functional|operational|usable|used|added|included|bundled|"
    r"introduced|launched|shipped|live|active|served|delivered|hosted|handled|"
    r"ga|production[-\s]ready)\b"
    r"|^[\s:=-]*(?:is|are|was|were|be|been|being|remains?)\s+not\s+"
    r"(?:unsupported|unavailable|disabled|absent|unimplemented|excluded|"
    r"forbidden|prohibited|inaccessible|unreachable)\b"
    r"|^[\s:=-]*(?:is|are)\s+(?:now\s+)?in\s+production\b"
    r"|^[\s:=-]*(?:(?:support|capability|availability|access|usage|endpoint|"
    r"service|api|functionality)\s+)?"
    r"(?:can|could|may)\s+(?:now\s+|currently\s+)?be\s+"
    r"(?:used|accessed|reached)\b"
    r"|^[\s:=-]*(?:can|could|may|might)\s+(?:now\s+|currently\s+)?"
    r"(?:serve|support|provide|offer|expose|deliver|host|respond|answer|"
    r"handle)\b"
    r"|^[\s:=-]*(?:works|functions|operates|working|exists|responds?|"
    r"answers?|serves?|delivers?|hosts?|handles?|listens?)\b"
    r"|^[\s:=-]*(?:has|have)\s+(?:full\s+)?support\b"
    r"|^[\s:=-]*(?:has|have)\s+(?:a|an|the)\s+"
    r"(?:supported|available|implemented|enabled|verified|validated|proven|"
    r"provided|offered|exposed|accessible|reachable|functional|operational|"
    r"usable)\b"
    r"|^[\s:=-]*(?:support|capability|availability)\s+exists\b"
    r"|^[\s:=-]*(?:is|are|was|were)\s+https?[-\s]?based\b"
    r"|^[\s:=-]*(?:(?:is|are|was|were)\s+)?not\s+(?:only|just|merely)\b"
    r"[^.;]{0,120}\b(?:supported|available|implemented|enabled|verified|"
    r"validated|proven|provided|offered|exposed|advertised|published|present|"
    r"accessible|reachable|functional|operational|usable|used|live|ga|"
    r"production[-\s]ready)\b"
)
METADATA_DIRECT_VERB_AFTER_RE = re.compile(
    r"(?i)^[\s:=-]*(?:supports|provides|offers|exposes|enables|implements|"
    r"advertises|publishes)\b"
    r"|^[\s:=-]*(?:(?:support|capability)\s+)?(?:is|are|was|were)\s+not\s+only\s+"
    r"(?:supported|available|implemented|enabled|verified|proven|provided|"
    r"offered|exposed)\b"
)
METADATA_PRONOUN_DIRECT_VERB_RE = re.compile(
    r"(?i)\b(?:it|this|that|they|these|those)\s+"
    r"(?:supports?|provides?|offers?|exposes?|enables?|implements?|"
    r"advertises?|publishes?|includes?|adds?|ships?|delivers?|serves?|"
    r"hosts?|handles?|responds?|answers?)\b"
)
METADATA_HTTP_PREDICATE_AFTER_RE = re.compile(
    r"(?i)^[\s:=-]*(?:"
    r"(?:over|via|through|using|with)\s+https?(?:[-\s]?based)?\s+"
    r"(?:(?:is|are|was|were|be|been|being|remains?|has\s+been|have\s+been)\s+)?"
    r"(?:supported|available|implemented|enabled|verified|validated|proven|"
    r"provided|offered|exposed|advertised|published|present|accessible|"
    r"reachable|functional|operational|usable|used|served|delivered|hosted)\b"
    r"|(?:uses?|requires?|runs?|operates?|works?|responds?|listens?)\s+"
    r"(?:(?:over|on|via|through|with)\s+)?https?\b"
    r")"
)
METADATA_USE_ACTOR_WORD = (
    r"(?!(?:not|never|nobody|no|none|neither|zero|without|don't|doesn't|"
    r"didn't|isn't|aren't|wasn't|weren't|cannot|can't|couldn't|wouldn't|"
    r"shouldn't|won't|mustn't)\b)[\w'-]+"
)
METADATA_HTTP_USE_IN_CLAUSE_RE = re.compile(
    rf"(?i)(?:\b(?:can|could|may|might|must|should|will|would)\s+"
    rf"(?:[\w'-]+\s+){{0,3}}?(?:use|used|using|access|accessed|query|"
    rf"consume|reach)\b[^.;]{{0,60}}?\b(?:via|over|through|using|with)\s+"
    rf"https?\b"
    rf"|\b(?:can|could|may|might|must|should|will|would)\s+"
    rf"(?:[\w'-]+\s+){{0,3}}?(?:use|access|query|consume|reach|"
    rf"rely(?:\s+on|\s+upon)?|depend(?:\s+on|\s+upon)?)\s+"
    rf"(?:it|this|that|the\s+(?:api|service|endpoint))\b"
    rf"|\b(?:{METADATA_USE_ACTOR_WORD}\s+){{1,3}}"
    rf"(?:use|uses|using|access|accesses|query|queries|consume|consumes|"
    rf"reach|reaches|rely(?:\s+on|\s+upon)?|relies(?:\s+on|\s+upon)?|"
    rf"depend(?:\s+on|\s+upon)?|depends(?:\s+on|\s+upon)?)\s+"
    rf"(?:it|this|that|the\s+(?:api|service|endpoint))\b)"
)


def metadata_use_match_is_negated(clause, match):
    """Whether a usability match belongs to a negated/unknown actor."""
    matched = re.sub(
        r"(?i)^(?:(?:but|yet|however|although|though|whereas|while|and)\b"
        r"[\s,]*)+",
        "",
        match.group(0),
    )
    if re.match(r"(?i)(?:nobody|none|no\s+one|neither|zero)\b", matched):
        return True
    if re.search(
        r"(?i)\b(?:not|never)\b(?!\s+(?:only|just|merely)\b)",
        matched,
    ):
        return True
    prefix = clause[: match.start()]
    return bool(
        re.search(
            r"(?i)(?:\b(?:no|nobody|none|neither|zero|without)\b"
            r"(?:\s+[\w'-]+){0,4}\s*"
            r"|\b(?:not|never)\s+(?!(?:only|just|merely)\b)"
            r"(?:[\w'-]+\s+){0,4})$",
            prefix,
        )
    )
METADATA_POSITIVE_BEFORE_RE = re.compile(
    r"(?i)(?:\b(?:supports?|provides?|offers?|exposes?|enables?|implements?|"
    r"advertises?|publishes?|includes?|adds?|added|ships?|shipped|use[sd]?|"
    r"using|access(?:es|ing)?|reach(?:es|ing)?|delivers?|serves?|hosts?|"
    r"handles?|responds?|introduc(?:es?|ed)|launch(?:es|ed)?|releases?|"
    r"runs?|quer(?:y|ies)|requests?|consumes?)\s+(?:\w+\s+){0,2}?"
    r"(?:the\s+|an?\s+)?"
    r"|\b(?:has|have)\s+(?:the\s+|an?\s+)?"
    r"|\b(?:has|have|includes?|adds?|added|provides?|offers?)\s+"
    r"(?:full\s+)?support\s+for\s+(?:the\s+|an?\s+)?)$"
)
METADATA_CONTRAST_CLAUSE_RE = re.compile(
    r"(?i)(?:\bbut\b|\byet\b|\bhowever\b|\balthough\b|\bthough\b|"
    r"\bwhereas\b|\bwhile\b|\band\b|;|,)[\s,]*"
    r"(?:(?:it|this|that|they|these|those)\s+"
    r"|(?:the\s+)?metadata(?:[\s_-]+(?:api|service|endpoint|server))?\s+)?"
)
METADATA_NEGATED_AFTER_RE = re.compile(
    r"(?i)^[\s:=-]*"
    r"(?:(?:support|capability|availability|access|usage|endpoint|service|api)\s+)?"
    r"(?:(?:version\s+)?v?\d+(?:\.\d+)*\s+)?"
    r"(?:(?:is|are|was|were|be|been|being|remains?)\s+)?"
    r"(?:(?:a|an|the)\s+)?"
    r"(?:"
    r"(?:has|have)\s+not\s+been\s+(?:supported|available|implemented|enabled|"
    r"verified|validated|proven|provided|offered|exposed|advertised|published|"
    r"present|accessible|reachable|functional|operational|usable)\b"
    r"|(?:(?:actually|really|currently|still|already|fully|officially|"
    r"natively|yet|directly|explicitly|automatically|truly|publicly)\s+)?"
    r"(?:not|never)\s+(?!(?:only|just|merely)\b)(?:\w+\s+){0,3}"
    r"(?:supported|available|implemented|enabled|verified|validated|proven|"
    r"provided|offered|exposed|advertised|published|claimed|documented|"
    r"present|accessible|reachable|functional|operational|usable|used|"
    r"production[-\s]ready|in\s+production)\b"
    r"|(?:cannot|can\s+not|can't)\s+be\s+(?:\w+\s+){0,2}"
    r"(?:supported|available|implemented|enabled|verified|validated|proven|"
    r"provided|offered|exposed|advertised|published|accessed|used|reached)\b"
    r"|(?:unsupported|excluded|forbidden|prohibited|absent|deferred|unproven|"
    r"unavailable|inaccessible|unreachable|missing)\b"
    r"|(?:used|accessed|queried|consumed|reached)\s+by\s+"
    r"(?:nobody|no\s+one|none|neither|zero|"
    r"no\s+(?!(?:one|fewer|more|less|greater|longer|shorter|earlier|later)\b)"
    r"(?!(?:except|other|apart|aside|besides|save|barring|with|at|all)\b)"
    r"[\w-]+(?:\s+(?!(?:except|other|apart|aside|besides|save|barring|with|at|all)\b)"
    r"[\w-]+){0,2}|"
    r"not\s+(?:a\s+single|one|any)\s+"
    r"(?!(?:except|other|apart|aside|besides|save|barring|with|at|all)\b)"
    r"[\w-]+(?:\s+(?!(?:except|other|apart|aside|besides|save|barring|with|at|all)\b)"
    r"[\w-]+){0,2})\b"
    r"(?![\s,;:()\-]*(?:at\s+all\b)?[\s,;:()\-]*"
    r"(?:except|other\s+than|apart\s+from|aside\s+from|besides|save|"
    r"barring|with\s+the\s+exception\s+of)\b)"
    r"|(?:do|does|did)\s+not\s+exist\b"
    r"|(?:is|are|was|were)\s+not\s+https?[-\s]?based\b"
    r"|out\s+of\s+scope|outside\s+(?:the\s+)?scope"
    r")"
)
METADATA_PASSIVE_NEGATED_ACTOR_RE = re.compile(
    r"(?i)\b(?:used|accessed|queried|consumed|reached)\s+by\s+"
    r"(?:nobody|no\s+one|none|neither|zero|"
    r"no\s+(?!(?:one|fewer|more|less|greater|longer|shorter|earlier|later)\b)"
    r"(?!(?:except|other|apart|aside|besides|save|barring|with|at|all)\b)"
    r"[\w-]+(?:\s+(?!(?:except|other|apart|aside|besides|save|barring|with|at|all)\b)"
    r"[\w-]+){0,2}|"
    r"not\s+(?:a\s+single|one|any)\s+"
    r"(?!(?:except|other|apart|aside|besides|save|barring|with|at|all)\b)"
    r"[\w-]+(?:\s+(?!(?:except|other|apart|aside|besides|save|barring|with|at|all)\b)"
    r"[\w-]+){0,2})\b"
    r"(?![\s,;:()\-]*(?:at\s+all\b)?[\s,;:()\-]*"
    r"(?:except|other\s+than|apart\s+from|aside\s+from|besides|save|"
    r"barring|with\s+the\s+exception\s+of)\b)"
)
METADATA_NEGATION_ADVERB = (
    r"(?:(?:actually|really|currently|still|already|fully|officially|"
    r"natively|yet|directly|explicitly|automatically|truly|publicly)\s+)?"
)
METADATA_NEGATED_VERB = (
    r"(?:support(?:ed)?|provide(?:d)?|offer(?:ed)?|implement(?:ed)?|"
    r"enable(?:d)?|expos(?:e|ed)|claim(?:ed)?|verif(?:y|ied)|"
    r"advertis(?:e|ed)|us(?:e|ed)|access(?:ed)?|reach(?:ed)?|"
    r"deliver(?:ed)?|serv(?:e|ed)|host(?:ed)?|respond(?:ed)?|answer(?:ed)?|"
    r"quer(?:y|ied)|introduc(?:e|ed)|launch(?:ed)?|releas(?:e|ed)|"
    r"publish(?:ed)?|add(?:ed)?|ship(?:ped)?|includ(?:e|ed))"
)
METADATA_NEGATION_BOUNDARY_WORD = (
    r"(?:and|but|or|nor|yet|so|while|although|though|whereas|since|because|"
    r"unless|until|if|when|before|after|despite|notwithstanding)"
)
METADATA_NON_CONJUNCT_WORD = (
    rf"(?!(?:{METADATA_NEGATION_BOUNDARY_WORD})\b)[\w'-]+"
)
METADATA_NEGATION_GAP_WORD = (
    rf"(?!(?:{METADATA_NEGATION_BOUNDARY_WORD})\b)\w+"
)
METADATA_NEGATED_BEFORE_RE = re.compile(
    rf"(?i)(?:"
    rf"\b(?:makes?|made)\s+no\s+"
    rf"(?:{METADATA_NON_CONJUNCT_WORD}\s+){{0,2}}claims?\s+"
    rf"(?:that\s+)?(?:{METADATA_NON_CONJUNCT_WORD}\s+){{0,4}}"
    rf"|\bno\s+(?:{METADATA_NON_CONJUNCT_WORD}\s+){{0,2}}claims?\s+"
    rf"(?:that\s+)?(?:{METADATA_NON_CONJUNCT_WORD}\s+){{0,4}}"
    rf"|\bnever\s+claims?\s+(?:that\s+)?"
    rf"(?:{METADATA_NON_CONJUNCT_WORD}\s+){{0,4}}"
    rf"|\bwithout\s+claiming\s+(?:that\s+)?"
    rf"(?:{METADATA_NON_CONJUNCT_WORD}\s+){{0,4}}"
    rf"|\b(?:do|does|did|will|would|should|must|has|have|had)\s+not\s+"
    rf"{METADATA_NEGATION_ADVERB}(?:claim\s+to\s+)?(?:have\s+)?"
    rf"{METADATA_NEGATED_VERB}\s+(?:{METADATA_NEGATION_GAP_WORD}\s+){{0,2}}?"
    rf"(?:for\s+)?(?:the\s+|an?\s+)?"
    rf"|\b(?:don't|doesn't|didn't|won't|wouldn't|shouldn't|mustn't|"
    rf"hasn't|haven't|hadn't)\s+"
    rf"{METADATA_NEGATION_ADVERB}(?:claim\s+to\s+)?(?:have\s+)?"
    rf"{METADATA_NEGATED_VERB}\s+(?:{METADATA_NEGATION_GAP_WORD}\s+){{0,2}}?"
    rf"(?:for\s+)?(?:the\s+|an?\s+)?"
    rf"|\b(?:cannot|can\s+not|can't|could\s+not|couldn't)\s+"
    rf"{METADATA_NEGATION_ADVERB}(?:claim\s+to\s+)?(?:have\s+)?"
    rf"{METADATA_NEGATED_VERB}\s+(?:{METADATA_NEGATION_GAP_WORD}\s+){{0,2}}?"
    rf"(?:for\s+)?(?:the\s+|an?\s+)?"
    rf"|\b(?:do|does|did)\s+not\s+have\s+"
    rf"(?:{METADATA_NEGATION_GAP_WORD}\s+){{0,2}}?"
    rf"(?:the\s+|an?\s+)?"
    rf"|\b(?:don't|doesn't|didn't)\s+have\s+"
    rf"(?:{METADATA_NEGATION_GAP_WORD}\s+){{0,2}}?"
    rf"(?:the\s+|an?\s+)?"
    rf"|\b(?:is|are|was|were|am|be|been|being)\s+not\s+going\s+to\s+"
    rf"(?:{METADATA_NEGATION_GAP_WORD}\s+){{0,2}}?"
    rf"(?:the\s+|an?\s+)?"
    rf"|\b(?:not|never)\s+{METADATA_NEGATION_ADVERB}"
    rf"(?:claim\s+to\s+)?(?:have\s+)?{METADATA_NEGATED_VERB}"
    rf"\s+(?:{METADATA_NEGATION_GAP_WORD}\s+){{0,2}}?(?:for\s+)?(?:the\s+|an?\s+)?"
    rf"|\bno\s+(?:(?:http|guest|network|instance|vm)\s+)?"
    rf"|\bno\s+(?:\w+\s+){{0,3}}(?:support|availability|implementation)\s+"
    rf"(?:exists\s+)?(?:for|of)\s+(?:the\s+|an?\s+)?"
    rf"|\bnone\s+of\s+(?:the\s+)?(?:\w+\s+){{0,3}}?"
    rf"(?:support|provide|offer|implement|expose)\s+(?:the\s+|an?\s+)?"
    rf"|\bzero\s+(?:support|availability|implementation)\s+"
    rf"(?:for|of)\s+(?:the\s+|an?\s+)?"
    rf"|\bwithout\s+(?:the\s+|an?\s+)?"
    rf"|\bwithout\s+(?:supporting|implementing|providing|exposing|using|"
    rf"accessing|reaching)\s+(?:the\s+|an?\s+)?"
    rf"|\b(?:instead\s+of|rather\s+than)\s+(?:(?:the|an?)\s+)?"
    rf"(?:(?:using|accessing|reaching)\s+(?:the\s+|an?\s+)?)?"
    rf"|\b(?:plans?|planned|planning|intends?|intended|aims?|aiming|"
    rf"expects?|expected|proposes?|proposed|will|would|shall|should|may|"
    rf"might|could)"
    rf"\s+(?:{METADATA_NEGATION_GAP_WORD}\s+){{0,3}}?{METADATA_NEGATED_VERB}\s+"
    rf"(?:{METADATA_NEGATION_GAP_WORD}\s+){{0,2}}?(?:for\s+)?(?:the\s+|an?\s+)?"
    rf")$"
)
METADATA_NEGATIVE_ACTOR_USE_BEFORE_RE = re.compile(
    r"(?i)\b(?:nobody|no\s+one|none|neither|zero)\s+"
    r"(?:[\w'-]+\s+){0,3}?"
    r"(?:use|uses|using|access|accesses|accessing|quer(?:y|ies)|"
    r"consume|consumes|reach|reaches|rely|relies|relying|"
    r"depend|depends|depending)\b"
    r"(?:\s+(?:on|upon))?\s+(?:the\s+|an?\s+)?$"
)
CONFIG_DRIVE_METADATA_BEFORE_RE = re.compile(
    r"(?i)\bconfig[\s_-]*drive(?:'s)?"
    r"(?:[\s_-]+(?:is|provides?|offers?|serves?|delivers?|exposes?|the|a|an|"
    r"only|proven|mechanism|verified)){0,4}[\s_-]*$"
)
CONFIG_DRIVE_METADATA_AFTER_RE = re.compile(
    r"(?i)^[\s:=-]*"
    r"(?:(?:is|are|was|were|be|been|being|remains?)\s+)?"
    r"(?:(?:provided|served|delivered|exposed|available|supported)\s+)?"
    r"(?:by|via|from|through|using|on|of)\s+(?:the\s+)?"
    r"config[\s_-]*drive\b"
)
POSTGRES_CLAIM_RE = re.compile(
    r"(?i)(?:\bpostgres(?:ql)?\b[^.]{0,90}?\b(?:support(?:s|ed|ing)?|"
    r"available|implemented|enabled|production[-\s]ready)\b"
    r"|\b(?:support(?:s|ed|ing)?|provide(?:s|d)?|offer(?:s|ed)?|"
    r"implement(?:s|ed)?|enable(?:s|d)?)\b"
    r"[^.]{0,60}?\bpostgres(?:ql)?\b)"
)
POSTGRES_STATE_CLAIM_RE = re.compile(
    r"(?i)\bpostgres(?:ql)?\b(?:\s+[\w'-]+){0,3}?\s+"
    r"(?:is|are|was|were|be|been|being|remains?|runs?|works?|serves?|"
    r"functions?|operates?|backs?|supports?|stores?|can\s+be|could\s+be|"
    r"may\s+be|can\s+serve|could\s+serve|may\s+serve)\s+"
    r"(?:[\w'-]+\s+){0,3}?"
    r"(?:used|deployed|live|ga|in\s+production|"
    r"production[-\s](?:grade|database|backend|datastore|workloads?|"
    r"deployments?|data|persistence|infrastructure|platform|systems?|"
    r"services?|state)|selected\s+for\s+production|"
    r"chosen\s+for\s+production|recommended\s+for\s+production|"
    r"preferred\s+for\s+production|suggested\s+for\s+production|"
    r"database\s+for\s+production|datastore\s+for\s+production|"
    r"backend\s+for\s+production)\b"
)
POSTGRES_REFERENCE_NOUN_PATTERN = (
    r"(?:documentation|docs?|guides?|books?|articles?|manuals?|"
    r"tutorials?|references?|websites?|web\s+(?:site|page)|blogs?|"
    r"release\s+notes?|changelog|pages?)"
)
POSTGRES_ACTIVE_USE_CLAIM_RE = re.compile(
    r"(?i)\b(?:uses?|using|used|deploys?|deployed|runs?|running|relies?|rely|"
    r"relying|depends?|depending|keeps?|backed|powered|backs?|persists?|"
    r"lives?|resides?|built\s+on|selects?|selected|adopts?|adopted|chooses?|"
    r"chose|chosen|picks?|picked)\b"
    r"(?:\s+(?:on|by))?\s+"
    rf"(?:(?!{POSTGRES_REFERENCE_NOUN_PATTERN}\b)[^.;]){{0,60}}?"
    r"\bpostgres(?:ql)?\b"
    rf"(?!(?:['’]s\s+|\s+)(?:[\w'-]+\s+){{0,3}}"
    rf"{POSTGRES_REFERENCE_NOUN_PATTERN}\b)"
)
POSTGRES_DIRECT_EMPLOY_USE_CLAIM_RE = re.compile(
    r"(?i)\b(?:employ(?:s|ed|ing)?|leverag(?:e|es|ed|ing)|"
    r"host(?:s|ed|ing)?)\s+"
    r"(?:(?:a|an|the|our|your|their|its|my|his|her)\s+)?"
    r"(?:(?!(?:with|without|on|in|for|from|by|via|through|using|"
    r"about|regarding|concerning|covering|discussing|documenting|"
    r"explaining|describing|instead|rather|and|but|or|"
    rf"{POSTGRES_REFERENCE_NOUN_PATTERN})\b)"
    r"[\w'-]+\s+){0,3}?"
    r"postgres(?:ql)?\b"
    rf"(?!(?:['’]s\s+|\s+)(?:[\w'-]+\s+){{0,3}}"
    rf"{POSTGRES_REFERENCE_NOUN_PATTERN}\b)"
)
POSTGRES_STORAGE_ACTIVE_CLAIM_RE = re.compile(
    r"(?i)\b(?:stores?|writes?|persists?)\s+[^.;]{0,60}?"
    r"\b(?:in|into|inside|on|onto|to|within|with|via|through|using)\s+"
    r"(?:a\s+|an\s+|the\s+)?postgres(?:ql)?\b"
)
POSTGRES_PASSIVE_STORAGE_CLAIM_RE = re.compile(
    r"(?i)\b(?:state|data|metadata|records?|objects?|workloads?)\b"
    r"[^.;]{0,50}?\b(?:is|are|was|were|be|been|being)\s+"
    r"(?:\w+\s+){0,2}(?:stored|persisted|kept|saved|written)\s+"
    r"(?:in|into|inside|on|onto|to|within|with|via|through|using)\s+"
    r"(?:a\s+|an\s+|the\s+)?postgres(?:ql)?\b"
)
POSTGRES_DIRECT_ROLE_CLAIM_RE = re.compile(
    r"(?i)\bpostgres(?:ql)?\s+"
    r"(?:backs?|powers?|supports?|stores?|serves?|underpins?|drives?)\b"
    r"(?:\s+[\w'-]+){0,4}"
)
POSTGRES_PRODUCTION_ROLE_CLAIM_RE = re.compile(
    r"(?i)\bpostgres(?:ql)?\b[^.]{0,80}?\b(?:is|are|was|were|be|been|being|"
    r"remains?|runs?|works?|serves?|functions?|operates?|backs?|supports?|"
    r"stores?|powers?|drives?|underpins?|underpinned|provides?|offers?|"
    r"delivers?|enables?)\b[^.]{0,80}?"
    r"\bproduction[-\s]+"
    r"(?:grade|database|backend|datastore|workloads?|deployments?|data|"
    r"persistence|infrastructure|platform|systems?|services?|state)\b"
)
POSTGRES_PRODUCTION_PREDICATE_RE = re.compile(
    r"(?i)\b(?:production|prod)\b[^.]{0,80}?"
    r"\b(?:is|are|was|were|be|been|being|remains?)\s+postgres(?:ql)?\b"
)
POSTGRES_PRODUCTION_READY_WITH_RE = re.compile(
    r"(?i)\bproduction[-\s]ready\b[^.;]{0,60}?\bpostgres(?:ql)?\b"
)
POSTGRES_CLAIM_PATTERNS = (
    POSTGRES_CLAIM_RE,
    POSTGRES_STATE_CLAIM_RE,
    POSTGRES_ACTIVE_USE_CLAIM_RE,
    POSTGRES_DIRECT_EMPLOY_USE_CLAIM_RE,
    POSTGRES_STORAGE_ACTIVE_CLAIM_RE,
    POSTGRES_PASSIVE_STORAGE_CLAIM_RE,
    POSTGRES_DIRECT_ROLE_CLAIM_RE,
    POSTGRES_PRODUCTION_PREDICATE_RE,
    POSTGRES_PRODUCTION_ROLE_CLAIM_RE,
    POSTGRES_PRODUCTION_READY_WITH_RE,
)
COMPUTE_OPERATION_PREFIXES = (
    "server_",
    "flavor_",
    "keypair_",
)
VOLUME_IDENTITY_WORDS = {
    "volume",
    "volumes",
    "volumev3",
    "cinder",
}
FOOTPRINT_RE = re.compile(r"(?i)\b50\s*(?:MB|MiB)\b")
FOOTPRINT_GUARANTEE_RE = re.compile(r"(?i)\bguarantee(?:d|s)?\b")
FOOTPRINT_ARTIFACT_SUFFIXES = {".json", ".yaml", ".yml", ".log", ".txt", ".md"}
FOOTPRINT_ARTIFACT_HINT_RE = re.compile(
    r"(?i)(?:evidence|measurement|benchmark|footprint|rss|budget|limit)"
)
FOOTPRINT_BUDGET_METRICS = {
    "rss",
    "max-rss",
    "resident-memory",
    "memory-rss",
    "rss-mb",
    "rss-mib",
    "footprint",
    "memory-footprint",
}
FOOTPRINT_BUDGET_UNITS = {"mb", "mib"}
FOOTPRINT_MEASUREMENT_VALUE_RE = re.compile(
    r"(?i)\b\d+(?:\.\d+)?\s*(?:MB|MiB)\b"
)
FOOTPRINT_MEASUREMENT_CONTEXT_RE = re.compile(
    r"(?i)\b(?:rss|resident|footprint|benchmark|measured|measurement)\b"
)
FOOTPRINT_BUDGET_CONTENT_RE = re.compile(
    r"(?i)\b(?:budget|limit|max(?:imum)?|rss|footprint)\b"
)
FOOTPRINT_MEASUREMENT_EVIDENCE_RE = re.compile(
    r"(?i)(?:\b(?:measured|measurement|observed|benchmarked|benchmark|"
    r"max(?:imum)?\s+rss|vmrss|vmhwm|rss)\b[^.\n]{0,100}"
    r"\d+(?:\.\d+)?\s*(?:MB|MiB)\b"
    r"|\d+(?:\.\d+)?\s*(?:MB|MiB)\b[^.\n]{0,100}"
    r"\b(?:measured|measurement|observed|benchmark(?:ed)?|rss|vmrss|vmhwm)\b)"
)
FOOTPRINT_BUDGET_VALUE_RE = re.compile(
    r"(?i)(?:\b(?:budget|limit|max(?:imum)?|target)\b[^.\n]{0,60}"
    r"\d+(?:\.\d+)?\s*(?:MB|MiB)\b"
    r"|\d+(?:\.\d+)?\s*(?:MB|MiB)\b[^.\n]{0,60}"
    r"\b(?:budget|limit|max(?:imum)?|target)\b)"
)
FOOTPRINT_ARTIFACT_DISCLAIMER_RE = re.compile(
    r"(?i)(?:\bnot\s+a\s+(?:release|product-profile)\b[^.\n]{0,80}\bclaim\b"
    r"|\bnot\s+a\s+50\s*(?:MB|MiB)\b[^.\n]{0,60}\bclaim\b"
    r"|\bdo(?:es)?\s+not\s+establish\b[^.\n]{0,120}"
    r"\b(?:release\s+footprint|product-profile\s+claim)\b"
    r"|\bnot\s+a\s+measured\b[^.\n]{0,60}\bclaim\b)"
)
RELEASE_STATE_PATTERN = (
    r"(?:released|available|generally\s+available|ga|published|shipped|"
    r"ship(?:s|ping)?|launched|launch(?:es|ing)?|delivered|"
    r"deliver(?:s|ing)?|live|ready|scheduled\s+for\s+release)"
)
RELEASE_ATTRIBUTIVE_NOUN_GUARD = (
    r"(?!\s+(?:guide|documentation|docs?|pipeline|notes?|pages?|process|"
    r"workflow|channel|date|plan|schedule|candidate|branch|tag|checklist|"
    r"script|tests?|manual|tutorial|article|blog|announcement|preview|"
    r"details?|information|content|status)\b)"
)
RELEASE_PRE_BE_ADVERB_PATTERN = (
    r"(?:soon|shortly|eventually|immediately|now|currently|already|"
    r"officially|publicly|commercially|widely|generally)"
)
RELEASE_LINKING_VERB_PATTERN = (
    r"(?:is|are|was|were|remains?|stays?|has\s+been|have\s+been|"
    r"became|becomes?|become|"
    rf"(?:will|would|shall|should|can|could|may|might|must)"
    rf"(?:\s+{RELEASE_PRE_BE_ADVERB_PATTERN})?\s+(?:be|become)|"
    r"(?:is|are|was|were)\s+expected\s+to\s+(?:be|become)|"
    r"(?:is|are|was|were)\s+scheduled\s+to\s+(?:be|become)|"
    r"(?:is|are|was|were)\s+(?:going|set|due)\s+to\s+(?:be|become))"
)
RELEASE_STATE_ADVERB_PATTERN = (
    r"(?:now|currently|generally|widely|publicly|fully|officially|"
    r"commercially|already|immediately|soon)"
)
RELEASE_ACTION_BASE_PATTERN = r"(?:launch|ship|release|deliver|publish)"
RELEASE_DIRECT_ACTION_PATTERN = (
    r"(?:launch(?:es|ed)|ship(?:s|ped)|releas(?:es|ed)|"
    r"deliver(?:s|ed)|publish(?:es|ed))"
)
RELEASE_MODAL_ACTION_PATTERN = (
    rf"(?:will|would|shall|should|can|could|may|might|must)"
    rf"(?:\s+{RELEASE_PRE_BE_ADVERB_PATTERN})?\s+"
    rf"{RELEASE_ACTION_BASE_PATTERN}"
)
RELEASE_EXPECTED_ACTION_PATTERN = (
    rf"(?:is|are|was|were)\s+expected\s+to\s+"
    rf"{RELEASE_ACTION_BASE_PATTERN}"
)
RELEASE_SCHEDULED_ACTION_PATTERN = (
    rf"(?:is|are|was|were)\s+scheduled\s+to\s+"
    rf"{RELEASE_ACTION_BASE_PATTERN}"
)
RELEASE_GOING_ACTION_PATTERN = (
    rf"(?:is|are|was|were)\s+(?:going|set|due)\s+to\s+"
    rf"{RELEASE_ACTION_BASE_PATTERN}"
)
RELEASE_DUE_FOR_ACTION_PATTERN = (
    rf"(?:is|are|was|were)\s+due\s+for\s+"
    rf"{RELEASE_ACTION_BASE_PATTERN}"
)
RELEASE_PROGRESSIVE_ACTION_PATTERN = (
    r"(?:is|are|was|were|will\s+be|would\s+be|shall\s+be|should\s+be|"
    r"can\s+be|could\s+be|may\s+be|might\s+be|must\s+be|"
    r"has\s+been|have\s+been|had\s+been)\s+"
    r"(?:launching|shipping|releasing|delivering|publishing)"
)
RELEASE_SUBJECT_HEAD_PATTERN = (
    r"(?:v0\.4\.1\b(?![\w.-]*\brc\b)(?:\s+early\s+access\b)?"
    r"|early\s+access\b(?:\s*\(\s*v0\.4\.1\b(?![\w.-]*\brc\b)\s*\))?)"
)
RELEASE_PREDICATE_ALTERNATIVES = (
    rf"(?:(?:{RELEASE_LINKING_VERB_PATTERN}|now)\s+"
    rf"(?:{RELEASE_STATE_ADVERB_PATTERN}\s+)*{RELEASE_STATE_PATTERN}\b"
    rf"{RELEASE_ATTRIBUTIVE_NOUN_GUARD}"
    rf"|(?:has|have)\s+(?:(?:now|since)\s+)*(?:become\s+)?"
    rf"{RELEASE_STATE_PATTERN}\b{RELEASE_ATTRIBUTIVE_NOUN_GUARD}"
    rf"|{RELEASE_DIRECT_ACTION_PATTERN}\b"
    rf"|{RELEASE_MODAL_ACTION_PATTERN}\b"
    rf"|{RELEASE_EXPECTED_ACTION_PATTERN}\b"
    rf"|{RELEASE_SCHEDULED_ACTION_PATTERN}\b"
    rf"|{RELEASE_GOING_ACTION_PATTERN}\b"
    rf"|{RELEASE_DUE_FOR_ACTION_PATTERN}\b"
    rf"|{RELEASE_PROGRESSIVE_ACTION_PATTERN}\b)"
)
RELEASE_SUBJECT_PREDICATE_RE = re.compile(
    rf"(?i)\b{RELEASE_SUBJECT_HEAD_PATTERN}\b[\s,:-]*"
    rf"{RELEASE_PREDICATE_ALTERNATIVES}"
)
RELEASE_PREDICATE_RE = re.compile(
    rf"(?i)\b{RELEASE_PREDICATE_ALTERNATIVES}"
)
RELEASE_ALIAS_PREDICATE_RE = re.compile(
    rf"(?i)^[\s:=-]*(?:the\s+)?early\s+access\b[\s,]*"
    rf"(?:{RELEASE_PREDICATE_ALTERNATIVES}|"
    rf"{RELEASE_STATE_PATTERN}\b{RELEASE_ATTRIBUTIVE_NOUN_GUARD})"
)
RELEASE_VERSION_AFTER_STATE_RE = re.compile(
    rf"(?i)\b{RELEASE_STATE_PATTERN}\b{RELEASE_ATTRIBUTIVE_NOUN_GUARD}"
    rf"(?:\s+(?:now|currently|generally|already|as|for|in|with|on|to|"
    rf"the|a|an|version)){0,5}?\s*\bv0\.4\.1\b"
)
RELEASE_BARE_STATE_RE = re.compile(
    rf"(?i)^[\s:=-]*(?:(?:now|currently|generally|widely|publicly|fully|"
    rf"officially|commercially|already|soon)\s+)*{RELEASE_STATE_PATTERN}\b"
    rf"(?=\s*(?:[.!?\;]|$|\b(?:now|today|tomorrow|to|for|in|on|as|with|"
    rf"via|through|using|under|from|immediately|starting)\b))"
)
RELEASE_PRONOUN_PREDICATE_RE = re.compile(
    rf"(?i)\b(?:it|this|that|they|these|those)\s+"
    rf"(?:{RELEASE_PREDICATE_ALTERNATIVES}|"
    rf"{RELEASE_DIRECT_ACTION_PATTERN})\b"
)
RELEASE_NOT_YET_SENTINEL = "\ue000"
RELEASE_SUBJECT_HEAD_RE = re.compile(
    rf"(?i)\b{RELEASE_SUBJECT_HEAD_PATTERN}\b"
)
RELEASE_SUBJECT_PREPOSITION_PREFIX_RE = re.compile(
    r"(?i)\b(?:for|about|regarding|on|of|in)\s+(?:the\s+)?"
    r"(?:(?:v0\.4\.1\b(?![\w.-]*\brc\b)|early\s+access)\s+){0,2}$"
)
RELEASE_SUBJECT_DOCUMENT_NOUN_RE = re.compile(
    r"(?i)^\s+(?:release\s+notes?|notes?|docs?|documentation|changelog|"
    r"guides?|announcements?|blog(?:\s+post)?|web\s?page|page|details?)\b"
)


def release_governed_subject_match(clause):
    """Return a v0.4.1/Early Access subject mention, not documentation about it."""
    for match in RELEASE_SUBJECT_HEAD_RE.finditer(clause):
        prefix = clause[: match.start()]
        if RELEASE_SUBJECT_PREPOSITION_PREFIX_RE.search(prefix):
            continue
        if RELEASE_SUBJECT_DOCUMENT_NOUN_RE.match(clause[match.end() :]):
            continue
        return match
    return None


def release_has_documentation_subject_mention(clause):
    """Whether a clause explicitly mentions the governed version as documentation."""
    for match in RELEASE_SUBJECT_HEAD_RE.finditer(clause):
        prefix = clause[: match.start()]
        if RELEASE_SUBJECT_PREPOSITION_PREFIX_RE.search(prefix):
            return True
        if RELEASE_SUBJECT_DOCUMENT_NOUN_RE.match(clause[match.end() :]):
            return True
    return False
RELEASE_NEGATED_PREFIX_RE = re.compile(
    r"(?i)(?:\b(?:not|never)\s+(?:\w+\s+){0,4}(?:that\s+)?"
    r"(?:\s+[\w'-]+){0,8}\s*"
    r"|\bno\s+(?:\w+\s+){0,3}(?:claim|claims|statement|evidence)\s+that\s+"
    r"(?:[\w'-]+\s+){0,8}"
    r"|\bden(?:y|ies)\s+that\s+(?:[\w'-]+\s+){0,8})"
)


def fail(errors, message):
    errors.append(message)


def load_yaml(path, errors):
    if not path.is_file():
        fail(errors, f"missing file: {path}")
        return None
    try:
        with path.open(encoding="utf-8") as handle:
            value = yaml.load(handle, Loader=UniqueKeyLoader)
    except yaml.YAMLError as exc:
        fail(errors, f"invalid YAML in {path.name}: {exc}")
        return None
    if value is None:
        fail(
            errors,
            f"{path} is empty; governed YAML must contain a non-empty mapping",
        )
        return None
    if not isinstance(value, dict):
        fail(errors, f"{path} must contain a YAML mapping")
        return None
    if not value:
        fail(
            errors,
            f"{path} is empty; governed YAML must contain a non-empty mapping",
        )
        return None
    return value


def read_text_file(path, errors):
    if not path.is_file():
        fail(errors, f"missing file: {path}")
        return ""
    return path.read_text(encoding="utf-8")


def tracker_state(root, errors):
    tracker = root / "docs" / "archive" / "notes" / "release-tracker.md"
    if not tracker.is_file():
        fail(errors, "missing docs/archive/notes/release-tracker.md for tracker cross-check")
        return None, None
    text = tracker.read_text(encoding="utf-8")
    match = TRACKER_CONTRACT.search(text)
    if not match:
        fail(errors, "docs/archive/notes/release-tracker.md tracker-contract block is missing")
        return None, None
    metadata = {}
    for line in match.group("body").splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            metadata[key.strip()] = value.strip()
    return metadata.get("program_status"), metadata.get("closure_decision")


def commit_resolves(root, sha):
    if not isinstance(sha, str) or not FULL_SHA_RE.fullmatch(sha):
        return False
    try:
        result = subprocess.run(
            ["git", "rev-parse", "--verify", "--quiet", f"{sha}^{{commit}}"],
            cwd=root,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return False
    return result.returncode == 0 and result.stdout.strip() == sha


def commit_is_ancestor(root, ancestor, descendant):
    if (
        not isinstance(ancestor, str)
        or not isinstance(descendant, str)
        or not FULL_SHA_RE.fullmatch(ancestor)
        or not FULL_SHA_RE.fullmatch(descendant)
    ):
        return False
    try:
        result = subprocess.run(
            ["git", "merge-base", "--is-ancestor", ancestor, descendant],
            cwd=root,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return False
    return result.returncode == 0


def current_head_commit(root):
    try:
        result = subprocess.run(
            ["git", "rev-parse", "--verify", "--quiet", "HEAD^{commit}"],
            cwd=root,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return None
    if result.returncode != 0:
        return None
    head = result.stdout.strip()
    return head if FULL_SHA_RE.fullmatch(head) else None


def validate_structured_commit(root, value, label, errors, head=None, cache=None):
    if cache is not None and isinstance(value, str) and value in cache:
        return
    if not isinstance(value, str) or not FULL_SHA_RE.fullmatch(value):
        fail(
            errors,
            f"{label} must be a full 40-character lowercase SHA: {value!r}",
        )
        return
    if value in REJECTED_STRUCTURED_COMMITS:
        fail(errors, f"{label} references rejected source commit: {value}")
        return
    if not commit_resolves(root, value):
        fail(errors, f"{label} does not resolve in git: {value!r}")
        return
    if head is None:
        head = current_head_commit(root)
    if not head:
        fail(errors, f"{label} cannot be verified: current HEAD does not resolve in git")
        return
    if not commit_is_ancestor(root, value, head):
        fail(
            errors,
            f"{label} must be an ancestor of current HEAD ({head}): {value}",
        )
        return
    if cache is not None:
        cache[value] = True


def registry_profiles(registry):
    profiles = {}
    if not isinstance(registry, dict):
        return profiles
    for profile in registry.get("profiles", []):
        if isinstance(profile, dict) and profile.get("id"):
            profiles[profile["id"]] = profile
    return profiles


def status_profile_map(status):
    profiles = status.get("profiles", {}) if isinstance(status, dict) else {}
    return profiles if isinstance(profiles, dict) else {}


def parse_microversion(value):
    if value is None:
        return None
    if not isinstance(value, str) or not re.fullmatch(r"\d+\.\d+", value):
        return None
    return tuple(int(part) for part in value.split("."))


def parse_microversion_window(value):
    if value is None:
        return None
    if not isinstance(value, str):
        return None
    match = re.fullmatch(r"(\d+\.\d+)-(\d+\.\d+)", value)
    if not match:
        return None
    return (
        parse_microversion(match.group(1)),
        parse_microversion(match.group(2)),
    )


def stringify(value):
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        return " ".join(stringify(item) for item in value)
    if isinstance(value, dict):
        return " ".join(f"{key} {stringify(item)}" for key, item in value.items())
    return str(value)


STRUCTURAL_MARKDOWN_LINE = re.compile(
    r"^\s*(?:(?:[-+*]|\d+[.)])\s+|\|)"
)


def claim_segments(text):
    """Yield prose segments without leaking claims across Markdown structures.

    Hard-wrapped prose lines stay together, while separate list items and
    table rows are independent claim contexts. A negation in one row/item must
    never suppress a positive claim in another.
    """
    for block in re.split(r"\n\s*\n", text):
        current = []
        for raw_line in block.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            starts_structure = bool(STRUCTURAL_MARKDOWN_LINE.match(raw_line))
            if starts_structure and current:
                yield re.sub(r"\s+", " ", " ".join(current)).strip()
                current = []
            current.append(line)
            if line.startswith("|"):
                yield re.sub(r"\s+", " ", " ".join(current)).strip()
                current = []
        if current:
            yield re.sub(r"\s+", " ", " ".join(current)).strip()


def sentences(text):
    for segment in claim_segments(text):
        for sentence in re.split(r"(?<=[.!?])\s+", segment):
            sentence = sentence.strip()
            if sentence:
                yield sentence


def release_claim_clauses(sentence):
    """Split release prose at contrast/conjunction boundaries.

    A negated first clause must not suppress a positive release claim in a
    later clause, and a positive later clause may refer back to the governed
    Early Access subject with a pronoun.
    """
    # "not yet released" is one negated predicate, not a contrast boundary.
    # Protect the adverb before splitting on the conjunction "yet".
    protected = re.sub(
        r"(?i)\bnot\s+yet\b",
        f"not {RELEASE_NOT_YET_SENTINEL}",
        sentence,
    )
    for clause in re.split(
        r"\s*;\s*|\s*,\s*|\s+\b(?:but|yet|although|though|whereas|while)\b\s+"
        r"|\s+\band\s+",
        protected,
        flags=re.IGNORECASE,
    ):
        clause = clause.replace(RELEASE_NOT_YET_SENTINEL, "yet").strip()
        clause = re.sub(
            r"(?i)^(?:but|yet|although|though|whereas|while|and)\b\s*",
            "",
            clause,
        ).strip()
        clause = re.sub(
            r"(?i)^(?:however|nevertheless|nonetheless|still|meanwhile|"
            r"therefore|thus|instead|moreover|furthermore)\b[\s,]*",
            "",
            clause,
        ).strip()
        clause = re.sub(
            r"(?i)^(?:which|who)\b[\s,]*",
            "",
            clause,
        ).strip()
        if clause:
            yield clause


def release_early_access_claim(text):
    """Return an unnegated v0.4.1 Early Access release/availability claim."""
    subject_segment_age = None
    for segment in claim_segments(text):
        segment_has_subject = False
        # A subject may govern the rest of its paragraph/structure and one
        # immediately following paragraph. This supports natural multi-
        # sentence descriptions without letting a release mention govern
        # unrelated prose much later in a document.
        inherited_segment_subject = subject_segment_age == 0
        for sentence in re.split(r"(?<=[.!?])\s+", segment):
            sentence = sentence.strip()
            if not sentence:
                continue
            sentence_has_subject = False
            sentence_has_documentation_subject = False
            inherited_subject = inherited_segment_subject or segment_has_subject
            for clause in release_claim_clauses(sentence):
                subject_match = release_governed_subject_match(clause)
                has_subject = subject_match is not None
                clause_has_documentation_subject = (
                    release_has_documentation_subject_mention(clause)
                )
                sentence_has_documentation_subject = (
                    sentence_has_documentation_subject
                    or clause_has_documentation_subject
                )
                sentence_has_subject = sentence_has_subject or has_subject
                # Once the governed subject appears in this sentence (or an
                # earlier one in the paragraph), later coordinated/subordinate
                # clauses may omit it. Do not lose that context merely because
                # an intervening appositive ("which is not yet released") has
                # no subject. A documentation mention is different: an
                # appositive such as "See the release notes for v0.4.1, now
                # available" describes the documentation, not the release.
                if sentence_has_documentation_subject:
                    inherited_subject = False
                else:
                    inherited_subject = (
                        inherited_subject or sentence_has_subject
                    )
                if has_subject:
                    for pattern in (
                        RELEASE_SUBJECT_PREDICATE_RE,
                        RELEASE_ALIAS_PREDICATE_RE,
                        RELEASE_VERSION_AFTER_STATE_RE,
                    ):
                        for match in pattern.finditer(clause):
                            prefix = clause[
                                max(0, match.start() - 160) : match.start()
                            ]
                            if RELEASE_NEGATED_PREFIX_RE.search(prefix):
                                continue
                            return sentence
                elif inherited_subject and RELEASE_ALIAS_PREDICATE_RE.match(clause):
                    match = RELEASE_ALIAS_PREDICATE_RE.match(clause)
                    prefix = clause[: match.start()]
                    if not RELEASE_NEGATED_PREFIX_RE.search(prefix):
                        return sentence
                elif inherited_subject and (
                    RELEASE_PRONOUN_PREDICATE_RE.search(clause)
                    or RELEASE_PREDICATE_RE.match(clause)
                    or RELEASE_VERSION_AFTER_STATE_RE.match(clause)
                    or RELEASE_BARE_STATE_RE.match(clause)
                ):
                    # A coordinated clause may omit the governed subject
                    # ("... is not released and is now available"). The
                    # predicate still belongs to that subject.
                    for pattern in (
                        RELEASE_PRONOUN_PREDICATE_RE,
                        RELEASE_PREDICATE_RE,
                        RELEASE_VERSION_AFTER_STATE_RE,
                        RELEASE_BARE_STATE_RE,
                    ):
                        match = pattern.search(clause)
                        if match:
                            prefix = clause[: match.start()]
                            if not RELEASE_NEGATED_PREFIX_RE.search(prefix):
                                return sentence
            segment_has_subject = segment_has_subject or sentence_has_subject
        if segment_has_subject:
            subject_segment_age = 0
        elif subject_segment_age is not None:
            subject_segment_age += 1
            if subject_segment_age > 0:
                subject_segment_age = None
    return None


def as_list(value):
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]


def flatten_scalars(value, include_keys=False):
    if value is None:
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if include_keys:
                yield from flatten_scalars(key, include_keys=True)
            yield from flatten_scalars(item, include_keys=include_keys)
        return
    if isinstance(value, (list, tuple, set)):
        for item in value:
            yield from flatten_scalars(item, include_keys=include_keys)
        return
    yield str(value)


def normalized_token(value):
    return re.sub(r"[^a-z0-9]+", "-", str(value).strip().lower()).strip("-")


def is_compute_service_name(value):
    token = normalized_token(value)
    if not token:
        return False
    parts = token.split("-")
    if parts[0] in {"openstack", "os", "o3k"}:
        parts = parts[1:]
    if not parts or parts[0] not in {
        "compute",
        "nova",
        "novaapi",
        "computeapi",
    }:
        return False
    return all(
        part in {"api", "compute", "nova"}
        or re.fullmatch(r"v?\d+", part)
        for part in parts[1:]
    )


def is_compute_api_version(value):
    token = normalized_token(value)
    if not token:
        return False
    return bool(
        re.fullmatch(
            r"(?:(?:openstack|os|o3k)-)?(?:compute|nova)(?:-api)?"
            r"(?:-?v?\d+(?:-\d+)*)?",
            token,
        )
        or re.fullmatch(r"v?2-\d+(?:-\d+)*", token)
    )


def is_compute_operation(value):
    token = str(value).strip().lower()
    return bool(token) and token.startswith(COMPUTE_OPERATION_PREFIXES)


def mentions_metadata_capability(value):
    return "metadata" in re.split(r"[^a-z0-9]+", str(value).lower())


def claim_clauses(text):
    for sentence in sentences(text):
        for clause in re.split(
            r"\s*;\s*|\s+\bbut\b\s+|"
            r"\s+\b(?:while|whereas)\b\s+|"
            r",\s*(?=config[\s_-]*drive\b|it\b|this\b|that\b|"
            r"yet\b|however\b|still\b)|"
            r"\s+\band\s+(?=config[\s_-]*drive\b)|"
            r"\s+\band\s+(?=\w+\s+(?:do|does|did)\s+not\s+prove\b)",
            sentence,
            flags=re.IGNORECASE,
        ):
            clause = clause.strip()
            if clause:
                yield clause


def config_drive_supplies_metadata(clause, start, end):
    """Whether a non-HTTP metadata mention belongs to config-drive itself."""
    prefix = clause[max(0, start - 120) : start]
    suffix = clause[end : end + 160]
    return bool(
        CONFIG_DRIVE_METADATA_BEFORE_RE.search(prefix)
        or CONFIG_DRIVE_METADATA_AFTER_RE.search(suffix)
    )


def metadata_direct_object_is_non_http(remainder):
    """Whether a direct metadata verb's object is the config-drive path."""
    lead = (
        r"[\s:=-]*(?:(?:the|a|an|only|just|also|now|currently|still)\s+){0,3}"
    )
    additional_http = re.compile(
        r"(?i)\bconfig[\s_-]*drive\b\s*(?:,|;)?\s*"
        r"(?:and|plus|as\s+well\s+as)\s+"
        r"(?!not\b|instead\s+of\b|rather\s+than\b)"
        r"[^.;]{0,60}?\b(?:https?\b|"
        r"metadata[\s_-]*(?:api|service)|instance\s+metadata\b)"
    )
    if re.match(rf"(?i)^{lead}config[\s_-]*drive\b", remainder):
        return not additional_http.search(remainder)
    if re.match(
        rf"(?i)^{lead}(?:(?:instance|guest|vm|http|https)\s+)*metadata\b"
        r"[^.;]{0,60}?\b(?:via|through|using|from|on|with)\s+"
        r"(?:the\s+)?config[\s_-]*drive\b",
        remainder,
    ):
        return not additional_http.search(remainder)
    return False


def metadata_positive_after_contrast(suffix):
    """Whether a later contrast clause positively claims the same subject."""
    for boundary in METADATA_CONTRAST_CLAUSE_RE.finditer(suffix):
        if (
            boundary.group(0).strip().lower() == "yet"
            and re.search(r"(?i)\bnot\s*$", suffix[: boundary.start()])
        ):
            # "not yet supported" is a negation, not a contrast clause.
            continue
        tail = suffix[boundary.end() :]
        tail = METADATA_PASSIVE_NEGATED_ACTOR_RE.sub(" ", tail)
        direct = METADATA_DIRECT_VERB_AFTER_RE.search(tail)
        if direct and not metadata_direct_object_is_non_http(
            tail[direct.end() :]
        ):
            return True
        pronoun_direct = METADATA_PRONOUN_DIRECT_VERB_RE.search(tail)
        if pronoun_direct and not metadata_direct_object_is_non_http(
            tail[pronoun_direct.end() :]
        ):
            return True
        use_match = METADATA_HTTP_USE_IN_CLAUSE_RE.search(tail)
        if (
            METADATA_POSITIVE_AFTER_RE.search(tail)
            or METADATA_HTTP_PREDICATE_AFTER_RE.search(tail)
            or (
                use_match
                and not metadata_use_match_is_negated(tail, use_match)
            )
        ):
            return True
    return False


def metadata_http_claim(text):
    """Return the first unnegated HTTP metadata/API claim in *text*.

    Negation and positive claim language must attach to the metadata mention
    itself. An unrelated "not supported" or "instead of" elsewhere in the
    same sentence must not hide a metadata claim, and config-drive's own
    metadata mechanism must not be mistaken for an HTTP metadata API claim.
    """
    for sentence in sentences(text):
        metadata_over_http = bool(
            re.search(
                r"(?i)\bmetadata\b[^.;]{0,60}"
                r"(?:\b(?:over|via|through|using|with)\s+https?\b"
                r"|\b(?:uses?|requires?|runs?|operates?|works?|responds?|"
                r"listens?)\s+(?:(?:over|on|via|through|with)\s+)?https?\b"
                r"|\bhttps?[-\s]?based\b)",
                sentence,
            )
        )
        for match in METADATA_CLAIM_RE.finditer(sentence):
            claim_text = match.group(0)
            start, end = match.span()
            if (
                not HTTP_METADATA_EXPLICIT_RE.search(claim_text)
                and not metadata_over_http
                and config_drive_supplies_metadata(sentence, start, end)
            ):
                continue
            prefix = sentence[max(0, start - 120) : start]
            suffix = sentence[end : end + 160]
            negated = (
                METADATA_NEGATED_BEFORE_RE.search(prefix)
                or METADATA_NEGATIVE_ACTOR_USE_BEFORE_RE.search(prefix)
                or METADATA_NEGATED_AFTER_RE.search(suffix)
            )
            if negated:
                # A contrast clause may re-assert the same metadata subject
                # ("not enabled, but it is implemented"). Negation in the
                # first clause must not suppress that later claim.
                if metadata_positive_after_contrast(suffix):
                    return sentence
                continue
            if (
                METADATA_POSITIVE_AFTER_RE.search(suffix)
                or METADATA_DIRECT_VERB_AFTER_RE.search(suffix)
                or METADATA_HTTP_PREDICATE_AFTER_RE.search(suffix)
                or METADATA_POSITIVE_BEFORE_RE.search(prefix)
            ):
                return sentence
    return None


def metadata_http_claim_in_value(value):
    """Check list/mapping leaves independently to preserve negation scope."""
    for scalar in flatten_scalars(value, include_keys=True):
        claim = metadata_http_claim(scalar)
        if claim:
            return claim
    return None


FOOTPRINT_SCOPE_BOUNDARY_RE = re.compile(
    r"(?i)(?:\s*;\s*|\s+\b(?:and|but|yet|while|whereas)\s+|,\s*)"
    r"(?=[^.;]{0,100}\b(?:50\s*(?:MB|MiB)|footprint)\b)"
)
FOOTPRINT_CLAIM_LANGUAGE_RE = re.compile(
    r"(?i)\b(?:guarantee(?:d|s)?|proven|measured|verified|validated|claimed|"
    r"supported|available|unmeasured|target|approximately)\b"
)
FOOTPRINT_CONTINUATION_RE = re.compile(
    r"(?i)\b(?:guarantee(?:d|s)?|proven|measured|verified|validated|"
    r"benchmarked?|benchmarks?|measurements?|deployed)\b|"
    r"\bin\s+production\b|\b\d+(?:\.\d+)?\s*(?:MB|MiB)\b"
)
FOOTPRINT_NEGATED_PREFIX_RE = re.compile(
    r"(?i)(?:"
    r"\bnot(?!\s+(?:only|just|merely)\b)"
    r"(?:\s+(?!(?:and|but|or|nor|yet|so)\b)\w+){0,3}\s*$"
    r"|\bnot\s+yet(?:\s+(?!(?:and|but|or|nor|so)\b)\w+){0,3}\s*$"
    r"|\bnever(?:\s+(?!(?:and|but|or|nor|yet|so)\b)\w+){0,3}\s*$"
    r"|\bno(?:\s+(?!(?:and|but|or|nor|yet|so)\b)\w+){0,3}\s*$"
    r"|\bwithout(?:\s+(?!(?:and|but|or|nor|yet|so)\b)\w+){0,3}\s*$"
    r"|\b(?:isn't|aren't|wasn't|weren't|hasn't|haven't|hadn't|won't|"
    r"wouldn't|shouldn't|couldn't|can't|cannot|mustn't|don't|doesn't|didn't)"
    r"(?:\s+\w+){0,3}\s*$"
    r"|\b(?:has|have|had|is|are|was|were)\s+yet\s+to\s+(?:be\s+)?"
    r"(?:\w+\s+){0,2}$"
    r"|\bcannot\s+be(?:\s+(?!(?:and|but|or|nor|yet|so)\b)\w+){0,3}\s*$"
    r"|\bcan't\s+be(?:\s+(?!(?:and|but|or|nor|yet|so)\b)\w+){0,3}\s*$"
    r"|\bneither\s*$"
    r"|\bneither(?:\s+(?!(?:and|but|or|nor|yet|so)\b)\w+){0,4}\s+nor\s*$"
    r"|\b(?:and\s+|but\s+|yet\s+)?nor(?:\s+\w+){0,3}\s*$"
    r"|\bnot(?!\s+(?:only|just|merely)\b)"
    r"(?![^.;]{0,80}\b(?:and|but|yet|so)\b)(?:\s+\w+){0,4}\s+or\s*$"
    r")"
)
FOOTPRINT_HARD_QUALIFIER_RE = re.compile(
    r"(?i)(?:unmeasured|unproven|explicitly_unproven|"
    r"\bnot\s+a\s+guarantee\b|\bnot\s+guaranteed\b|\bnot\s+claimed\b|"
    r"\b(?:do|does|did)\s+not\s+claim\b|"
    r"\b(?:cannot|can\s+not|can't|could\s+not|couldn't|will\s+not|won't|"
    r"would\s+not|should\s+not)\s+(?:\w+\s+){0,2}"
    r"(?:guarantee(?:d|s)?|claim(?:ed|s)?|promise(?:d|s)?)\b|"
    r"\b(?:do|does|did)\s+not\s+(?:\w+\s+){0,2}"
    r"(?:fit|fits|guarantee|claim|measure|verify|validate)\b|"
    r"\b(?:is|are|was|were|remains?)\s+(?:only\s+)?"
    r"(?:planned|proposed|unproven|unmeasured)\b|"
    r"\b(?:is|are|was|were)\s+not\s+\d+(?:\.\d+)?\s*(?:MB|MiB)\b|"
    r"\bno\s+(?:\w+\s+){0,4}(?:claim|guarantee)\b|"
    r"\bnever\s+(?:\w+\s+){0,4}(?:claim|guarantee)\b|"
    r"\bcannot\s+be\s+(?:\w+\s+){0,2}"
    r"(?:guaranteed|measured|benchmarked|verified|validated)\b|"
    r"\bnot\s+(?:measured|benchmarked|verified|validated)\b|"
    r"\bnot\s+(?!(?:only|just|merely)\b)(?:\w+\s+){0,4}"
    r"(?:guarantee(?:d|s)?|measurements?|measured|benchmarked|verified|"
    r"validated)\b"
    r"|\b(?:isn't|aren't|wasn't|weren't|hasn't|haven't|hadn't|won't|"
    r"wouldn't|shouldn't|couldn't|can't|mustn't)\s+"
    r"(?:be(?:en)?\s+)?(?:guaranteed|measured|benchmarked|verified|validated)\b|"
    r"\b(?:doesn't|don't|didn't)\s+(?:\w+\s+){0,2}"
    r"(?:guarantee(?:d|s)?|measured|benchmarked|verified|validated)\b|"
    r"\b(?:has|have|had|is|are|was|were)\s+yet\s+to\s+(?:be\s+)?"
    r"(?:guaranteed|measured|benchmarked|verified|validated)\b|"
    r"\bnever\s+(?:\w+\s+){0,4}"
    r"(?:claimed|measured|benchmarked|verified|validated)\b|"
    r"\bno\s+(?:\w+\s+){0,2}measurement\b|"
    r"\bneither\s+(?:\w+\s+){0,3}nor\s+"
    r"(?:measured|benchmarked|verified|validated|guaranteed)\b|"
    r"\bhistorical\b.{0,100}\bcandidate\b|"
    r"\bcandidate\b.{0,100}\bhistorical\b)"
)
FOOTPRINT_SOFT_QUALIFIER_RE = re.compile(
    r"(?i)(?:approximately|about|around|roughly|circa|~50|"
    r"\b(?:target|goal|expected)\b)"
)
FOOTPRINT_MEASURED_ASSERTION_RE = re.compile(
    r"(?i)\b(?:proven|measured|verified|validated|benchmarked|deployed)\b"
    r"|\bin\s+production\b"
    r"|\b(?:actual(?:\s+\w+){0,3}|usage|rss|resident(?:\s+\w+){0,2})"
    r"\b[^.;]{0,50}?\b\d+(?:\.\d+)?\s*(?:MB|MiB)\b"
    r"|\b(?:is|are|was|were|uses?|consumes?|measures?|occup(?:y|ies)|"
    r"takes?|requires?|needs?)\s+(?!not\b)"
    r"(?:(?:about|around|approximately|roughly|circa|only|just)\s+){0,2}"
    r"(?:~\s*)?\d+(?:\.\d+)?\s*(?:MB|MiB)\b"
    r"|\b(?:observed|measured|seen|recorded)\s+(?:at|as)\s+"
    r"(?:(?:about|around|approximately|roughly|circa)\s+)?"
    r"\d+(?:\.\d+)?\s*(?:MB|MiB)\b"
    r"|\b(?:fits?|stays?)\s+(?:\w+\s+){0,2}?"
    r"(?:in|under|below|within|at)\s+"
    r"(?:(?:about|around|approximately|roughly|circa)\s+)?"
    r"\d+(?:\.\d+)?\s*(?:MB|MiB)\b"
    r"|\b(?:benchmarks?|measurements?|observations?|profiling)\b"
    r"[^.;]{0,50}?\b\d+(?:\.\d+)?\s*(?:MB|MiB)\b"
    r"|\b\d+(?:\.\d+)?\s*(?:MB|MiB)\s+"
    r"(?:rss|resident|footprint)\b"
)
FOOTPRINT_NEGATED_MEASURED_PREFIX_RE = re.compile(
    r"(?i)(?:"
    r"\bnot(?!\s+(?:only|just|merely)\b)"
    r"(?:\s+(?!(?:and|but|or|nor|yet|so)\b)\w+){0,3}\s*$"
    r"|\bnot\s+yet(?:\s+(?!(?:and|but|or|nor|so)\b)\w+){0,3}\s*$"
    r"|\bnever(?:\s+(?!(?:and|but|or|nor|yet|so)\b)\w+){0,3}\s*$"
    r"|\bno(?:\s+(?!(?:and|but|or|nor|yet|so)\b)\w+){0,3}\s*$"
    r"|\bwithout(?:\s+(?!(?:and|but|or|nor|yet|so)\b)\w+){0,3}\s*$"
    r"|\b(?:do|does|did)\s+not\s+claim(?:\s+\S+){0,7}\s*$"
    r"|\bno\s+(?:\w+\s+){0,4}(?:claim|statement|evidence)\s+that\s+"
    r"(?:[\w'-]+\s+){0,8}$"
    r"|\b(?:isn't|aren't|wasn't|weren't|hasn't|haven't|hadn't|won't|"
    r"wouldn't|shouldn't|couldn't|can't|cannot|mustn't|don't|doesn't|didn't)"
    r"(?:\s+\w+){0,3}\s*$"
    r"|\b(?:has|have|had|is|are|was|were)\s+yet\s+to\s+(?:be\s+)?"
    r"(?:\w+\s+){0,2}$"
    r"|\bneither\s*$"
    r"|\bneither(?:\s+\w+){0,4}\s+nor\s*$"
    r"|\b(?:and\s+|but\s+|yet\s+)?nor(?:\s+\w+){0,3}\s*$"
    r"|\bnot(?!\s+(?:only|just|merely)\b)"
    r"(?![^.;]{0,80}\b(?:and|but|yet|so)\b)(?:\s+\w+){0,4}\s+or\s*$"
    r")"
)


def footprint_scopes(text):
    """Yield footprint claim scopes without cross-conjunction qualifiers.

    A following pronoun or footprint-claim sentence ("It is guaranteed.",
    "O3K guarantees it.", "Measured in production.") remains attached to the
    footprint context it refers to; a sentence boundary is not a claim-scope
    boundary for that coreference.
    """
    previous_footprint = None
    for sentence in sentences(text):
        has_footprint_context = bool(
            FOOTPRINT_RE.search(sentence)
            or re.search(r"(?i)\bfootprint\b", sentence)
        )
        if not has_footprint_context:
            if previous_footprint and (
                re.match(r"(?i)^(?:it|this|that|they|these|those)\b", sentence)
                or FOOTPRINT_CONTINUATION_RE.search(sentence)
            ):
                combined = f"{previous_footprint} {sentence}"
                yield combined
                previous_footprint = combined
            else:
                previous_footprint = None
            continue
        spans = []
        last = 0
        for boundary in FOOTPRINT_SCOPE_BOUNDARY_RE.finditer(sentence):
            spans.append((last, boundary.start()))
            last = boundary.end()
        spans.append((last, len(sentence)))
        for start, end in spans:
            scope = sentence[start:end].strip()
            if not scope:
                continue
            if FOOTPRINT_RE.search(scope):
                yield scope
            elif re.search(r"(?i)\bfootprint\b", scope) and (
                FOOTPRINT_CLAIM_LANGUAGE_RE.search(scope)
                or re.search(r"(?i)\b\d+(?:\.\d+)?\s*(?:MB|MiB)\b", scope)
            ):
                yield scope
        previous_footprint = sentence


def footprint_has_unnegated_guarantee(text):
    for match in FOOTPRINT_GUARANTEE_RE.finditer(text):
        prefix = text[max(0, match.start() - 70) : match.start()]
        if FOOTPRINT_NEGATED_PREFIX_RE.search(prefix):
            continue
        return True
    return False


def footprint_has_unnegated_measurement_assertion(text):
    for match in FOOTPRINT_MEASURED_ASSERTION_RE.finditer(text):
        prefix = text[max(0, match.start() - 70) : match.start()]
        if FOOTPRINT_NEGATED_MEASURED_PREFIX_RE.search(prefix):
            continue
        if re.search(r"(?i)\d+(?:\.\d+)?\s*(?:MB|MiB)\b", match.group(0)):
            if re.fullmatch(
                r"(?i)50(?:\.0+)?\s*(?:MB|MiB)\s+"
                r"(?:footprint|resident(?:\s+memory)?)",
                match.group(0),
            ):
                # The nominal "50 MB footprint/resident memory" phrase is the
                # claim context, not an observed measurement of the envelope.
                continue
            if re.search(
                r"(?i)\b(?:target|goal|expected|budget|limit|planned|proposed)"
                r"(?:\s+\w+){0,3}\s*$",
                prefix,
            ):
                continue
        return True
    return False


def footprint_is_qualified(text):
    if footprint_has_unnegated_measurement_assertion(text):
        return False
    if FOOTPRINT_HARD_QUALIFIER_RE.search(text):
        return True
    return bool(FOOTPRINT_SOFT_QUALIFIER_RE.search(text))


POSTGRES_SCOPE_PREDICATE_PATTERN = (
    r"(?:is|are|was|were|be|been|being|do|does|did|has|have|had|remains?|"
    r"must|should|will|would|may|might|can|could|cannot|can't|not|"
    r"requires?|needs?|supports?|provides?|offers?|implements?|enables?|"
    r"uses?|using|deploys?|runs?|works?|functions?|operates?|relies?|rely|"
    r"relying|depends?|depending|persists?|stores?|writes?|backs?|powers?|"
    r"drives?|serves?|adopts?|"
    r"selects?|picks?|chooses?|underpins?|recommends?|prefers?|suggests?)"
)
POSTGRES_SCOPE_BOUNDARY_RE = re.compile(
    r"(?i)(?:\s+\b(?:and|but|yet|while|whereas|although|though|because|since|"
    r"as|with|due\s+to|owing\s+to)\s+|\s+\beven\s+though\s+|\s*[:;]\s*|"
    r"\s+[—–-]\s+|\s+/\s+|,\s*)"
    rf"(?=(?:(?:\w+\s+){{1,3}}{POSTGRES_SCOPE_PREDICATE_PATTERN}\b"
    rf"|{POSTGRES_SCOPE_PREDICATE_PATTERN}\b))"
)
POSTGRES_LEFT_PREDICATE_RE = re.compile(
    rf"(?i)\b{POSTGRES_SCOPE_PREDICATE_PATTERN}\b"
)
POSTGRES_SHARED_SUBJECT_COORDINATION_RE = re.compile(
    r"(?i)(\bpostgres(?:ql)?\b(?:(?!\band\b)[^.;]){0,80}?"
    rf"\b{POSTGRES_SCOPE_PREDICATE_PATTERN}\b[^.;]{{0,80}}?"
    r"\s+\b(?:and|but|yet)\s+)"
    rf"(?={POSTGRES_SCOPE_PREDICATE_PATTERN}\b)"
)
POSTGRES_SUBJECT_RE = re.compile(r"(?i)\bpostgres(?:ql)?\b")
POSTGRES_PRONOUN_SUBJECT_RE = re.compile(
    r"(?i)^(?:it|this|that|they|these|those)\b"
)
POSTGRES_LEADING_CONTRAST_RE = re.compile(
    r"(?i)^(?:(?:and|but|yet|while|whereas|although|though|because|since|"
    r"as|with|due\s+to|owing\s+to|even\s+though|despite|however|"
    r"nonetheless|nevertheless)\b[\s,]*)+"
)
POSTGRES_DIRECT_OBJECT_PRONOUN_RE = re.compile(
    r"(?i)\b(uses?|using|deploys?|deploying|runs?|running|supports?|"
    r"provides?|offers?|implements?|enables?|selects?|adopts?|chooses?|"
    r"picks?|backs?|powers?|stores?|persists?|serves?|underpins?|drives?|"
    r"employs?|employing|leverages?|leveraging|hosts?|hosting|"
    r"rel(?:y|ies|ying)\s+(?:on|upon)|depend(?:s|ing)?\s+(?:on|upon))"
    r"\s+it\b"
)
POSTGRES_OBJECT_PRONOUN_RE = re.compile(
    r"(?i)\b(in|on|with|via|by|through|using|from|into|onto|of|for|to|"
    r"upon)\s+it\b"
)
POSTGRES_PRODUCTION_NOUN_PATTERN = (
    r"(?:(?:the|a|an|our|your|their|his|her|its|my)\s+)?"
    r"(?:[\w-]+(?:['’]s)?\s+){0,4}?"
    r"production[-\s]+(?:grade|database|backend|datastore|workloads?|"
    r"deployments?|data|persistence|infrastructure|platform|systems?|"
    r"services?|state)"
)


def postgres_claim_scopes(text):
    """Yield independent PostgreSQL claim scopes without negation bleed."""
    # Work from complete sentences here. The scope splitter below handles
    # contrast conjunctions itself and must see both sides so a shared
    # PostgreSQL subject can be carried into a coordinated predicate.
    previous_subject = False
    for sentence in sentences(text):
        sentence_has_subject = bool(POSTGRES_SUBJECT_RE.search(sentence))
        subject_available = previous_subject
        inherited_pronoun = False
        # Semicolons always end a claim scope. This keeps an active-use
        # phrase ("uses SQLite ...") from reaching a later "without
        # PostgreSQL" clause.
        for clause in re.split(r"\s*;\s*", sentence):
            if not clause.strip():
                continue
            clause_has_subject = bool(POSTGRES_SUBJECT_RE.search(clause))
            subject_available = subject_available or clause_has_subject
            segments = [
                segment
                for segment in re.split(r"(\([^)]*\))", clause)
                if segment and segment.strip()
            ]
            for segment in segments:
                # A coordinated predicate can share the PostgreSQL subject
                # ("PostgreSQL is not used for CI and powers production").
                # Repeat the subject so the later predicate is evaluated on
                # its own instead of inheriting the earlier negation.
                segment = POSTGRES_SHARED_SUBJECT_COORDINATION_RE.sub(
                    lambda match: match.group(1) + "PostgreSQL ", segment
                )
                spans = []
                last = 0
                for boundary in POSTGRES_SCOPE_BOUNDARY_RE.finditer(segment):
                    if (
                        re.fullmatch(r"(?i)\s+and\s+", boundary.group(0))
                        and not POSTGRES_LEFT_PREDICATE_RE.search(
                            segment[: boundary.start()]
                        )
                    ):
                        # A compound subject ("PostgreSQL and MySQL are
                        # supported") is not two independent claim scopes.
                        continue
                    spans.append((last, boundary.start()))
                    last = boundary.end()
                spans.append((last, len(segment)))
                for start, end in spans:
                    scope = segment[start:end].strip()
                    # Contrast punctuation can leave a coordinating
                    # conjunction attached to the following scope
                    # ("not used for CI, but it powers production").
                    scope = POSTGRES_LEADING_CONTRAST_RE.sub(
                        "", scope
                    ).strip()
                    if not scope:
                        continue
                    # A later sentence/clause may refer back to the governed
                    # PostgreSQL subject with a subject or object pronoun
                    # ("It powers production workloads"; "state is stored in
                    # it"). Restore that subject before matching so a prior
                    # negation cannot hide the claim.
                    if (
                        subject_available
                        and not POSTGRES_SUBJECT_RE.search(scope)
                    ):
                        restored = POSTGRES_PRONOUN_SUBJECT_RE.sub(
                            "PostgreSQL", scope, count=1
                        )
                        if restored == scope:
                            restored = POSTGRES_DIRECT_OBJECT_PRONOUN_RE.sub(
                                lambda match: (
                                    f"{match.group(1)} PostgreSQL"
                                ),
                                scope,
                            )
                        if restored == scope:
                            restored = POSTGRES_OBJECT_PRONOUN_RE.sub(
                                lambda match: (
                                    f"{match.group(1)} PostgreSQL"
                                ),
                                scope,
                            )
                        if restored != scope:
                            scope = restored
                            inherited_pronoun = True
                    # Match within the independent scope. Matching across a
                    # conjunction/comma boundary lets a negative clause
                    # consume the start of a following positive claim (or
                    # vice versa), making claim detection depend on clause
                    # order.
                    if any(
                        pattern.search(scope)
                        for pattern in POSTGRES_CLAIM_PATTERNS
                    ):
                        yield scope
        previous_subject = sentence_has_subject or inherited_pronoun


POSTGRES_NEGATED_STATE_RE = re.compile(
    r"(?i)\bpostgres(?:ql)?\b(?:\s+[\w'-]+){0,3}?\s+"
    r"(?:"
    r"(?:is|are|was|were|be|been|being|remains?)\s+not\s+"
    r"(?:yet\s+|currently\s+|actually\s+|fully\s+|officially\s+)?"
    r"|(?:has|have|had)\s+not\s+been\s+(?:yet\s+)?"
    r"|(?:isn't|aren't|wasn't|weren't|hasn't|haven't|hadn't)\s+"
    r"(?:been\s+)?"
    r"|(?:cannot|can\s+not|can't|could\s+not|couldn't)\s+be\s+"
    r")"
    r"(?:supported|available|implemented|enabled|delivered|provided|offered|"
    r"verified|validated|proven|released|shipped|deployed|used|live|ga|"
    r"production[-\s]ready|in\s+production|recommended|preferred|suggested|"
    r"prohibited|forbidden|unavailable|unsupported|unproven|planned|absent|"
    r"deferred)\b"
)
POSTGRES_NEGATIVE_POSTURE_RE = re.compile(
    r"(?i)\bpostgres(?:ql)?\b(?:\s+[\w'-]+){0,3}?\s+"
    r"(?:(?:is|are|was|were|remains?)\s+)?"
    r"(?:unsupported|unavailable|prohibited|forbidden|absent|deferred|"
    r"unproven|planned|out\s+of\s+scope|not\s+in\s+scope)\b"
)
POSTGRES_NEGATED_CLAIM_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:instead\s+of|rather\s+than)\s+(?:\w+\s+){0,5}"
    r"postgres(?:ql)?\b"
    r"|\bwithout\s+(?:\w+\s+){0,4}postgres(?:ql)?\b"
    r"|\b(?:do|does|did)\s+not\s+claim\b[^.;]{0,80}\bpostgres(?:ql)?\b"
    r"|\bnever\s+claims?\b[^.;]{0,80}\bpostgres(?:ql)?\b"
    r"|\b(?:makes?|made)\s+no\s+(?:\w+\s+){0,2}claims?\b"
    r"[^.;]{0,80}\bpostgres(?:ql)?\b"
    r")"
)
POSTGRES_NEGATED_PRODUCTION_READY_RE = re.compile(
    r"(?i)\b(?:is|are|was|were|be|been|being|remains?)\s+not\s+"
    r"(?:\w+\s+){0,2}production[-\s]ready\b[^.;]{0,60}\bpostgres(?:ql)?\b"
)


def postgres_claim_is_qualified(sentence):
    full_sentence = sentence
    sentence = re.split(
        r"(?i)\b(?:although|though|even\s+though|despite|even\s+if|if|when|"
        r"unless|where|whereas|while)\b",
        sentence,
        maxsplit=1,
    )[0]
    if POSTGRES_NEGATED_CLAIM_RE.search(sentence):
        return True
    if POSTGRES_NEGATED_STATE_RE.search(sentence):
        return True
    if POSTGRES_NEGATIVE_POSTURE_RE.search(sentence):
        return True
    if POSTGRES_NEGATED_PRODUCTION_READY_RE.search(sentence):
        return True
    if re.search(r"(?i)\bnot\s+postgres(?:ql)?(?=\s*(?:[,.;!?]|$))", sentence):
        return True
    if re.search(
        r"(?i)\b(?:is|are|was|were|be|been|being)\s+(?:not|never)\s+"
        r"(?:\w+\s+){0,2}(?:stored|persisted|kept|saved|written)\s+"
        r"(?:in|into|inside|on|to|within)\s+"
        r"(?:a\s+|an\s+|the\s+)?postgres(?:ql)?\b",
        sentence,
    ):
        return True
    if re.search(
        r"(?i)\bno\s+(?:\w+\s+){0,5}(?:state|data|metadata|records?|"
        r"objects?|workloads?)\b[^.;]{0,40}\b(?:is|are|was|were)\s+"
        r"(?:\w+\s+){0,2}(?:stored|persisted|kept|saved|written)\s+"
        r"(?:in|into|inside|on|to|within)\s+"
        r"(?:a\s+|an\s+|the\s+)?postgres(?:ql)?\b",
        sentence,
    ):
        return True
    if re.search(
        r"(?i)\b(?:do|does|did)\s+not\s+(?:\w+\s+){0,2}"
        r"(?:support|provide|offer|implement|enable|deploy|use|run|"
        r"rel(?:y|ies)|depends?|persists?|powers?|drives?|back|store|serve|"
        r"ship|write|employ|leverage|host)\b"
        r"[^.]{0,60}\bpostgres(?:ql)?\b",
        sentence,
    ):
        return True
    if re.search(
        r"(?i)\b(?:(?:am|is|are|was|were|be|been|being)\s+"
        r"(?:still\s+|currently\s+|actually\s+|really\s+)?not|"
        r"(?:have|has|had)\s+not\s+been)\s+"
        r"(?:[\w-]+\s+){0,2}"
        r"(?:using|deploying|running|relying|depending|supporting|backing|"
        r"storing|persisting|employing|leveraging|hosting)\b"
        r"[^.;]{0,60}\bpostgres(?:ql)?\b",
        sentence,
    ):
        return True
    if re.search(
        r"(?i)\b(?:have|has|had)\s+not\s+(?!(?:only|just|merely|simply)\b)"
        r"(?:been\s+)?(?:[\w-]+\s+){0,2}?"
        r"(?:used|deployed|run|supported|provided|offered|implemented|"
        r"enabled|backed|powered|stored|persisted|served|employed|hosted|"
        r"leveraged)\b[^.;]{0,60}\bpostgres(?:ql)?\b",
        sentence,
    ):
        return True
    if re.search(
        r"(?i)\b(?:stop(?:s|ped|ping)?|ceas(?:e|es|ed)|quit(?:s|ting)?|"
        r"discontinu(?:e|es|ed)|end(?:s|ed)?)\s+"
        r"(?:[\w-]+\s+){0,2}"
        r"(?:using|use(?:\s+of)?|usage(?:\s+of)?|deploying|running|relying|"
        r"depending|supporting|backing|storing|persisting|employing|"
        r"leveraging|hosting)\b"
        r"[^.;]{0,60}\bpostgres(?:ql)?\b",
        sentence,
    ):
        return True
    if re.search(
        r"(?i)\bno\s+(?:[\w-]+\s+){0,5}"
        r"(?:use|uses|using|deploy(?:s|ing)?|run(?:s|ning)?|"
        r"support(?:s|ing)?|rely(?:ing)?|relies|depend(?:s|ing)?)"
        r"(?:\s+on)?\s+(?:[\w-]+\s+){0,2}postgres(?:ql)?\b",
        sentence,
    ):
        return True
    if re.search(
        r"(?i)\b(?:use|uses|used|using|deploy(?:s|ed|ing)?|"
        r"run(?:s|ning)?|employ(?:s|ed|ing)?|leverag(?:e|es|ed|ing)|"
        r"host(?:s|ed|ing)?)\s+no\s+(?:[\w-]+\s+){0,2}postgres(?:ql)?\b",
        sentence,
    ):
        return True
    if re.search(
        r"(?i)\bavoid(?:s|ed|ing)?\s+"
        r"(?:(?!(?:and|but|or|nor|yet|so)\b)[\w-]+\s+){0,4}?"
        r"(?:using|use(?:\s+of)?|deploying|running|relying|depending|"
        r"supporting|backing|storing|persisting|employing|leveraging|"
        r"hosting)\b[^.;]{0,60}\bpostgres(?:ql)?\b",
        sentence,
    ):
        return True
    if re.search(
        r"(?i)\b(?:will|would|shall|should|must)\s+not\s+(?:\w+\s+){0,2}"
        r"(?:support|provide|offer|implement|enable|deploy|use|run|"
        r"rel(?:y|ies)|depends?|persists?|powers?|drives?|back|store|serve|"
        r"ship|write|employ|leverage|host)\b"
        r"[^.]{0,60}\bpostgres(?:ql)?\b",
        sentence,
    ):
        return True
    if re.search(
        r"(?i)\b(?:don't|doesn't|didn't|won't|wouldn't|shouldn't|mustn't|"
        r"haven't|hasn't|hadn't)\s+"
        r"(?!(?:only|just|merely|simply)\b)(?:\w+\s+){0,2}"
        r"(?:support|provide|offer|implement|enable|deploy|use|run|used|"
        r"deployed|backed|powered|stored|persisted|served|supported|provided|"
        r"offered|implemented|enabled|using|deploying|running|relying|"
        r"depending|supporting|backing|storing|persisting|serving|employing|"
        r"leveraging|hosting|providing|offering|implementing|enabling|"
        r"shipping|writing|rel(?:y|ies)|depends?|persists?|powers?|"
        r"drives?|back|store|serve|ship|write|employ|employ(?:ed)?|"
        r"leverage|leveraged|host|hosted)\b"
        r"[^.]{0,60}\bpostgres(?:ql)?\b",
        sentence,
    ):
        return True
    if re.search(
        r"(?i)\b(?:cannot|can\s+not|can't|could\s+not|couldn't)\s+"
        r"(?:\w+\s+){0,2}(?:support|provide|offer|implement|enable|deploy|"
        r"use|run|rel(?:y|ies)|depends?|persists?|powers?|drives?|back|store|"
        r"serve|ship|write|employ|leverage|host)\b"
        r"[^.]{0,60}\bpostgres(?:ql)?\b",
        sentence,
    ):
        return True
    if re.search(
        r"(?i)\bnever\s+(?:\w+\s+){0,2}"
        r"(?:supports?|provides?|offers?|implements?|enables?|deploys?|"
        r"uses?|runs?|rel(?:y|ies)|depends?|persists?|powers?|drives?|"
        r"backs?|stores?|serves?|employs?|leverages?|hosts?|deployed|used|"
        r"backed|powered|stored|persisted|served|employed|hosted|leveraged)\b"
        r"[^.]{0,60}\bpostgres(?:ql)?\b",
        sentence,
    ):
        return True
    if re.search(
        r"(?i)\bpostgres(?:ql)?\b[^.]{0,50}\b(?:do|does|did)\s+not\s+"
        r"(?:\w+\s+){0,2}(?:support|provide|offer|implement|enable|deploy|"
        r"use|run|rel(?:y|ies)|depends?|persists?|powers?|drives?|back|store|serve|ship|write)\b",
        sentence,
    ):
        return True
    if re.search(
        r"(?i)\bpostgres(?:ql)?\b[^.]{0,60}\b(?:should|shall|must|would|"
        r"could|may|might|will|ought(?:\s+to)?)\s+not\s+(?:to\s+)?"
        r"(?:be\s+)?(?:used|deployed|run|running|supported|available|"
        r"implemented|enabled|live|ga|recommended|preferred|suggested)\b",
        sentence,
    ):
        return True
    if re.search(
        rf"(?i)\bpostgres(?:ql)?\b[^.]{{0,60}}\b(?:should|shall|must|would|"
        rf"could|may|might|will|ought(?:\s+to)?)\s+not\s+(?:to\s+)?"
        rf"(?:be\s+)?{POSTGRES_PRODUCTION_NOUN_PATTERN}\b",
        sentence,
    ):
        return True
    if re.search(
        r"(?i)\bpostgres(?:ql)?\b[^.]{0,60}\b(?:should|shall|must|would|"
        r"could|may|might|will|ought(?:\s+to)?)\s+not\s+(?:to\s+)?"
        r"(?:be\s+)?in\s+production\b",
        sentence,
    ):
        return True
    if re.search(
        r"(?i)\bpostgres(?:ql)?\b[^.]{0,60}\b(?:should|shall|must|would|"
        r"could|may|might|will)\s+never\s+(?:be\s+)?"
        rf"(?:used|deployed|run|running|supported|available|implemented|"
        rf"enabled|live|ga|serv(?:e|ing)|backs?|stores?|powers?|"
        rf"{POSTGRES_PRODUCTION_NOUN_PATTERN})\b",
        sentence,
    ):
        return True
    if re.search(
        r"(?i)\bpostgres(?:ql)?\b[^.]{0,60}\b(?:shouldn't|mustn't|won't|"
        r"wouldn't|couldn't|can't)\s+(?:be\s+)?"
        r"(?:used|deployed|run|running|supported|available|implemented|"
        r"enabled|live|ga|serv(?:e|ing)|backs?|stores?|powers?)\b",
        sentence,
    ):
        return True
    if re.search(
        r"(?i)\bno\s+(?:\w+\s+){0,3}postgres(?:ql)?\s+"
        r"(?:\w+\s+){0,2}support\b",
        sentence,
    ):
        return True
    if re.search(
        r"(?i)\bpostgres(?:ql)?\b[^.]{0,50}\blacks?\b[^.]{0,40}\bsupport\b",
        sentence,
    ):
        return True
    if re.search(
        r"(?i)\bpostgres(?:ql)?\s+support\s+(?:does|did)\s+not\s+exist\b",
        sentence,
    ):
        return True
    if re.search(
        r"(?i)\bno\s+(?:\w+\s+){0,2}support\s+(?:for\s+)?postgres(?:ql)?\b",
        sentence,
    ):
        return True
    if re.search(
        r"(?i)\bwithout\s+(?:\w+\s+){0,2}support\s+(?:for\s+)?postgres(?:ql)?\b"
        r"|\bwithout\s+postgres(?:ql)?\s+support\b",
        sentence,
    ):
        return True
    if re.search(
        r"(?i)\bpostgres(?:ql)?\s+(?:is|are|was|were|be|been|being|remains?)\s+"
        r"(?:not\s+(?!(?:only|just|merely)\b)|never\s+|unavailable\b|"
        r"unsupported\b|prohibited\b|forbidden\b|absent\b|deferred\b|"
        r"unproven\b|planned\b)",
        sentence,
    ):
        return True
    if re.search(
        r"(?i)\bpostgres(?:ql)?\s+support\s+(?:is|remains?)\s+"
        r"(?:not\s+(?!(?:only|just|merely)\b)|never\s+|unavailable\b|"
        r"unsupported\b|prohibited\b|forbidden\b|absent\b|deferred\b|"
        r"unproven\b|planned\b)",
        sentence,
    ):
        return True
    if re.search(
        r"(?i)\bpostgres(?:ql)?\b[^.]{0,60}\b(?:out\s+of\s+scope|"
        r"outside\s+(?:the\s+)?scope|not\s+in\s+scope)\b",
        sentence,
    ):
        return True
    if re.search(
        r"(?i)\bpostgres(?:ql)?(?:\s+\w+){0,2}\s+"
        r"(?:isn't|aren't|wasn't|weren't)\s+"
        r"(?:supported|available|implemented|enabled|production[-\s]ready|"
        r"used|deployed|live|ga)\b",
        sentence,
    ):
        return True
    if re.search(
        r"(?i)\bpostgres(?:ql)?\s+support\s+"
        r"(?:isn't|aren't|wasn't|weren't)\s+"
        r"(?:supported|available|implemented|enabled|production[-\s]ready)\b",
        sentence,
    ):
        return True
    if re.search(
        r"(?i)\bpostgres(?:ql)?\s+(?:adapter|persistence|backend|database|"
        r"deployment|production)(?:\s+\w+){0,2}\s+"
        r"(?:is|are|was|were|remains?)\s+not\s+(?!(?:only|just|merely)\b)",
        sentence,
    ):
        return True
    if re.search(
        r"(?i)\bpostgres(?:ql)?\s+(?:is\s+)?required\s+(?:before|for)\b",
        sentence,
    ):
        return True
    if re.search(
        r"(?i)\b(?:do|does|did)\s+not\b[^.]{0,60}\bprove\b"
        r"[^.]{0,50}\b(?:postgres(?:ql)?\s+support|support|"
        r"production(?:\s+readiness)?)\b",
        sentence,
    ):
        return True
    if re.search(
        r"(?i)\bpostgres(?:ql)?\b[^.]{0,40}\b(?:cannot|can\s+not|can't)\s+"
        r"be\s+(?:\w+\s+){0,2}"
        r"(?:supported|available|implemented|verified|proven|used|deployed|"
        r"run|running|live|ga|recommended|preferred|suggested)\b",
        sentence,
    ):
        return True
    if re.search(
        r"(?i)\b(?:not|never)\s+(?!(?:only|just|merely)\b)"
        r"(?:\w+\s+){0,2}(?:supported|available|implemented|verified|proven|"
        r"production[-\s]ready|claimed)\b",
        sentence,
    ):
        return True
    if re.search(
        r"(?i)(?:\bpostgres(?:ql)?\b[^.]{0,60}\b(?:support|supported|"
        r"available)\b[^.]{0,40}\b(?:planned|unproven)\b|"
        r"\b(?:planned|unproven)\b[^.]{0,60}\bpostgres(?:ql)?\b|"
        r"\bno\s+(?:\w+\s+){0,2}postgres(?:ql)?\s+support\b)",
        sentence,
    ):
        return True
    if re.search(
        r"(?i)\b(?:where|when|if|unless|"
        r"only\s+(?:after|when|if|unless|once|with|under|upon|given|following|"
        r"where|by)\b|subject\s+to|"
        r"conditional(?:ly)?(?:\s+on)?|provided\s+that|before|until)\b"
        r"[^.]{0,120}\b(?:postgres(?:ql)?|conformance|adapter|gate|"
        r"qualification|proven)\b",
        full_sentence,
    ):
        return True
    if re.search(
        r"(?i)\b(?:where|when|if|unless|"
        r"only\s+(?:after|when|if|unless|once|with|under|upon|given|following|"
        r"where|by)\b|subject\s+to|"
        r"conditional(?:ly)?(?:\s+on)?|provided\s+that|before|until)\b"
        r"[^.]{0,120}\bprofiles?\b[^.]{0,80}?\b(?:evidence|"
        r"conformance|gate|qualification|verified|proven|"
        r"cover(?:ed|s|age)?)\b",
        full_sentence,
    ):
        return True
    if re.search(
        r"(?i)\b(?:requires?|needs?|must)\b"
        r"(?!\s+(?:\w+\s+){0,2}(?:no|not|never|without|zero|0|neither|"
        r"none|minimal|partial|limited|insufficient|inadequate|token|nominal|"
        r"little|some|basic|weak|shallow|superficial)\b)"
        r"[^.]{0,80}?\b(?:postgres(?:ql)?|conformance|adapter|gate|"
        r"qualification)\b",
        full_sentence,
    ):
        return True
    if re.search(r"(?i)\bsupport\s+(?:is\s+)?required\b", sentence):
        return True
    if re.search(
        r"(?i)\bpostgres(?:ql)?\s+support\s+provide\b[^.]{0,100}\bfoundations?\b",
        sentence,
    ):
        return True
    return False


def evidence_entries(record):
    if not isinstance(record, dict):
        return
    for list_name in EVIDENCE_LISTS:
        entries = record.get(list_name, [])
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if isinstance(entry, dict):
                yield list_name, entry


EVIDENCE_SUCCESS_CRITERIA_NOUN_PATTERN = (
    r"(?:criteria|criterion|metrics?|measures?|definitions?|thresholds?)"
)
EVIDENCE_SUCCESS_DEFINITION_ADVERB_PATTERN = (
    r"(?:(?:explicitly|formally|clearly|publicly|officially|properly|"
    r"previously)\s+)*"
)
EVIDENCE_SUCCESS_DEFINITION_VERB_PATTERN = (
    r"(?:defined|specified|established|set|documented|recorded|published|"
    r"agreed)"
)
EVIDENCE_SUCCESS_MET_VERB_PATTERN = (
    r"(?:met|satisfied|achieved|reached|fulfilled|passed)"
)
EVIDENCE_NEGATIVE_ASSERTION_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:not|never)\s+(?!(?:only|just|merely)\b)(?:\w+\s+){0,3}"
    r"(?:proven|verified|validated|tested|run|ran|executed|covered|passed|"
    r"available|measured|performed|done|carried\s+out|"
    r"complet(?:e|es|ed|ing)?|finish(?:es|ed|ing)?|happened|occurred|"
    r"succeed(?:s|ed|ing)?|successful|success|work(?:s|ed|ing)?|"
    r"met|satisfied|achieved|reached|fulfilled|start(?:s|ed|ing)?)\b"
    r"|\b(?:unproven|untested|unverified|unvalidated|unavailable|unmeasured|"
    r"missing|absent|failed|failing|fails|pending|incomplete|partial(?:ly)?|"
    r"unpublished|unsuccessful|unfinished|unmet|unsatisfied|unachieved|"
    r"unfulfilled|unstarted|aborted|cancelled|canceled|blocked|deferred|"
    r"outstanding)\b"
    r"|\bnot\s+successful\b"
    rf"|\b(?:no|zero)\s+(?:[\w-]+\s+){{0,2}}"
    rf"(?:success(?:es)?|successful)\b"
    rf"(?!\s+{EVIDENCE_SUCCESS_CRITERIA_NOUN_PATTERN}\b"
    rf"(?:\s*(?:,|/|\bor\b|\band\b)\s*(?:(?:\bor\b|\band\b)\s*)?"
    rf"{EVIDENCE_SUCCESS_CRITERIA_NOUN_PATTERN}\b)*"
    rf"\s+(?:(?:were|was|are|is|been|be)\s+)?"
    rf"{EVIDENCE_SUCCESS_DEFINITION_ADVERB_PATTERN}"
    rf"{EVIDENCE_SUCCESS_DEFINITION_VERB_PATTERN}\b"
    rf"(?!\s*(?:,|;)?\s*(?:or|and|but|nor|yet)\s+"
    rf"(?:[\w-]+\s+){{0,2}}{EVIDENCE_SUCCESS_MET_VERB_PATTERN}\b))"
    rf"|\b(?:none|no|zero)\s+(?:[\w-]+\s+){{0,6}}?"
    rf"{EVIDENCE_SUCCESS_MET_VERB_PATTERN}\b"
    r"|\b(?:remains?|stays?|is|are|was|were)(?:\s+still)?\s+open\b"
    r"|\b(?:not|never)\s+(?!(?:only|just|merely)\b)(?:\w+\s+){0,3}"
    r"(?:complete(?:d)?|published)\b"
    r"|\b(?:has|have|had|is|are|was|were)\s+not\s+"
    r"(?!(?:only|just|merely)\b)(?:\w+\s+){0,2}"
    r"(?:complete(?:d)?|published|performed|finish(?:ed)?|"
    r"succeed(?:ed)?|successful)\b"
    r"|\b(?:tests?|checks?|operations?|steps?|runs?|jobs?|gates?|"
    r"guards?)\s+(?:had|have|has|encounter(?:ed|s)?|experienced|reported|"
    r"showed|show|contained|contain|recorded|observed|saw|seen|found|"
    r"resulted\s+in)\s+(?:\w+\s+){0,5}failures?\b"
    r"|\bthere\s+(?:were|was|are|is|have\s+been|has\s+been)\s+"
    r"(?:\w+\s+){0,2}failures?\b"
    r"|\b(?:(?:is|are|was|were|be|been|being|has|have|had)\s+"
    r"(?:been\s+)?)?(?:unable\s+to|incapable\s+of|powerless\s+to)\s+"
    r"(?:be\s+)?(?:[\w-]+\s+){0,2}"
    r"(?:complet(?:ed|ing)?|published|performed|verified|validated|tested|"
    r"run|executed|measured|pass(?:ed|ing)?|succeed(?:ed|ing)?|"
    r"finish(?:ed|ing)?|successful|work(?:ed)?|start(?:ed|ing)?|"
    r"meet|satisf(?:y|ied)|achiev(?:e|ed)|fulfill(?:ed)?)\b"
    r"|\b(?:hasn't|haven't|hadn't|isn't|aren't|wasn't|weren't|don't|"
    r"doesn't|didn't|won't|wouldn't|shouldn't|couldn't|can't|mustn't)\s+"
    r"(?!(?:only|just|merely)\b)"
    r"(?:been\s+)?(?:(?:really|actually|exactly|quite|entirely|totally|"
    r"fully)\s+)?(?:(?:able\s+to|capable\s+of)\s+(?:be\s+)?)?"
    r"(?:complet(?:ed|ing)?|published|performed|verified|validated|"
    r"tested|run|executed|measured|pass(?:ed|ing)?|succeed(?:ed|ing)?|"
    r"finish(?:ed|ing)?|successful|work(?:ed|ing)?|meet|satisf(?:y|ied)|"
    r"achiev(?:e|ed)|fulfill(?:ed)?|"
    r"(?:an?\s+)?(?:[\w-]+\s+){0,2}success)\b"
    r"|\b(?:could\s+not|cannot|can\s+not)\s+(?:\w+\s+){0,2}"
    r"(?:complete(?:d)?|published|performed|verified|validated|tested|run|"
    r"ran|executed|measured|pass(?:ed)?|succeed(?:ed)?|finish(?:ed)?|"
    r"successful|meet|satisf(?:y|ied)|achiev(?:e|ed)|fulfill(?:ed)?)\b"
    r"|\b(?:still\s+)?in\s+progress\b"
    r"|\b(?:is|are|was|were|remains?)\s+planned\b"
    r"|\b(?:was|were|is|are|has|have|had)\s+(?:\w+\s+){0,2}skipped\b"
    r"|\b(?:has|have|had|is|are|was|were)\s+yet\s+to\s+(?:be\s+)?"
    r"(?:run|execut(?:e|ed|ing)?|complet(?:e|ed|ing)?|publish(?:ed)?|"
    r"verif(?:y|ied)|validat(?:e|ed)|test(?:ed)?|perform(?:ed)?|"
    r"measur(?:e|ed|ing)?|pass(?:ed)?|succeed(?:ed)?|finish(?:ed)?|"
    r"work(?:ed)?|successful|start(?:ed)?|meet|satisf(?:y|ied))\b"
    r"|\b(?:remains?|stays?|is|are|was|were)\s+(?:still\s+)?to\s+be\s+"
    r"(?:run|executed?|completed?|published|verified|validated|tested|"
    r"performed|measured|passed)\b"
    r"|\bnever\s+(?:\w+\s+){0,3}"
    r"(?:took\s+place|taken\s+place|carried\s+out|happened|occurred)\b"
    r"|\b(?:do|does|did|is|are|was|were)\s+not\s+"
    r"(?!(?:only|just|merely)\b)(?:\w+\s+){0,2}"
    r"(?:prove[dn]?|verif(?:y|ied)|validat(?:e|ed)|test(?:ed)?|run|"
    r"execute[dn]?|cover(?:ed)?|pass(?:ed)?|available|measure[dn]?|"
    r"succeed(?:ed)?|finish(?:ed)?|happen(?:ed)?|occur(?:red)?|"
    r"start(?:ed)?|met|satisf(?:y|ied))\b"
    r"|\b(?:no|without)\s+(?:\w+\s+){0,2}"
    r"(?:evidence|tests?|coverage|verification|conformance|measurements?|"
    r"artifacts?)\b"
    r"|\bevidence\s+(?:is\s+)?(?:missing|unavailable|absent|not\s+available)\b"
    r")"
)


EVIDENCE_NEGATED_OUTCOME_TERM = (
    r"(?:failed|failing|failures?|skipped|skipping|skips?|blocked|"
    r"unsuccessful|incomplete|pending)"
)
EVIDENCE_NEGATED_OUTCOME_PREDICATE = (
    rf"(?:(?:any\s+)?{EVIDENCE_NEGATED_OUTCOME_TERM}|"
    rf"(?:were|was|are|is|been|be|have\s+been|has\s+been)\s+"
    rf"(?:any\s+)?{EVIDENCE_NEGATED_OUTCOME_TERM})"
)
EVIDENCE_NEGATED_FAILURE_LEAD = (
    rf"(?:\b(?:no|none|zero|without|neither|0)\s+(?:[\w-]+\s+){{0,4}}"
    rf"|\bnot\s+(?:a\s+single|one|any)\s+(?:[\w-]+\s+){{0,3}}"
    rf"|\bnothing\s+(?:[\w-]+\s+){{0,2}}"
    rf"|\b(?:the\s+)?(?:tests?|checks?|operations?|steps?|runs?|jobs?|"
    rf"gates?|guards?)\s+(?:(?:were|was|are|is|have\s+been|has\s+been)\s+)?"
    rf"(?:not|never)\s+"
    rf"(?:(?:marked|reported|considered|treated|flagged|recorded|seen|"
    rf"counted|found)\s+)?"
    rf"|\b(?:(?:and|but|or)\s+)?"
    rf"(?:were|was|are|is|have\s+been|has\s+been)\s+(?:not|never)\s+"
    rf"(?:(?:marked|reported|considered|treated|flagged|recorded|seen|"
    rf"counted|found)\s+)?"
    rf"|\b(?:and|but|or)\s+(?:not|never)\s+"
    rf"(?:(?:marked|reported|considered|treated|flagged|recorded|seen|"
    rf"counted|found)\s+)?)"
)
EVIDENCE_NEGATED_FAILURE_RE = re.compile(
    rf"(?i){EVIDENCE_NEGATED_FAILURE_LEAD}"
    rf"{EVIDENCE_NEGATED_OUTCOME_TERM}"
    rf"(?:\s*,\s*{EVIDENCE_NEGATED_OUTCOME_TERM})*"
    rf"(?:\s*(?:,|;)?\s*(?:(?:and|but|yet)\s+)?"
    rf"(?:or|and|nor|neither)\s+(?:none\s+)?"
    rf"{EVIDENCE_NEGATED_OUTCOME_PREDICATE})*\b"
)


def evidence_text_is_affirmative(text):
    """Whether passed evidence text avoids explicitly negating the evidence."""
    normalized = re.sub(r"[-_]+", " ", str(text))
    normalized = re.sub(r"\s+", " ", normalized)
    # "no operation failed"/"zero failures" is an affirmative statement
    # about the run, not a failed-evidence assertion.
    normalized = EVIDENCE_NEGATED_FAILURE_RE.sub(" ", normalized)
    return not EVIDENCE_NEGATIVE_ASSERTION_RE.search(normalized)


def markdown_section(text, heading):
    match = re.search(
        rf"(?ms)^##\s+{re.escape(heading)}\s*\n(.*?)(?=^##\s+|\Z)",
        text,
    )
    return match.group(1) if match else ""


def validate_claim_reconciliation(
    root, status, matrix, inputs, errors
):
    """Cross-check the single claim-state record against its public projections.

    The validator is the single claim-state mechanism (SPEC-0047 section 6):
    public README/roadmap/E2D/known-limitations claims are cross-checked
    against current-state, product profiles, and compatibility targets/matrix.
    It never promotes an evidence state.
    """
    record = status.get("claim_reconciliation")
    if not isinstance(record, dict):
        fail(errors, "claim_reconciliation must be a mapping")
        return
    if record.get("status") not in EVIDENCE_STATES:
        fail(errors, "claim_reconciliation.status has invalid evidence state")
    if record.get("status") != BOUNDED_RECONCILIATION_STATUS:
        fail(
            errors,
            "claim_reconciliation.status must remain 'not-executed' until the "
            "#433 claim-reconciliation acceptance audit is executed",
        )
    sources = record.get("sources")
    if not isinstance(sources, list) or set(sources) != set(
        CLAIM_RECONCILIATION_SOURCES
    ):
        fail(
            errors,
            "claim_reconciliation.sources must name the six public claim inputs",
        )
    for relative in CLAIM_RECONCILIATION_SOURCES:
        if not (root / relative).is_file():
            fail(errors, f"claim reconciliation source is missing: {relative}")

    expected = record.get("e2d_status")
    if not isinstance(expected, dict) or not expected:
        fail(errors, "claim_reconciliation.e2d_status must be a non-empty mapping")
        return
    if expected.get("E2D-18") != BOUNDED_E2D_18_STATUS:
        fail(
            errors,
            "claim_reconciliation.e2d_status.E2D-18 must remain 'PARTIAL' in "
            "this bounded claim-validation slice",
        )
    gap_text = read_text_file(inputs["gap"], errors)
    for identifier, expected_status in expected.items():
        if not re.fullmatch(r"E2D-\d{2}", str(identifier)):
            fail(errors, f"invalid claim reconciliation identifier: {identifier!r}")
            continue
        match = re.search(
            rf"^\|\s*{re.escape(identifier)}\s*\|[^|]*\|\s*([^|]+?)\s*\|",
            gap_text,
            re.MULTILINE,
        )
        if not match:
            fail(errors, f"{identifier} is absent from the E2D gap register")
        elif match.group(1).strip() != expected_status:
            fail(
                errors,
                f"{identifier} status drift: current-state={expected_status!r}, "
                f"gap-register={match.group(1).strip()!r}",
            )

    readme = read_text_file(inputs["readme"], errors)
    if "E2D-18" not in readme or "claim" not in readme.lower():
        fail(errors, "README.md does not expose the governed E2D claim state")
    # README's "Architecture reality check" table carries severity/claim-impact
    # labels rather than the governed implementation state; the latter is
    # governed by current-state.yaml and the gap register above. Still require
    # exact row coverage and keep the E2D-18 claim-state disclosure present.
    readme_rows = {}
    for line in readme.splitlines():
        match = re.match(r"^\|\s*(E2D-\d{2})\s*\|", line)
        if not match:
            continue
        identifier = match.group(1)
        if identifier in readme_rows:
            fail(errors, f"README.md duplicates E2D row {identifier}")
            continue
        readme_rows[identifier] = line
    for identifier in sorted(expected):
        if identifier not in readme_rows:
            fail(errors, f"README.md E2D table is missing {identifier}")
    for identifier in sorted(set(readme_rows) - set(expected)):
        fail(errors, f"README.md has ungoverned E2D row {identifier}")
    if "claim" not in readme_rows.get("E2D-18", "").lower():
        fail(
            errors,
            "README.md E2D-18 row does not expose the governed claim-state scope",
        )
    if BOUNDED_E2D_18_STATUS not in readme_rows.get("E2D-18", ""):
        fail(
            errors,
            "README.md E2D-18 row must keep the bounded PARTIAL claim state",
        )

    roadmap = read_text_file(inputs["roadmap"], errors)
    if "P15.7" not in roadmap or "SPEC-0047" not in roadmap:
        fail(errors, "docs/ROADMAP.md does not expose the governed P15 scope")
    if matrix is not None and matrix.get("profile") != "testlab-alpha":
        fail(errors, "compatibility matrix profile drifted from testlab-alpha")


def validate_microversion_and_metadata_targets(targets, matrix, errors):
    if not isinstance(targets, dict):
        return
    profiles = targets.get("profiles")
    if not isinstance(profiles, list) or not profiles:
        fail(errors, "openstack-targets.yaml declares no compatibility profiles")
        return
    target_compute_bounds = {}
    for profile in profiles:
        if not isinstance(profile, dict):
            continue
        profile_id = profile.get("id")
        services = profile.get("services")
        if not isinstance(services, list):
            fail(errors, f"target profile {profile_id!r} has no services list")
            continue
        compute_services = [
            service
            for service in services
            if isinstance(service, dict)
            and (
                is_compute_service_name(service.get("name", ""))
                or is_compute_api_version(service.get("api_major", ""))
            )
        ]
        if len(compute_services) != 1:
            fail(
                errors,
                f"target profile {profile_id!r} must declare exactly one compute service",
            )
            continue
        compute = compute_services[0]
        min_advertised = parse_microversion(
            compute.get("min_advertised_microversion")
        )
        max_advertised = parse_microversion(
            compute.get("max_advertised_microversion")
        )
        implemented = parse_microversion_window(
            compute.get("implemented_microversion_window")
        )
        default = parse_microversion(compute.get("default_microversion"))
        if min_advertised is None or max_advertised is None:
            fail(
                errors,
                f"target profile {profile_id!r} compute advertised microversion "
                f"bounds must be dotted numeric versions",
            )
            continue
        if implemented is None or implemented[0] is None or implemented[1] is None:
            fail(
                errors,
                f"target profile {profile_id!r} compute implemented microversion "
                f"window is missing or malformed",
            )
            continue
        if default is None:
            fail(
                errors,
                f"target profile {profile_id!r} compute default microversion is malformed",
            )
        low, high = implemented
        if low > high:
            fail(
                errors,
                f"target profile {profile_id!r} compute implemented microversion "
                f"window is not a contiguous ordered range",
            )
        if min_advertised > max_advertised:
            fail(
                errors,
                f"target profile {profile_id!r} compute advertised microversion "
                f"bounds are inverted",
            )
        if not (low <= min_advertised and max_advertised <= high):
            fail(
                errors,
                f"target profile {profile_id!r} Nova advertised microversion "
                f"range {min_advertised[0]}.{min_advertised[1]}-"
                f"{max_advertised[0]}.{max_advertised[1]} exceeds verified "
                f"contiguous implemented range "
                f"{low[0]}.{low[1]}-{high[0]}.{high[1]}",
            )
        target_compute_bounds[profile_id] = (min_advertised, max_advertised)

        supported = [
            normalized_token(item)
            for item in flatten_scalars(
                compute.get("supported_extensions"), include_keys=True
            )
        ]
        unsupported = [
            normalized_token(item)
            for item in flatten_scalars(
                compute.get("unsupported_operations"), include_keys=True
            )
        ]
        if any(mentions_metadata_capability(item) for item in supported):
            fail(
                errors,
                f"target profile {profile_id!r} compute cannot advertise metadata "
                f"HTTP/API while config-drive is the only proven mechanism",
            )
        if "metadata-api" not in unsupported:
            fail(
                errors,
                f"target profile {profile_id!r} compute must keep metadata-API "
                f"unsupported while config-drive is the only proven mechanism",
            )

    if not isinstance(matrix, dict):
        return
    entries = matrix.get("entries")
    if not isinstance(entries, list) or not entries:
        fail(errors, "compatibility matrix declares no operation entries")
        return
    for entry in entries:
        if not isinstance(entry, dict):
            fail(errors, "compatibility matrix entry must be a mapping")
            continue
        service = str(entry.get("service", "")).strip().lower()
        operation = str(entry.get("operation", "")).strip().lower()
        microversion = entry.get("microversion")
        api_version = str(entry.get("api_version", "")).strip().lower()
        api_token = normalized_token(api_version)
        service_is_compute = bool(
            is_compute_service_name(service)
            or api_token.startswith("nova-")
            or is_compute_api_version(api_version)
            or is_compute_operation(operation)
        )
        if service_is_compute and microversion is not None:
            parsed = parse_microversion(str(microversion))
            if parsed is None:
                fail(
                    errors,
                    f"compatibility matrix compute entry {operation!r} has "
                    f"malformed microversion {microversion!r}",
                )
            else:
                narrow = (
                    operation in NARROW_NOVA_OPERATIONS
                    and entry.get("profiles") == NARROW_NOVA_PROFILE
                    and api_version == "nova-v2.1"
                    and str(microversion) == NARROW_NOVA_MICROVERSION
                    and entry.get("status") == "implemented"
                    and all(
                        required
                        in stringify(entry.get("known_deviations")).lower()
                        for required in NARROW_NOVA_REQUIRED_DEVIATIONS
                    )
                )
                if not narrow:
                    if operation in NARROW_NOVA_OPERATIONS and str(
                        microversion
                    ) == NARROW_NOVA_MICROVERSION:
                        fail(
                            errors,
                            f"compatibility matrix compute entry {operation!r} is "
                            f"not an allowed bounded 2.89 attachment deviation "
                            f"(scope, status, and deviations must stay constrained)",
                        )
                    elif target_compute_bounds:
                        for profile_id, (min_version, max_version) in sorted(
                            target_compute_bounds.items()
                        ):
                            if parsed > max_version:
                                fail(
                                    errors,
                                    f"compatibility matrix compute entry {operation!r} "
                                    f"microversion {microversion} exceeds advertised "
                                    f"Nova maximum "
                                    f"{max_version[0]}.{max_version[1]} for "
                                    f"target profile {profile_id!r}",
                                )
                            elif parsed < min_version:
                                fail(
                                    errors,
                                    f"compatibility matrix compute entry {operation!r} "
                                    f"microversion {microversion} is below advertised "
                                    f"Nova minimum "
                                    f"{min_version[0]}.{min_version[1]} for "
                                    f"target profile {profile_id!r}",
                                )
                    else:
                        fail(
                            errors,
                            f"compatibility matrix compute entry {operation!r} "
                            f"declares microversion {microversion} without a "
                            f"governed target compute service",
                        )
        service_token = normalized_token(service)
        api_token = normalized_token(api_version)
        allowed_compute_attachment = (
            service_is_compute
            and operation.startswith("server_volume_attachments_")
        )
        service_descriptor = {
            "name": service,
            "api_major": api_version,
            "supported_extensions": entry.get("supported_fields"),
            "unsupported_operations": entry.get("unsupported_operations"),
        }
        if (
            is_volumev3_service(service_descriptor)
            or service_token in {"volumev3", "volume", "cinder", "cinder-v3"}
            or "cinder" in service_token
            or "volumev3" in service_token
            or api_token in {"cinder-v3", "volumev3", "volume-v3"}
            or operation.startswith("volume_")
            or (
                operation.startswith(("snapshot_", "backup_"))
                and not service_is_compute
            )
            or "cinder" in operation
            or ("volume" in operation and not allowed_compute_attachment)
        ):
            fail(
                errors,
                f"compatibility matrix must not advertise O3K-implemented "
                f"volumev3/Cinder operation {operation!r}; external Cinder is "
                f"external-hosted only",
            )
        supported_fields = entry.get("supported_fields")
        for field in flatten_scalars(supported_fields, include_keys=True):
            if mentions_metadata_capability(field):
                fail(
                    errors,
                    f"compatibility matrix entry {operation!r} advertises "
                    f"metadata field {field!r} while metadata-API is unsupported",
                )
        if mentions_metadata_capability(service) or mentions_metadata_capability(
            api_version
        ):
            fail(
                errors,
                f"compatibility matrix entry {operation!r} advertises a metadata "
                f"HTTP/API service identity {service!r}/{api_version!r} while "
                f"metadata-API is unsupported",
            )
        if mentions_metadata_capability(operation):
            fail(
                errors,
                f"compatibility matrix entry {operation!r} advertises a "
                f"metadata HTTP/API operation while metadata-API is unsupported",
            )
        deviations = metadata_http_claim_in_value(entry.get("known_deviations"))
        if deviations:
            fail(
                errors,
                f"compatibility matrix entry {operation!r} claims metadata "
                f"HTTP/API while config-drive is the only proven mechanism: "
                f"{deviations!r}",
            )


VOLUMEV3_SERVICE_NAMES = {
    "volume",
    "volumev3",
    "volume-v3",
    "cinder",
    "cinder-v3",
    "block-storage",
    "block-storage-v3",
    "blockstorage",
    "blockstorage-v3",
    "blockstoragev3",
    "blockstorage-v3.0",
    "storage-v3",
    "storage-v3.0",
    "storagev3",
}
VOLUMEV3_SERVICE_ALIASES = frozenset(
    normalized_token(name) for name in VOLUMEV3_SERVICE_NAMES
)
NATIVE_NON_VOLUME_SERVICE_NAMES = frozenset(
    normalized_token(name)
    for name in (
        "identity",
        "image",
        "network",
        "compute",
        "placement",
        "keystone",
        "glance",
        "neutron",
        "nova",
        "novaapi",
        "computeapi",
    )
)
GENERIC_VOLUME_V3_SERVICE_ALIASES = frozenset({"api", "snapshot", "backup"})


def is_native_non_volume_service_name(value):
    """Recognize native service names with optional prefixes/versions."""
    token = normalized_token(value)
    parts = [part for part in token.split("-") if part]
    if parts and parts[0] in {"openstack", "os", "o3k"}:
        parts = parts[1:]
    if not parts or parts[0] not in NATIVE_NON_VOLUME_SERVICE_NAMES:
        return False
    return all(
        part == "api" or re.fullmatch(r"v?\d+(?:-\d+)*", part)
        for part in parts[1:]
    )


VOLUMEV3_EXTENSION_NAMES = {
    "volume-create",
    "volume-delete",
    "volume-list",
    "volume-show",
    "volume-update",
    "attachment-create",
    "attachment-update",
    "attachment-complete",
    "attachment-delete",
    "attachment-terminate",
    "attachment-show",
    "attachment-list",
}


def is_volumev3_service(service):
    if not isinstance(service, dict):
        return False
    service_token = normalized_token(service.get("name", ""))
    api_token = normalized_token(service.get("api_major", ""))
    combined = "-".join(part for part in (service_token, api_token) if part)

    def parts(token):
        return {part for part in token.split("-") if part}

    def has_major_v3(token):
        return any(
            re.fullmatch(r"v?3(?:-\d+)*", part)
            for part in token.split("-")
            if part
        )

    service_parts = parts(service_token)
    api_parts = parts(api_token)
    combined_parts = parts(combined)
    strong_volume_identity = bool(
        VOLUME_IDENTITY_WORDS.intersection(combined_parts)
        or "volumev3" in service_token
        or "volumev3" in api_token
        or re.search(r"(?:^|-)volumev\d", combined)
    )
    block_storage_identity = bool(
        {"blockstorage", "blockstore"}.intersection(combined_parts)
        or {"block", "storage"}.issubset(combined_parts)
        or {"block", "store"}.issubset(combined_parts)
    )
    generic_storage_identity = bool(
        "storage" in service_parts or "storage" in api_parts
    )
    # A bare v3 API major is Cinder's identity. Generic/split names such as
    # api/v3.0, snapshot/v3.0, or backup/v3.0 must not smuggle volumev3 into
    # O3K-implemented services. Native service-prefixed/versioned names
    # (keystone-v3, openstack-identity, ...) are not volume aliases.
    generic_v3_identity = bool(
        re.fullmatch(r"v?3(?:-\d+)*", api_token)
        and service_token in GENERIC_VOLUME_V3_SERVICE_ALIASES
        and not is_native_non_volume_service_name(service_token)
    )
    if (
        service_token in VOLUMEV3_SERVICE_ALIASES
        or api_token in VOLUMEV3_SERVICE_ALIASES
        or strong_volume_identity
        or block_storage_identity
        or generic_v3_identity
        or (
            generic_storage_identity
            and (has_major_v3(service_token) or has_major_v3(api_token))
        )
        or "cinder" in service_token
        or "cinder" in api_token
    ):
        return True
    version_pin = service.get("version_pin")
    if isinstance(version_pin, dict) and any(
        "cinder" in normalized_token(key) for key in version_pin
    ):
        return True
    documentation = str(service.get("documentation_base", "")).lower()
    if "cinder" in documentation or "block-storage" in documentation:
        return True
    for field in ("supported_extensions", "unsupported_operations"):
        for value in flatten_scalars(service.get(field), include_keys=True):
            if normalized_token(value) in VOLUMEV3_EXTENSION_NAMES:
                return True
    return False

def validate_volumev3_gating(targets, status, registry, errors):
    if not isinstance(targets, dict):
        return
    advertised = []
    for target_profile in targets.get("profiles", []) or []:
        if not isinstance(target_profile, dict):
            continue
        services = target_profile.get("services", [])
        if isinstance(services, list):
            for service in services:
                if is_volumev3_service(service):
                    fail(
                        errors,
                        f"target profile {target_profile.get('id')!r} must not "
                        "list volumev3/Cinder as an O3K-implemented service; "
                        "it is external-hosted only",
                    )
        external_services = target_profile.get("external_hosted_services", [])
        if not isinstance(external_services, list):
            fail(
                errors,
                "external_hosted_services must be a list of service mappings",
            )
            continue
        for service in external_services:
            if not isinstance(service, dict):
                fail(
                    errors,
                    "external_hosted_services must be a list of service mappings",
                )
                continue
            if not is_volumev3_service(service):
                continue
            advertised.append((target_profile.get("id"), service))
            if service.get("service_ownership") != "external-hosted":
                fail(
                    errors,
                    "advertised volumev3 must remain external-hosted",
                )
            pin = service.get("version_pin")
            if (
                not isinstance(pin, dict)
                or not pin.get("cinder")
                or not pin.get("cinder_tempest_plugin")
            ):
                fail(
                    errors,
                    "advertised volumev3 requires pinned Cinder and Tempest versions",
                )
    if not advertised:
        return

    profiles = registry_profiles(registry)
    layout = status_profile_map(status)
    testbed_registry = profiles.get(SERVICE_TESTBED_PROFILE)
    testbed_status = layout.get(SERVICE_TESTBED_PROFILE)
    if not isinstance(testbed_registry, dict):
        fail(
            errors,
            "volumev3 advertisement requires the openstack-service-testbed "
            "product profile",
        )
        return
    if not testbed_registry.get("external_hosted_services"):
        fail(
            errors,
            "volumev3 advertisement requires openstack-service-testbed to "
            "declare its external-hosted service boundary",
        )
    if not isinstance(testbed_status, dict):
        fail(
            errors,
            "volumev3 advertisement requires openstack-service-testbed status "
            "evidence",
        )
        return

    native_registry = profiles.get(NATIVE_PROFILE)
    if isinstance(native_registry, dict):
        external = native_registry.get("external_hosted_services")
        if external:
            fail(
                errors,
                "native-rust-testlab must not advertise external-hosted volumev3",
            )

    passed_by_scope = {"portable": False, "protected": False, "full": False}
    live_profile_passed = False
    for list_name, entry in evidence_entries(testbed_status):
        if entry.get("state") != "passed":
            continue
        text = stringify(
            [entry.get("name"), entry.get("note"), entry.get("evidence")]
        )
        if not evidence_text_is_affirmative(text):
            continue
        if list_name == "portable_evidence" and re.search(
            r"(?i)cinder|tempest|volumev3", text
        ):
            passed_by_scope["portable"] = True
        if list_name == "protected_component_evidence" and re.search(
            r"(?i)cinder|volumev3", text
        ):
            passed_by_scope["protected"] = True
        if (
            list_name == "full_profile_evidence"
            and entry.get("name") == "service-testbed-live-profile"
            and not re.search(r"(?i)guest-device", text)
        ):
            passed_by_scope["full"] = True
            live_profile_passed = True

    for scope, ok in passed_by_scope.items():
        if not ok:
            fail(
                errors,
                f"volumev3 advertisement lacks passed {scope} external-service "
                f"evidence under {SERVICE_TESTBED_PROFILE}",
            )
    if not live_profile_passed:
        fail(
            errors,
            "volumev3 advertisement requires passed service-testbed-live-profile "
            "evidence under openstack-service-testbed",
        )


def validate_postgresql_claims(root, status, registry, errors):
    if not isinstance(registry, dict):
        return
    rules = registry.get("claim_rules", {})
    postgres_rule = rules.get("postgres_for_production") if isinstance(rules, dict) else None
    if not isinstance(postgres_rule, dict) or postgres_rule.get(
        "may_be_claimed_supported_only_after_adapter_and_conformance"
    ) is not True:
        fail(
            errors,
            "claim_rules.postgres_for_production must require adapter and "
            "conformance evidence before any support claim",
        )
    layout = status_profile_map(status)
    for profile in registry.get("profiles", []) or []:
        if not isinstance(profile, dict) or not profile.get("id"):
            continue
        profile_id = profile["id"]
        database = profile.get("database")
        if not isinstance(database, dict):
            continue
        claims = []
        for key in ("postgres_support", "o3k_postgres_support"):
            value = database.get(key)
            if value is None:
                continue
            if not isinstance(value, str) or not value.strip():
                fail(
                    errors,
                    f"profile {profile_id} database.{key} must be a non-empty string",
                )
                continue
            normalized = re.sub(
                r"[\s_]+", "-", value.strip().lower()
            )
            normalized = re.sub(r"-+", "-", normalized)
            if normalized in POSTGRES_NONCLAIM_POSTURES:
                continue
            if re.search(r"(?:^|-)supported(?:-|$)", normalized):
                claims.append((key, value))
            else:
                fail(
                    errors,
                    f"profile {profile_id} database.{key} uses unrecognized "
                    f"PostgreSQL posture {value!r}; support claims require "
                    f"named-profile adapter/conformance evidence",
                )
        if not claims:
            continue
        record = layout.get(profile_id)
        if not isinstance(record, dict):
            fail(
                errors,
                f"profile {profile_id} claims PostgreSQL support without a status record",
            )
            continue
        unproven = record.get("explicitly_unproven_claims", []) or []
        if any(re.search(r"(?i)postgres", str(item)) for item in unproven):
            fail(
                errors,
                f"profile {profile_id} claims PostgreSQL support while "
                f"explicitly_unproven_claims lists PostgreSQL",
            )
        blockers = record.get("blockers", []) or []
        if any(
            re.search(r"(?i)postgres", str(item))
            and re.search(
                r"(?i)conformance|evidence|support|required|pending|blocker", str(item)
            )
            for item in blockers
        ):
            fail(
                errors,
                f"profile {profile_id} claims PostgreSQL support while its "
                f"blockers still require PostgreSQL conformance/evidence",
            )
        passed_evidence = []
        for _, entry in evidence_entries(record):
            if entry.get("state") != "passed":
                continue
            text = stringify(
                [entry.get("name"), entry.get("note"), entry.get("evidence")]
            )
            if not evidence_text_is_affirmative(text):
                continue
            if re.search(r"(?i)postgres(?:ql)?", text) and re.search(
                r"(?i)adapter|conformance|parity|PG[0-9]|PostgreSQL\s+16|PG\s*16",
                text,
            ):
                passed_evidence.append(entry.get("name"))
        if not passed_evidence:
            fail(
                errors,
                f"profile {profile_id} claims PostgreSQL support without named-profile "
                f"adapter/conformance evidence",
            )


def repository_measurement_artifact(root, value):
    """Resolve a plausible repository-local measurement/budget artifact."""
    if not isinstance(value, str) or not value.strip():
        return None
    relative = pathlib.PurePosixPath(value)
    if (
        relative.is_absolute()
        or ".." in relative.parts
        or relative.suffix.lower() not in FOOTPRINT_ARTIFACT_SUFFIXES
        or not FOOTPRINT_ARTIFACT_HINT_RE.search(str(relative))
    ):
        return None
    candidate = root / relative
    if not candidate.is_file():
        return None
    return candidate


def bounded_artifact_text(path):
    try:
        with path.open(encoding="utf-8", errors="replace") as handle:
            return handle.read(1024 * 1024)
    except OSError:
        return ""


def footprint_has_bounded_value(text):
    for match in re.finditer(
        r"(?i)\b(\d+(?:\.\d+)?)\s*(?:MB|MiB)\b", text
    ):
        try:
            value = float(match.group(1))
        except ValueError:
            continue
        if 0 < value <= 50:
            return True
    return False


def validate_footprint_claims(
    root, registry, status, inputs, errors, head=None, commit_cache=None
):
    if not isinstance(registry, dict):
        return
    rules = registry.get("claim_rules", {})
    rule = rules.get("approximate_50mb") if isinstance(rules, dict) else None
    if (
        not isinstance(rule, dict)
        or rule.get("requires_profile_specific_measurement") is not True
        or rule.get("may_be_claimed_as_guarantee") is not False
    ):
        fail(
            errors,
            "claim_rules.approximate_50mb must require profile-specific "
            "measurement and forbid guarantee claims",
        )
    for profile in registry.get("profiles", []) or []:
        if not isinstance(profile, dict) or not profile.get("id"):
            continue
        profile_id = profile["id"]
        claim = profile.get("footprint_claim")
        if not isinstance(claim, str) or not claim.strip():
            fail(errors, f"profile {profile_id} footprint_claim must be a non-empty string")
            continue
        if claim in UNMEASURED_FOOTPRINT_CLAIMS:
            continue
        if claim.startswith("unmeasured"):
            fail(
                errors,
                f"profile {profile_id} footprint claim {claim!r} uses an "
                f"unrecognized unmeasured vocabulary token",
            )
            continue
        measurement = profile.get("footprint_evidence")
        if not isinstance(measurement, dict):
            fail(
                errors,
                f"profile {profile_id} measured footprint claim {claim!r} requires "
                f"measured artifact and budget references",
            )
            continue
        artifact = measurement.get("artifact")
        budget = measurement.get("budget")
        source_commit = measurement.get("source_commit")
        evidence_name = measurement.get("evidence")
        artifact_path = repository_measurement_artifact(root, artifact)
        artifact_text = (
            bounded_artifact_text(artifact_path) if artifact_path is not None else ""
        )
        if (
            artifact_path is None
            or FOOTPRINT_ARTIFACT_DISCLAIMER_RE.search(artifact_text)
            or not FOOTPRINT_MEASUREMENT_EVIDENCE_RE.search(artifact_text)
            or not footprint_has_bounded_value(artifact_text)
        ):
            fail(
                errors,
                f"profile {profile_id} footprint claim requires a resolvable "
                f"repository-relative measured artifact: {artifact!r}",
            )
        budget_ok = False
        if isinstance(budget, str) and budget.strip():
            budget_path = repository_measurement_artifact(root, budget)
            budget_text = (
                bounded_artifact_text(budget_path) if budget_path is not None else ""
            )
            budget_ok = bool(
                budget_path is not None
                and not FOOTPRINT_ARTIFACT_DISCLAIMER_RE.search(budget_text)
                and FOOTPRINT_BUDGET_VALUE_RE.search(budget_text)
                and footprint_has_bounded_value(budget_text)
            )
        elif isinstance(budget, dict):
            metric = budget.get("metric")
            limit = budget.get("limit", budget.get("max"))
            unit = budget.get("unit")
            budget_ok = (
                isinstance(metric, str)
                and normalized_token(metric) in FOOTPRINT_BUDGET_METRICS
                and isinstance(limit, (int, float))
                and not isinstance(limit, bool)
                and 0 < limit <= 50
                and isinstance(unit, str)
                and normalized_token(unit) in FOOTPRINT_BUDGET_UNITS
            )
        if not budget_ok:
            fail(
                errors,
                f"profile {profile_id} footprint claim requires a measured budget "
                f"mapping with metric/limit/unit or a resolvable budget artifact",
            )
        if "source_commit" not in measurement:
            fail(
                errors,
                f"profile {profile_id} footprint claim requires source_commit "
                f"provenance for its measured artifact/budget",
            )
        else:
            validate_structured_commit(
                root,
                source_commit,
                f"profile {profile_id} footprint evidence source_commit",
                errors,
                head,
                commit_cache,
            )
        if not isinstance(evidence_name, str) or not evidence_name.strip():
            fail(
                errors,
                f"profile {profile_id} footprint claim must name a passed "
                f"profile-scoped measurement evidence entry",
            )
        record = status_profile_map(status).get(profile_id)
        if isinstance(record, dict) and isinstance(evidence_name, str):
            footprint_passed = False
            for _, entry in evidence_entries(record):
                if entry.get("state") != "passed":
                    continue
                if entry.get("name") != evidence_name:
                    continue
                text = stringify(
                    [entry.get("name"), entry.get("note"), entry.get("evidence")]
                )
                if (
                    evidence_text_is_affirmative(text)
                    and re.search(r"(?i)footprint|benchmark|rss", text)
                    and FOOTPRINT_MEASUREMENT_EVIDENCE_RE.search(text)
                    and footprint_has_bounded_value(text)
                    and FOOTPRINT_RE.search(text)
                    and isinstance(artifact, str)
                    and artifact in text
                ):
                    footprint_passed = True
            if not footprint_passed:
                fail(
                    errors,
                    f"profile {profile_id} measured footprint claim lacks its "
                    f"named passed profile-scoped measurement evidence "
                    f"{evidence_name!r}",
                )

    for source_name in ("readme", "roadmap", "known_limitations", "gap"):
        text = read_text_file(inputs[source_name], errors)
        for footprint_scope in footprint_scopes(text):
            if footprint_has_unnegated_guarantee(footprint_scope):
                fail(
                    errors,
                    f"{inputs[source_name].name} makes a guaranteed footprint "
                    f"claim, which the profile rules forbid: {footprint_scope!r}",
                )
            if not footprint_is_qualified(footprint_scope):
                fail(
                    errors,
                    f"{inputs[source_name].name} makes an unqualified footprint "
                    f"claim without measured artifacts: {footprint_scope!r}",
                )


def validate_claim_rules(registry, errors):
    if not isinstance(registry, dict):
        return
    rules = registry.get("claim_rules")
    if not isinstance(rules, dict):
        fail(errors, "product-profiles.yaml must declare claim_rules")
        return
    expected = {
        ("cloud_operating_system", "implies_production_readiness"): False,
        ("cloud_operating_system", "implies_full_openstack_parity"): False,
        ("approximate_50mb", "requires_profile_specific_measurement"): True,
        ("approximate_50mb", "may_be_claimed_as_guarantee"): False,
        ("postgres_for_production", "may_be_claimed_supported_only_after_adapter_and_conformance"): True,
        ("openstack_release_compatibility", "blanket_release_parity_forbidden"): True,
        ("external_hosted_service", "must_not_be_claimed_o3k_implemented"): True,
        ("delegated_cloud", "must_not_be_treated_as_execution_provider_without_authority_adr"): True,
        ("cross_cloud_interoperation", "generic_claim_forbidden"): True,
        ("cross_cloud_interoperation", "requires_explicit_integration_profile"): True,
        ("future_native_services", "architecture_examples_are_not_support_claims"): True,
    }
    for (rule_name, field), value in expected.items():
        rule = rules.get(rule_name)
        if not isinstance(rule, dict) or rule.get(field) is not value:
            fail(
                errors,
                f"claim_rules.{rule_name}.{field} must remain {value!r}",
            )


def validate_public_claim_projections(
    root, status, registry, targets, matrix, inputs, errors
):
    readme = read_text_file(inputs["readme"], errors)
    roadmap = read_text_file(inputs["roadmap"], errors)
    known = read_text_file(inputs["known_limitations"], errors)
    gap = read_text_file(inputs["gap"], errors)
    layout = status_profile_map(status)

    # Metadata HTTP/API must not be claimed while config-drive is the only
    # proven mechanism; unsupported metadata operations are represented in the
    # target manifest and checked above.
    for list_name, entry in (
        (name, item)
        for profile_id in sorted(layout)
        for name, item in evidence_entries(layout[profile_id])
    ):
        if entry.get("state") != "passed":
            continue
        for field in ("name", "note", "evidence"):
            claim = metadata_http_claim_in_value(entry.get(field))
            if claim:
                fail(
                    errors,
                    f"status evidence {entry.get('name')!r} in {list_name} claims "
                    f"metadata HTTP/API while config-drive is the only proven "
                    f"mechanism: {claim!r}",
                )
                break
        for field in ("name", "note", "evidence"):
            for scalar in flatten_scalars(entry.get(field)):
                for postgres_scope in postgres_claim_scopes(scalar):
                    if not postgres_claim_is_qualified(postgres_scope):
                        fail(
                            errors,
                            f"status evidence {entry.get('name')!r} in "
                            f"{list_name} makes an unqualified PostgreSQL "
                            f"support claim: {postgres_scope!r}",
                        )
                for footprint_scope in footprint_scopes(scalar):
                    if footprint_has_unnegated_guarantee(footprint_scope):
                        fail(
                            errors,
                            f"status evidence {entry.get('name')!r} in "
                            f"{list_name} makes a guaranteed footprint claim: "
                            f"{footprint_scope!r}",
                        )
                    if footprint_has_unnegated_measurement_assertion(
                        footprint_scope
                    ):
                        # A passed evidence entry may record a measurement, but
                        # it must carry its own measurement/artifact vocabulary
                        # rather than merely assert a production footprint.
                        if not (
                            evidence_text_is_affirmative(scalar)
                            and FOOTPRINT_MEASUREMENT_EVIDENCE_RE.search(scalar)
                            and re.search(
                                r"(?i)\b(?:artifact|evidence)\b", scalar
                            )
                        ):
                            fail(
                                errors,
                                f"status evidence {entry.get('name')!r} in "
                                f"{list_name} makes an unqualified footprint "
                                f"claim: {footprint_scope!r}",
                            )
                        continue
                    if not footprint_is_qualified(footprint_scope):
                        fail(
                            errors,
                            f"status evidence {entry.get('name')!r} in "
                            f"{list_name} makes an unqualified footprint claim: "
                            f"{footprint_scope!r}",
                        )
    for source_name, text in (
        ("README.md", readme),
        ("docs/ROADMAP.md", roadmap),
        ("known-limitations", known),
        ("docs/architecture/p15-e2d-gap-register.md", gap),
    ):
        for sentence in sentences(text):
            if metadata_http_claim(sentence):
                fail(
                    errors,
                    f"{source_name} claims metadata HTTP/API while config-drive "
                    f"is the only proven mechanism: {sentence!r}",
                )
        # PostgreSQL coreference can cross a sentence boundary ("PostgreSQL
        # is not used for CI. It powers production workloads."), so evaluate
        # the whole source rather than isolated sentences.
        for postgres_scope in postgres_claim_scopes(text):
            if not postgres_claim_is_qualified(postgres_scope):
                fail(
                    errors,
                    f"{source_name} makes an unqualified PostgreSQL support "
                    f"claim: {postgres_scope!r}",
                )
        release_claim = release_early_access_claim(text)
        if release_claim:
            fail(
                errors,
                f"{source_name} claims v0.4.1 Early Access is released/available "
                f"before its governed gate passes: {release_claim!r}",
            )

    # Cross-check governed ROADMAP milestone/evidence claims against status.
    milestones = status.get("milestones", {}) if isinstance(status, dict) else {}
    if not isinstance(milestones, dict):
        milestones = {}
    p15 = milestones.get("p15")
    if isinstance(p15, dict):
        if p15.get("status") == "completed":
            if "P15 is complete" not in roadmap:
                fail(errors, "docs/ROADMAP.md omits the governed P15 completion state")
            run_match = re.search(
                r"actions/runs/(\d+)", stringify(p15.get("evidence"))
            )
            if not run_match:
                fail(
                    errors,
                    "current-state P15 completed status requires a protected "
                    "evidence run URL",
                )
            elif run_match.group(1) not in roadmap:
                fail(
                    errors,
                    f"docs/ROADMAP.md does not match P15 evidence run "
                    f"{run_match.group(1)}",
                )
            p15_sha = str(p15.get("source_commit") or "")
            if not p15_sha:
                fail(
                    errors,
                    "current-state P15 completed status requires a source_commit",
                )
            elif p15_sha[:8] not in roadmap:
                fail(
                    errors,
                    f"docs/ROADMAP.md does not match P15 source commit {p15_sha[:8]}",
                )
        elif re.search(r"(?i)\bP15 is complete\b", roadmap):
            fail(
                errors,
                "docs/ROADMAP.md claims P15 completion but current-state does not",
            )
    p14 = milestones.get("p14")
    if isinstance(p14, dict):
        p14_status = str(p14.get("status") or "")
        p14_sha = str(p14.get("source_commit") or "")
        if "passed" in p14_status and p14_sha and p14_sha[:7] not in roadmap:
            fail(
                errors,
                f"docs/ROADMAP.md does not match P14 evidence commit {p14_sha[:7]}",
            )
        if "passed" in p14_status and re.search(
            r"(?i)P14[^.\n]{0,100}\bspecified(?:-only)?\b", roadmap
        ):
            fail(
                errors,
                "docs/ROADMAP.md presents P14 as specified-only despite passed "
                "current-state evidence",
            )
    p13 = milestones.get("p13")
    if isinstance(p13, dict) and p13.get("status") == "completed":
        if "p13-iac-compatibility-v1" not in roadmap:
            fail(
                errors,
                "docs/ROADMAP.md does not expose the governed P13 profile id",
            )
    p12 = milestones.get("p12-iam")
    if isinstance(p12, dict) and p12.get("status") == "completed":
        if "P12-IAM" not in roadmap or "complete" not in roadmap.lower():
            fail(
                errors,
                "docs/ROADMAP.md does not expose the governed P12-IAM completion state",
            )

    # Release-context claims must stay fail-closed while the EA gate is not
    # proven.
    ea_profile = layout.get(EARLY_ACCESS_PROFILE)
    ea_gate_passed = False
    if isinstance(ea_profile, dict):
        ea_gate_passed = any(
            list_name == "full_profile_evidence"
            and entry.get("name") == EARLY_ACCESS_FULL_PROFILE_GATE
            and entry.get("state") == "passed"
            and evidence_text_is_affirmative(
                stringify(
                    [entry.get("name"), entry.get("note"), entry.get("evidence")]
                )
            )
            for list_name, entry in evidence_entries(ea_profile)
        )
    release_context = stringify(status.get("release_context"))
    release_claim = release_early_access_claim(release_context)
    if release_claim:
        fail(
            errors,
            "current-state release_context claims v0.4.1 Early Access is "
            f"released/available without exact-artifact SPEC-0052 acceptance: "
            f"{release_claim!r}",
        )
    if not ea_gate_passed:
        if (
            "customer deployment remains prohibited" not in release_context.lower()
            or "no early access (v0.4.1) release" not in release_context.lower()
        ):
            fail(
                errors,
                "current-state release_context must keep customer deployment "
                "prohibited and v0.4.1 Early Access unreleased while its gate "
                "is not proven",
            )
        if "no customer deployment is authorized" not in readme.lower():
            fail(
                errors,
                "README.md must keep the governed no-customer-deployment statement",
            )
        if "customer deployments remain prohibited" not in roadmap.lower():
            fail(
                errors,
                "docs/ROADMAP.md must keep the governed customer-deployment prohibition",
            )

    # Human-readable known limitations must remain reconciled with the same
    # governed sources. The document is historical candidate-scoped, so only
    # its claim-bearing statements are cross-checked.
    profiles = registry_profiles(registry)
    if known:
        sections = {
            "native-rust-testlab": markdown_section(known, "native-rust-testlab"),
            "openstack-service-testbed": markdown_section(
                known, "openstack-service-testbed"
            ),
            "small-edge-cloud": markdown_section(known, "small-edge-cloud"),
        }
        for profile_id, body in sections.items():
            if not body.strip():
                fail(
                    errors,
                    f"known limitations is missing governed profile section {profile_id}",
                )
            if profile_id not in profiles or profile_id not in layout:
                fail(
                    errors,
                    f"known limitations references ungoverned profile {profile_id}",
                )
        native_body = sections["native-rust-testlab"].lower()
        if "config-drive" not in native_body and any(
            "metadata-api"
            in [
                str(item).lower()
                for item in (
                    compute.get("unsupported_operations") or []
                )
            ]
            for target_profile in (targets or {}).get("profiles", []) or []
            if isinstance(target_profile, dict)
            for compute in target_profile.get("services", []) or []
            if isinstance(compute, dict)
            and is_compute_service_name(compute.get("name", ""))
        ):
            fail(
                errors,
                "known limitations must document config-drive as the proven "
                "metadata mechanism",
            )
        if "metadata-api" not in native_body or "unsupported" not in native_body:
            fail(
                errors,
                "known limitations must keep metadata-API documented as unsupported",
            )
        native_registry = profiles.get(NATIVE_PROFILE)
        native_db = (
            native_registry.get("database", {})
            if isinstance(native_registry, dict)
            else {}
        )
        native_postgres_claim = (
            str(native_db.get("postgres_support", "")).lower()
            if isinstance(native_db, dict)
            else ""
        )
        if "supported" not in native_postgres_claim:
            if (
                "postgresql is planned but not supported" not in native_body
            ):
                fail(
                    errors,
                    "known limitations must keep PostgreSQL unsupported/planned "
                    "for native-rust-testlab in line with governed state",
                )
        if any(
            isinstance(profile, dict)
            and str(profile.get("footprint_claim", "")).startswith("unmeasured-target")
            for profile in (registry or {}).get("profiles", []) or []
        ):
            if (
                "unmeasured target" not in native_body
                or "not a guarantee" not in native_body
            ):
                fail(
                    errors,
                    "known limitations must keep the ~50 MB footprint documented "
                    "as an unmeasured target, not a guarantee",
                )
        testbed_body = sections["openstack-service-testbed"].lower()
        if "volumev3 is external-hosted only" not in testbed_body:
            fail(
                errors,
                "known limitations must keep volumev3 documented as external-hosted only",
            )
        if "o3k-implemented cinder" not in testbed_body:
            fail(
                errors,
                "known limitations must keep O3K-implemented Cinder unproven",
            )
        small_edge_body = sections["small-edge-cloud"].lower()
        if "no release claim" not in small_edge_body:
            fail(
                errors,
                "known limitations must keep the small-edge no-release-claim boundary",
            )
        small_edge_status = layout.get("small-edge-cloud")
        p15_convergence_passed = False
        for _, entry in evidence_entries(small_edge_status):
            if (
                entry.get("name") == "p15-7-multi-building-block-convergence"
                and entry.get("state") == "passed"
            ):
                p15_convergence_passed = True
        if p15_convergence_passed:
            if "no multi-host implementation" in small_edge_body:
                fail(
                    errors,
                    "known limitations claims no multi-host implementation while "
                    "current-state records passed P15.7 multi-block evidence",
                )
            if "p15.7" not in small_edge_body:
                fail(
                    errors,
                    "known limitations small-edge section must reconcile passed "
                    "P15.7 bounded evidence with the unproven 1-20 host envelope",
                )


def validate(root, status_file, profiles_file, inputs, errors):
    status = load_yaml(status_file, errors)
    registry = load_yaml(profiles_file, errors)
    targets = load_yaml(inputs["targets"], errors)
    matrix = load_yaml(inputs["matrix"], errors)
    if status is None or registry is None:
        return

    if status.get("schema_version") != 2:
        fail(errors, "status schema_version must be 2")
    if status.get("status_kind") != "authoritative-current-state":
        fail(errors, "status_kind must be authoritative-current-state")

    validate_claim_reconciliation(root, status, matrix, inputs, errors)

    head = current_head_commit(root)
    commit_cache = {}
    # Structured commit validation scope: only the governed fields validated
    # below are consumed by this validator. Descriptive historical provenance
    # fields in frozen registry records (for example
    # o3k-demo-v1.fresh_install_evidence.source_commit for historical
    # v0.4.0-rc.5, which is not resolvable in this clone) and unrelated files
    # such as contracts/araf-compatibility-v1.yaml are intentionally outside
    # this validator path and require separate provenance reconciliation if
    # desired.
    top_commit = status.get("source_commit")
    if (
        "source_commit" not in status
        or top_commit is None
        or (isinstance(top_commit, str) and not top_commit.strip())
    ):
        fail(errors, "top-level source_commit is required")
    else:
        validate_structured_commit(
            root, top_commit, "top-level source_commit", errors, head, commit_cache
        )

    milestones = status.get("milestones", {})
    if isinstance(milestones, dict):
        for milestone_id in sorted(milestones):
            milestone = milestones[milestone_id]
            if isinstance(milestone, dict) and "source_commit" in milestone:
                validate_structured_commit(
                    root,
                    milestone.get("source_commit"),
                    f"milestones.{milestone_id}.source_commit",
                    errors,
                    head,
                    commit_cache,
                )

    vertical = status.get("vertical_lifecycle")
    if isinstance(vertical, dict):
        if "source_commit" in vertical:
            validate_structured_commit(
                root,
                vertical.get("source_commit"),
                "vertical_lifecycle.source_commit",
                errors,
                head,
                commit_cache,
            )
        last_run = vertical.get("last_protected_run")
        if isinstance(last_run, dict) and "commit" in last_run:
            validate_structured_commit(
                root,
                last_run.get("commit"),
                "vertical_lifecycle.last_protected_run.commit",
                errors,
                head,
                commit_cache,
            )
        completed = vertical.get("completed")
        evidence_basis = (
            completed.get("evidence_basis")
            if isinstance(completed, dict)
            else None
        )
        if (
            isinstance(evidence_basis, dict)
            and "commit" in evidence_basis
        ):
            validate_structured_commit(
                root,
                evidence_basis.get("commit"),
                "vertical_lifecycle.completed.evidence_basis.commit",
                errors,
                head,
                commit_cache,
            )

    profiles = registry_profiles(registry)
    registry_ids = set(profiles)
    if not registry_ids:
        fail(errors, "product-profiles.yaml declares no profile ids")
    status_profiles = status.get("profiles", {})
    if not isinstance(status_profiles, dict) or not status_profiles:
        fail(errors, "status must declare a non-empty profiles map")

    status_ids = set(status_profiles)
    if status_ids != registry_ids:
        fail(
            errors,
            "status profile ids must equal the product-profile registry ids "
            f"(missing: {sorted(registry_ids - status_ids)}, "
            f"extra: {sorted(status_ids - registry_ids)})",
        )

    program_status, closure_decision = tracker_state(root, errors)
    tracker_blocked = (
        program_status == "blocked" or closure_decision == "pending"
    )

    parents = {
        profile_id: profile.get("parent_profile")
        for profile_id, profile in profiles.items()
    }

    # Evidence is profile-scoped (SPEC-0024). A passed entry may only be
    # reused across profiles through an explicit, consistent shared_run
    # marker (the same protected run recorded for the scope it exercised),
    # or through an inherited_from reference that resolves to a passed entry
    # in the registry-declared parent profile.
    shared_runs = {}

    for profile_id in sorted(registry_ids):
        record = status_profiles[profile_id]
        if not isinstance(record, dict):
            fail(errors, f"profile {profile_id} must be a mapping")
            continue

        for field in REQUIRED_PROFILE_FIELDS:
            if field not in record:
                fail(errors, f"profile {profile_id} is missing required field {field!r}")
                continue

        if "source_commit" in record:
            validate_structured_commit(
                root,
                record.get("source_commit"),
                f"profile {profile_id} source_commit",
                errors,
                head,
                commit_cache,
            )

        for list_name in EVIDENCE_LISTS:
            entries = record.get(list_name)
            if not isinstance(entries, list):
                fail(errors, f"profile {profile_id} {list_name} must be a list")
                continue
            for entry in entries:
                if not isinstance(entry, dict) or not entry.get("name"):
                    fail(errors, f"profile {profile_id} {list_name} entries need a name")
                    continue
                name = entry["name"]
                state = entry.get("state")
                if state not in EVIDENCE_STATES:
                    fail(
                        errors,
                        f"profile {profile_id} {list_name} entry {name!r} has "
                        f"invalid evidence state {state!r} "
                        f"(must be one of {sorted(EVIDENCE_STATES)})",
                    )
                if profile_id == NATIVE_PROFILE and NATIVE_FORBIDDEN_EVIDENCE.search(name):
                    fail(
                        errors,
                        f"native-rust-testlab must not claim Cinder/Tempest evidence "
                        f"(profile-scoped; see openstack-service-testbed): {name!r}",
                    )
                if state == "passed":
                    shared_runs.setdefault(name, []).append(
                        (profile_id, entry.get("shared_run"))
                    )
                if name.startswith("inherited-"):
                    inherited_from = entry.get("inherited_from")
                    parent = parents.get(profile_id)
                    parent_record = status_profiles.get(parent, {})
                    parent_entries = {
                        e.get("name"): e
                        for e in (
                            parent_record.get(list_name, [])
                            if isinstance(parent_record, dict) else []
                        )
                        if isinstance(e, dict)
                    }
                    if not inherited_from:
                        fail(
                            errors,
                            f"profile {profile_id} inherited entry {name!r} must "
                            f"declare inherited_from",
                        )
                    elif not parent:
                        fail(
                            errors,
                            f"profile {profile_id} inherited entry {name!r} but "
                            f"profile declares no parent_profile in the registry",
                        )
                    elif inherited_from not in parent_entries:
                        fail(
                            errors,
                            f"profile {profile_id} inherited entry {name!r} resolves "
                            f"to nothing in parent profile {parent!r}: {inherited_from!r}",
                        )
                    elif parent_entries[inherited_from].get("state") != "passed":
                        fail(
                            errors,
                            f"profile {profile_id} inherited entry {name!r} inherits "
                            f"non-passed evidence {inherited_from!r} from {parent!r}",
                        )

        if profile_id == NATIVE_PROFILE and tracker_blocked:
            for entry in record.get("full_profile_evidence", []):
                if isinstance(entry, dict) and entry.get("state") == "passed":
                    fail(
                        errors,
                        "native-rust-testlab full-profile evidence cannot be 'passed' "
                        "while the release tracker is blocked/pending",
                    )
            relevance = record.get("release_relevance")
            if isinstance(relevance, str) and RELEASE_READY_CLAIM.search(relevance):
                fail(
                    errors,
                    "native-rust-testlab release_relevance cannot claim release "
                    "readiness while the release tracker is blocked/pending",
                )

    for name, occurrences in sorted(shared_runs.items()):
        profiles_claiming = {profile_id for profile_id, _ in occurrences}
        if len(profiles_claiming) > 1:
            run_ids = {run_id for _, run_id in occurrences}
            if any(run_id is None for _, run_id in occurrences):
                fail(
                    errors,
                    f"evidence entry {name!r} is claimed passed by multiple profiles "
                    f"({sorted(profiles_claiming)}) but is not marked shared_run; "
                    f"evidence is profile-scoped (SPEC-0024)",
                )
            elif len(run_ids) != 1:
                fail(
                    errors,
                    f"evidence entry {name!r} shared_run drift: {sorted(run_ids)}",
                )

    # Issue #433 claim families. These checks use the same governed inputs and
    # never create a parallel claim database/vocabulary.
    validate_claim_rules(registry, errors)
    validate_microversion_and_metadata_targets(targets, matrix, errors)
    validate_volumev3_gating(targets, status, registry, errors)
    validate_postgresql_claims(root, status, registry, errors)
    validate_footprint_claims(
        root, registry, status, inputs, errors, head, commit_cache
    )
    validate_public_claim_projections(
        root, status, registry, targets, matrix, inputs, errors
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--root",
        type=pathlib.Path,
        default=pathlib.Path(__file__).resolve().parents[1],
        help="repository root (defaults to the checkout containing this script)",
    )
    parser.add_argument(
        "--status-file",
        type=pathlib.Path,
        default=None,
        help="status file (defaults to docs/status/current-state.yaml under --root)",
    )
    parser.add_argument(
        "--profiles-file",
        type=pathlib.Path,
        default=None,
        help="profile registry (defaults to compatibility/product-profiles.yaml under --root)",
    )
    parser.add_argument(
        "--targets-file",
        type=pathlib.Path,
        default=None,
        help="compatibility targets manifest (defaults to compatibility/openstack-targets.yaml under --root)",
    )
    parser.add_argument(
        "--matrix-file",
        type=pathlib.Path,
        default=None,
        help="compatibility matrix (defaults to docs/compatibility/matrix.yaml under --root)",
    )
    parser.add_argument(
        "--readme-file",
        type=pathlib.Path,
        default=None,
        help="README projection (defaults to README.md under --root)",
    )
    parser.add_argument(
        "--roadmap-file",
        type=pathlib.Path,
        default=None,
        help="roadmap projection (defaults to docs/ROADMAP.md under --root)",
    )
    parser.add_argument(
        "--gap-register-file",
        type=pathlib.Path,
        default=None,
        help="E2D gap register (defaults to docs/architecture/p15-e2d-gap-register.md under --root)",
    )
    parser.add_argument(
        "--known-limitations-file",
        type=pathlib.Path,
        default=None,
        help="known limitations projection (defaults to docs/releases/v0.2.0-alpha.1-known-limitations.md under --root)",
    )
    args = parser.parse_args()
    root = args.root.resolve()
    status_file = (args.status_file or root / "docs/status/current-state.yaml").resolve()
    profiles_file = (args.profiles_file or root / "compatibility/product-profiles.yaml").resolve()
    inputs = {
        "targets": (args.targets_file or root / TARGETS_REL).resolve(),
        "matrix": (args.matrix_file or root / MATRIX_REL).resolve(),
        "readme": (args.readme_file or root / "README.md").resolve(),
        "roadmap": (args.roadmap_file or root / "docs/ROADMAP.md").resolve(),
        "gap": (args.gap_register_file or root / GAP_REGISTER_REL).resolve(),
        "known_limitations": (
            args.known_limitations_file or root / KNOWN_LIMITATIONS_REL
        ).resolve(),
    }

    errors = []
    validate(root, status_file, profiles_file, inputs, errors)
    if errors:
        print("Product-profile status validation FAILED:", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 1
    print(
        "Product-profile status validated: profile set, field contract, "
        "evidence vocabulary, native alpha isolation, source commits, "
        "release-tracker consistency, and #433 claim families all pass."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

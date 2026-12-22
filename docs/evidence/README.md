# Evidence records — historical observation boundary

`docs/evidence/` is a preserved collection of **non-authoritative observations,
plans, and reviews**. It is not an exhaustive current-claim index and is not
normative authority. This boundary implements the DOCS.6 D12 decision tracked
by issue [#1403](https://github.com/o3kio/o3k/issues/1403); it records the
collection's scope without altering or promoting any existing record.

## Authority and scope

- Committed evidence, including passing run records, is **not current
  candidate, qualification, release, or support authority**. It does not by
  itself prove current behavior; profile-specific gates require fresh evidence
  bound to the exact candidate and source identity under the applicable
  ADR/SPEC/profile contract.
- Current claim truth remains
  [`compatibility/product-profiles.yaml`](../../compatibility/product-profiles.yaml),
  [`docs/status/current-state.yaml`](../status/current-state.yaml), the
  compatibility manifests, and accepted ADRs/specs/contracts. Start from
  [`AGENTS.md`](../../AGENTS.md),
  [`docs/NORMATIVE_SOURCES.md`](../NORMATIVE_SOURCES.md), and the
  [documentation map](../README.md#release-evidence-and-historical-records).
- The collection mixes record types. Some files are active plans or review
  records rather than historical run observations (for example
  `ISSUE_1241_EA_STABILIZATION_PLAN.md` and
  `ISSUE_1086_A10_C1_QUALIFICATION_PLAN.md`); they remain non-normative
  planning/review context unless an accepted authority source says otherwise.
  Other files are historical run observations, qualification matrices, or raw
  machine artifacts under `artifacts/`, `pp4/`, and `pp4-core/`. Some are
  drafts, snapshots, or superseded notes; each record's own status, date,
  source identity, and superseding note govern its context only. File presence
  or directory placement never promotes a record.

## Provenance and run-binding rules

- Run-bound evidence is expected to record its source commit/branch, profile,
  host or environment, and artifact digests in the observation or its companion
  manifest/checksum file. Where that binding is recorded, preserve it when
  reading or citing the record; an unbound or partially bound observation is
  not evidence for a current candidate.
- Evidence from one profile, host, or candidate is not evidence for another.
  Historical or qualification-only observations must not be relabeled as
  current-candidate results.
- Active plans or review records may not have a run binding because they are not
  run observations; evaluate them by their stated lifecycle and authority, not
  as if they were completed runs.
- Do not rewrite, backfill, redact silently, or promote committed evidence as
  part of a documentation, exclusion, or index change. Existing historical
  records are preserved unmodified with their original contents and provenance.

## Publication and export exclusions

- `docs/evidence/` is excluded from the generated LLM exports
  (`docs-index.json`, `llms.txt`, and `llms-full.txt`), and its paths are not
  eligible for the export allowlist.
- The static documentation site publishes **only this boundary landing page**
  (`docs/evidence/README.md`, built as `docs/evidence/index.html`). Static-site
  staging excludes all other `docs/evidence/**` files — raw Markdown, JSON,
  logs, text, YAML, checksums, and artifacts/assets — from pages, copied
  assets, and the offline search index. Links from other staged docs to excluded
  evidence files or directories are rewritten only in the staged copy to this
  landing page; repository links remain intact.
- Raw evidence must not contain secrets, credentials, private keys, tokens,
  prompts, chain-of-thought/reasoning traces, host-private paths, or unredacted
  provider/log payloads. Existing historical records are preserved unmodified,
  not silently rewritten to remove such content; do not copy it into new
  evidence, narrative documentation, prompts, or exports.

## Discovering records without an exhaustive index

There is deliberately no exhaustive narrative index here: this page is the
collection's boundary landing page and docs-site directory landing, not a file
inventory, and maintaining one would duplicate repository truth and invite
stale/current-claim misinterpretation. Use each record's own provenance and the
repository directly:

- issue-scoped records commonly use `ISSUE_<number>_*.md` names, while
  subject-bound records use descriptive names and dates;
- `artifacts/`, `pp4/`, and `pp4-core/` hold nested run bundles and supporting
  manifests/checksums, some with their own run-local `README.md` (not every
  bundle has one);
- search the repository with `rg` or `git log -- docs/evidence` for the issue,
  subject, source identity, or artifact digest you need, then verify the
  record's binding and scope before citing it.

See the [DOCS.6 audit](../documentation/audit.md#docs6-convergence-and-acceptance)
for the original D12 observation and disposition, and the
[Review authority journey](../documentation/journeys/review.md#bounded-path-authority-to-claim-state)
for how evidence scope fits the authority path. This page is a non-normative
boundary/navigation record, not current claim authority.

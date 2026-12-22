# Evidence records — historical observation boundary

`docs/evidence/` is a preserved, **source-only/historical observation
collection**. It is not an exhaustive current-claim index and is not normative
authority. This boundary implements the DOCS.6 D12 decision tracked by issue
[#1403](https://github.com/o3kio/o3k/issues/1403); it records the collection's
scope without altering or promoting any evidence record.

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
- Records here combine issue-scoped evidence ledgers, qualification plans and
  matrices, bounded run witnesses, and raw machine artifacts under `artifacts/`,
  `pp4/`, and `pp4-core/`. Some records are drafts, historical snapshots, or
  superseded notes; each record's own status, date, source identity, and
  superseding note govern its historical context only. File presence or
  directory placement never promotes a record.

## Provenance and run-binding rules

- Each observation is bound to the source commit/branch, profile, host or
  environment, and artifact digests recorded in that observation or its
  companion manifest/checksum file. Preserve that binding when reading or
  citing it; an unbound claim is not evidence.
- Evidence from one profile, host, or candidate is not evidence for another.
  Historical or qualification-only observations must not be relabeled as
  current-candidate results.
- Do not rewrite, backfill, or promote committed evidence as part of a
  documentation or index change. Preserve original contents and provenance.

## Generated LLM export exclusion

- `docs/evidence/` is excluded from the generated LLM exports
  (`docs-index.json`, `llms.txt`, and `llms-full.txt`) and its paths are not
  eligible for the export allowlist.
- Raw evidence, prompts, chain-of-thought/reasoning traces, secrets, credentials,
  private keys, tokens, host-private paths, and unredacted provider/log payloads
  must not enter generated LLM exports. Link to the boundary or governed claim
  sources instead of copying raw evidence into narrative documentation or
  prompts.

## Discovering records without an exhaustive index

There is deliberately no exhaustive narrative index here: this page is the
collection's directory landing page in generated docs-site builds, not a file
inventory, and maintaining one would duplicate repository truth and invite
stale/current-claim misinterpretation. Use the record's own provenance and the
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

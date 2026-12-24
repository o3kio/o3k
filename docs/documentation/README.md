# Documentation system planning (DOCS.0)

This directory records the reviewed planning baseline for the O3K
documentation system tracked by issue
[#944](https://github.com/o3kio/o3k/issues/944). It is **non-normative
planning material**: it does not amend an ADR, SPEC, contract, compatibility
manifest, product profile, or claim record, and it is not a second source of
architectural or product truth. The authority order remains
[`AGENTS.md`](../../AGENTS.md) and
[`docs/NORMATIVE_SOURCES.md`](../NORMATIVE_SOURCES.md).

The repository-wide documentation map remains
[`docs/README.md`](../README.md). Linking this directory from that map makes
the DOCS.0 audit discoverable without creating another top-level hierarchy.

## Contents

- [DOCS.0 audit and DOCS.6 convergence record](audit.md) — inventory and
  classification of current documentation sources, contradictions/duplicates/
  drift/gaps and final dispositions, target persona navigation, DOCS.6 persona
  acceptance and adversarial claim review, LLM-surface rules, release
  documentation verification, and binding projection/authority rules.
- [Documentation framework decision](framework-decision.md) — bounded
  comparison of Docusaurus, MkDocs Material, and mdBook against issue #944
  criteria, with the selected framework and implementation constraints.
- [DOCS.1–DOCS.6 child-issue records](child-issues.md) — exact issue titles
  and bodies, dependencies, acceptance criteria, and epic update recorded in
  issues [#1387](https://github.com/o3kio/o3k/issues/1387),
  [#1388](https://github.com/o3kio/o3k/issues/1388),
  [#1389](https://github.com/o3kio/o3k/issues/1389),
  [#1390](https://github.com/o3kio/o3k/issues/1390),
  [#1391](https://github.com/o3kio/o3k/issues/1391), and
  [#1392](https://github.com/o3kio/o3k/issues/1392).

## Status and boundaries

- **Status:** DOCS.0 baseline delivered; DOCS.1–DOCS.5 implemented the site,
  journeys, labels, and generated exports; DOCS.6 ([#1392](https://github.com/o3kio/o3k/issues/1392))
  records final convergence, persona acceptance, adversarial claim review,
  residual follow-ups, and same-commit release documentation verification.
  Epic [#944](https://github.com/o3kio/o3k/issues/944) closure is proposed for
  maintainer/epic review after protected checks; it is not closed by this
  documentation change. For D8, `SPEC-0040`/`SPEC-0043` declare
  `Status: Implemented + evidenced`, based on recorded implementation evidence,
  and `scripts/validate-spec-index.py` adds fail-closed canonical status/parity
  validation without a per-spec exception under issue
  [#1404](https://github.com/o3kio/o3k/issues/1404); issue #1404 remains open
  for owner/spec-governance review and closure. D8 is not fully closed: mixed
  status-vocabulary normalization remains unchanged and `docs/specs/README.md`
  was not added, both open/separate follow-ups. D9 is resolved by issue
  [#1402](https://github.com/o3kio/o3k/issues/1402) with metadata-only ADR
  reconciliation and reciprocal fail-closed validation; D12 is resolved by the
  [#1403](https://github.com/o3kio/o3k/issues/1403) evidence boundary follow-up
  recorded in
  [`docs/evidence/README.md`](../evidence/README.md), including LLM-export and
  static-site raw-evidence exclusions. Issues #1402, #1403, and #1404 remain
  open for review/closure.
- **Base:** DOCS.0 baseline `dea18048` had 506 Markdown files repo-wide and 474
  under `docs/` (the original #1360 snapshot at `9e512f2a` had 503/471). The
  final DOCS.6 refresh measured **528 Markdown files repo-wide and 496 under
  `docs/`** on the converged source tree, including the archive relocation of
  the roadmap-reset plan. The #1403 D12 follow-up adds
  `docs/evidence/README.md` and the #433 acceptance audit adds
  `docs/architecture/433-release-claim-acceptance-audit.md`, so the current
  tree has **530 Markdown files repo-wide and 498 under `docs/`**. The
  historical baseline observations remain in the audit with their DOCS.6
  dispositions.
- **Already delivered by #1360 (do not duplicate):**
  - historical relocation and provenance index in
    [`docs/archive/README.md`](../archive/README.md);
  - collection-oriented documentation map in [`docs/README.md`](../README.md);
  - deterministic Markdown link/anchor checker
    (`scripts/check-markdown-links.py`) wired into CI;
  - tests/scripts classification manifest and guard
    (`docs/maintainability/test-script-classification.json`,
    `scripts/check-test-script-classification.py`).
- **Not changed by DOCS.0 (historical baseline scope):** the DOCS.0 baseline
  itself did not rewrite an accepted ADR/SPEC, move an existing file, add a
  framework dependency or site, generate `llms.txt` or `docs-index.json`, or
  modify CI. DOCS.0 created only the six planning child issues listed above
  and updated epic #944; implementation happened in the later child issues.
- **Current implementation status:** DOCS.1–DOCS.5 provide the checked static
  site and deterministic generated exports described in
  [Documentation site scaffold and checks](site.md#docs5-generated-exports-and-staging-hook),
  and DOCS.6 adds final convergence/claim-review records and same-commit
  release documentation verification described in
  [same-commit release documentation verification](site.md#same-commit-release-documentation-verification).
  The reviewed projection is committed under `docs/generated/` and regenerated
  after metadata or allowlist changes with
  `python3 scripts/docs/generate-exports.py --output-dir docs/generated`, then
  verified with `python3 scripts/docs/generate-exports.py --check`. The
  specification status metadata follow-up (D8) is pending owner/spec-governance
  review and closure under linked issue
  [#1404](https://github.com/o3kio/o3k/issues/1404): `SPEC-0040` and
  `SPEC-0043` declare `Status: Implemented + evidenced` based on recorded
  implementation evidence, and `scripts/validate-spec-index.py` requires
  canonical `Status:` metadata with exact source/index title and status parity
  and no per-spec exception. D8 is not fully closed: the mixed status
  vocabulary is retained unchanged (normalization remains a separate open
  follow-up), and `docs/specs/README.md` was not added (remains a separate open
  follow-up); the disposition is recorded in the
  [DOCS.6 audit](audit.md#docs6-convergence-and-acceptance). D9 is resolved by
  [#1402](https://github.com/o3kio/o3k/issues/1402), and the D12 evidence
  boundary follow-up is recorded in
  [`docs/evidence/README.md`](../evidence/README.md), with raw evidence
  excluded from LLM exports and the static docs site; issues #1402, #1403, and
  #1404 remain open for review/closure. The historical DOCS.0 scope bullets
  above are not current absence claims.

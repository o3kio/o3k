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

- [DOCS.0 audit and target information architecture](audit.md) — inventory and
  classification of current documentation sources, contradictions/duplicates/
  drift/gaps, target persona navigation, LLM-surface rules, and binding
  projection/authority rules.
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

- **Status:** DOCS.0 baseline ready for review/merge. The framework decision
  selects MkDocs Material for DOCS.1 implementation; no site, dependency, or
  CI behavior is implemented by DOCS.0.
- **Base:** `feat/944-docs-system-baseline`, rebased onto main at `dea18048`
  (including merged #1360 archive/map/link-classification work, #1355, #1384,
  and #1394). Audit inventory counts and observations use `dea18048` as the
  refreshed baseline (506 Markdown files repo-wide and 474 under `docs/`); the
  DOCS.0 branch totals 510/478 after adding the four planning files. Refresh
  them again at DOCS.6 if later docs branches merge first.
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
- **Current implementation status:** DOCS.1–DOCS.5 now provide the checked
  static site and deterministic generated exports described in
  [Documentation site scaffold and checks](site.md#docs5-generated-exports-and-staging-hook).
  The reviewed projection is committed under `docs/generated/` and regenerated
  after metadata or allowlist changes with
  `python3 scripts/docs/generate-exports.py --output-dir docs/generated`, then
  verified with `python3 scripts/docs/generate-exports.py --check`. DOCS.6
  convergence remains future work; the historical DOCS.0 scope bullets above
  are not current absence claims.

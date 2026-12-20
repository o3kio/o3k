# Proposed DOCS.1–DOCS.6 child issues

Status: non-normative child-issue records. DOCS.0 created the six child issues
from the reviewed drafts; the parent epic is
[#944](https://github.com/o3kio/o3k/issues/944). Each child is one coherent
issue unless a reviewer splits/merges it explicitly. DOCS.1–DOCS.5 must not
close the epic; DOCS.6 proposes the final convergence review.

Created child issues:

- DOCS.1: [#1387](https://github.com/o3kio/o3k/issues/1387) — `DOCS.1: Add deterministic offline documentation site scaffold and CI gates`
- DOCS.2: [#1388](https://github.com/o3kio/o3k/issues/1388) — `DOCS.2: Converge human concepts and architecture guidance with current-vs-target labeling`
- DOCS.3: [#1389](https://github.com/o3kio/o3k/issues/1389) — `DOCS.3: Add profile-scoped operator and tenant guides and fix stale runbook claims`
- DOCS.4: [#1390](https://github.com/o3kio/o3k/issues/1390) — `DOCS.4: Add contributor and service-developer journeys with canonical agent/authority pointers`
- DOCS.5: [#1391](https://github.com/o3kio/o3k/issues/1391) — `DOCS.5: Generate deterministic docs-index, llms.txt, and bounded reference exports`
- DOCS.6: [#1392](https://github.com/o3kio/o3k/issues/1392) — `DOCS.6: Converge documentation journeys, reconcile dead/duplicate material, and pass final claim review`

Common constraints for every child issue:

- Do not duplicate #1360 work (archive provenance index, `docs/README.md`
  map, `scripts/check-markdown-links.py`, test/script classification manifest
  and guard). Extend them where needed.
- Do not bulk-rewrite accepted ADRs, specs, contracts, compatibility manifests,
  product profiles, or `docs/status/current-state.yaml`; do not create a
  second architecture/spec truth hierarchy.
- Coordinate ownership with active work on #433 (claim validation), #1355
  (`docs/NORMATIVE_SOURCES.md`, `docs/operator/DIAGNOSTICS_AND_CAPACITY.md`,
  ADR-0199/SPEC-0053), #1356, #1357, #1264 (`docs/INSTALLER.md`,
  `docs/operator/INSTALLATION_AND_HEALTH.md`, `docs/operator/EARLY_ACCESS.md`,
  `docs/releases/v0.4.1-rc.2.md`), and #1268 before editing contended files;
  do not silently resolve their conflicts here.
- Treat PP.6 (#975) and owner-directed Early Access (#1241 /
  `docs/roadmap/early-access-traceability.md` / SPEC-0052 traceability)
  material as inputs for profile-conditioned guidance only where accepted and
  evidenced; #944 remains the sole documentation-system authority.
- DOCS.0 inventory counts and observations were captured at #1360 `9e512f2a`
  and refreshed on main at `dea18048` (including #1355, #1384, and #1394)
  before merge; refresh them again at DOCS.6 if other docs branches merge
  first.
- Any new `tests/` or `scripts/` file must be classified in
  `docs/maintainability/test-script-classification.json`; CI changes must keep
  `tests/ci-workflow.sh` assertions consistent.
- Follow [audit.md](audit.md) binding rules and the framework constraints in
  [framework-decision.md](framework-decision.md).

---

## DOCS.1 — Documentation site scaffold, deterministic build, and CI gates

**Proposed title:** `DOCS.1: Add deterministic offline documentation site scaffold and CI gates`
**Tracking issue:** [#1387](https://github.com/o3kio/o3k/issues/1387)

**Depends on:** DOCS.0 baseline (this directory) merged; #1360 delivered and
used as the existing link/classification baseline. No new ADR unless review
finds repository-wide governance changes beyond docs tooling.

**Proposed body:**

Context: Issue #944 requires a reviewable documentation system built on the
DOCS.0 audit and framework decision. The repository already has a Markdown
link/anchor checker, tests/scripts classification, and ADR governance from
#1360; this issue adds only the publication scaffold and deterministic gates.

Scope:

- Implement the MkDocs Material static-site scaffold selected in
  `docs/documentation/framework-decision.md`, with exact pinned dependencies
  and lockfile/hashes; exclude paid Insiders features, SaaS search, analytics,
  and remote font/CDN fetches.
- If versioned deployment is required, pin the external versioning companion
  (for example `mike`) with its exact version and license. If Mermaid diagram
  support is enabled, vendor/pin the Mermaid runtime and assets for offline use
  instead of loading a CDN or remote asset.
- Build from existing repository Markdown sources without moving accepted
  ADR/SPEC/contract files or creating a second editable docs tree. Keep
  `docs/README.md` as the repository map.
- Configure site home and navigation around the six bounded persona journeys
  and target IA mappings in `docs/documentation/audit.md` (covering tenants,
  operators/admins, deployers/SREs, contributors, service developers,
  architects/security reviewers, API/Terraform/OpenStack compatibility users,
  and LLM/coding agents); include a clear non-normative/authoritative source
  legend and link to `AGENTS.md` and `docs/NORMATIVE_SOURCES.md`.
- Add deterministic offline build and link checks: `mkdocs build --strict`
  (or equivalent), existing source Markdown link check, a built-HTML
  link/anchor check, and a minimal accessibility/mobile smoke check. Make the
  build reproducible (two clean builds compare equal or produce identical
  digest manifests).
- Add CI wiring that fails on build/link/a11y failures and unclassified
  scripts/tests; update `tests/ci-workflow.sh` assertions with any workflow
  change. Build a static artifact suitable for GitHub Pages with a configurable
  base path; do not deploy/publish unless a reviewed deployment step is
  explicitly approved.
- Provide a documented staging hook for DOCS.5 generated outputs; do not
  implement `llms.txt`/`docs-index.json` content in this issue.
- Record dependency licenses/notices and supply-chain review inputs.

Acceptance criteria:

- A clean checkout with pinned locked dependencies builds the site offline
  (`--strict` passes) with no network runtime fetches, analytics, remote fonts,
  or SaaS search; two builds are deterministic.
- Site navigation starts from the six bounded persona journeys covering all
  required functional personas mapped in `audit.md`, and every link resolves on
  the built site; source Markdown links still pass
  `python3 scripts/check-markdown-links.py` and its self-test.
- A11y/mobile smoke checks cover keyboard/skip-link/landmarks/responsive nav
  and are wired into CI; built-site link/anchor check fails on a seeded broken
  link (negative test).
- Dependency versions/licenses are pinned/reviewed, including any versioning
  companion and vendored/pinned offline Mermaid runtime/assets; new
  scripts/tests are classified; `tests/ci-workflow.sh` and relevant CI checks
  pass.
- No accepted ADR/SPEC/contract is moved or rewritten, no second authority map
  is introduced, and no deployment/public-site claim is made.

Non-goals: content rewrites or claim reconciliation (DOCS.2–DOCS.4, #433),
generated LLM/reference output (DOCS.5), moving archive/plan/historical files
(DOCS.6), new ADR, or external SaaS hosting/search.

---

## DOCS.2 — Human concepts and architecture documentation convergence

**Proposed title:** `DOCS.2: Converge human concepts and architecture guidance with current-vs-target labeling`
**Tracking issue:** [#1388](https://github.com/o3kio/o3k/issues/1388)

**Depends on:** DOCS.0 baseline; DOCS.1 site scaffold/nav interface (content
work may start after DOCS.0, merge after DOCS.1). Coordinate claims with #433
and file contention with #1355 for `docs/NORMATIVE_SOURCES.md` edits; DOCS.6
(#1392) owns the reviewer-confirmed authority-map follow-up.

**Proposed body:**

Context: The DOCS.0 audit found summary/current-state drift, missing
discoverability, and mixed lifecycle presentation in architecture and
explanatory pages. Readers need a clear concepts/architecture journey that
explains O3K without creating another normative hierarchy.

Scope:

- Add the human concepts/architecture journey from the target IA in
  `docs/documentation/audit.md`: Cloud OS / Cloud Kernel, IAM and Keystone
  compatibility boundary, authority modes (O3K-implemented, external-hosted,
  execution provider, delegated/federated), product/deployment profiles and
  evidence posture, service catalog/composability, and Cloud Kernel reuse
  invariants.
- Make every page explanatory with metadata per `audit.md` and links to the
  owning accepted ADR/SPEC/contract/status record; summaries must not restate
  normative rules as independent authority.
- Reconcile/label observed architecture drift without amending accepted
  documents: current-vs-target status in
  `docs/architecture/O3K_CLOUD_OS_SUMMARY.md` (native persistent
  storage/network/storage daemons and shared authorization engine wording),
  snapshot/lifecycle labels for
  `docs/architecture/p15-0-post-araf-current-state-audit.md` and
  `docs/architecture/p15-e2d-gap-register.md`, and discoverability links from
  `docs/README.md`.
- Normalize explanatory metadata for specs index/discoverability needs without
  changing spec meaning; add a clear lifecycle/scope note for
  `docs/specs/TESTLAB_API_BASELINE.md` and its linked
  `testlab-api-baseline.json` machine-readable contract, and identify the two
  missing spec status fields (`SPEC-0040`, `SPEC-0043`) for a bounded
  follow-up—do not silently invent acceptance status.
- Ensure the concepts/architecture and Reviewer/Contracts paths serve
  API/Terraform/OpenStack compatibility users by linking the compatibility
  target/profile manifests and IaC/contract boundaries without duplicating
  them; keep those users' primary entry on the Tenant/“Use O3K” compatibility
  path defined in `audit.md`.
- Keep existing diagrams/SVGs accessible with alt text/source links; update
  stale diagrams only when the underlying accepted architecture requires it.

Acceptance criteria:

- Concepts/architecture journey pages exist in site nav and repository map,
  with required metadata and valid source links; an architect/security reviewer
  can reach authority and claim state from the docs home in a bounded journey
  check, and API/Terraform/OpenStack compatibility users can reach the
  Reviewer/Contracts compatibility path from the same bounded IA.
- The architecture summary's current-vs-target claims are clearly labeled or
  corrected to match accepted sources/governed state; neither it nor new pages
  overrides ADR/SPEC/contract or promotes a profile claim.
- Discoverability gaps for the named top-level and architecture/maintainability
  records are addressed with minimal edits and working links; no accepted
  ADR/SPEC is bulk-edited or moved.
- Link checks, build checks, and claim-related checks pass; any remaining
  contradiction is recorded as an explicit follow-up with owner (#433 or
  separate issue), not hidden.
- The `CLEAN_IMPLEMENTATION.md` authority-map gap and `PROVENANCE.md`
  discoverability gap are either resolved with reviewer-confirmed wording or
  documented as a follow-up without changing authority silently.

Non-goals: amending ADR/SPEC/contract meaning, expanding product/release
support claims, writing operator/tenant runbooks (DOCS.3) or contributor
service-development guides (DOCS.4), or creating generated LLM exports
(DOCS.5).

---

## DOCS.3 — Operator and tenant guides scoped by product profile and evidence

**Proposed title:** `DOCS.3: Add profile-scoped operator and tenant guides and fix stale runbook claims`
**Tracking issue:** [#1389](https://github.com/o3kio/o3k/issues/1389)

**Depends on:** DOCS.0 baseline; DOCS.1 site scaffold; DOCS.2 concepts/labels.
Coordinate with #433 claim validation, #1264 (`docs/INSTALLER.md`,
`docs/operator/INSTALLATION_AND_HEALTH.md`, `docs/operator/EARLY_ACCESS.md`,
`docs/releases/v0.4.1-rc.2.md`), #1355
(`docs/operator/DIAGNOSTICS_AND_CAPACITY.md`), and respect
#1356/#1357/#1268 ownership.

**Proposed body:**

Context: Operator/tenant material currently mixes the Early Access profile,
historical TestLab one-line installation, legacy Debian 12 wording, and a
broader small-edge maintenance contract. Users need task-oriented guidance that
always states its profile and evidence scope.

Scope:

- Add operator and tenant journeys from `docs/documentation/audit.md`:
  operator/admin + deployer/SRE within “Operate” (profile/release selection,
  verification of the exact artifact/release identity, installation/health,
  diagnostics/capacity, planned maintenance, backup/recovery where supported,
  cleanup), and tenant/cloud user + API/Terraform/OpenStack compatibility users
  within “Use O3K” (authenticate, catalog/advertised compatibility profile
  check, public-API/Terraform/OpenStack workflow, operations/cleanup), with
  explicit unsupported/out-of-scope boundaries.
- Normalize guidance by profile/lifecycle: current `o3k-early-access-v1`
  qualification candidate (`v0.4.1-rc.2` remains qualification-only),
  historical TestLab/v0.2.0 material, and small-edge profiles. Every page
  states profile, lifecycle, evidence/qualification status, and links to
  `compatibility/product-profiles.yaml` and
  `docs/status/current-state.yaml` instead of copying mutable claims.
- Treat PP.6 (#975) and owner-directed Early Access (#1241 /
  `docs/roadmap/early-access-traceability.md` / SPEC-0052 traceability)
  material as conditioned guidance only where accepted and evidenced; #944 is
  the sole documentation-system authority.
- Fix the DOCS.0 findings in scope: separate historical TestLab
  `get.o3k.io`/Debian 12 material from current EA guidance in
  `docs/operator/INSTALLATION_AND_HEALTH.md`; add accurate historical/scope
  labeling to `docs/cirros-walkthrough.md`; clarify the claim boundary in
  `docs/operations/pp5-host-maintenance.md` against governed small-edge
  status; review historical sections in `docs/INSTALLER.md` for guided
  navigation/archival candidates without changing installer behavior.
- Never include credentials, tokens, admin-openrc/clouds.yaml contents, or
  unredacted logs in examples or evidence links.
- Update site nav and `docs/README.md` links minimally; preserve archive
  provenance and existing cross-checked paths.

Acceptance criteria:

- Operator/admin + deployer/SRE, tenant, and API/Terraform/OpenStack
  compatibility paths start from the published docs home, reach the right
  profile-scoped guide and claim source within the journey bound, and each
  guide displays profile/lifecycle/evidence scope.
- No operator/tenant page presents a historical/qualification artifact as a
  current supported release, promotes PP.6/EA material beyond accepted and
  evidenced scope, or expands the 1–20 host small-edge target into a proven
  support claim; wording is consistent with governed current-state and
  product-profile records (verify with #433 where relevant), with #944 as the
  sole documentation-system authority.
- The stale installation/walkthrough/maintenance findings are resolved by
  clear scoping/labels or archive-with-provenance candidates recorded for
  DOCS.6; no unsupported command or credential appears.
- Link/source/build checks pass; persona journey smoke check and a negative
  test for an unscoped profile banner (if generated) pass.
- Cross-issue contended files (#1264, #1355, #1356, #1357, #1268) are changed
  only after ownership coordination; no claim registry or accepted profile
  contract is edited.

Non-goals: implementing or changing installer behavior, changing product
support/qualification claims, moving accepted ADR/SPEC/contract files,
contributor/service-developer docs (DOCS.4), or LLM export generation
(DOCS.5).

---

## DOCS.4 — Contributor and service-developer documentation

**Proposed title:** `DOCS.4: Add contributor and service-developer journeys with canonical agent/authority pointers`
**Tracking issue:** [#1390](https://github.com/o3kio/o3k/issues/1390)

**Depends on:** DOCS.0 baseline; DOCS.1 site scaffold; DOCS.2 concepts/labels.
Coordinate #1357 (maintainability wording), #1355 (`NORMATIVE_SOURCES.md`),
#1264 (shared EA/installer docs), and #1268 ownership.

**Proposed body:**

Context: Contributor and service-developer guidance is spread across the
mandatory agent contract, clean-implementation/provenance, test strategy,
maintainability, ADR/SPEC/contract governance, and prompt/plan material.
Contributors need a short task-oriented path that points to canonical rules
without duplicating them.

Scope:

- Add contributor journey: mandatory reading (`AGENTS.md`,
  `docs/NORMATIVE_SOURCES.md`, charter/architecture/clean implementation),
  authority order, ADR/SPEC/contract change workflow, test-first evidence
  ladder, required checks, PR response fields, tests/scripts classification,
  and provenance/clean-implementation obligations.
- Add service-developer journey: build a first-class service by reusing Cloud
  Kernel IAM/auth context, ownership, operations/idempotency, quota/limit,
  audit/event, service registry, compensation/reconciliation, and contract-first
  provider boundaries; link accepted ADR-0165/0166/0167/0160 and relevant
  contracts/specs. Do not introduce new architecture rules.
- Make `AGENTS.md` the canonical agent contract; keep
  `docs/LLM_DEVELOPMENT.md` explanatory with explicit deference and pointers.
  Clarify active prompt sets as process inputs, not public standalone
  architecture or LLM export payloads.
- Improve discoverability with minimal edits: link `docs/PROVENANCE.md`,
  `docs/kubernetes-deployment.md`, `docs/measurements.md`, maintainability
  governance/baselines, and decisions from appropriate contributor/operator
  maps; fix the `docs/maintainability/README.md` contents omission of
  `governance.md` without touching the #1357 module-size wording conflict.
- Include local dev/TestLab loop guidance that distinguishes TestLab/SQLite
  from EA/PostgreSQL requirements and links to existing runbooks.

Acceptance criteria:

- Contributor, service-developer, and agent/LLM/coding-agent pointer journeys
  start from the docs home and reach canonical rules/checks/contracts within
  the journey bound; no dead ends or duplicate authority pages.
- `AGENTS.md` remains canonical and `LLM_DEVELOPMENT.md` clearly defers to it;
  prompt directories are labeled process/implementation inputs, not public
  docs/export bodies.
- Service-developer checklist links every reusable kernel invariant to its
  accepted source and contains no new normative rule invented in a guide.
- Discoverability fixes and links pass source/build checks; maintainability
  omission is fixed without altering #1357-owned wording.
- No new service implementation, no AGENTS mandatory-contract change without
  separate review, and no accepted ADR/SPEC rewrite.

Non-goals: changing `AGENTS.md` rules, implementing a service/example, changing
maintainability policy or module-size conflict (#1357), claim changes,
generated reference/LLM export generation (DOCS.5), or framework work beyond
DOCS.1.

---

## DOCS.5 — Generated reference and bounded LLM documentation surface

**Proposed title:** `DOCS.5: Generate deterministic docs-index, llms.txt, and bounded reference exports`
**Tracking issue:** [#1391](https://github.com/o3kio/o3k/issues/1391)

**Depends on:** DOCS.0 baseline; DOCS.1 scaffold/build hook; DOCS.2, DOCS.3,
and DOCS.4 metadata/lifecycle convergence. Reuse #1360 checkers; coordinate
#433 governed claim sources.

**Proposed body:**

Context: Issue #944 requires a deterministic machine-readable documentation
index and bounded LLM-facing surface that are projections, never competing
truth. No such outputs exist today. Metadata must expose audience, authority,
lifecycle, related authority sources, domain/service, and current/future/
evidence scope.

Scope:

- Define and implement a deterministic generator/checker (Python, minimal
  dependencies) that reads source Markdown metadata/explicit allowlists and
  produces:
  - `docs-index.json` with required fields: `title`, `canonical_path`,
    `audience` (controlled values from `audit.md` §1), `type` (canonical
    content-type field from `audit.md` §1; do not emit an `audience_type`
    alias), `authority` (explicit `normative` vs `explanatory`, plus
    non-normative classes), `lifecycle`, `related_adrs`, `related_specs`,
    `related_contracts`, `service`/`domain`, and `claim_scope`
    (`current`/`future`/`evidence`), plus source path/provenance fields;
  - `/llms.txt` — concise, bounded, curated index with required pointers to
    `AGENTS.md` and `docs/NORMATIVE_SOURCES.md` and an explicit generated-
    projection warning;
  - optional `/llms-full.txt` — bounded explicit-allowlist concatenation of
    public stable pages only, hard byte budget, with the same warnings/pointers.
- Publication/build integration: emit outputs into the static site root at
  `/docs-index.json`, `/llms.txt`, and optional `/llms-full.txt` through the
  DOCS.1 hook. Do not create a second editable docs hierarchy.
- Classification rules: only sources authorized by authority records can be
  marked `normative`; proposed specs/ADRs are `future`; current vs historical
  vs evidence is explicit; unknown/missing metadata fails closed for the LLM
  surface. Related paths and canonical paths must resolve.
- Exclusion rules: never include `docs/prompts/**` bodies, model
  prompts/chain-of-thought/reasoning traces, credentials/tokens/private
  keys/admin-openrc/clouds.yaml contents, unredacted logs/provider payloads,
  absolute local paths, hostnames, personal data, or raw evidence log/artifact
  dumps. Default to links for ADRs/specs/evidence/release/archive bodies.
- Determinism and stale-generation CI: stable sorting/formatting/LF, no
  timestamps/random IDs; generate twice and compare bytes; CI regenerates to a
  temporary directory and fails on any diff. Add negative tests for stale
  output, missing required metadata, invalid `normative` promotion, forbidden
  path/secret class inclusion, unresolved related path, and oversized
  `llms-full` budget. Classify any new scripts/tests and update
  `tests/ci-workflow.sh` if CI assertions change.
- Add a short repository/operator explanation of how to regenerate and review
  outputs; keep normative authority unchanged.

Acceptance criteria:

- `docs-index.json` contains every published/allowlisted entry with all
  required metadata, including canonical `type` and controlled `audience`
  fields (no `audience_type` alias); only validated normative sources are
  marked normative; all canonical/related paths resolve and all entries are
  source-linked.
- No PP.6 (#975) or owner-directed EA (#1241 / SPEC-0052 traceability)
  guidance is exported beyond accepted/evidenced scope; #944 remains the sole
  documentation-system authority.
- `/llms.txt` is concise, deterministic, and includes explicit agent pointers
  to `AGENTS.md` and `docs/NORMATIVE_SOURCES.md` plus the projection warning;
  optional `/llms-full.txt` is bounded and excludes prompts/CoT/secrets/raw
  evidence/archive dumps.
- Two generation runs produce identical bytes; intentional source/metadata
  drift without regeneration fails CI; all negative tests fail closed; source
  and built-site link checks pass.
- No generated output is treated as authority or manually edited; no external
  SaaS/model/embedding service is introduced; existing #1360 checkers are
  reused/extended rather than duplicated.
- New scripts/tests are classified, workflow checks pass, and documentation
  explains regeneration/review.

Non-goals: rewriting normative content or changing claims/profiles (#433),
moving/archiving history beyond needed metadata labels (DOCS.6), adding
embeddings/vector search/fine-tuning/external LLM APIs, including prompts or
internal reasoning, or unbounded whole-repository dumps.

---

## DOCS.6 — Documentation convergence, persona journey acceptance, and release-claim review

**Proposed title:** `DOCS.6: Converge documentation journeys, reconcile dead/duplicate material, and pass final claim review`
**Tracking issue:** [#1392](https://github.com/o3kio/o3k/issues/1392)

**Depends on:** DOCS.1, DOCS.2, DOCS.3, DOCS.4, and DOCS.5 complete; #1360
baseline unchanged; coordinate #433 claim validation and contended surfaces
#1264 (`INSTALLER.md`, `INSTALLATION_AND_HEALTH.md`, `EARLY_ACCESS.md`,
`releases/v0.4.1-rc.2.md`), #1355 (`NORMATIVE_SOURCES.md`,
`DIAGNOSTICS_AND_CAPACITY.md`, ADR-0199/SPEC-0053), #1356, #1357, and #1268.
Refresh the DOCS.0 baseline counts and observations from #1360 `9e512f2a`
against any docs branches merged since. This is the final convergence issue
for epic #944; mention #944 without auto-closing until epic review confirms
closure.

**Proposed body:**

Context: Earlier DOCS issues add the site, persona guides, and generated
projections. This issue performs the cross-surface convergence review so the
documentation system is coherent, honest about claims, and tied to the same
commit as release checks.

Scope:

- Run and record persona journey acceptance for all six bounded journeys in
  `docs/documentation/audit.md`, covering tenants, operators/admins and
  deployers/SREs, contributors, service developers, architects/security
  reviewers, API/Terraform/OpenStack compatibility users, and LLM/coding
  agents, from the published docs home/README map; verify bounded navigation,
  working links/anchors, profile/lifecycle labels, and authority pointers for
  each journey.
- Perform an adversarial claim review across public docs/site/generated
  projections against `compatibility/product-profiles.yaml`,
  `docs/status/current-state.yaml`, compatibility manifests, and current
  release notes; identify and fix docs that present historical/qualification
  artifacts as current support, promote PP.6/EA material beyond accepted and
  evidenced scope, make unproven scale/HA/PostgreSQL/footprint claims, use
  stale release versions, or contradict governed sources. Treat PP.6 (#975)
  and owner-directed Early Access (#1241 /
  `docs/roadmap/early-access-traceability.md` / SPEC-0052 traceability)
  material as conditioned guidance only where accepted and evidenced; #944 is
  the sole documentation-system authority. Do not edit governed claim records
  to match prose; coordinate #433 for claim-source reconciliation.
- Refresh the DOCS.0 audit counts/observations if #1264, #1355, or other docs
  branches merged after the #1360 `9e512f2a` baseline; respect their ownership
  boundaries before changing shared installer/EA/diagnostics/NORMATIVE_SOURCES
  files.
- Reconcile dead/duplicate/superseded explanatory material identified in
  `docs/documentation/audit.md` and earlier issues: label or archive with
  provenance where appropriate (for example historical roadmap-reset and stale
  runbook/walkthrough material), maintain redirects/updated links, preserve
  cross-checked archive paths, and never move accepted ADR/SPEC/contract or
  rewrite history. Update `docs/archive/README.md` provenance when moving
  anything.
- Resolve or explicitly track residual discoverability/index gaps (specs
  index/lifecycle status, evidence/release/prompt directory discoverability,
  ADR-0170 index annotation metadata gap from the audit), either in-scope with
  bounded edits or as linked follow-up issues with owners. Do not leave hidden
  contradictions.
- Verify deterministic site build, source/built-site link checks, generated
  docs-index/llms outputs freshness, no prompts/CoT/secrets/raw evidence in
  exports, and CI tests on the final source tree. Ensure documentation build/
  generation checks are wired into the same-commit release verification path
  required by repository governance (without claiming a released site unless
  deployed/approved).
- Update the DOCS.0 audit status/closure record (non-normative) with completed
  dispositions and remaining follow-ups; keep `docs/README.md` and
  `docs/NORMATIVE_SOURCES.md` minimal and consistent. Propose epic #944 closure
  only after all acceptance criteria and protected checks pass.

Acceptance criteria:

- All six persona journeys covering all required functional personas mapped in
  `audit.md` pass documented acceptance checks with evidence recorded in the
  tracking issue/PR; bounded click paths and authority pointers are verified.
- Adversarial claim review finds no unresolved docs contradiction/overclaim
  against governed sources, including PP.6/EA guidance beyond accepted and
  evidenced scope, or remaining items are explicit linked follow-ups with
  owners and no hidden claims; historical material is accurately labeled and
  #944 remains the sole documentation-system authority.
- Dead/duplicate reconciliation preserves provenance and existing checked
  paths; all links/anchors pass source and built-site checks; archive index
  updated for any relocation.
- Site builds deterministically offline; generated `docs-index.json` uses
  canonical `type`/controlled `audience` metadata (no `audience_type` alias)
  and, with `llms.txt`/optional `llms-full.txt`, is fresh, bounded,
  source-linked, and policy-compliant; stale-generation/negative tests pass.
- CI/workflow checks (`tests/ci-workflow.sh`, ADR governance, markdown links,
  classification, site build/a11y/link checks) pass on the final commit, and
  documentation verification is tied to the exact same source commit in the
  release gate record without overstating deployment/release status.
- Audit status is updated; residual follow-ups are tracked; epic #944 closure
  is proposed only after review.

Non-goals: adding new product features/claims, editing accepted ADR/SPEC/
contract authority, replacing the protected full-profile runner or #433 claim
reconciliation scope, deploying a public site without an approved deployment
step, or introducing new framework/governance scope without an explicit
amendment.

---

## Epic update (for maintainers)

Epic #944 was updated with the child links and dependency order:

`DOCS.0 (baseline) -> DOCS.1 -> DOCS.2 -> DOCS.3/DOCS.4 -> DOCS.5 -> DOCS.6`

with #433 coordinated for claim validation, #1264/#1355 (and any other active
docs branches) coordinated for shared file ownership, and #1360 retained as
the delivered archive/map/check baseline. DOCS.1–DOCS.5 do not close the epic.

Created issues: #1387 (DOCS.1), #1388 (DOCS.2), #1389 (DOCS.3), #1390 (DOCS.4), #1391 (DOCS.5), #1392 (DOCS.6).

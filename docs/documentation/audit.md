# DOCS.0 documentation audit and target information architecture

Status: non-normative DOCS.0 planning baseline and DOCS.6 convergence/closure
record for issue [#944](https://github.com/o3kio/o3k/issues/944) and child
[#1392](https://github.com/o3kio/o3k/issues/1392), based on the merged #1360
archive/map/link-classification work and refreshed at DOCS.6 after the merged
DOCS.0–DOCS.5 and other documentation work (including #1355, #1384, #1394, and
#1360). This audit does not amend any authority record and is not itself a
documentation-system specification. The binding product authority order remains
[`AGENTS.md`](../../AGENTS.md), and source ownership remains
[`docs/NORMATIVE_SOURCES.md`](../NORMATIVE_SOURCES.md). The final section records
DOCS.6 acceptance, claim review, dispositions, follow-ups, and checks.

## 1. Baseline snapshot

Historical baseline at the merged #1360 snapshot (`9e512f2a`): **503
Markdown files** repo-wide and **471 under `docs/`**. The DOCS.0 reference
baseline at `dea18048` contained **506 Markdown files** repo-wide and **474
under `docs/`**; the DOCS.0 branch added four planning files for 510/478. The
final DOCS.6 refresh on the converged source tree measured **528 Markdown files
repo-wide and 496 under `docs/`** (including the archive relocation of the
roadmap-reset plan; no count claims are made for intermediate branches). The
#1403 D12 evidence-boundary follow-up adds `docs/evidence/README.md` and the
#433 acceptance audit adds
`docs/architecture/433-release-claim-acceptance-audit.md`, bringing the current
tree to **530 Markdown files repo-wide and 498 under `docs/`**. The table below
reflects the current tree plus those follow-ups, retaining historical context
only where it explains a disposition. The #1360 work already provides
the archive provenance index
([`docs/archive/README.md`](../archive/README.md)), the collection-oriented map
([`docs/README.md`](../README.md)), deterministic Markdown link/anchor
checking, and tests/scripts classification. DOCS.1–DOCS.6
build on those checks and do not recreate them.

### Inventory and classification

| Collection | Snapshot size | Primary classification / lifecycle | Observations |
|---|---:|---|---|
| Root entrypoints | 6 Markdown files (`README.md`, `AGENTS.md`, `CLAUDE.md`, `CONTRIBUTING.md`, `SECURITY.md`, `brand/README.md`) | Mixed: agent contract, contributor/security entrypoints, explanatory summary | `AGENTS.md` is the mandatory agent contract; root `README.md` is explanatory and explicitly defers claim truth to governed state. |
| `docs/` top-level | 23 Markdown files | Mixed: active guides, summaries, schemas, historical material in place | DOCS.2/DOCS.4/DOCS.6 added direct links from `docs/README.md` for `PROVENANCE.md`, `cirros-walkthrough.md`, `kubernetes-deployment.md`, `measurements.md`, maintainability subdocuments, and architecture records (D10 resolved). `docs/README.md` remains the repository documentation map. |
| `docs/adr/` | 194 Markdown files = 193 ADRs + index README | 183 accepted (including qualified partial supersessions), 7 proposed, 3 superseded (`ADR-0161`, `ADR-0170`, `ADR-0171`) | Metadata/index/supersession/link validator exists (`scripts/validate-adr-index.py`) and rejects contradictory index annotations, non-reciprocal or qualifier-conflicting supersession metadata, status/relation inconsistencies, and contradictory alternate relation verbs. Accepted ADRs remain immutable authority; D9 metadata/index reconciliation is resolved by issue [#1402](https://github.com/o3kio/o3k/issues/1402). |
| `docs/specs/` | 48 Markdown files (46 `SPEC-*` + `index.md` + `TESTLAB_API_BASELINE.md`) + `testlab-api-baseline.json` | Mixed status vocabulary (retained unchanged); all 46 `SPEC-*` files declare a `Status:` field (`SPEC-0040` and `SPEC-0043` declare `Implemented + evidenced` pending owner/spec-governance review/closure) | The non-normative specification collection index exists (`docs/specs/index.md`); `scripts/validate-spec-index.py` validates structured source/index title and declared `Status:` parity, requires canonical column-0 `Status:` metadata in the bounded header region and exact source/index title and status parity with no per-spec exception, rejects stale index wording asserting missing declared status, fails closed on missing or contradictory metadata, and is invoked by `tests/adr-governance.sh`; no normative spec body was edited. `SPEC-0040`/`SPEC-0043` declare `Status: Implemented + evidenced` based on recorded implementation evidence under issue [#1404](https://github.com/o3kio/o3k/issues/1404), which remains open for owner/spec-governance review and closure. D8 is not fully resolved: mixed status-vocabulary normalization was not performed and `docs/specs/README.md` was not added, both open/separate follow-ups. `TESTLAB_API_BASELINE.md` declares legacy `v0.2.0-alpha.1` normative scope and links `testlab-api-baseline.json`, whose machine-readable contract is consumed by tooling/tests. |
| `contracts/` | 38 files (6 Markdown) | Normative public contracts, schemas, execution boundaries | Root contracts are normative by authority class; contract governance is [`docs/contracts/README.md`](../contracts/README.md). |
| `proto/` | 3 files | Normative protocol definitions | Referenced as public contracts in the authority order. |
| `compatibility/` + `docs/compatibility/` | Root manifests + 57 files (7 Markdown) in `docs/compatibility/` | Profile/claim registry plus machine-generated compatibility projections | [`compatibility/product-profiles.yaml`](../../compatibility/product-profiles.yaml) is a claim registry; [`openstack-targets.yaml`](../../compatibility/openstack-targets.yaml) pins compatibility targets. `matrix.yaml` has 27 entries and generated capability inventory files are projections. |
| `docs/architecture/` | 8 files (5 Markdown, 3 SVG) | Non-normative summaries, diagrams, audit snapshots | Explanatory only; summaries must defer to accepted ADR/SPEC/contract. Contains current-vs-target drift (see §2) and the #433 release-claim acceptance audit. |
| `docs/operator/` + `docs/operations/` | 4 Markdown + 2 files (1 Markdown) | Operator guidance and runbooks; profile-specific claims | Current EA guide and adjacent runbook/walkthrough/maintenance pages now carry explicit profile/lifecycle/evidence scope banners and governed-claim links (D3/D4/D5 resolved; #433 mechanical claim reconciliation remains separate). |
| `docs/plan/` + `docs/plans/` | 3 + 2 Markdown | Non-normative design and implementation plans | DOCS.6 archived the historical `early-access-roadmap-reset.md` to `docs/archive/plan/` with provenance (D6 resolved); remaining plans stay active. |
| `docs/prompts/` | 36 Markdown files (root landing plus `p12-iam/`, `p14/`, `p15/` sets) | Active process/implementation prompt sets referenced by the authority map | Process inputs, not public documentation or LLM-export payloads. Prompt bodies are excluded from static site/search and LLM export bodies; only labeled landing pages are published. |
| `docs/releases/` | 16 Markdown files | Immutable per-release notes and limitations | No directory index; `v0.4.1-rc.2.md` is qualification-only and explicitly not a customer release. |
| `docs/evidence/` | 167 files (39 Markdown; also txt/json/log/artifacts; 166 files at the `2fb42887` base before this README) | Preserved non-authoritative observations, active plans/reviews, and historical run-bound/host/qualification evidence | Evidence records are not current claim authority and do not by themselves prove current candidate claims. [`docs/evidence/README.md`](../evidence/README.md) records the D12 boundary, run-binding provenance where recorded, active-plan/review distinctions, non-exhaustive discovery guidance, LLM-export exclusion, and static-site raw-evidence exclusion (no exhaustive file index; only the boundary landing page is published); issue [#1403](https://github.com/o3kio/o3k/issues/1403) tracks review/closure. |
| `docs/archive/` | 85 Markdown files (84 records + provenance index README) | Historical/superseded records with provenance | Indexed by #1360 plus the DOCS.6 roadmap-reset provenance row; a few archived paths are still cross-checked by maintenance/validation scripts and must keep stable paths (for example `archive/notes/release-tracker.md`). |
| `docs/decisions/` | 3 Markdown files | Governed PP.6 decision records retained outside archive | Indexed by [`docs/decisions/README.md`](../decisions/README.md). |
| `docs/maintainability/` | 14 files (5 Markdown) | Contributor governance, architecture baselines, test/script classification manifest | README now lists `governance.md` and links from docs map; `architecture-baseline.md` remains a clearly labeled historical generated snapshot. Issue #1357 retains ownership of the module-size wording conflict; no DOCS.6 rewrite of #1357 scope. |
| `docs/roadmap/` | 5 Markdown files | EA traceability and review packages | Linked from authority map and persona operator/compatibility journeys; not all individually linked from `docs/README.md`. |
| `docs/status/` | 1 YAML file | Authoritative machine-checked current-state/claim record | [`docs/status/current-state.yaml`](../status/current-state.yaml) records `claim_reconciliation.status: not-executed`; issue #433 owns mechanical claim cross-validation. |
| `docs/ci/`, `docs/supply-chain/` | 1 Markdown + 1 YAML | CI tooling notes, advisory exceptions | Utility/supporting records, not architecture authority. |
| `brand/` | 61 files (2 Markdown) | Visual identity assets and README | Assets used by README/docs; licensing attribution must be preserved when published. |
| `docs/documentation/` | 14 files (13 Markdown plus pinned `requirements-site.txt`) | Non-normative DOCS planning/site/closure records | Not product authority; not a site section replacement for `docs/README.md`. Includes the DOCS.6 acceptance/claim-review record and publication tooling description. |

### Authority classes used by this audit

1. **Normative** — accepted ADRs, accepted/normative specs, public
   `contracts/`/`proto/`, compatibility/product profiles, and machine-checked
   status/claim records. Only sources allowed by `AGENTS.md` and
   `docs/NORMATIVE_SOURCES.md` carry this class.
2. **Governance/process** — `AGENTS.md`, contributor/maintainability policy,
   review schemas, issue templates, and active prompt sets. Binding for how work
   is done, not a substitute for product authority.
3. **Explanatory** — maps, architecture summaries, diagrams, roadmaps, plans,
   operator/contributor guides, README text. Must link to and defer to
   normative sources.
4. **Evidence** — run-bound artifacts and qualification records. Immutable
   historical observations; profile/claim scope is defined by the governing
   profile and current-state records, never by file presence alone.
5. **Historical** — archived or superseded material preserved for provenance.
   Not current authority.

### Lifecycle and scope vocabulary to standardize (DOCS.1–DOCS.5)

Use one small metadata vocabulary consistently across site pages, generated
indexes, and LLM exports:

- `authority`: `normative` | `governance` | `explanatory` | `evidence` |
  `historical` (the required normative-vs-explanatory distinction is explicit
  and mutually exclusive; `governance`/`evidence`/`historical` are never
  published as normative);
- `lifecycle`: `current` | `proposed` | `historical` | `superseded`
  (with `accepted`, `draft`, `deprecated` allowed only if mapped explicitly in
  the generator schema);
- `claim_scope`: `current` | `future` | `evidence` (required current/future/
  evidence classification; a page may additionally name its product profile);
- `audience`: list from `tenant`, `operator/admin`, `deployer/SRE`,
  `contributor`, `service-developer`, `architect/security-reviewer`,
  `api-terraform-openstack-compatibility-user`, `agent/LLM`;
- `type`: one canonical content-type field with controlled values (`concept`,
  `guide`, `architecture-summary`, `decision-record`, `spec`, `contract`,
  `compatibility-profile`, `evidence-record`, `historical-record`,
  `index/projection`); do not emit an ambiguous `audience_type` alias;
- `domain`/`service`: controlled vocabulary aligned with ADR
  `Affected-services` and product-profile domains, not free-form tags;
- pointers: `related_adrs`, `related_specs`, `related_contracts`,
  `canonical_path`, `title`, `profile` where applicable.

## 2. Contradictions, duplicates, drift, and gaps

These findings are observations for later, bounded child issues. DOCS.0 does
not rewrite normative sources, resolve #433/#1357 ownership, or move files.

| ID | Finding / evidence | Disposition target |
|---|---|---|
| D1 | [`docs/architecture/O3K_CLOUD_OS_SUMMARY.md`](../architecture/O3K_CLOUD_OS_SUMMARY.md) says under “Today” that native persistent Volume and separate native network/storage daemons are later milestones, and that the shared `Principal × Action × Resource × Context` engine is a convergence target rather than shipped. This conflicts with later P10/P13/P15 history and the presence of the `o3k-storage` binary and kernel authorization types. | DOCS.2 (explicit current-vs-target labeling and authority links); do not edit accepted ADR/SPEC. |
| D2 | Root [`README.md`](../../README.md) contains historical “What runs today” wording and acknowledges status drift; [`docs/status/current-state.yaml`](../status/current-state.yaml) records `claim_reconciliation.status: not-executed`. | Issue #433 owns mechanical claim validation; DOCS.2/DOCS.3/DOCS.6 coordinate and must not create a competing claim source. |
| D3 | [`docs/operator/INSTALLATION_AND_HEALTH.md`](../operator/INSTALLATION_AND_HEALTH.md) presents the TestLab `get.o3k.io` one-line path on Ubuntu 24.04/Debian 12 as the supported boundary, while [`TEST_STRATEGY.md`](../TEST_STRATEGY.md) says new qualification uses Debian 13/Ubuntu 24.04, [`INSTALLER.md`](../INSTALLER.md) mixes current EA and historical sections, and [`EARLY_ACCESS.md`](../operator/EARLY_ACCESS.md) is Ubuntu 24.04/PostgreSQL 16 profile-scoped. | DOCS.3 (profile-scoped operator guides, historical labeling/archiving with provenance, no new support claim). |
| D4 | [`docs/cirros-walkthrough.md`](../cirros-walkthrough.md) presents the `get.o3k.io` one-line installer as the current automator without a historical/qualification warning. | DOCS.3 (label/scope or archive candidate; keep public-API steps accurate for the selected profile). |
| D5 | [`docs/operations/pp5-host-maintenance.md`](../operations/pp5-host-maintenance.md) calls itself an “accepted operational contract” for `o3k-small-edge-v1` at 1–20 hypervisors, while [`docs/status/current-state.yaml`](../status/current-state.yaml) describes `o3k-small-edge-v1` as a frozen/hardening-target profile with the 1–20 envelope explicitly unproven and EA limited to one to three hosts. | DOCS.3/DOCS.6 (claim-boundary review with #433; clarify operations contract scope without silently amending SPEC-0048/0052). |
| D6 | [`docs/plan/early-access-roadmap-reset.md`](../archive/plan/early-access-roadmap-reset.md) (now archived; original path preserved in [`docs/archive/README.md`](../archive/README.md)) is historical/superseded by ADR-0191 and SPEC-0052. | DOCS.6 resolved by archive-with-provenance and updated links; no accepted ADR/SPEC/contract moved. |
| D7 | [`docs/architecture/p15-0-post-araf-current-state-audit.md`](../architecture/p15-0-post-araf-current-state-audit.md) is a snapshot at an older SHA with stale “no newer protected commits” wording/DRAFT placeholders; [`p15-e2d-gap-register.md`](../architecture/p15-e2d-gap-register.md) statuses exist while current-state claim reconciliation is not executed. | DOCS.2 lifecycle banner/snapshot labeling and source pointers; DOCS.6 claim review. |
| D8 | Specs have non-uniform `Status:` values (accepted variants, draft, implemented subsets, normative variants), no `docs/specs/README.md`, and historically two missing status fields (`SPEC-0040`, `SPEC-0043`); `docs/specs/index.md` and the fail-closed `scripts/validate-spec-index.py` validator (invoked by `tests/adr-governance.sh`) now require canonical column-0 `Status:` metadata in the bounded header region and exact source/index title and declared-status parity with no per-spec exception, and reject stale index prose/cells asserting missing declared status. `SPEC-0040` and `SPEC-0043` declare `Status: Implemented + evidenced` based on recorded implementation evidence under issue [#1404](https://github.com/o3kio/o3k/issues/1404), which remains open for owner/spec-governance review and closure; no normative spec body was edited. D8 is not fully resolved: the mixed status vocabulary is retained unchanged (normalization remains a separate open follow-up), and `docs/specs/README.md` was not added (remains a separate open follow-up). [`TESTLAB_API_BASELINE.md`](../specs/TESTLAB_API_BASELINE.md) declares legacy `v0.2.0-alpha.1` normative scope and links `testlab-api-baseline.json`, whose machine-readable contract is consumed by tooling/tests. | DOCS.2/DOCS.5 metadata normalization without changing meaning; spec index/metadata validator added while normative text remains unbulk-edited; lifecycle status declaration and fail-closed parity implemented under #1404 pending owner/spec-governance review/closure; mixed status-vocabulary normalization and `docs/specs/README.md` remain open/separate follow-ups. |
| D9 | ADR index annotation for ADR-0170 says “(superseded by accepted ADR-0171)” while [`ADR-0170-namespaced-routed-edge-fabric.md`](../adr/ADR-0170-namespaced-routed-edge-fabric.md) says `Status: Accepted` / `Superseded-by: none`, and [`ADR-0171-addressrealm-encapsulated-edge-fabric.md`](../adr/ADR-0171-addressrealm-encapsulated-edge-fabric.md) says `Supersedes: ADR-0170`. The existing validator passes, so this is an uncaught metadata/index consistency gap. | DOCS.1/DOCS.6 governance fix coordinated with ADR index validator; resolved by issue [#1402](https://github.com/o3kio/o3k/issues/1402) with metadata-only reconciliation and reciprocal fail-closed checks, without rewriting accepted architecture in DOCS.0. |
| D10 | [`docs/NORMATIVE_SOURCES.md`](../NORMATIVE_SOURCES.md) omits `CLEAN_IMPLEMENTATION.md` (mandatory reading in `AGENTS.md`) and the currently unreferenced `PROVENANCE.md` from the authority map; `docs/README.md` omits direct links to `PROVENANCE.md`, `kubernetes-deployment.md`, `measurements.md`, `cirros-walkthrough.md`, maintainability subdocuments, and architecture summary/gap records. | DOCS.2/DOCS.4 discoverability fixes; authority-map amendment only if a reviewer confirms it is needed (no silent authority change). |
| D11 | [`docs/maintainability/README.md`](../maintainability/README.md) omits `governance.md` from its contents table, and `architecture-baseline.md` is an old generated snapshot; the README text mentions `target/generated-maintainability/responsibility-inventory.json` outside its listed output block. Issue #1357 owns module-size wording conflict. | DOCS.4 navigation/accuracy checks; coordinate #1357, do not resolve its wording conflict in DOCS.0. |
| D12 | Evidence boundary was ambiguous at baseline: `docs/evidence/` (166 files in base `2fb42887`, before this branch adds `README.md`; an earlier draft miscounted 165) had no boundary note and mixed active plans/reviews, qualification records, run logs, and raw artifacts. The earlier statement that `docs/archive/README.md` calls evidence “governing” is stale: that README now distinguishes governing sources outside the archive from the separate non-authoritative evidence collection. | Resolved by #1403: [`docs/evidence/README.md`](../evidence/README.md) records the boundary without an exhaustive index; never treat evidence as current claim truth, publish raw evidence pages/assets/search entries in the static site (only the landing page is published), or dump raw evidence into generated LLM exports. |
| D13 | [`docs/LLM_DEVELOPMENT.md`](../LLM_DEVELOPMENT.md) overlaps `AGENTS.md`, `PROJECT_CHARTER.md`, and `TEST_STRATEGY.md`; `AGENTS.md` is mandatory but root/README discoverability is partial. | DOCS.4 make `AGENTS.md` canonical agent pointer and `LLM_DEVELOPMENT.md` explanatory; DOCS.5 exports both pointers. |
| D14 | Archive paths are occasionally still referenced by validators/scripts (for example `archive/notes/release-tracker.md`, `archive/notes/P13_IMPLEMENTATION_PLAN.md`, `archive/notes/audit-publication-inventory.md`). | Preserve existing archive paths; any future archive cleanup must update validators/tests in the same change. #1360 must not be duplicated. |

No exact duplicate top-level Markdown titles were found at baseline, but
semantic overlap exists between root `README.md`, `docs/ARCHITECTURE.md`, and
`docs/architecture/O3K_CLOUD_OS_SUMMARY.md`, and between active plans/history
and runbooks. The target is explicit authority links and lifecycle labels, not
deleting historical provenance.

## 3. Target information architecture

`docs/README.md` remains the repository documentation map; the future static
site is a publication projection of the same sources, not a second map. The
site home should present six bounded persona journeys covering all required
functional personas through explicit mappings, each with a short task-oriented
landing page that links directly to authority rather than restating it.

Required persona mapping: tenants → Tenant / cloud user; operators/admins and
deployers/SREs → Operator / admin + Deployer / SRE (“Operate” landing);
contributors → Contributor; service developers → Service developer;
architects/security reviewers → Reviewer / architect / security reviewer;
API/Terraform/OpenStack compatibility users → Tenant / “Use O3K” compatibility
path with Reviewer/Contracts as the contract-review fallback; LLM/coding agents
→ Agent / LLM.

| Persona journey | Primary entry | Typical path | Must always expose |
|---|---|---|---|
| Operator / admin + Deployer / SRE | [`docs/operator/EARLY_ACCESS.md`](../operator/EARLY_ACCESS.md), [`docs/INSTALLER.md`](../INSTALLER.md) / future site “Operate” | Choose profile → verify release identity/artifact → install/health → diagnostics/capacity → planned maintenance → backup/recovery where supported → cleanup | Product profile, release/qualification/evidence scope, governed claim link, historical/deprecated warning where applicable |
| Tenant / cloud user + API / Terraform / OpenStack compatibility user | Future “Use O3K” landing (tenant) and compatibility/reference entry via [`docs/compatibility/README.md`](../compatibility/README.md); contract-review fallback via Reviewer / architect / security reviewer | Authenticate → catalog/advertised-profile check → public API / Terraform / OpenStack workflow (images/network/volumes/servers) → operations/cleanup; compatibility users may start from contracts/compatibility matrix | Advertised compatibility profile only, no credentials/tokens in examples, links to contract/reference/compatibility manifest |
| Contributor | `AGENTS.md` + `CONTRIBUTING.md` + [`docs/README.md`](../README.md) | Mandatory reading → authority order → test-first workflow → checks → PR/evidence rules | `AGENTS.md` canonical contract, `NORMATIVE_SOURCES.md`, clean-implementation/provenance obligations |
| Service developer | Future “Build a service” guide | Cloud Kernel invariants → accepted ADR/SPEC/contract → ownership/auth/operation/idempotency/quota/audit/reconcile checklist → local TestLab loop | Reuse-kernel requirements, no parallel cloud framework, contract-first rules |
| Reviewer / architect / security reviewer | [`docs/NORMATIVE_SOURCES.md`](../NORMATIVE_SOURCES.md) + ADR/SPEC indexes | Subject → owning ADR/SPEC/contract → claim profile/current-state → evidence boundary; contracts/compatibility fallback for API/Terraform/OpenStack users | Authority order, proposed vs accepted lifecycle, summary-is-not-authority warning |
| Agent / LLM / coding agent | `/llms.txt` and `/docs-index.json` | Task pointer → `AGENTS.md` / `NORMATIVE_SOURCES.md` → source-linked page → required checks | Generated-projection warning, canonical source paths, authority/lifecycle metadata, no prompt/CoT/secrets |

Directory roles without creating a parallel architecture/spec hierarchy:

- `docs/documentation/` — DOCS.0 planning baseline and framework/child-issue
  drafts; non-normative, not a new architecture section.
- Existing authoritative collections (`adr/`, `specs/`, `contracts/`,
  `compatibility/`, `status/`) stay in place and keep their authority.
- `docs/architecture/`, `docs/operator/`, `docs/operations/`, `docs/plan/`,
  `docs/plans/`, `docs/prompts/`, `docs/releases/`, `docs/evidence/`,
  `docs/archive/`, `docs/decisions/` keep their current roles; later phases
  add indexes/labels/site navigation around them, not replacement truth.
- Any published page must carry the metadata from §1 or be generated with
  equivalent metadata; missing/unknown metadata is a build failure for
  normative/LLM surfaces.

## 4. Binding rules for persona journeys and generated surfaces

These rules are binding acceptance requirements for DOCS.1–DOCS.6. They are
planning constraints, not a new product-governance ADR.

1. **One authority chain.** `AGENTS.md` defines the authority order and
   mandatory agent contract; `docs/NORMATIVE_SOURCES.md` maps subject ownership;
   accepted ADRs/SPECs/contracts/profile/status records remain the only
   sources of normative truth. Summaries, site pages, indexes, and LLM exports
   must link to those sources and must not replace, restate as independent
   authority, or silently contradict them.
2. **Projections are never competing truth.** Generated navigation, site HTML,
   `docs-index.json`, `llms.txt`, and optional `llms-full.txt` are derived
   artifacts. Each generated output must carry a deterministic header/metadata
   stating that it is a generated projection and pointing to `AGENTS.md` and
   `docs/NORMATIVE_SOURCES.md`. Editing generated output by hand is prohibited.
3. **Determinism and provenance.** Generators use explicit allowlists plus
   source metadata, sort inputs and keys deterministically, use LF and stable
   JSON formatting, and omit timestamps, hostnames, random IDs, and absolute
   local paths. CI regenerates into a temporary directory and fails on any
   byte difference (stale-generation check). Outputs are tied to the same
   source tree/commit as the published site and release evidence check.
4. **Boundedness.** `llms.txt` is a concise curated index (bounded entry count
   and bytes). `llms-full.txt` is optional and must use an explicit allowlist
   of public, stable, explanatory/operator/contributor pages with a hard size
   budget (fail build when exceeded). Do not dump the whole repository,
   ADR/SPEC bodies, release/evidence logs, archive bodies, or prompts by
   default; link to them instead.
5. **No prompts, chain-of-thought, secrets, or unsafe payloads.** Exclude
   `docs/prompts/**` bodies, internal agent instructions beyond the allowed
   agent-contract pointers, model prompts/CoT/reasoning traces, credentials,
   tokens, private keys, admin-openrc/clouds.yaml contents, `/etc/o3k` files,
   unredacted logs/provider payloads, host-private paths, and personal data.
   The LLM surface may link to `AGENTS.md` and `docs/NORMATIVE_SOURCES.md`;
   those pointers are required, not optional.
6. **Required `docs-index.json` metadata.** Every indexed entry includes at
   least: `title`, `canonical_path`, `audience` (list from the controlled §1
   values), `type` (canonical content-type field from §1; `audience_type` is
   not used), `authority` (`normative` vs `explanatory`, with explicit
   non-normative classes), `lifecycle`, `related_adrs`, `related_specs`,
   `related_contracts`, `service`/`domain`, and `claim_scope` (`current` |
   `future` | `evidence`). Paths and related references must resolve in the
   repository; only explicitly validated normative sources may be marked
   `normative`. Unknown fields fail closed.
7. **Source-linked and canonical.** Every index/export entry links to a
   repository source path and, when published, its canonical site URL/path.
   No orphan entries; no generated entry for a nonexistent or excluded path.
   Anchor/link validity is checked on source docs and built HTML.
8. **Persona journeys are tested.** DOCS.1–DOCS.6 maintain automated link/nav
   checks plus a documented journey smoke check for the six bounded journeys
   in §3 (covering tenants, operators/admins, deployers/SREs, contributors,
   service developers, architects/security reviewers, API/Terraform/OpenStack
   compatibility users, and LLM/coding agents). Each journey must reach its
   task page and authority pointer from the docs home in a small bounded number
   of steps (target ≤3 clicks) with no dead end and no unpublished/duplicate
   authority page.
9. **Profile- and evidence-scoped claims.** Operator/tenant/guide pages state
   the selected product profile and lifecycle/evidence scope. They link to
   `compatibility/product-profiles.yaml`, `docs/status/current-state.yaml`,
   and compatibility manifests rather than copying mutable maturity claims.
   Historical/qualification-only material must be visibly labeled and not
   presented as a current customer support claim. PP.6 (#975) and
   owner-directed Early Access (#1241 /
   [`docs/roadmap/early-access-traceability.md`](../roadmap/early-access-traceability.md)
   / SPEC-0052 traceability) material may feed profile-conditioned guidance
   only where accepted and evidenced; #944 remains the sole documentation-
   system authority for this work.
10. **Offline, no SaaS, pinned.** The static build and runtime search must work
    without external SaaS, analytics, remote font/CDN fetches, or network
    access at build or browse time. Dependencies are pinned with lockfiles and
    license/notice review; no new repository-wide governance ADR is needed
    only because a documentation tool is selected.
11. **Reuse #1360 checks.** Extend the existing Markdown link checker,
    tests/scripts classification manifest, and ADR validator rather than
    adding duplicate checkers. Every new script/test file under `tests/` or
    `scripts/` must be classified and wired into CI; any CI line assertion in
    `tests/ci-workflow.sh` must be updated with the workflow change.
12. **No silent moves or rewrites.** Accepted ADR/SPEC/contract text,
    archive provenance, and #433 claim records are not bulk-edited or moved by
    documentation work. Lifecycle labels, navigation, and generated
    projections come first; any archive/label change preserves old paths or
    provides verified redirects and updates validators/links atomically.

## DOCS.6 convergence and acceptance

Status: non-normative DOCS.6 convergence/closure record for issue
[#1392](https://github.com/o3kio/o3k/issues/1392). It records the final
documentation audit refresh, persona journey acceptance, adversarial claim
review, dead/duplicate reconciliation, residual follow-ups, and same-commit
release documentation verification. It does not amend any accepted ADR, SPEC,
contract, compatibility manifest, product profile, or claim record, and it does
not close epic [#944](https://github.com/o3kio/o3k/issues/944).

### 5.1 Refreshed counts and resolved audit observations

The converged DOCS.6 tree contained **528 Markdown files repo-wide and 496 under
`docs/`** (historical #1360 `9e512f2a`: 503/471; DOCS.0 `dea18048`: 506/474).
The #1403 D12 follow-up adds `docs/evidence/README.md` and the #433 acceptance
audit adds `docs/architecture/433-release-claim-acceptance-audit.md`, so the
current tree contains **530 Markdown files repo-wide and 498 under `docs/`**;
the count was re-measured after the archive relocation, all DOCS.6
documentation edits, and these follow-ups. Generated projections under
`docs/generated/` are projections, not source Markdown. Updated observations:

- all previously unlinked top-level docs and maintainability subdocuments are
  directly linked from [`docs/README.md`](../README.md);
- [`docs/evidence/README.md`](../evidence/README.md) records the D12 evidence
  boundary: non-authoritative observations, plans, and reviews, never current
  claim authority, with no exhaustive index, run-binding provenance where
  recorded, active-plan/review distinctions, exclusion from generated LLM
  exports, and static-site raw-evidence exclusion (only the boundary landing
  page is published);
- [`docs/maintainability/README.md`](../maintainability/README.md) lists
  `governance.md`; the #1357-owned module-size wording conflict remains
  untouched;
- [`docs/NORMATIVE_SOURCES.md`](../NORMATIVE_SOURCES.md) now has a concise
  governance/process pointers section for `CLEAN_IMPLEMENTATION.md` and
  `PROVENANCE.md`, without making them product or architecture authority;
- proposed sources (`SPEC-0021`, `SPEC-0022`, `SPEC-0023`, and
  `contracts/execution-boundaries.md`) now appear in the non-normative
  proposed-sources section of `docs/NORMATIVE_SOURCES.md` instead of the
  authority map, preserving their `Status: Proposed` headers and all links;
  its structured related-summary column keeps `AGENTS.md`,
  `docs/TEST_STRATEGY.md`, and `docs/PROJECT_CHARTER.md` under the validator's
  contradictory-claim checks rather than silently dropping their coverage; the
  validator fails closed when the proposed-sources heading/table is missing,
  when table columns do not match the three-column header, or when extra
  columns would hide summary paths;
- the historical Early Access roadmap-reset plan is archived with provenance
  rather than remaining in the active plan directory.

### 5.2 Persona journey acceptance

All six journey pages are linked directly from [`docs/README.md`](../README.md),
[`docs/documentation/site-home.md`](site-home.md), and the static-site home.
The repository map built-site check now requires all six journey targets and
its negative self-test `missing-repository-map-journey-target` fails if one is
removed. Acceptance was executed against the source and real built site using
`scripts/check-markdown-links.py` and `tests/docs-site.sh` (including
`scripts/docs/check-site.py` scoped article/row assertions).

| Journey / functional personas | Entry and bounded path (from docs home/README) | Required authority and scope pointers verified | Result |
|---|---|---|---|
| [Operate](journeys/operate.md) — operator/admin, deployer/SRE | docs home/README → Operate → profile/release choice, exact-artifact verification, installation/health, diagnostics/capacity, maintenance, backup/recovery boundary, cleanup (journey target reached in 2 clicks; each task in ≤3) | Product profiles, current state, ADR-0191/0196, SPEC-0052, Early Access/installation/diagnostics/PP.5 runbooks, installer anchors, explicit profile/lifecycle/evidence scope and unsupported boundaries | Pass |
| [Use O3K](journeys/use-o3k.md) — tenant/cloud user, API/Terraform/OpenStack compatibility user | docs home/README → Use O3K → authenticate, catalog/advertised-profile check, public API/Terraform/OpenStack workflow, cleanup, unsupported boundaries (2 clicks; contract-review fallback via Review authority in ≤3) | Compatibility README/matrix/manifests, IaC contract, product profiles/current state, SPEC-0023/0032/0052, Early Access/CirrOS anchors, scope banner and no-credential rule | Pass |
| [Contribute](journeys/contribute.md) — contributor | docs home/README → Contribute → mandatory reading/authority order → ADR/spec/contract/test/check workflow → local TestLab/SQLite versus EA/PostgreSQL boundary (2–3 clicks) | `AGENTS.md`, `NORMATIVE_SOURCES.md`, clean implementation/provenance, test strategy, ADR/spec indexes, classification, governance | Pass |
| [Build a service](journeys/build-service.md) — service developer | docs home/README → Build a service → Cloud Kernel reuse invariants/concept → accepted/governed kernel ADRs, contracts and specs → separated proposed/status-unconfirmed sources → local loop (2–3 clicks) | ADR-0160/0165/0166/0167, accepted/proposed/status-unconfirmed separation per row, SPEC-0021/0043 labels, products/current state, audit follow-up anchor | Pass |
| [Review authority](journeys/review.md) — architect/security reviewer, compatibility contract-review fallback | docs home/README → Review authority → subject ownership/ADR/spec index → owning ADR/SPEC/contract → governed profile/current state → evidence boundary (2–3 clicks) | `NORMATIVE_SOURCES.md`, ADR and specification indexes, contract governance, profiles/current state, concepts orientation, historical snapshot labels | Pass |
| [Agent / LLM](journeys/agent.md) — LLM/coding agent | docs home/README or `/llms.txt` → Agent / LLM → canonical `AGENTS.md`/`NORMATIVE_SOURCES.md` → owning source/required checks; generated exports carry canonical pointers (2–3 clicks) | `AGENTS.md`, `NORMATIVE_SOURCES.md`, explanatory `LLM_DEVELOPMENT.md` deference, required checks, prompt/export boundary, generated-projection warning | Pass |

Checked anchors include
`audit.md#docs6-convergence-and-acceptance`,
`README.md#known-documentation-follow-ups`,
`EARLY_ACCESS.md#release-status-and-installation`,
`EARLY_ACCESS.md#first-vm-networking-and-storage`,
`EARLY_ACCESS.md#workload-data-and-clean-rebuild`,
`INSTALLER.md#shared-port-catalog-and-client-endpoint-overrides`,
`INSTALLER.md#upgrade-and-rollback`,
`INSTALLER.md#backup-and-recovery-boundary`,
`INSTALLER.md#uninstall-reset-purge`,
`site.md#docs5-generated-exports-and-staging-hook`, and
`site.md#same-commit-release-documentation-verification`. Source link/anchor
checking and built-site link/anchor checking cover every local link and
fragment on the final tree; no dead end or duplicate authority page was found.

### 5.3 Adversarial claim review

Scope: public repository docs, the six journeys, site home/navigation/docs
site pages, and generated projections (`docs/generated/docs-index.json`,
`llms.txt`, `llms-full.txt`) were compared adversarially against
[`compatibility/product-profiles.yaml`](../../compatibility/product-profiles.yaml),
[`docs/status/current-state.yaml`](../status/current-state.yaml),
[`compatibility/openstack-targets.yaml`](../../compatibility/openstack-targets.yaml),
[`docs/compatibility/matrix.yaml`](../compatibility/matrix.yaml),
[`docs/compatibility/README.md`](../compatibility/README.md), current release
notes (especially [`v0.4.1-rc.2.md`](../releases/v0.4.1-rc.2.md)), ADR-0191/
ADR-0196/SPEC-0052, and the historical/qualification source labels.

Result: no unresolved public-doc claim contradiction or hidden overclaim was
found on the final tree. Governed claim records and accepted authority records
were not edited. Specifically:

- `o3k-early-access-v1` / `v0.4.1-rc.2` is consistently labeled a
  qualification-only candidate with no supported public release and customer
  deployment prohibited; historical TestLab/`v0.2.0`/`v0.4.0-rc.5`/Debian 12
  and `get.o3k.io` material is labeled historical/test-use only;
- `o3k-small-edge-v1` remains a frozen/hardening target; its unproven 1–20
  hypervisor envelope is not promoted to support, and Early Access remains one
  to three hypervisors with one active controller;
- no HA, automatic evacuation, live migration, general disaster recovery,
  PostgreSQL restore/activation, Kubernetes HA, enterprise SLA, broad
  OpenStack parity, or fixed ~50 MB footprint claim is promoted; E2D-18
  remains `PARTIAL` in the governed record;
- PP.6 (#975) and owner-directed Early Access (#1241) material is presented
  only as conditioned guidance where accepted and evidenced; #944 remains the
  sole documentation-system authority;
- generated exports are explicit non-authority projections with canonical
  `AGENTS.md`/`NORMATIVE_SOURCES.md` pointers, controller `type`/`audience`
  metadata, no `audience_type` alias, no prompt bodies/CoT/secrets/raw
  evidence, and no proposed-source promotion;
- the only stale explanatory claim found during review was in
  [`docs/kubernetes-deployment.md`](../kubernetes-deployment.md), which still
  showed the older `0.4.0-rc.5` image/application version and P6/P7 HA-deferral
  wording. DOCS.6 aligned it to the current `0.4.1-rc.2` workspace/chart
  version and stated the ADR-0167 single-controller/no-HA-claim boundary
  without changing deployment code;
- [`docs/INSTALLER.md`](../INSTALLER.md) historical sections were retained in
  place with explicit historical labels to preserve existing anchors and links
  rather than silently moving them; the stale "DOCS.6 candidates" wording was
  updated to record that retention decision;
- [`docs/archive/README.md`](../archive/README.md) distinguishes governing
  sources outside the archive from the separate `docs/evidence/` collection of
  non-authoritative observations, plans, and reviews, `docs/README.md` states
  the same evidence boundary, and
  [`docs/evidence/README.md`](../evidence/README.md) records the D12 scope,
  run-binding provenance where recorded, LLM-export and static-site
  raw-evidence exclusions, and non-exhaustive discovery boundary;
- `claim_reconciliation.status` remains `not-executed` in governed state. This
  audit records only a documentation-scoped claim review; mechanical claim
  reconciliation remains owned by issue [#433](https://github.com/o3kio/o3k/issues/433).

### 5.4 Dead/duplicate reconciliation

- Archived `docs/plan/early-access-roadmap-reset.md` to
  [`docs/archive/plan/early-access-roadmap-reset.md`](../archive/plan/early-access-roadmap-reset.md)
  with a provenance row in [`docs/archive/README.md`](../archive/README.md),
  and updated its references in `docs/README.md` and regenerated exports. No
  accepted ADR/SPEC/contract was moved and no cross-checked archive path was
  altered.
- Historical installer, installation/health, CirrOS, PP.5 maintenance, and
  P15 snapshot material remains in place with accurate scope/lifecycle labels
  and authority links rather than creating duplicate replacement pages.
- No exact duplicate top-level Markdown titles were found. Overlapping
  summaries/guides continue to defer to the same authority pointers; no
  competing truth page was introduced.
- The archive provenance index and existing #1360 Markdown link checker,
  test/script classification, and ADR validator were reused/extended rather
  than duplicated.

### 5.5 Finding dispositions (D1–D14)

| ID | DOCS.6 disposition / owner |
|---|---|
| D1 | Resolved by DOCS.2 current-vs-target labeling and authority links in the Cloud OS summary; no accepted authority edited. |
| D2 | Open and explicitly owned by issue [#433](https://github.com/o3kio/o3k/issues/433) mechanical claim reconciliation; docs state governed claim state only and do not compete with it. |
| D3 | Resolved by explicit profile/lifecycle/evidence scope banners in installer, installation/health, diagnostics, and Early Access guides; no new support claim. |
| D4 | Resolved by explicit historical/qualification scope and selected-profile boundary in the CirrOS walkthrough; public-API steps remain reference material, not a support claim. |
| D5 | Resolved by PP.5 maintenance scope boundary labeling `o3k-small-edge-v1` as frozen/hardening target and disclaiming the 1–20 envelope/HA; #433 retains claim reconciliation. |
| D6 | Resolved by archive move with provenance and updated links; original path recorded in the archive index. |
| D7 | Resolved by historical snapshot labels and authority pointers; #433 retains claim reconciliation. |
| D8 | Partially implemented by issue [#1404](https://github.com/o3kio/o3k/issues/1404) pending owner/spec-governance review and closure: `SPEC-0040` and `SPEC-0043` declare `Status: Implemented + evidenced` in their source headers based on recorded implementation evidence, mirrored exactly in `docs/specs/index.md`, and the fail-closed `scripts/validate-spec-index.py` validator (invoked by `tests/adr-governance.sh`) requires canonical column-0 `Status:` metadata in the bounded header region and exact source/index title and declared-status parity with no per-spec exception, and rejects stale index prose/cells asserting missing declared status. D8 is not fully resolved: the mixed status vocabulary is retained unchanged and `docs/specs/README.md` was not added, both open/separate follow-ups; no normative spec body was bulk-edited. |
| D9 | Resolved by issue [#1402](https://github.com/o3kio/o3k/issues/1402): ADR governance corrected ADR-0170 metadata to `Status: Superseded` / `Superseded-by: ADR-0171` and reconciled the `docs/adr/README.md` annotation without rewriting accepted decision history or substance. Existing reciprocal metadata asymmetries exposed by the audit were corrected minimally (ADR-0166/ADR-0161, ADR-0095/ADR-0164 as an Accepted qualified partial supersession for the extended schema_version-3 inventory/verifier scope, ADR-0057/ADR-0187 qualified partial supersession, and ADR-0190/ADR-0191 qualified Early Access governance supersession), with partial supersession scope preserved. `scripts/validate-adr-index.py` scans full bullet annotations and table status cells, validates every named supersession target, and now fails closed on non-reciprocal `Supersedes`/`Superseded-by` metadata, negated or meaningless status/relation wording, unrecognized or negated partial-scope qualifiers, conflicting reciprocal qualifiers, contradictory alternate relation verbs (`clarifies`/`amends`), and reciprocal index claims across records. Positive and negative regressions live in `tests/adr-governance.sh`. |
| D10 | Resolved: `NORMATIVE_SOURCES.md` governance/process pointers for clean implementation/provenance and proposed-source placement; `docs/README.md` direct links restored. #1355 contention was respected; no governed claim or accepted source changed. |
| D11 | Resolved where DOCS.6 owns it: maintainability README lists `governance.md`, docs map links subdocuments, snapshot is labeled historical. The module-size wording conflict remains owned by issue [#1357](https://github.com/o3kio/o3k/issues/1357) and was not rewritten. |
| D12 | Resolved by the issue [#1403](https://github.com/o3kio/o3k/issues/1403) follow-up for [@senolcolak](https://github.com/senolcolak): [`docs/evidence/README.md`](../evidence/README.md) records the non-authoritative observation/plan/review boundary, run-binding provenance where recorded, non-exhaustive discovery guidance, LLM-export exclusion, and static-site raw-evidence exclusion (only the boundary landing page is published; raw pages/assets/search entries are excluded); `docs/README.md` and `docs/archive/README.md` point to it. No exhaustive index was added, no evidence record was promoted or rewritten, and no raw evidence entered generated LLM exports or the built static site. Issue #1403 remains open for review/closure. |
| D13 | Resolved: `AGENTS.md` remains canonical, `LLM_DEVELOPMENT.md` explicitly defers, and both pointers are exported. |
| D14 | Preserved: cross-checked archive paths remain stable; the new archive move updated its links/provenance atomically and was checked by source/built links and repository validation. |

Related ownership boundaries were preserved: #1264 shared EA/installer docs
were only minimally relabeled where required for the DOCS.6 retention
decision, #1355 proposed-metrics/NORMATIVE_SOURCES scope was not reopened,
#1356 store parity was untouched, #1357 maintainability wording conflict was
not rewritten, and #1268 rebuild-contract scope was untouched.

### 5.6 Same-commit release documentation verification

DOCS.6 adds [`scripts/docs/verify-release-docs.py`](../../scripts/docs/verify-release-docs.py)
(reusing `generate-exports.py --check`, `check-markdown-links.py --root`,
`check-site.py --self-test`, and `tests/docs-site.sh`) with exact `HEAD` /
`--source-commit` checking and deterministic record emission. It is wired into
`.github/workflows/release.yml` after tag/source identity verification and
before build/publish, and `packaging/release-gate.sh` now requires
`--documentation`, rejects missing/malformed/failed/reused/mismatched records
(including non-integer `schema_version` encodings such as JSON `true` or
`1.0`), and binds the compact `documentation` record into
`release-evidence.json`. `tests/release-gate.sh` covers positive and negative
cases, including `true`/`1.0`/`"1"` schema-version negatives. The record
includes `site_deployed: false`, adds no release asset, and makes no deployed
site/release claim. Details are documented in
[`docs/RELEASE.md`](../RELEASE.md#release-documentation-verification),
[`docs/release-evidence-schema.md`](../release-evidence-schema.md), and
[`docs/documentation/site.md`](site.md#same-commit-release-documentation-verification).

### 5.7 Executed validation evidence

Executed on the converged DOCS.6 source tree (and repeated after regenerating
exports before commit):

- `python3 scripts/docs/generate-exports.py --self-test` and
  `/tmp/o3k-docs-venv/bin/python scripts/docs/generate-exports.py --check`
  (fresh committed `docs/generated/`; no stale/forbidden content, no prompts/
  CoT/secrets/raw evidence, no proposed promotion);
- `/tmp/o3k-docs-venv/bin/python scripts/docs/check-site.py --self-test`
  (including `missing-repository-map-journey-target`);
- `O3K_DOCS_PYTHON=/tmp/o3k-docs-venv/bin/python bash tests/docs-site.sh`
  (two clean deterministic offline builds, source/built links and anchors,
  a11y/search/generated-export checks, prompt exclusion, negative fixtures);
- `/tmp/o3k-docs-venv/bin/python scripts/check-markdown-links.py --self-test`
  and live check;
- `python3 scripts/check-test-script-classification.py --self-test` and live
  check (new helper classified/wired);
- `python3 scripts/validate-adr-index.py --root .`,
  `python3 scripts/validate-profile-state.py`, and
  `bash tests/adr-governance.sh` (including compound/multi-target D9
  contradictory annotations, table status-cell contradictions, fail-closed
  malformed/missing proposed-source tables, and related-summary
  contradictory-claim checks for `AGENTS.md`, `docs/TEST_STRATEGY.md`, and
  `docs/PROJECT_CHARTER.md`);
- `bash tests/ci-workflow.sh`, `bash tests/release-gate.sh`,
  `bash tests/release-claims.sh`, `bash tests/operational-outcomes.sh`, plus
  release workflow/signing/installer contract tests affected by the
  `release.yml` documentation step;
- `cargo fmt --all -- --check` and
  `cargo clippy --workspace --all-targets --all-features -- -D warnings`
  passed; `cargo test --workspace --all-features` built and ran on the final
  tree with 517 passed, 8 ignored, and 3 failures in untouched root-uid-0
  owner/group posture tests under `bins/o3k` (`backup_data_dir` and
  `backup_trust`). DOCS.6 changes no Rust code; these environment-specific
  failures require re-running the workspace tests as a normal non-root user/CI
  environment and are not represented as passing here.

Review follow-up on the same branch hardened exact JSON integer
`schema_version` rejection in the release gate, compound ADR annotation clause
parsing, structured proposed-source related-summary validation, and linked
follow-up issue/owner references (#1402/#1403/#1404), with deterministic
positive/negative regressions in `tests/release-gate.sh` and
`tests/adr-governance.sh`. A second review follow-up made every named
supersession target and table status cell checked (not only the first target or
first word), accepted qualifier/hyphenated natural forms, and made
proposed-source heading/table/row-shape validation fail closed; deterministic
positive/negative regressions were added to `tests/adr-governance.sh`. The
documentation, link/site, classification, profile/ADR-governance,
release-gate/claim, signing, and formatting checks above were rerun on the
final tree; these review follow-ups change no Rust code, so the recorded
`cargo fmt`/Clippy/workspace-test results for the DOCS.6 implementation commit
apply unchanged, including the root-uid-0 test caveat.

Residual follow-ups remain explicit above and have dedicated linked
issues and assigned owners. For D8, `SPEC-0040` and `SPEC-0043` declare
`Status: Implemented + evidenced` headers, based on recorded implementation
evidence, with fail-closed canonical status/parity validation under issue
[#1404](https://github.com/o3kio/o3k/issues/1404); issue #1404 remains open for
owner/spec-governance review and closure, and the D8 residual scope remains
open/separate: mixed
status-vocabulary normalization is unchanged and `docs/specs/README.md` has not
been added, both owned by
[@senolcolak](https://github.com/senolcolak). D9 is resolved by issue
[#1402](https://github.com/o3kio/o3k/issues/1402) with metadata-only
reconciliation and reciprocal fail-closed ADR validation. D12 is resolved by
the [#1403](https://github.com/o3kio/o3k/issues/1403) evidence-boundary
follow-up recorded in [`docs/evidence/README.md`](../evidence/README.md)
(explicit non-authoritative boundary, no exhaustive index, LLM-export and
static-site raw-evidence exclusions; issue #1403 remains open for
review/closure), also owned by
[@senolcolak](https://github.com/senolcolak). Issue #433 retains mechanical
claim reconciliation, and #1264/#1355/#1356/#1357/#1268 ownership boundaries
remain untouched. With the applicable checks above passing—and the
root-uid-0 workspace-test caveat explicitly noted rather than hidden—DOCS.6
proposed epic [#944](https://github.com/o3kio/o3k/issues/944) closure for
maintainer/epic review; it did not close it, and D8 remains open pending
owner/spec-governance review/closure plus the open/separate mixed-vocabulary and
`docs/specs/README.md` residuals.

Subsequent follow-up [#1402](https://github.com/o3kio/o3k/issues/1402) resolved
D9. ADR-0170 metadata now declares `Status: Superseded` / `Superseded-by:
ADR-0171` while preserving its accepted decision text and history, and the ADR
index annotation matches that metadata. The ADR validator now fails closed on
non-reciprocal `Supersedes`/`Superseded-by` metadata, negated or meaningless
status/relation wording, unrecognized or negated partial-supersession scope
qualifiers, conflicting reciprocal qualifiers, contradictory alternate
relation verbs, status/relation contradictions for accepted qualified partial
supersessions, and reciprocal index claims across records, with deterministic
positive/negative regressions in `tests/adr-governance.sh`.

Subsequent work on issue [#1404](https://github.com/o3kio/o3k/issues/1404)
declared `Status: Implemented + evidenced` for `SPEC-0040` and `SPEC-0043`,
based on recorded implementation evidence, mirrored exactly in
`docs/specs/index.md`. `scripts/validate-spec-index.py` now requires canonical
column-0 `Status:` metadata in the bounded header region and exact source/index
title and status parity with no per-spec exception, rejects stale index
prose/cells asserting missing declared status, and has deterministic
positive/negative fixtures in `tests/adr-governance.sh`. Issue #1404 remains
open for owner/spec-governance review and closure; this does not mark D8 fully
resolved. Mixed status-vocabulary normalization remains unchanged and
`docs/specs/README.md` was not added, both open/separate follow-ups; no
normative spec body was edited.

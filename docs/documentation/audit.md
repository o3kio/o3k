# DOCS.0 documentation audit and target information architecture

Status: non-normative DOCS.0 planning baseline for issue
[#944](https://github.com/o3kio/o3k/issues/944), based on the merged #1360
archive/map/link-classification work and refreshed on main at `dea18048`
(which includes #1355, #1384, and #1394). This audit does not amend any
authority record and is not itself a documentation-system specification. The
binding product authority order remains [`AGENTS.md`](../../AGENTS.md), and
source ownership remains [`docs/NORMATIVE_SOURCES.md`](../NORMATIVE_SOURCES.md).

## 1. Baseline snapshot

At the refreshed baseline commit (`dea18048`), the repository contains **506
Markdown files**, of which **474 are under `docs/`**. Counts and observations in
this table use `dea18048` as the baseline except the explicitly marked
`docs/documentation/` post-baseline row; the DOCS.0 branch has **510 Markdown
files** repo-wide and **478 under `docs/`** after adding the four DOCS.0
planning files (the original #1360 audit snapshot at `9e512f2a` had 503/471
before the later merged branches). Refresh these counts and observations again
at DOCS.6 if other docs branches merge first. The #1360 work already
provides the archive provenance index
([`docs/archive/README.md`](../archive/README.md)), the collection-oriented map
([`docs/README.md`](../README.md)), deterministic Markdown link/anchor
checking, and tests/scripts classification. DOCS.1–DOCS.6 must build on those
checks and must not recreate them.

### Inventory and classification

| Collection | Snapshot size | Primary classification / lifecycle | Observations |
|---|---:|---|---|
| Root entrypoints | 6 Markdown files (`README.md`, `AGENTS.md`, `CLAUDE.md`, `CONTRIBUTING.md`, `SECURITY.md`, `brand/README.md`) | Mixed: agent contract, contributor/security entrypoints, explanatory summary | `AGENTS.md` is the mandatory agent contract; root `README.md` is explanatory and explicitly defers claim truth to governed state. |
| `docs/` top-level | 23 Markdown files | Mixed: active guides, summaries, schemas, historical material in place | `PROVENANCE.md`, `cirros-walkthrough.md`, `kubernetes-deployment.md`, and `measurements.md` are not directly linked from `docs/README.md`. `docs/README.md` is the repository documentation map. |
| `docs/adr/` | 193 Markdown files = 192 ADRs + index README | 184 accepted, 6 proposed, 2 superseded (`ADR-0161`, `ADR-0171`) | Metadata/index/supersession/link validator exists (`scripts/validate-adr-index.py`). Accepted ADRs are immutable authority; do not bulk-rewrite. |
| `docs/specs/` | 46 Markdown files + `testlab-api-baseline.json` | Mixed status vocabulary; 2 files lack a `Status:` field (`SPEC-0040`, `SPEC-0043`) | No spec index or spec-level validator equivalent to ADR governance. `TESTLAB_API_BASELINE.md` declares legacy `v0.2.0-alpha.1` normative scope and links `testlab-api-baseline.json`, whose machine-readable contract is consumed by tooling/tests. |
| `contracts/` | 38 files (6 Markdown) | Normative public contracts, schemas, execution boundaries | Root contracts are normative by authority class; contract governance is [`docs/contracts/README.md`](../contracts/README.md). |
| `proto/` | 3 files | Normative protocol definitions | Referenced as public contracts in the authority order. |
| `compatibility/` + `docs/compatibility/` | Root manifests + 57 files (7 Markdown) in `docs/compatibility/` | Profile/claim registry plus machine-generated compatibility projections | [`compatibility/product-profiles.yaml`](../../compatibility/product-profiles.yaml) is a claim registry; [`openstack-targets.yaml`](../../compatibility/openstack-targets.yaml) pins compatibility targets. `matrix.yaml` has 27 entries and generated capability inventory files are projections. |
| `docs/architecture/` | 7 files (4 Markdown, 3 SVG) | Non-normative summaries, diagrams, audit snapshots | Explanatory only; summaries must defer to accepted ADR/SPEC/contract. Contains current-vs-target drift (see §2). |
| `docs/operator/` + `docs/operations/` | 4 Markdown + 2 files (1 Markdown) | Operator guidance and runbooks; profile-specific claims | Current EA guide exists, but adjacent runbook/walkthrough/maintenance pages carry historical or broader-profile language without consistently scoped labels. |
| `docs/plan/` + `docs/plans/` | 4 + 2 Markdown | Non-normative design and implementation plans | `docs/plan/early-access-roadmap-reset.md` is historical but remains under the active `plan/` directory. |
| `docs/prompts/` | 35 Markdown files in `p12-iam/`, `p14/`, `p15/` | Active process/implementation prompt sets referenced by the authority map | Process inputs, not public documentation or LLM-export payloads. Must not be included in LLM export bodies. |
| `docs/releases/` | 16 Markdown files | Immutable per-release notes and limitations | No directory index; `v0.4.1-rc.2.md` is qualification-only and explicitly not a customer release. |
| `docs/evidence/` | 165 files (37 Markdown; also txt/json/log/artifacts) | Immutable run-bound/host/qualification evidence records | Evidence records are not current claim authority and do not by themselves prove current candidate claims. No index; should not be treated as narrative docs or dumped into LLM export. |
| `docs/archive/` | 84 Markdown files (83 records + provenance index README) | Historical/superseded records with provenance | Indexed by #1360; a few archived paths are still cross-checked by maintenance/validation scripts and must keep stable paths (for example `archive/notes/release-tracker.md`). |
| `docs/decisions/` | 3 Markdown files | Governed PP.6 decision records retained outside archive | Indexed by [`docs/decisions/README.md`](../decisions/README.md). |
| `docs/maintainability/` | 13 files (5 Markdown) | Contributor governance, architecture baselines, test/script classification manifest | README omits `governance.md`; `architecture-baseline.md` is a generated snapshot from an older SHA. Issue #1357 owns the module-size wording conflict. |
| `docs/roadmap/` | 5 Markdown files | EA traceability and review packages | Linked from authority map; not all linked from `docs/README.md`. |
| `docs/status/` | 1 YAML file | Authoritative machine-checked current-state/claim record | [`docs/status/current-state.yaml`](../status/current-state.yaml) records `claim_reconciliation.status: not-executed`; issue #433 owns mechanical claim cross-validation. |
| `docs/ci/`, `docs/supply-chain/` | 1 Markdown + 1 YAML | CI tooling notes, advisory exceptions | Utility/supporting records, not architecture authority. |
| `brand/` | 61 files (2 Markdown) | Visual identity assets and README | Assets used by README/docs; licensing attribution must be preserved when published. |
| `docs/documentation/` (post-baseline DOCS.0 addition) | 4 Markdown files added by DOCS.0 (not part of the 506/474 baseline counts; DOCS.0 branch total 510/478) | Non-normative DOCS planning baseline | Not product authority; not a site section replacement for `docs/README.md`. |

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
| D6 | [`docs/plan/early-access-roadmap-reset.md`](../plan/early-access-roadmap-reset.md) is historical/superseded by ADR-0191 and SPEC-0052 but sits in the active `docs/plan/` directory; `docs/README.md` labels it historical only in prose. | DOCS.6 lifecycle label or archive-with-provenance; do not break links silently. |
| D7 | [`docs/architecture/p15-0-post-araf-current-state-audit.md`](../architecture/p15-0-post-araf-current-state-audit.md) is a snapshot at an older SHA with stale “no newer protected commits” wording/DRAFT placeholders; [`p15-e2d-gap-register.md`](../architecture/p15-e2d-gap-register.md) statuses exist while current-state claim reconciliation is not executed. | DOCS.2 lifecycle banner/snapshot labeling and source pointers; DOCS.6 claim review. |
| D8 | Specs have non-uniform `Status:` values (accepted variants, draft, implemented subsets, normative variants), two missing status fields (`SPEC-0040`, `SPEC-0043`), no `docs/specs/README.md`, and no spec index/metadata validator; [`TESTLAB_API_BASELINE.md`](../specs/TESTLAB_API_BASELINE.md) declares legacy `v0.2.0-alpha.1` normative scope and links `testlab-api-baseline.json`, whose machine-readable contract is consumed by tooling/tests. | DOCS.2/DOCS.5 metadata normalization without changing meaning; dedicated follow-up/spec index check in DOCS.6 (do not bulk-edit normative text). |
| D9 | ADR index annotation for ADR-0170 says “(superseded by accepted ADR-0171)” while [`ADR-0170-namespaced-routed-edge-fabric.md`](../adr/ADR-0170-namespaced-routed-edge-fabric.md) says `Status: Accepted` / `Superseded-by: none`, and [`ADR-0171-addressrealm-encapsulated-edge-fabric.md`](../adr/ADR-0171-addressrealm-encapsulated-edge-fabric.md) says `Supersedes: ADR-0170`. The existing validator passes, so this is an uncaught metadata/index consistency gap. | DOCS.1/DOCS.6 governance fix coordinated with ADR index validator; do not rewrite accepted architecture in DOCS.0. |
| D10 | [`docs/NORMATIVE_SOURCES.md`](../NORMATIVE_SOURCES.md) omits `CLEAN_IMPLEMENTATION.md` (mandatory reading in `AGENTS.md`) and the currently unreferenced `PROVENANCE.md` from the authority map; `docs/README.md` omits direct links to `PROVENANCE.md`, `kubernetes-deployment.md`, `measurements.md`, `cirros-walkthrough.md`, maintainability subdocuments, and architecture summary/gap records. | DOCS.2/DOCS.4 discoverability fixes; authority-map amendment only if a reviewer confirms it is needed (no silent authority change). |
| D11 | [`docs/maintainability/README.md`](../maintainability/README.md) omits `governance.md` from its contents table, and `architecture-baseline.md` is an old generated snapshot; the README text mentions `target/generated-maintainability/responsibility-inventory.json` outside its listed output block. Issue #1357 owns module-size wording conflict. | DOCS.4 navigation/accuracy checks; coordinate #1357, do not resolve its wording conflict in DOCS.0. |
| D12 | Evidence boundary is ambiguous in places: `docs/README.md` correctly says committed evidence does not prove current candidate claims, while `docs/archive/README.md` calls some evidence “governing”; `docs/evidence/` (165 files) has no index and mixes qualification plans, run logs, and artifacts. | DOCS.2/DOCS.5 explicit authority rule + evidence index/allowlist; never treat evidence as current claim truth or dump raw evidence into LLM exports. |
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

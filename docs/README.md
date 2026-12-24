# O3K documentation map

!!! info "Page metadata"
    - title: O3K documentation map
    - canonical_path: docs/README.md
    - authority: explanatory
    - lifecycle: current
    - claim_scope: current
    - audience: tenant, operator/admin, deployer/SRE, contributor, service-developer, architect/security-reviewer, api-terraform-openstack-compatibility-user, agent/LLM
    - type: index/projection
    - domain: governance, cloud-kernel, deployment, compatibility
    - service: cloud-kernel
    - related_adrs: ADR-0154, ADR-0163, ADR-0165, ADR-0166, ADR-0182
    - related_specs: SPEC-0020, SPEC-0022, SPEC-0024, SPEC-0039, SPEC-0052
    - related_contracts: contracts/execution-boundaries.md, contracts/core-architecture-boundaries.toml
    - profile: all profiles; governed claims remain compatibility/product-profiles.yaml and docs/status/current-state.yaml

Use this map to find the authoritative source for a question before reading
broad historical material. Summary documents explain intent; they do not
override accepted ADRs, specs, contracts, or compatibility manifests.

## Human concepts and architecture journey

For current-versus-target orientation without creating another authority
hierarchy, start at the
[Human concepts and architecture journey](concepts/README.md). It explains
Cloud OS / Cloud Kernel, the IAM/Keystone compatibility boundary, authority
modes, profiles and evidence posture, service catalog/composability, and
Cloud Kernel reuse invariants, with links to owning accepted sources and
governed claim state.

## Current normative and architecture authority

- [Normative source ownership](NORMATIVE_SOURCES.md) — start here for which
  ADR/spec/contract owns a subject.
- [Architecture decision records](adr/README.md) — accepted, proposed, and
  superseded decision history.
- [Specification collection index](specs/index.md) — discoverability index of
  all specifications with declared source statuses (non-normative projection);
  the linked specification files remain authoritative.
- [Repository contracts](../contracts/) and
  [contract governance](contracts/README.md) — public schemas, protocols, and
  execution boundaries.
- [Compatibility profiles and manifests](compatibility/) — advertised
  compatibility and profile status; claim inputs live here and in
  [product profiles](../compatibility/product-profiles.yaml) and
  [compatibility target manifest](../compatibility/openstack-targets.yaml).
- [Architecture summaries](architecture/) — Cloud OS overview, diagrams, and
  current-state/gap records; summaries are non-normative:
  - [O3K Cloud OS architecture summary](architecture/O3K_CLOUD_OS_SUMMARY.md) —
    labeled current-versus-target overview with diagram source links;
  - [P15.0 post-Araf current-state audit](architecture/p15-0-post-araf-current-state-audit.md)
    and [P15 E2D gap register](architecture/p15-e2d-gap-register.md) —
    explicitly historical snapshots at their stated baseline, not current claim
    authority.
- [Current state and claim records](status/current-state.yaml) — machine-checked
  profile/release state.
- [Maintainability governance](maintainability/README.md) — architecture
  baselines, refactor contract, and guard policy, plus
  [governance](maintainability/governance.md),
  [architecture roles](maintainability/architecture-roles.md),
  [refactor contract](maintainability/refactor-contract.md), the
  [architecture baseline snapshot](maintainability/architecture-baseline.md)
  (historical generated snapshot, not current claim state), the
  [module production-line baseline](maintainability/baselines/module-production-lines.json),
  and the immutable [P13.4 baseline](maintainability/baselines/p13-4/baseline.json).
- [Governed decision records](decisions/README.md) — accepted PP.6 technical
  contract approval and architecture/decision packet retained outside the
  historical archive because ADRs, specs, and checks still cite them.

## Operator and contributor entrypoints

- **Persona journeys:** [Operate](documentation/journeys/operate.md)
  (operator/admin + deployer/SRE), [Use O3K](documentation/journeys/use-o3k.md)
  (tenant/cloud user + API/Terraform/OpenStack compatibility),
  [Contribute](documentation/journeys/contribute.md) (contributor),
  [Build a service](documentation/journeys/build-service.md) (service
  developer), [Review authority](documentation/journeys/review.md)
  (architect/security reviewer + contract-review fallback), and
  [Agent / LLM](documentation/journeys/agent.md) (agent/LLM), each with
  explicit profile, lifecycle, and evidence scope. Governed claims remain in
  [product profiles](../compatibility/product-profiles.yaml) and
  [current state](status/current-state.yaml).
- [Early Access operator guide](operator/EARLY_ACCESS.md) — bounded EA
  qualification installation, operation, and limitations.
- [Installation and health](operator/INSTALLATION_AND_HEALTH.md),
  [diagnostics and capacity](operator/DIAGNOSTICS_AND_CAPACITY.md), and
  [C1 offline signing ceremony](operator/C1_OFFLINE_SIGNING_CEREMONY.md).
- [Installer](INSTALLER.md), [configuration](CONFIGURATION.md),
  [release](RELEASE.md), and [TestLab](TESTLAB.md).
- [PP.5 planned host maintenance](operations/pp5-host-maintenance.md) —
  conditioned guidance for the frozen `o3k-small-edge-v1` hardening target,
  not a proven 1–20 hypervisor support claim.
- [Real-libvirt testing](real-libvirt-testing.md) — current active guidance for
  explicit real-libvirt TestLab runs (retained at the top level, not archived).
- [Project charter](PROJECT_CHARTER.md), [architecture](ARCHITECTURE.md),
  [product requirements](PRODUCT_REQUIREMENTS.md), and [roadmap](ROADMAP.md).
- [Kubernetes single-controller deployment](kubernetes-deployment.md) —
  ADR-0167/SPEC-0024 deployment guidance; verify profile and claim scope.
- [Measurements](measurements.md) — recorded measurements; confirm profile,
  environment, and evidence scope before using them as a claim input.
- [CirrOS walkthrough](cirros-walkthrough.md) — public-API walkthrough with
  explicit historical TestLab/current qualification scope labels; verify the
  selected profile and advertised operations before relying on it.
- [Clean implementation](CLEAN_IMPLEMENTATION.md) —
  clean-implementation/provenance policy required by `AGENTS.md`.
- [Provenance record format](PROVENANCE.md) — metadata-only provenance record
  format and required `secrets_included: false` assertion.
- [Test strategy](TEST_STRATEGY.md), [store](STORE.md),
  [packaging](PACKAGING.md), and [dependencies](DEPENDENCIES.md).
- [LLM development guidance](LLM_DEVELOPMENT.md) (explanatory; defers to the
  canonical repository [agent contract](../AGENTS.md) and
  [normative source ownership](NORMATIVE_SOURCES.md)).
- [Documentation system planning and closure record](documentation/README.md) —
  non-normative audit, framework decision, DOCS.1–DOCS.6 records, final
  convergence/claim-review evidence, and residual follow-ups for issue
  [#944](https://github.com/o3kio/o3k/issues/944).
- [Documentation site scaffold and checks](documentation/site.md) — DOCS.1
  deterministic offline MkDocs Material projection, persona journeys,
  dependency review, and CI checks for
  [#1387](https://github.com/o3kio/o3k/issues/1387).
- [Active prompt sets — process/implementation inputs](prompts/README.md) —
  P12-IAM, P14, and P15 sources referenced by the normative authority map.
  These are process/implementation inputs, not public standalone architecture
  or LLM export payloads. The static-site projection publishes only their
  labeled directory landing pages; prompt body pages are excluded from the
  built site and search index.
- [CI tooling notes](ci/) and the
  [tests/scripts classification inventory](maintainability/test-script-classification.json).
- [Operator-facing runbooks and inventories](operations/).

## Release, evidence, and historical records

- [Release notes](releases/) — preserved per-release records and limitations.
- [Evidence records](evidence/README.md) — preserved collection of
  non-authoritative observations, plans, and reviews. Committed evidence does
  not by itself prove current candidate, qualification, release, or support
  claims and is not current claim authority. The
  [evidence boundary note](evidence/README.md) records scope, run-binding
  provenance where recorded, active-plan/review distinctions, exclusions, and
  discovery guidance (no exhaustive index). Raw evidence is excluded from LLM
  exports, and the static docs site publishes only the boundary landing page
  (no raw evidence pages, assets, or search entries). The D12 decision is
  recorded in the
  [DOCS.6 audit](documentation/audit.md#docs6-convergence-and-acceptance) and
  tracked by issue [#1403](https://github.com/o3kio/o3k/issues/1403).
- [Human review schema](human-review-schema.md) and
  [release evidence schema](release-evidence-schema.md) — governance schemas
  consumed by repository checks.
- [Historical archive](archive/README.md) — superseded prompts, implementation
  notes, historical top-level notes (compatibility notes, security-review
  checklist, release tracker, libvirt packaging and OpenStack CLI testing
  notes), per-phase plans/reports, proposals, PP.0/PP.4/PP.5/PP.6 working
  records, and old issue notes. Archived documents preserve provenance and are
  not current authority.
- [Historical release tracker](archive/notes/release-tracker.md) — the
  blocked/pending v0.2.0-alpha.1 tracker contract retained as a historical
  record; repository profile-state checks still cross-check its contract block.
- [Active design and implementation plans](plan/) — non-normative design plans
  for `o3k doctor`, `o3k upgrade`, and P12-IAM production federation
  ([o3k-doctor.md](plan/o3k-doctor.md), [o3k-upgrade.md](plan/o3k-upgrade.md),
  [p12-iam-production-federation-plan.md](plan/p12-iam-production-federation-plan.md)).
- [Early Access roadmap-reset implementation record](archive/plan/early-access-roadmap-reset.md) —
  archived historical initial EA adoption plan, superseded by ADR-0191 and
  SPEC-0052; original path and provenance are recorded in the
  [archive index](archive/README.md).
- [Issue-scoped implementation plans](plans/) — in-progress, non-normative
  `#1241` EA compute-role and fabric-v3 lifecycle integration plans.

## Known documentation follow-ups

- **Resolved by DOCS.6 / #1392:** [`docs/NORMATIVE_SOURCES.md`](NORMATIVE_SOURCES.md)
  now records [`docs/CLEAN_IMPLEMENTATION.md`](CLEAN_IMPLEMENTATION.md) and
  [`docs/PROVENANCE.md`](PROVENANCE.md) as governance/process pointers without
  making them product or architecture authority (D10), and lists proposed
  sources ([`SPEC-0021`](specs/SPEC-0021-cross-service-workflows-and-compensation.md),
  [`SPEC-0022`](specs/SPEC-0022-service-api-baseline-and-evidence-gates.md),
  [`SPEC-0023`](specs/SPEC-0023-external-cinder-service-under-test.md), and
  [`contracts/execution-boundaries.md`](../contracts/execution-boundaries.md))
  in its non-normative proposed-sources section rather than the authority map.
  The proposed-sources table keeps structured related-summary rows so the
  ADR/normative validator continues checking `AGENTS.md`,
  `docs/TEST_STRATEGY.md`, and `docs/PROJECT_CHARTER.md` for contradictory
  claims; malformed or missing proposed-source headings, tables, or rows now
  fail closed instead of silently skipping coverage. No source status header or
  acceptance decision was changed.
- **Specification status metadata (D8):** pending owner/spec-governance review
  and closure under issue [#1404](https://github.com/o3kio/o3k/issues/1404).
  [`SPEC-0040`](specs/SPEC-0040-native-resource-action-schemas.md) and
  [`SPEC-0043`](specs/SPEC-0043-native-quota-v1.md) declare
  `Status: Implemented + evidenced`, based on recorded implementation
  evidence, mirrored exactly in the
  [specification collection index](specs/index.md).
  `scripts/validate-spec-index.py` requires canonical column-0 `Status:`
  metadata and exact source/index title and status parity with no per-spec
  exception. D8 is not fully closed: the mixed specification status vocabulary
  is retained unchanged (normalization remains a separate open follow-up), and
  `docs/specs/README.md` was not added (remains a separate open follow-up).
  Recorded in the
  [DOCS.6 audit](documentation/audit.md#docs6-convergence-and-acceptance)
  (D8).
- **ADR predecessor metadata (D9):** resolved by issue
  [#1402](https://github.com/o3kio/o3k/issues/1402). The
  [ADR index](adr/README.md) mirrors declared metadata; ADR-0170 now declares
  `Status: Superseded` / `Superseded-by: ADR-0171`, matching ADR-0171's
  `Supersedes: ADR-0170`, and the
  [DOCS.6 audit](documentation/audit.md#docs6-convergence-and-acceptance)
  records the disposition. `scripts/validate-adr-index.py` fails closed on
  reciprocal metadata/index supersession contradictions, negated or
  meaningless status/relation wording, unrecognized or negated partial-scope
  qualifiers, conflicting qualified partial-supersession scopes, and
  contradictory alternate relation verbs, with regression coverage in
  `tests/adr-governance.sh`.
  Accepted ADR decision history was not rewritten.
- **Evidence collection boundary (D12):** resolved by the issue
  [#1403](https://github.com/o3kio/o3k/issues/1403) follow-up for
  [@senolcolak](https://github.com/senolcolak). The
  [evidence boundary note](evidence/README.md) keeps
  [`docs/evidence/`](evidence/README.md) a preserved non-authoritative
  observation/plan/review collection rather than current claim authority, makes
  no exhaustive-index claim, and records run-binding provenance where
  recorded, active-plan/review distinctions, generated LLM-export exclusion,
  and static-site raw-evidence exclusion (only the boundary landing page is
  published; raw evidence pages/assets/search entries are excluded). Recorded
  in the [DOCS.6 audit](documentation/audit.md#docs6-convergence-and-acceptance)
  (D12); issue #1403 remains open for review/closure.
- **Claim reconciliation:** `docs/status/current-state.yaml` records
  `claim_reconciliation.status: not-executed`; mechanical claim cross-check
  remains owned by issue [#433](https://github.com/o3kio/o3k/issues/433). No
  page in this map replaces that governed state record. DOCS.6 records only a
  documentation-scoped adversarial claim review in the
  [audit](documentation/audit.md), not governed claim reconciliation.

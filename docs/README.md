# O3K documentation map

Use this map to find the authoritative source for a question before reading
broad historical material. Summary documents explain intent; they do not
override accepted ADRs, specs, contracts, or compatibility manifests.

## Current normative and architecture authority

- [Normative source ownership](NORMATIVE_SOURCES.md) — start here for which
  ADR/spec/contract owns a subject.
- [Architecture decision records](adr/README.md) — accepted, proposed, and
  superseded decision history.
- [Normative specs](specs/) — accepted architecture, API, and profile specs.
- [Repository contracts](../contracts/) and
  [contract governance](contracts/README.md) — public schemas, protocols, and
  execution boundaries.
- [Compatibility profiles and manifests](compatibility/) — advertised
  compatibility and profile status; claim inputs live here and in
  [product profiles](../compatibility/product-profiles.yaml).
- [Architecture summaries](architecture/) — Cloud OS overview, diagrams, and
  current-state/gap records; summaries are non-normative.
- [Current state and claim records](status/current-state.yaml) — machine-checked
  profile/release state.
- [Maintainability governance](maintainability/README.md) — architecture
  baselines, refactor contract, and guard policy.
- [Governed decision records](decisions/README.md) — accepted PP.6 technical
  contract approval and architecture/decision packet retained outside the
  historical archive because ADRs, specs, and checks still cite them.

## Operator and contributor entrypoints

- [Early Access operator guide](operator/EARLY_ACCESS.md) — bounded EA
  installation, operation, and limitations.
- [Installation and health](operator/INSTALLATION_AND_HEALTH.md),
  [diagnostics and capacity](operator/DIAGNOSTICS_AND_CAPACITY.md), and
  [C1 offline signing ceremony](operator/C1_OFFLINE_SIGNING_CEREMONY.md).
- [Installer](INSTALLER.md), [configuration](CONFIGURATION.md),
  [release](RELEASE.md), and [TestLab](TESTLAB.md).
- [Real-libvirt testing](real-libvirt-testing.md) — current active guidance for
  explicit real-libvirt TestLab runs (retained at the top level, not archived).
- [Project charter](PROJECT_CHARTER.md), [architecture](ARCHITECTURE.md),
  [product requirements](PRODUCT_REQUIREMENTS.md), and [roadmap](ROADMAP.md).
- [Clean implementation](CLEAN_IMPLEMENTATION.md),
  [test strategy](TEST_STRATEGY.md), [store](STORE.md),
  [packaging](PACKAGING.md), and [dependencies](DEPENDENCIES.md).
- [LLM development guidance](LLM_DEVELOPMENT.md) and the repository
  [agent contract](../AGENTS.md).
- [Documentation system planning (DOCS.0)](documentation/README.md) —
  non-normative audit, framework decision, and proposed DOCS.1–DOCS.6 drafts
  for issue [#944](https://github.com/o3kio/o3k/issues/944).
- [Documentation site scaffold and checks](documentation/site.md) — DOCS.1
  deterministic offline MkDocs Material projection, persona journeys,
  dependency review, and CI checks for
  [#1387](https://github.com/o3kio/o3k/issues/1387).
- [Active authority prompt sets](prompts/) — P12-IAM, P14, and P15 sources
  referenced by the normative authority map.
- [CI tooling notes](ci/) and the
  [tests/scripts classification inventory](maintainability/test-script-classification.json).
- [Operator-facing runbooks and inventories](operations/).

## Release, evidence, and historical records

- [Release notes](releases/) — preserved per-release records and limitations.
- [Evidence records](evidence/) — preserved issue/host/qualification evidence;
  committed evidence does not by itself prove current candidate claims.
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
- [Early Access roadmap-reset implementation record](plan/early-access-roadmap-reset.md) —
  historical initial EA adoption plan, superseded by ADR-0191 and SPEC-0052.
- [Issue-scoped implementation plans](plans/) — in-progress, non-normative
  `#1241` EA compute-role and fabric-v3 lifecycle integration plans.

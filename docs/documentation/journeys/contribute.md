# Contribute: Contributor journey

!!! info "Page metadata"
    - title: Contribute — Contributor journey
    - canonical_path: docs/documentation/journeys/contribute.md
    - authority: explanatory
    - lifecycle: current
    - claim_scope: current
    - audience: contributor, agent/LLM
    - type: guide
    - domain: governance, cloud-kernel
    - service: cloud-kernel
    - related_adrs: ADR-0154, ADR-0163, ADR-0165, ADR-0166
    - related_specs: SPEC-0017, SPEC-0018, SPEC-0024, SPEC-0052
    - related_contracts: contracts/execution-boundaries.md, contracts/core-architecture-boundaries.toml
    - profile: all contribution work; product/deployment claims remain governed by compatibility/product-profiles.yaml and docs/status/current-state.yaml

!!! note "Bounded explanatory journey"
    This is a task-oriented navigation route for contributors. The mandatory
    rules stay in [`AGENTS.md`](../../../AGENTS.md),
    [`docs/NORMATIVE_SOURCES.md`](../../NORMATIVE_SOURCES.md), accepted
    ADRs/specs/contracts, and governed profile/claim records. This page links
    to those sources and does not create a second authority.

## Persona and outcome

Contributor. Start from the docs home, finish the mandatory reading, confirm
the authority order and change workflow for one issue, prove the change through
the evidence ladder and required checks, and submit a reviewable PR without
inventing scope or claims. Return to the
[repository documentation map](../../README.md) or the
[documentation site home](../site-home.md) for another route.

## 1. Mandatory reading before editing

The canonical list is the mandatory reading order in
[`AGENTS.md`](../../../AGENTS.md). Read these in order before editing:

1. [Repository README](../../../README.md);
2. [Project charter](../../PROJECT_CHARTER.md);
3. [Clean implementation and provenance policy](../../CLEAN_IMPLEMENTATION.md);
4. [Architecture](../../ARCHITECTURE.md);
5. [Normative source ownership](../../NORMATIVE_SOURCES.md);
6. [Test strategy](../../TEST_STRATEGY.md);
7. the relevant ADR, spec, compatibility/product profile, and execution
   contract for the issue — start from the [ADR index](../../adr/README.md),
   [specification index](../../specs/index.md),
   [contract governance](../../contracts/README.md),
   [product profiles](../../../compatibility/product-profiles.yaml), and
   [execution boundaries](../../../contracts/execution-boundaries.md);
8. the assigned issue and its acceptance criteria and non-goals.

For owner-directed Early Access work, also read the extra mandatory sources
listed in [`AGENTS.md`](../../../AGENTS.md), including
[ADR-0191](../../adr/ADR-0191-owner-directed-early-access-adoption-and-installation-trust.md),
[ADR-0196](../../adr/ADR-0196-owner-directed-ea-security-review-gate-removal.md),
and [SPEC-0052](../../specs/SPEC-0052-early-access-profile-and-acceptance.md).

Also read [Contributing](../../../CONTRIBUTING.md) for the pinned Rust
toolchain, platform expectations, PR expectations, and required checks.

## 2. Authority order and change workflow

The canonical authority order is in [`AGENTS.md`](../../../AGENTS.md). In
short: security/licensing/privacy/clean-implementation rules; accepted ADRs;
normative specs; public contracts and protos; official OpenStack
documentation; public OpenStack clients/SDKs/Terraform/Tempest behavior; O3K
Rust contracts/tests/evidence; public Go O3K as a non-normative reference;
issue acceptance criteria; tests; existing implementation. Do not silently
resolve a conflict: stop, describe it in the issue/PR, and propose the smallest
corrective change.

Change rules to apply from the canonical sources:

- **Issue-driven and bounded:** one issue is the unit of intent; do not
  implement untracked features, expand scope opportunistically, add an
  endpoint outside the accepted compatibility profile, or bundle a nearby
  improvement. Missing requirements become an issue or spec amendment.
- **Decisions and contracts first:** inspect lifecycle in the
  [ADR index](../../adr/README.md), the declared status in the
  [specification index](../../specs/index.md), and
  [contract governance](../../contracts/README.md). Accepted ADRs are
  immutable in substance; changed decisions need a new ADR with explicit
  supersession, and architecture, security, licensing, persistence,
  public-contract, and release-governance decisions need human approval.
  The lifecycle rules are proposed by
  [ADR-0154](../../adr/ADR-0154-engineering-governance-lifecycle.md); do not
  describe a proposed policy as accepted.
- **Update the owning contract and evidence:** when behavior changes, update
  the owning ADR/spec/contract, compatibility profile/manifest, and evidence
  in the same change. Do not rewrite an accepted ADR or normative spec to fit
  an implementation shortcut.
- **Preserve governed claim truth:** product/deployment scope and maturity
  come from
  [`compatibility/product-profiles.yaml`](../../../compatibility/product-profiles.yaml)
  and [`docs/status/current-state.yaml`](../../status/current-state.yaml);
  summaries, site pages, and implementation presence do not upgrade claims.
  Recorded measurements are profile/evidence-scoped inputs
  ([measurements](../../measurements.md)), not blanket claims.

## 3. Test-first evidence ladder and required checks

Follow the evidence ladder in
[`docs/TEST_STRATEGY.md`](../../TEST_STRATEGY.md) and
[`AGENTS.md`](../../../AGENTS.md): ADR/SPEC/contract/profile validation;
domain/IAM/store/migration/policy tests; provider/external-service
conformance; portable simulated-profile integration; process-level
public-client tests; execution component or hosted-service real-host gate;
full native/testbed/edge gate; restart/failure matrix; release gate.

Rules that protect evidence quality:

- add failing tests before or with implementation;
- the protected full-profile runner is a final verifier, not requirements
  discovery — do not modify it to hide a missing contract or portable test;
- fake, skipped, ready, or repository-only results are not real-host evidence;
- evidence from one profile is not automatically evidence for another;
- use the package-level validation ladder in
  [`AGENTS.md`](../../../AGENTS.md) for fast feedback, then run every required
  completion command and every issue-specific command.

Required completion checks are defined in
[`AGENTS.md`](../../../AGENTS.md) and
[`CONTRIBUTING.md`](../../../CONTRIBUTING.md):

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
```

If the issue touches docs, docs tooling, contracts, profiles, or governance
checks, run the additional checks named by that issue and its owning guides
(for example the built-site and link checks described in
[site scaffold and checks](../site.md)).

### Tests and scripts classification

Every file under `tests/` and `scripts/` is classified as active-CI,
evidence-only, or historical in
[`test-script-classification.json`](../../maintainability/test-script-classification.json).
Read the rules in the
[maintainability program](../../maintainability/README.md); new tests/scripts
must be classified and active checks must be wired into CI. Check with:

```bash
python3 scripts/check-test-script-classification.py --self-test
python3 scripts/check-test-script-classification.py
```

After adding or removing a workflow reference, refresh the generated
active-CI list with `--write` as described in the maintainability guide.

## 4. PR response fields and provenance obligations

Every agent-authored PR description uses the PR response fields in
[`AGENTS.md`](../../../AGENTS.md): **Issue, Intent, Design,
Product/deployment profile, Authority model, OpenStack compatibility impact,
Database/footprint, Contracts, Workflow/compensation, Tests, Evidence, Risks,
Provenance, Follow-ups**. The repository PR template additionally collects the
AI use/model/tool, material task instructions, security/provenance assertions,
and failure/recovery cases.

Apply the clean-implementation and provenance obligations in
[`CLEAN_IMPLEMENTATION.md`](../../CLEAN_IMPLEMENTATION.md) and
[`PROVENANCE.md`](../../PROVENANCE.md):

- use only allowed public or Kubedo-authored inputs; never use non-public
  source, internal documents, private tests/schemas, or unexplained snippets;
- when the public Apache-2.0 Go O3K repository is consulted, record the exact
  commit and inspected paths/artifacts, reuse status, and Apache-2.0
  attribution handling; it is a non-normative secondary reference only;
- keep provenance records metadata-only with the required
  `secrets_included: false` assertion; never log secrets, tokens, private
  keys, connection information, user-data, or unredacted provider payloads;
- preserve license/attribution notices and follow the dependency policy in
  clean implementation.

Maintainability governance and current baselines are inputs to review, not
replacement policy: read the [maintainability program](../../maintainability/README.md),
[governance and branch protection](../../maintainability/governance.md),
[architecture roles](../../maintainability/architecture-roles.md),
[refactor contract](../../maintainability/refactor-contract.md), the
[architecture baseline snapshot](../../maintainability/architecture-baseline.md),
the [module production-line baseline](../../maintainability/baselines/module-production-lines.json),
and the immutable [P13.4 baseline](../../maintainability/baselines/p13-4/baseline.json).
Governed decision records remain indexed in
[decisions](../../decisions/README.md). Do not resolve the module-size wording
conflict owned by issue #1357 in this journey.

## 5. Local development and TestLab loop (SQLite) versus EA/PostgreSQL

Keep the local TestLab loop separate from Early Access and Kubernetes
PostgreSQL profiles.

### Default local/test loop: TestLab and SQLite

- The default local profile listens on `127.0.0.1:8080`, uses `./data`, JSON
  logs, and the stateful `fake` provider; see
  [configuration](../../CONFIGURATION.md).
- SQLite is the supported minimal TestLab/portable default; migrations,
  conformance, and adapter parity boundaries are described in
  [durable store](../../STORE.md). Passing SQLite tests does not prove
  PostgreSQL behavior.
- Run the bounded fake-provider acceptance workflow with `tests/testlab.sh`
  as described in the [TestLab workflow](../../TESTLAB.md); it writes
  machine-readable results plus daemon stdout/stderr logs under the artifact
  directory. The runner does not scrub daemon logs, so review artifacts and
  apply the redaction review required before sharing or uploading them (see
  [real-libvirt testing](../../real-libvirt-testing.md)).
- A real-libvirt run is explicit, opt-in, and governed by
  [real-libvirt testing](../../real-libvirt-testing.md). A skipped result is
  not coverage or a pass. Preserve profile scope and evidence redaction.
- Start with the package-level validation ladder in
  [`AGENTS.md`](../../../AGENTS.md), then run the required checks for the
  issue and any portable/component gates the issue names.

### EA, Kubernetes, and PostgreSQL path

- The bounded Early Access profile selected by
  [SPEC-0052](../../specs/SPEC-0052-early-access-profile-and-acceptance.md)
  requires Ubuntu 24.04 x86_64, one active controller, PostgreSQL 16,
  KVM/libvirt, and one to three hypervisors; follow the
  [Early Access operator guide](../../operator/EARLY_ACCESS.md) and verify the
  governed release/profile state before making any claim.
- Kubernetes deployment requires PostgreSQL 16, rejects SQLite, and remains
  single-controller before any HA claim; see
  [ADR-0167](../../adr/ADR-0167-kubernetes-native-control-plane-deployment.md)
  and [Kubernetes single-controller deployment](../../kubernetes-deployment.md).
- Do not extend SQLite filesystem/rollback assumptions to PostgreSQL or treat
  TestLab evidence as EA/PostgreSQL evidence. Store parity and adapter
  boundaries are in [durable store](../../STORE.md).

Existing operator/runbook entrypoints, always interpreted with their declared
profile and evidence scope:

- [Installation and health runbook](../../operator/INSTALLATION_AND_HEALTH.md);
- [Diagnostics and capacity runbook](../../operator/DIAGNOSTICS_AND_CAPACITY.md);
- [C1 offline signing ceremony](../../operator/C1_OFFLINE_SIGNING_CEREMONY.md);
- [Operator-facing runbooks and inventories](../../operations/);
- [PP.5 planned host maintenance](../../operations/pp5-host-maintenance.md)
  (profile-scoped; verify governed claim state before use).

## 6. Completion

Before requesting review, satisfy the definition of done in
[`AGENTS.md`](../../../AGENTS.md): acceptance criteria and profile/authority
scope identified, fail-before/fix-after tests where practical, formatting/lint/
unit/relevant integration checks passing, contracts/traceability/docs updated,
no unrelated change, no unexplained TODO/panic/unwrap/ignored production
error, evidence updated when behavior/claims change, and no claim exceeding
evidence. Include exact tests/evidence and any follow-ups in the PR response.

# Specification collection index

!!! info "Page metadata"
    - title: Specification collection index
    - canonical_path: docs/specs/index.md
    - authority: explanatory
    - lifecycle: current
    - claim_scope: current
    - audience: architect/security-reviewer, contributor, service-developer, api-terraform-openstack-compatibility-user
    - type: index/projection
    - domain: governance, cloud-kernel
    - service: cloud-kernel
    - related_adrs: ADR-0154, ADR-0163, ADR-0165, ADR-0166, ADR-0167, ADR-0182
    - related_specs: SPEC-0016, SPEC-0017, SPEC-0018, SPEC-0020, SPEC-0022, SPEC-0024, SPEC-0025, SPEC-0030, SPEC-0031, SPEC-0032, SPEC-0039, SPEC-0052
    - related_contracts: contracts/execution-boundaries.md, contracts/core-architecture-boundaries.toml, docs/specs/testlab-api-baseline.json
    - profile: all profiles; governed claim state is in compatibility/product-profiles.yaml and docs/status/current-state.yaml

!!! note "Non-normative index projection"
    This page is a discoverability index, not a specification and not a new
    authority source. The `Status:` field in each linked specification file
    remains the declared source record; this index copies that text without
    changing its meaning and does not promote a draft, proposed, implemented
    subset, or profile-specific specification into blanket support. Accepted
    ADRs and specifications remain governed by
    [ADR-0154](../adr/ADR-0154-engineering-governance-lifecycle.md) and
    [Normative source ownership](../NORMATIVE_SOURCES.md). The machine-readable
    TestLab compatibility baseline is listed separately in the
    [TestLab API compatibility baseline](TESTLAB_API_BASELINE.md) lifecycle/scope
    note.

## Specifications

| Specification | Title | Declared `Status:` in source |
|---|---|---|
| [SPEC-0001-testlab-alpha.md](SPEC-0001-testlab-alpha.md) | SPEC-0001 — TestLab Alpha Vertical Slice | Draft |
| [SPEC-0002-resource-state.md](SPEC-0002-resource-state.md) | SPEC-0002 — Resource and Operation State | Draft |
| [SPEC-0003-provider-contract.md](SPEC-0003-provider-contract.md) | SPEC-0003 — Provider Boundary | Implemented compute subset |
| [SPEC-0004-keystone-bootstrap.md](SPEC-0004-keystone-bootstrap.md) | SPEC-0004 — Keystone v3 bootstrap token flow | Implemented subset |
| [SPEC-0005-glance-local-images.md](SPEC-0005-glance-local-images.md) | SPEC-0005 — Glance v2 local image subset | Implemented subset |
| [SPEC-0006-flat-network.md](SPEC-0006-flat-network.md) | SPEC-0006 — Flat network, subnet, and port subset | Implemented subset |
| [SPEC-0008-operation-journal.md](SPEC-0008-operation-journal.md) | SPEC-0008 — Operation journal and reconciliation | Implemented initial subset |
| [SPEC-0009-nova-subset.md](SPEC-0009-nova-subset.md) | SPEC-0009 — Nova TestLab lifecycle subset | Implemented subset |
| [SPEC-0011-cellhv-adapter.md](SPEC-0011-cellhv-adapter.md) | SPEC-0011 — CellHV provider adapter | Implemented adapter boundary; live environment pending |
| [SPEC-0015-compute-agent.md](SPEC-0015-compute-agent.md) | SPEC-0015 — `o3k-compute` agent and control-plane protocol | Accepted contract; artifact-transfer runtime is implemented in part, with full protected-host lifecycle evidence still pending |
| [SPEC-0016-static-compatibility-target.md](SPEC-0016-static-compatibility-target.md) | SPEC-0016 — Static Rust and OpenStack compatibility target | Normative |
| [SPEC-0017-openapi-contract-governance.md](SPEC-0017-openapi-contract-governance.md) | SPEC-0017 — OpenAPI contract governance | Proposed. This specification becomes normative only after human acceptance through the ADR lifecycle in [ADR-0154](../adr/ADR-0154-engineering-governance-lifecycle.md). |
| [SPEC-0018-toolchain-and-test-evidence-governance.md](SPEC-0018-toolchain-and-test-evidence-governance.md) | SPEC-0018 — Toolchain and test-evidence governance | Proposed. This specification becomes normative only after human acceptance through [ADR-0154](../adr/ADR-0154-engineering-governance-lifecycle.md). |
| [SPEC-0020-keystone-trust-catalog-and-auth-context.md](SPEC-0020-keystone-trust-catalog-and-auth-context.md) | SPEC-0020 — O3K IAM, Keystone compatibility, catalog, and authorization context | Accepted |
| [SPEC-0021-cross-service-workflows-and-compensation.md](SPEC-0021-cross-service-workflows-and-compensation.md) | SPEC-0021 — Cross-service workflows and compensation | Proposed |
| [SPEC-0022-service-api-baseline-and-evidence-gates.md](SPEC-0022-service-api-baseline-and-evidence-gates.md) | SPEC-0022 — Service API baseline and evidence gates | Proposed |
| [SPEC-0023-external-cinder-service-under-test.md](SPEC-0023-external-cinder-service-under-test.md) | SPEC-0023 — External Cinder service-under-test profile | Proposed |
| [SPEC-0024-product-profiles-and-claims.md](SPEC-0024-product-profiles-and-claims.md) | SPEC-0024 — Product profiles and claims | Accepted; profile and release-maturity claims amended by owner-directed ADR-0191 and SPEC-0052 |
| [SPEC-0025-rust-rewrite-and-architecture-convergence.md](SPEC-0025-rust-rewrite-and-architecture-convergence.md) | SPEC-0025 — Rust rewrite and architecture convergence | Accepted |
| [SPEC-0026-o3k-routed-fabric-v1.md](SPEC-0026-o3k-routed-fabric-v1.md) | SPEC-0026 — O3K Routed Fabric v1 | Accepted |
| [SPEC-0027-native-persistent-storage-v1.md](SPEC-0027-native-persistent-storage-v1.md) | SPEC-0027 — Native persistent storage v1 | Accepted |
| [SPEC-0028-namespaced-routed-edge-fabric-v1.md](SPEC-0028-namespaced-routed-edge-fabric-v1.md) | SPEC-0028 — Namespaced Routed Edge Fabric v1 | Accepted |
| [SPEC-0029-addressrealm-encapsulated-edge-fabric-v2.md](SPEC-0029-addressrealm-encapsulated-edge-fabric-v2.md) | SPEC-0029 — AddressRealm-encapsulated Edge Fabric v2 | Accepted |
| [SPEC-0030-native-o3k-resource-api-v1.md](SPEC-0030-native-o3k-resource-api-v1.md) | SPEC-0030 — Native O3K Resource API v1 | Accepted |
| [SPEC-0031-service-extension-controller-v1.md](SPEC-0031-service-extension-controller-v1.md) | SPEC-0031 — O3K Service Extension and Controller v1 | Accepted |
| [SPEC-0032-openstack-terraform-opentofu-compatibility-profile-v1.md](SPEC-0032-openstack-terraform-opentofu-compatibility-profile-v1.md) | SPEC-0032 — OpenStack Terraform/OpenTofu Compatibility Profile v1 | Accepted |
| [SPEC-0033-canonical-network-addressrealm-lifecycle-v1.md](SPEC-0033-canonical-network-addressrealm-lifecycle-v1.md) | SPEC-0033 — Canonical Network / AddressRealm lifecycle v1 | Accepted |
| [SPEC-0034-canonical-networkpolicy-lifecycle-v1.md](SPEC-0034-canonical-networkpolicy-lifecycle-v1.md) | SPEC-0034 — Canonical NetworkPolicy / PolicyRule / PolicyAttachment lifecycle v1 | Accepted |
| [SPEC-0035-canonical-l3-gateway-lifecycle-v1.md](SPEC-0035-canonical-l3-gateway-lifecycle-v1.md) | SPEC-0035 — Canonical L3 gateway lifecycle v1 | Accepted |
| [SPEC-0036-federated-identity-ingress-v1.md](SPEC-0036-federated-identity-ingress-v1.md) | SPEC-0036 — Federated identity ingress v1 | Accepted |
| [SPEC-0037-openstack-cold-migration-v1.md](SPEC-0037-openstack-cold-migration-v1.md) | SPEC-0037 — OpenStack Cold Migration v1 | Normative after ADR-0180 acceptance |
| [SPEC-0038-canonical-location-discovery-v1.md](SPEC-0038-canonical-location-discovery-v1.md) | SPEC-0038 — Canonical location discovery v1 | Accepted |
| [SPEC-0039-edge-to-datacenter-building-block-cloud.md](SPEC-0039-edge-to-datacenter-building-block-cloud.md) | SPEC-0039 — Edge-to-datacenter building-block cloud | Normative |
| [SPEC-0040-native-resource-action-schemas.md](SPEC-0040-native-resource-action-schemas.md) | SPEC-0040 — Native resource and action schemas | Not declared — bounded metadata follow-up (see note below) |
| [SPEC-0042-durable-audit-v1.md](SPEC-0042-durable-audit-v1.md) | SPEC-0042 — Durable Cloud Kernel Audit v1 | accepted implementation contract for the B0 native northbound closure. |
| [SPEC-0043-native-quota-v1.md](SPEC-0043-native-quota-v1.md) | SPEC-0043 — Native quota contract v1 | Not declared — bounded metadata follow-up (see note below) |
| [SPEC-0044-native-iam-governance-v1.md](SPEC-0044-native-iam-governance-v1.md) | SPEC-0044 — Native IAM governance v1 | accepted target contract for #901 (implementation in progress). |
| [SPEC-0045-native-operator-diagnostics-v1.md](SPEC-0045-native-operator-diagnostics-v1.md) | SPEC-0045 — Native Operator diagnostics v1 | Accepted |
| [SPEC-0046-native-metering-v1.md](SPEC-0046-native-metering-v1.md) | SPEC-0046 — Native Metering Definitions and Bounded Usage Aggregation v1 | Accepted |
| [SPEC-0047-p15-scale-and-composition-foundation.md](SPEC-0047-p15-scale-and-composition-foundation.md) | SPEC-0047 — P15 Scale and Composition Foundation | Accepted (human architecture approval for ADR-0184/SPEC-0047 recorded on 2026-09-12 in the PR #938 review) |
| [SPEC-0048-pp0-demo-and-small-edge-baseline-freeze.md](SPEC-0048-pp0-demo-and-small-edge-baseline-freeze.md) | SPEC-0048 — PP.0 Demo and Small-Edge v1 Baseline Freeze | Accepted with PP.0 (issue #969; contract-freeze definitions, no new support claims; human approval recorded in the PP.0 PR review) |
| [SPEC-0049-stretched-l2-edge-fabric-v3.md](SPEC-0049-stretched-l2-edge-fabric-v3.md) | SPEC-0049 — Stretched-L2 Edge Fabric v3 | Accepted |
| [SPEC-0050-pp6-control-plane-backup-restore.md](SPEC-0050-pp6-control-plane-backup-restore.md) | SPEC-0050 — PP.6 control-plane backup and restore | Accepted technical contract for recovery-qualified installs, amended by ADR-0191 for the separate Early Access trust profile; implementation and release evidence remain gated |
| [SPEC-0051-pp6-bounded-support-bundle-v1.md](SPEC-0051-pp6-bounded-support-bundle-v1.md) | SPEC-0051 — PP.6 bounded redacted support bundle v1 | Proposed |
| [SPEC-0052-early-access-profile-and-acceptance.md](SPEC-0052-early-access-profile-and-acceptance.md) | SPEC-0052 — O3K Early Access profile and acceptance | Accepted owner-directed profile contract; implementation and release evidence remain gated (independent-review prerequisite removed by ADR-0196) |
| [SPEC-0053-bounded-o3kd-process-metrics-v1.md](SPEC-0053-bounded-o3kd-process-metrics-v1.md) | SPEC-0053 — Bounded O3K process metrics v1 | Proposed — not normative until human approval |

## Known metadata follow-ups

- **Missing declared status (no acceptance inferred):** `SPEC-0040` and
  `SPEC-0043` have no `Status:` field in their source files as of this index.
  This page records them as **Not declared — bounded metadata follow-up** and
  does not invent an acceptance status. Declaring their lifecycle/status belongs
  to normal specification governance and remains an explicit residual follow-up
  owned by [@senolcolak](https://github.com/senolcolak) and tracked by issue
  [#1404](https://github.com/o3kio/o3k/issues/1404), recorded in the
  [DOCS.6 audit](../documentation/audit.md#docs6-convergence-and-acceptance) D8.
  `scripts/validate-spec-index.py` enforces structured source/index title and
  declared `Status:` parity plus explicit exception-note checks with bounded
  natural-language detection (not a proof over arbitrary prose). It fails
  closed on missing or contradictory future metadata, while the documented
  `SPEC-0040`/`SPEC-0043` exception remains until specification governance
  declares their status under issue
  [#1404](https://github.com/o3kio/o3k/issues/1404). Declaring that status and
  normalizing the status vocabulary remain residual specification-governance
  follow-ups; no normative spec text was edited.
- **Status vocabulary normalization:** the `Status:` values above retain the
  varied accepted/draft/implemented-subset/normative wording declared by each
  source file. Normalizing that vocabulary without changing meaning is a
  bounded follow-up tracked by issue
  [#1404](https://github.com/o3kio/o3k/issues/1404); see the
  [documentation audit](../documentation/audit.md) finding D8.
- **Current claim state:** specification status and compatibility/product
  support are not the same thing. Consult
  [`compatibility/product-profiles.yaml`](../../compatibility/product-profiles.yaml),
  [`docs/compatibility/README.md`](../compatibility/README.md), and
  [`docs/status/current-state.yaml`](../status/current-state.yaml) before making
  a profile or support claim. Claim reconciliation remains `not-executed` in
  that record; issue #433 owns mechanical claim cross-validation.

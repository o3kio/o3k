# O3K documentation

!!! info "Page metadata"
    - title: O3K documentation
    - canonical_path: docs/documentation/site-home.md
    - authority: explanatory
    - lifecycle: current
    - claim_scope: current
    - audience: tenant, operator/admin, deployer/SRE, contributor, service-developer, architect/security-reviewer, api-terraform-openstack-compatibility-user, agent/LLM
    - type: index/projection
    - domain: governance, cloud-kernel, identity, deployment, compatibility
    - service: cloud-kernel
    - related_adrs: ADR-0154, ADR-0163, ADR-0165, ADR-0166, ADR-0182
    - related_specs: SPEC-0020, SPEC-0022, SPEC-0024, SPEC-0039, SPEC-0052
    - related_contracts: contracts/execution-boundaries.md, contracts/iac-openstack-profile-v1.yaml
    - profile: all profiles; governed claims remain compatibility/product-profiles.yaml and docs/status/current-state.yaml

This is a deterministic, offline static-site publication projection of the
repository Markdown sources. It is not a second authority hierarchy, a
deployed public site, or a support claim. The repository documentation map
remains [`docs/README.md`](../README.md), and the mandatory agent contract
remains [`AGENTS.md`](../../AGENTS.md).

## Source authority legend

- **Normative** — accepted ADRs, normative specs, public contracts/protos,
  compatibility/product profiles, and machine-checked status/claim records.
  Only the sources allowed by [`AGENTS.md`](../../AGENTS.md) and
  [`docs/NORMATIVE_SOURCES.md`](../NORMATIVE_SOURCES.md) carry this class.
- **Governance/process** — the agent contract, contributor and maintainability
  policy, review schemas, and active prompt sets. Binding for how work is done,
  not a substitute for product authority.
- **Explanatory** — maps, architecture summaries, diagrams, roadmaps, plans,
  and guides. They must link to and defer to normative sources.
- **Evidence** — immutable run/qualification artifacts. They are historical
  observations, not current claim authority.
- **Historical** — archived or superseded material retained for provenance,
  not current authority.

Start subject ownership questions at
[`docs/NORMATIVE_SOURCES.md`](../NORMATIVE_SOURCES.md). The documentation
system planning baseline, including the target information architecture, is
described in [DOCS.0 planning](README.md).

## Persona journeys

The six bounded journeys below are the site navigation entrypoints. They cover
all required functional personas mapped in the
[documentation audit](audit.md) and route to existing authority or clearly
marked scaffold placeholders. The [concepts and architecture journey](../concepts/README.md)
below supplies the DOCS.2 human concepts route; remaining task content
convergence belongs to DOCS.3–DOCS.6.

| Persona journey | Functional personas | Start here |
|---|---|---|
| **Operate** | Operator / admin, Deployer / SRE | [Operate journey](journeys/operate.md) |
| **Use O3K** | Tenant / cloud user, API / Terraform / OpenStack compatibility user | [Use O3K journey](journeys/use-o3k.md) |
| **Contribute** | Contributor | [Contribute journey](journeys/contribute.md) |
| **Build a service** | Service developer | [Build a service journey](journeys/build-service.md) |
| **Review authority** | Architect / security reviewer; contract-review fallback for compatibility users | [Review authority journey](journeys/review.md) |
| **Agent / LLM** | LLM / coding agent | [Agent / LLM journey](journeys/agent.md) |

## Concepts and architecture journey

Start at [Human concepts and architecture journey](../concepts/README.md) for
explanatory current-versus-target orientation. Its pages link to the owning
accepted ADR/SPEC/contract and governed state rather than defining independent
authority:

- [Cloud OS and Cloud Kernel](../concepts/cloud-os-and-cloud-kernel.md)
- [IAM and Keystone compatibility boundary](../concepts/iam-and-keystone-boundary.md)
- [Authority modes](../concepts/authority-modes.md)
- [Profiles and evidence posture](../concepts/profiles-and-evidence.md)
- [Service catalog and composability](../concepts/service-catalog-and-composability.md)
- [Cloud Kernel reuse invariants](../concepts/cloud-kernel-reuse-invariants.md)

## Bounded authority and compatibility routes

- **Architect / security reviewer:** docs home ->
  [Review authority journey](journeys/review.md) -> [Normative source ownership](../NORMATIVE_SOURCES.md)
  and [specification index](../specs/index.md) -> owning ADR/SPEC/contract ->
  governed claim state in [product profiles](../../compatibility/product-profiles.yaml)
  and [current state](../status/current-state.yaml). The
  [concepts landing](../concepts/README.md) is optional orientation and never
  replaces an owning source.
- **API / Terraform / OpenStack compatibility user:** docs home ->
  [Use O3K journey](journeys/use-o3k.md) -> [compatibility profiles and manifests](../compatibility/README.md)
  with the [compatibility target manifest](../../compatibility/openstack-targets.yaml),
  [product profiles](../../compatibility/product-profiles.yaml), and
  [IaC compatibility contract](../../contracts/iac-openstack-profile-v1.yaml).
  Contract-review questions use the [Review authority journey](journeys/review.md)
  and [contract governance](../contracts/README.md).

## Repository and site references

- [Repository documentation map](../README.md)
- [Normative source ownership](../NORMATIVE_SOURCES.md)
- [Repository agent contract](../../AGENTS.md)
- [Specification collection index](../specs/index.md)
- [Current state and claim records](../status/current-state.yaml)
- [Product profiles](../../compatibility/product-profiles.yaml)
- [Site scaffold, build, and CI checks](site.md)
- [Site dependency and supply-chain review](site-dependencies.md)
- [Documentation framework decision](framework-decision.md)

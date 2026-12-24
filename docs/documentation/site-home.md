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
[documentation audit](audit.md) and route to existing authority or bounded
journey pages. The [concepts and architecture journey](../concepts/README.md)
supplies the DOCS.2 human concepts route; [Operate](journeys/operate.md) and
[Use O3K](journeys/use-o3k.md) are task-oriented, profile/lifecycle-scoped
operator and tenant/compatibility journeys under DOCS.3; contributor,
service-developer, and agent/LLM pointer journeys are task-oriented in DOCS.4.
DOCS.5 publishes the deterministic generated LLM exports, and DOCS.6 records
final convergence, claim review, and same-commit release documentation
verification in the [DOCS.6 audit record](audit.md#docs6-convergence-and-acceptance).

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

- **Operator / admin + Deployer / SRE:** docs home ->
  [Operate journey](journeys/operate.md) -> choose profile/lifecycle/release,
  verify exact artifact/release identity, install/health, diagnostics/capacity,
  planned maintenance, backup/recovery where supported, and cleanup, with
  governed claim state in [product profiles](../../compatibility/product-profiles.yaml)
  and [current state](../status/current-state.yaml). Start with the
  [Early Access operator guide](../operator/EARLY_ACCESS.md) for the current
  qualification candidate; historical TestLab and small-edge material is
  visibly labeled in the journey and linked runbooks.
- **Architect / security reviewer:** docs home ->
  [Review authority journey](journeys/review.md) -> [Normative source ownership](../NORMATIVE_SOURCES.md)
  and [specification index](../specs/index.md) -> owning ADR/SPEC/contract ->
  governed claim state in [product profiles](../../compatibility/product-profiles.yaml)
  and [current state](../status/current-state.yaml). The
  [concepts landing](../concepts/README.md) is optional orientation and never
  replaces an owning source.
- **Tenant / cloud user + API / Terraform / OpenStack compatibility user:**
  docs home -> [Use O3K journey](journeys/use-o3k.md) -> authenticate without
  exposing credentials, check the catalog and advertised compatibility
  profile, run a public-API/Terraform/OpenStack workflow only for advertised
  operations, then clean up, with explicit unsupported boundaries. Start from
  [compatibility profiles and manifests](../compatibility/README.md),
  [compatibility target manifest](../../compatibility/openstack-targets.yaml),
  [product profiles](../../compatibility/product-profiles.yaml),
  [current state](../status/current-state.yaml), and
  [IaC compatibility contract](../../contracts/iac-openstack-profile-v1.yaml).
  Contract-review questions use the [Review authority journey](journeys/review.md)
  and [contract governance](../contracts/README.md).
- **Contributor:** docs home -> [Contribute journey](journeys/contribute.md) ->
  mandatory reading and authority order in [`AGENTS.md`](../../AGENTS.md) and
  [normative source ownership](../NORMATIVE_SOURCES.md) -> owning ADR/SPEC/contract,
  test strategy, required checks, provenance/clean-implementation obligations,
  and the local TestLab/SQLite versus EA/PostgreSQL guidance and existing
  operator runbooks.
- **Service developer:** docs home -> [Build a service journey](journeys/build-service.md)
  -> [Cloud Kernel reuse invariants](../concepts/cloud-kernel-reuse-invariants.md)
  and the owning accepted/normative/governed/declared-status kernel sources
  ([ADR-0165](../adr/ADR-0165-o3k-cloud-operating-system-and-cloud-kernel.md),
  [ADR-0166](../adr/ADR-0166-o3k-iam-and-keystone-compatibility-boundary.md),
  [ADR-0167](../adr/ADR-0167-kubernetes-native-control-plane-deployment.md),
  [ADR-0160](../adr/ADR-0160-service-topology-and-execution-boundaries.md))
  and public contracts/specs -> per-row separated owning
  accepted/normative/governed/declared-status versus related
  proposed/status-unconfirmed sources, profile evidence, required
  checks, and local TestLab/SQLite versus EA/PostgreSQL path.
- **Agent / LLM / coding agent:** docs home -> [Agent / LLM journey](journeys/agent.md)
  -> canonical [`AGENTS.md`](../../AGENTS.md) and
  [normative source ownership](../NORMATIVE_SOURCES.md) -> explanatory
  [LLM development guidance](../LLM_DEVELOPMENT.md) (defers to canonical
  sources) -> owning sources and required checks. Active
  [prompt sets](../prompts/README.md) are process/implementation inputs, not
  public standalone architecture or LLM export payloads; only their labeled
  directory landing pages are published in the static site, while prompt
  bodies are excluded from the built site and search index.

## Repository and site references

- [Repository documentation map](../README.md)
- [Normative source ownership](../NORMATIVE_SOURCES.md)
- [Repository agent contract](../../AGENTS.md)
- [Specification collection index](../specs/index.md)
- [Current state and claim records](../status/current-state.yaml)
- [Product profiles](../../compatibility/product-profiles.yaml)
- [Kubernetes single-controller deployment guide](../kubernetes-deployment.md)
- [Recorded TestLab measurements](../measurements.md)
- [Early Access operator guide](../operator/EARLY_ACCESS.md)
- [Installation and health](../operator/INSTALLATION_AND_HEALTH.md)
- [Diagnostics and capacity](../operator/DIAGNOSTICS_AND_CAPACITY.md)
- [PP.5 planned host maintenance](../operations/pp5-host-maintenance.md)
- [CirrOS public-API walkthrough](../cirros-walkthrough.md)
- [Provenance record format](../PROVENANCE.md)
- [Maintainability governance](../maintainability/README.md)
- [Site scaffold, build, and CI checks](site.md)
- [Site dependency and supply-chain review](site-dependencies.md)
- [Documentation framework decision](framework-decision.md)

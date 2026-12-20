# O3K documentation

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
marked scaffold placeholders; content convergence belongs to DOCS.2–DOCS.6.

| Persona journey | Functional personas | Start here |
|---|---|---|
| **Operate** | Operator / admin, Deployer / SRE | [Operate journey](journeys/operate.md) |
| **Use O3K** | Tenant / cloud user, API / Terraform / OpenStack compatibility user | [Use O3K journey](journeys/use-o3k.md) |
| **Contribute** | Contributor | [Contribute journey](journeys/contribute.md) |
| **Build a service** | Service developer | [Build a service journey](journeys/build-service.md) |
| **Review authority** | Architect / security reviewer; contract-review fallback for compatibility users | [Review authority journey](journeys/review.md) |
| **Agent / LLM** | LLM / coding agent | [Agent / LLM journey](journeys/agent.md) |

## Repository and site references

- [Repository documentation map](../README.md)
- [Normative source ownership](../NORMATIVE_SOURCES.md)
- [Repository agent contract](../../AGENTS.md)
- [Site scaffold, build, and CI checks](site.md)
- [Site dependency and supply-chain review](site-dependencies.md)
- [Documentation framework decision](framework-decision.md)

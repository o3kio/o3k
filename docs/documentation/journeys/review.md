# Review authority: Architect / security reviewer

!!! note "DOCS.1 scaffold route"
    This is a bounded navigation landing page for the Reviewer / architect /
    security reviewer journey and the contract-review fallback for
    API/Terraform/OpenStack compatibility users. Concepts/architecture
    convergence belongs to DOCS.2 ([#1388](https://github.com/o3kio/o3k/issues/1388))
    and final convergence to DOCS.6 ([#1392](https://github.com/o3kio/o3k/issues/1392));
    this page only routes to existing sources and invents no claim.

## Persona

Architect / security reviewer. Start from subject ownership, then inspect the
owning ADR/spec/contract, the governed claim/profile, and the evidence
boundary. Summaries, site pages, and indexes are explanatory and never
override accepted normative sources.

## Start with existing sources

- [Normative source ownership](../../NORMATIVE_SOURCES.md)
- [ADR index](../../adr/README.md) — proposed vs accepted and superseded history
- [Specification collection](../../specs/) — accepted/normative specs
- [Contract governance](../../contracts/README.md) and
  [repository contracts](../../../contracts/)
- [Compatibility profiles and manifests](../../compatibility/README.md)
- [Product profiles](../../../compatibility/product-profiles.yaml)
- [Current state and claim records](../../status/current-state.yaml)
- [Architecture summaries](../../architecture/O3K_CLOUD_OS_SUMMARY.md) —
  non-normative summaries
- [Evidence records](../../evidence/) — historical observations, not current
  claim authority
- [Repository agent contract](../../../AGENTS.md) and
  [repository documentation map](../../README.md)

## Contract-review fallback

API / Terraform / OpenStack compatibility users who need to review the
contract boundary can return to the [Use O3K journey](use-o3k.md) or continue
with [contract governance](../../contracts/README.md) and the
[public contracts](../../../contracts/).

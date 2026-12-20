# Agent / LLM / coding agent

!!! note "DOCS.1 scaffold route"
    This is a bounded navigation landing page for the Agent / LLM journey.
    Canonical-pointer convergence belongs to DOCS.4
    ([#1390](https://github.com/o3kio/o3k/issues/1390)); generated
    `/llms.txt` and `/docs-index.json` outputs are deferred to DOCS.5
    ([#1391](https://github.com/o3kio/o3k/issues/1391)) and are not generated
    by this scaffold.

## Persona

LLM / coding agent. Use the mandatory agent contract and normative source
ownership first, then follow source-linked pages and required checks. This
site is a derived explanatory projection, not authority; generated outputs
must eventually carry an explicit generated-projection warning and canonical
source paths. Never treat prompts, chain-of-thought, secrets, or raw evidence
as public documentation.

## Start with canonical pointers

- [Repository agent contract](../../../AGENTS.md) — mandatory agent contract
- [Normative source ownership](../../NORMATIVE_SOURCES.md)
- [LLM development guidance](../../LLM_DEVELOPMENT.md) — explanatory; defers to
  the agent contract
- [Repository documentation map](../../README.md)
- [Clean implementation](../../CLEAN_IMPLEMENTATION.md) and
  [test strategy](../../TEST_STRATEGY.md)

## Generated surfaces deferred to DOCS.5

The static site scaffold provides only a deterministic staging hook for
`/docs-index.json`, `/llms.txt`, and optional `/llms-full.txt`; it does not
generate those files or claim they exist. See
[site scaffold and checks](../site.md#docs5-generated-output-staging-hook).

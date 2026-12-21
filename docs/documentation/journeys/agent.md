# Agent / LLM / coding agent

!!! info "Page metadata"
    - title: Agent / LLM — Coding-agent pointer journey
    - canonical_path: docs/documentation/journeys/agent.md
    - authority: explanatory
    - lifecycle: current
    - claim_scope: current
    - audience: agent/LLM, contributor
    - type: guide
    - domain: governance, cloud-kernel
    - service: cloud-kernel
    - related_adrs: ADR-0154, ADR-0160, ADR-0165, ADR-0166, ADR-0167
    - related_specs: SPEC-0020, SPEC-0021, SPEC-0022, SPEC-0024, SPEC-0025
    - related_contracts: contracts/execution-boundaries.md, contracts/core-architecture-boundaries.toml
    - profile: all profiles; governed claims remain compatibility/product-profiles.yaml and docs/status/current-state.yaml

!!! note "Pointer journey — canonical contract stays in AGENTS.md"
    This site page is a bounded navigation route for LLM / coding agents, not a
    second agent contract. [`AGENTS.md`](../../../AGENTS.md) is the canonical
    mandatory agent contract and authority order;
    [`docs/NORMATIVE_SOURCES.md`](../../NORMATIVE_SOURCES.md) maps subject
    ownership. [`docs/LLM_DEVELOPMENT.md`](../../LLM_DEVELOPMENT.md) is
    explanatory and defers to them. Accepted ADRs/specs/contracts and governed
    profile/claim records remain the only normative truth.

## Persona and bounded path

LLM / coding agent. Start at the docs home, enter this journey, read the
canonical agent contract and source-ownership map, load only the bounded
project documents for the assigned issue, then follow source-linked pages and
required checks. Never treat this site projection, a summary, prompts, model
reasoning, secrets, or raw evidence as authority or public export content.
Return to the [repository documentation map](../../README.md) or the
[documentation site home](../site-home.md) for another route.

## 1. Start with canonical pointers

- [Repository agent contract — `AGENTS.md`](../../../AGENTS.md) — canonical
  mandatory rules, mandatory reading order, required agent plan, implementation
  rules, evidence ladder, required checks, PR response format, and definition
  of done.
- [Normative source ownership](../../NORMATIVE_SOURCES.md) — which ADR, spec,
  contract, compatibility record, or profile owns a subject.
- [LLM development guidance](../../LLM_DEVELOPMENT.md) — explanatory process
  explanation only; explicitly defers to `AGENTS.md` and
  `docs/NORMATIVE_SOURCES.md`.
- [Contributing](../../../CONTRIBUTING.md) — toolchain, platform expectations,
  PR, license, and required-check entrypoint.
- [Repository documentation map](../../README.md) — collection map and known
  documentation follow-ups.
- [Clean implementation](../../CLEAN_IMPLEMENTATION.md) and
  [provenance record format](../../PROVENANCE.md) — clean-input and
  metadata-only provenance obligations required by `AGENTS.md`.
- [Test strategy](../../TEST_STRATEGY.md) — evidence ladder and test layers.
- [ADR index](../../adr/README.md), [specification index](../../specs/index.md),
  and [contract governance](../../contracts/README.md) — load the owning
  decision/spec/contract only after establishing subject ownership.

## 2. Task sequence within the bound

1. Confirm the single issue, acceptance criteria, non-goals, selected
   product/deployment profile, authority mode, and evidence tier.
2. Complete the mandatory reading order in
   [`AGENTS.md`](../../../AGENTS.md) and record the required agent plan before
   editing code. For owner-directed Early Access work, also read the additional
   ADR-0191, ADR-0196, and SPEC-0052 sources named there.
3. Resolve conflicts using the canonical authority order in
   [`AGENTS.md`](../../../AGENTS.md); do not silently resolve a conflict, and
   do not use superseded ADR-0161.
4. Implement only the bounded issue, prove behavior with tests from the
   [test strategy](../../TEST_STRATEGY.md), and run the required completion
   checks from [`AGENTS.md`](../../../AGENTS.md):
   `cargo fmt --all -- --check`,
   `cargo clippy --workspace --all-targets --all-features -- -D warnings`, and
   `cargo test --workspace --all-features`, plus issue-specific checks.
5. Update owning contracts/traceability/evidence when behavior or claims
   change, and report the PR response fields, clean-implementation/provenance
   record, and exact evidence required by
   [`AGENTS.md`](../../../AGENTS.md). Use
   [maintainability governance](../../maintainability/README.md) and
   [governance/branch protection](../../maintainability/governance.md) when
   changing governance-sensitive areas; do not claim more than the evidence.

## 3. Prompt inputs and export boundaries

- [Active prompt sets](../../prompts/README.md) under `docs/prompts/` are
  process/implementation inputs, not public standalone architecture or LLM
  export payloads. Their prompt bodies are not normative authority and must
  not be exported as LLM documentation bodies or treated as public docs. In the
  static-site projection only the labeled prompt-set directory landing pages
  are published; prompt body pages are excluded from the staged site, built
  HTML, and search index.
- Accepted architecture and rules live only in accepted ADRs, normative specs,
  public contracts/protos, governed compatibility/product profiles, and
  machine-checked state records; link those sources instead of copying prompt
  text or summaries into authority.
- Do not expose secrets, tokens, private keys, connection information,
  user-data, unredacted provider payloads, chain-of-thought, or raw evidence in
  documentation, PRs, prompts, or artifacts.

## 4. Generated surfaces (DOCS.5)

DOCS.5 provides deterministic generated projections at the static-site root:
`/docs-index.json`, `/llms.txt`, and, when enabled by the allowlist manifest,
`/llms-full.txt`. They carry an explicit generated-projection non-authority
warning and canonical authorization pointers to `AGENTS.md` and
`docs/NORMATIVE_SOURCES.md`. The reviewed projection is committed under
`docs/generated/` and must not be hand-edited or treated as a second
authority. Generated outputs exclude `docs/prompts/**` bodies, evidence logs,
and forbidden content classes, and links are published as valid site paths.
Regenerate after metadata or allowlist changes with
`python3 scripts/docs/generate-exports.py --output-dir docs/generated`, and
verify with `python3 scripts/docs/generate-exports.py --check`. See
[generated exports and staging hook](../site.md#docs5-generated-exports-and-staging-hook).

# LLM-First Development Process

!!! note "Explanatory guidance — canonical rules live elsewhere"
    [`AGENTS.md`](../AGENTS.md) is the canonical mandatory agent contract,
    authority order, required agent plan, evidence/check requirement, and PR
    response format; [`docs/NORMATIVE_SOURCES.md`](NORMATIVE_SOURCES.md) maps
    subject authority. This page is explanatory process guidance and defers to
    those canonical sources, accepted ADRs/specs/contracts, and governed
    profile/claim records. If wording here differs, the canonical sources
    prevail; this page adds no mandatory rule.

## Principle

LLM agents are implementation workers operating inside explicit engineering controls. They may draft code, tests, docs, and issue plans. Humans retain responsibility for product scope, architecture, security, licensing, public contracts, releases, and acceptance.

## Agent roles

### Spec agent

- converts an approved product requirement into a normative spec;
- identifies public sources and uncertainties;
- records any public Go O3K paths and pinned commit used as a non-normative reference;
- writes acceptance criteria and negative cases;
- does not implement code in the same step.

### Implementation agent

- works from one approved issue and spec;
- adds failing tests;
- implements the smallest change;
- reports deviations and uncertainties.

### Test agent

- designs black-box, failure, property, and regression tests;
- avoids tests that merely mirror implementation structure;
- maintains compatibility evidence.

### Review agent

- checks issue scope, source provenance, contracts, state transitions, security, error handling, and tests;
- cannot approve its own implementation without human review for high-risk areas.

### Documentation agent

- updates user/operator documentation from accepted behavior and test evidence;
- never upgrades claims beyond measured results.

## Required issue fields

Every implementation issue must contain:

- context and user outcome;
- normative spec links;
- public source links;
- normative OpenStack sources and any non-normative reference inputs;
- in-scope and out-of-scope behavior;
- acceptance criteria;
- expected tests;
- observability requirements;
- security and recovery considerations;
- provenance constraints.

## Prompt discipline

Active prompt sets under [`docs/prompts/`](prompts/README.md) are
process/implementation inputs, not public standalone architecture, normative
authority, or LLM export payloads. Use them only as task inputs under
[`AGENTS.md`](../AGENTS.md) and link to accepted ADRs/specs/contracts instead
of treating prompt text as public documentation or an architecture source.

A coding prompt should include only:

- repository and issue;
- relevant committed specs/contracts;
- relevant public sources;
- exact acceptance criteria;
- commands to validate.

Do not paste private code or internal documents. Do not ask an agent to “implement OpenStack behavior” without naming the operation, version, fields, and tests.

## Context minimization

Agents should read the minimum necessary code after mandatory project documents. Large-context ingestion increases accidental coupling and weakens review. Prefer named files, interfaces, and tests.

The public Apache-2.0 Go O3K repository may be used for route inventory,
requirements mining, field discovery, failure/cleanup scenarios, operational
lessons, and black-box comparison. It is not normative. Agents must not
mechanically translate Go source, copy its architecture, or resolve a conflict
with an official OpenStack specification in favor of Go behavior. Any reused
code, test, or fixture requires pinned-commit provenance and Apache-2.0
copyright/NOTICE attribution.

## Evidence record

PRs must record:

- AI system/model when known;
- material prompts or task instructions;
- public sources used;
- public Go O3K commit and inspected paths, when applicable;
- copied/adapted artifact attribution, or an explicit statement that none was reused;
- tests executed;
- human reviewer decisions for architecture or security.

Do not store secrets or private content in prompt logs.

## Agent quality gates

An agent task is rejected when it:

- changes behavior without a spec/test;
- invents compatibility claims;
- copies non-public implementation details;
- adds a dependency without review;
- hides an error with retries or broad exception handling;
- uses `unwrap`, panic, or placeholder success in a production path;
- creates a fake provider that cannot model failure states;
- changes unrelated files;
- leaves undocumented generated artifacts.

## Recommended development loop

1. human approves issue and scope;
2. spec agent drafts or refines spec;
3. human accepts spec;
4. test agent adds executable expectations;
5. implementation agent makes them pass;
6. review agent checks architecture and failure behavior;
7. human reviews high-risk areas;
8. CI produces evidence;
9. documentation/compatibility matrix is updated;
10. PR merges.

## Related canonical sources

- [Repository agent contract](../AGENTS.md) — canonical mandatory contract
- [Normative source ownership](NORMATIVE_SOURCES.md) — subject authority map
- [Repository documentation map](README.md) — collection map and known follow-ups
- [Contributor journey](documentation/journeys/contribute.md) and
  [Service-developer journey](documentation/journeys/build-service.md) —
  task-oriented routes that also defer to canonical sources
- [Clean implementation](CLEAN_IMPLEMENTATION.md), [provenance](PROVENANCE.md),
  and [test strategy](TEST_STRATEGY.md)

## Governance policies

The following proposed policies define the controls for work that changes
public contracts, engineering decisions, toolchains, or evidence. They are
deliberately non-claiming: a policy requirement is not proof that its
automation or evidence artifact exists.

- [ADR-0154 — Engineering governance lifecycle](adr/ADR-0154-engineering-governance-lifecycle.md)
  defines decision status, supersession, fitness functions, and the human
  authority boundary.
- [SPEC-0017 — OpenAPI contract governance](specs/SPEC-0017-openapi-contract-governance.md)
  defines contract-first changes, OpenAPI 3.1.2 migration policy, semantic
  validation, and compatibility-diff gates.
- [SPEC-0018 — Toolchain and test-evidence governance](specs/SPEC-0018-toolchain-and-test-evidence-governance.md)
  defines reproducible toolchain records, evidence states, and fast/deep/
  protected/release tiers.

Agents must not describe a proposed policy as an accepted decision, or a
passing portable check as protected-host, measured, human-approved, or release
evidence. When a required artifact is absent, record `missing` and identify
the next executable acceptance check.

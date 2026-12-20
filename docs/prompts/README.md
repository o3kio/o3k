# Active prompt sets — process/implementation inputs

This directory contains active implementation prompt sets (`p12-iam/`, `p14/`,
`p15/`) referenced by the normative authority map. They are
process/implementation inputs, not public standalone architecture, normative
rules, or LLM export payloads. Prompt bodies must not be exported as LLM
documentation bodies or treated as public docs.

Canonical authority remains [`AGENTS.md`](../../AGENTS.md) and
[`docs/NORMATIVE_SOURCES.md`](../NORMATIVE_SOURCES.md); accepted ADRs, specs,
and public contracts under `docs/adr/`, `docs/specs/`, `contracts/`, `proto/`,
and governed profile/claim records own all architectural and compatibility
rules. A prompt is task input under that authority only; link to the owning
accepted source instead of restating a prompt as architecture.

## Static site projection

The offline static-site projection publishes only these labeled prompt-set
directory landing pages. Prompt body pages under `docs/prompts/` are excluded
from the staged site, built HTML, navigation, and search index rather than
being published as unlabeled public docs. Links from other staged pages to a
prompt body are rewritten in the staged copy to the owning prompt-set landing
page; repository sources stay unchanged. Read prompt bodies in the repository
checkout at their repository paths when actually executing the bounded task.

## Prompt directories

- [P12-IAM prompt set](p12-iam/) — production IAM, OIDC federation, and
  console identity implementation inputs.
- [P14 prompt set](p14/) — OpenStack adoption and migration v1 implementation
  inputs.
- [P15 prompt set](p15/) — scale and composition foundation implementation
  inputs.

See the [repository documentation map](../README.md) for discovery links and
known follow-ups, and the [Agent / LLM journey](../documentation/journeys/agent.md)
for the canonical pointer route.

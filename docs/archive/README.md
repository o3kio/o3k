# Historical documentation archive

Documents in this directory are retained for provenance, audit, and historical
context. They are **not** current authority and must not be used to justify a
current implementation, compatibility, deployment, or release claim. Use
[the documentation map](../README.md) and
[normative source ownership](../NORMATIVE_SOURCES.md) for current authority.

Current normative and governing sources remain outside this archive:
`docs/adr/`, `docs/specs/`, `contracts/`, `compatibility/`,
`docs/compatibility/` (including manifests and compatibility evidence JSON),
and `docs/decisions/`. The separate `docs/evidence/` collection remains in
place as preserved non-authoritative observations, plans, and reviews, not
current claim authority; its [boundary note](../evidence/README.md) records
scope, run-binding provenance where recorded, active-plan/review distinctions,
LLM-export and static-site raw-evidence exclusions, and discovery guidance
without claiming an exhaustive index (D12 follow-up owned by
[@senolcolak](https://github.com/senolcolak) and tracked by issue
[#1403](https://github.com/o3kio/o3k/issues/1403)). The
archive retains historical records that were superseded or completed,
including historical notes that happened to record evidence or audits;
archiving such a note does not mean the corresponding current normative record
or evidence directory was deleted or moved.

Two accepted PP.6 decision records originated under `docs/pp/` and were
temporarily listed under `docs/archive/pp/` during the initial documentation
cleanup. Because ADR-0189, SPEC-0050, and repository checks still treat them as
current accepted technical contract/decision records, they were relocated to
`docs/decisions/` without changing their normative or provenance content. Their
original `docs/pp/` paths, temporary archive paths, and current governed
locations are recorded below. No historical file was deleted by the
documentation cleanup. Relative links inside moved documents were updated to
keep local references working; original repository paths are recorded below for
traceability. Files moved as part of a directory keep the same relative path
under `archive/`.

## Contents

- [Prompt and phase records](prompts/) — historical implementation prompts and
  closure records (`P9`, `P11`, `NEXT_IMPLEMENTATION_PROMPTS`, and native API
  closure/discovery prompt sets).
- [Implementation notes and phase reports](notes/) — P12/P13 notes, evidence
  and audit notes, historical top-level compatibility, security-review
  checklist, release-tracker, libvirt packaging and OpenStack CLI testing
  notes, superseded security remediation records, and per-phase lab reports.
- [Historical plans](plan/) — superseded release/installer plans, earlier
  phase plans, and the real-Cinder goal record.
- [PP program records](pp/) — PP.4/PP.5/PP.6 execution plans, drafts, gap
  analyses, measurements, proposals, and working records. The accepted PP.6
  technical contract approval and decision packet are retained under
  [governed decision records](../decisions/README.md), not in this archive.
- [PP.0 baseline](pp0/) — historical PP.0 product baseline freeze record.
- [Reports](reports/) — earlier status and acceptance reports.
- [Proposals](proposals/) — historical amendment and topology proposals.
- [Issue notes](issues/) — old internal issue-note records; GitHub issues remain
  the live tracker.

## Governed records relocated out of the archive

These accepted records originated at top-level `docs/pp/` paths, were
temporarily placed under `docs/archive/pp/`, and then moved to a current
governed location because ADR/spec/check references treat them as current
authority for PP.6 decisions. Their original, temporary archive, and current
governed paths are recorded here for provenance:

| Original path | Temporary archive path | Current governed path |
| --- | --- | --- |
| `docs/pp/PP6_TECHNICAL_CONTRACT_APPROVAL.md` | `docs/archive/pp/PP6_TECHNICAL_CONTRACT_APPROVAL.md` | [../decisions/PP6_TECHNICAL_CONTRACT_APPROVAL.md](../decisions/PP6_TECHNICAL_CONTRACT_APPROVAL.md) |
| `docs/pp/PP6_BACKUP_RESTORE_DECISION_PACKET.md` | `docs/archive/pp/PP6_BACKUP_RESTORE_DECISION_PACKET.md` | [../decisions/PP6_BACKUP_RESTORE_DECISION_PACKET.md](../decisions/PP6_BACKUP_RESTORE_DECISION_PACKET.md) |

## Original path index

### Top-level notes and prompts

| Original path | Archived path |
| --- | --- |
| `docs/compatibility.md` | [notes/compatibility.md](notes/compatibility.md) |
| `docs/openstack-cli-testing.md` | [notes/openstack-cli-testing.md](notes/openstack-cli-testing.md) |
| `docs/packaging-libvirt.md` | [notes/packaging-libvirt.md](notes/packaging-libvirt.md) |
| `docs/release-tracker.md` | [notes/release-tracker.md](notes/release-tracker.md) |
| `docs/security-review-checklist.md` | [notes/security-review-checklist.md](notes/security-review-checklist.md) |
| `docs/NEXT_IMPLEMENTATION_PROMPTS.md` | [prompts/NEXT_IMPLEMENTATION_PROMPTS.md](prompts/NEXT_IMPLEMENTATION_PROMPTS.md) |
| `docs/P9_IMPLEMENTATION_PROMPT.md` | [prompts/P9_IMPLEMENTATION_PROMPT.md](prompts/P9_IMPLEMENTATION_PROMPT.md) |
| `docs/P11_IMPLEMENTATION_PROMPT.md` | [prompts/P11_IMPLEMENTATION_PROMPT.md](prompts/P11_IMPLEMENTATION_PROMPT.md) |
| `docs/P11_REALM_OVERLAY_IMPLEMENTATION_PROMPT.md` | [prompts/P11_REALM_OVERLAY_IMPLEMENTATION_PROMPT.md](prompts/P11_REALM_OVERLAY_IMPLEMENTATION_PROMPT.md) |
| `docs/P12_3_IMPLEMENTATION_NOTES.md` | [notes/P12_3_IMPLEMENTATION_NOTES.md](notes/P12_3_IMPLEMENTATION_NOTES.md) |
| `docs/P12_4_IMPLEMENTATION_NOTES.md` | [notes/P12_4_IMPLEMENTATION_NOTES.md](notes/P12_4_IMPLEMENTATION_NOTES.md) |
| `docs/P12_6_IMPLEMENTATION_NOTES.md` | [notes/P12_6_IMPLEMENTATION_NOTES.md](notes/P12_6_IMPLEMENTATION_NOTES.md) |
| `docs/P12_7_IMPLEMENTATION_NOTES.md` | [notes/P12_7_IMPLEMENTATION_NOTES.md](notes/P12_7_IMPLEMENTATION_NOTES.md) |
| `docs/P12_IAM_4_IMPLEMENTATION_NOTES.md` | [notes/P12_IAM_4_IMPLEMENTATION_NOTES.md](notes/P12_IAM_4_IMPLEMENTATION_NOTES.md) |
| `docs/P12_IAM_5_IMPLEMENTATION_NOTES.md` | [notes/P12_IAM_5_IMPLEMENTATION_NOTES.md](notes/P12_IAM_5_IMPLEMENTATION_NOTES.md) |
| `docs/P12_IAM_6_PUBLIC_CONTRACT_NOTES.md` | [notes/P12_IAM_6_PUBLIC_CONTRACT_NOTES.md](notes/P12_IAM_6_PUBLIC_CONTRACT_NOTES.md) |
| `docs/P12_IAM_7_REAL_IDP_EVIDENCE.md` | [notes/P12_IAM_7_REAL_IDP_EVIDENCE.md](notes/P12_IAM_7_REAL_IDP_EVIDENCE.md) |
| `docs/P13_IMPLEMENTATION_PLAN.md` | [notes/P13_IMPLEMENTATION_PLAN.md](notes/P13_IMPLEMENTATION_PLAN.md) |
| `docs/audit-b0-evidence.md` | [notes/audit-b0-evidence.md](notes/audit-b0-evidence.md) |
| `docs/audit-publication-inventory.md` | [notes/audit-publication-inventory.md](notes/audit-publication-inventory.md) |
| `docs/edge-fabric-v3-runtime.md` | [notes/edge-fabric-v3-runtime.md](notes/edge-fabric-v3-runtime.md) |
| `docs/external-cinder-goal-final-report.md` | [notes/external-cinder-goal-final-report.md](notes/external-cinder-goal-final-report.md) |
| `docs/external-cinder-goal-reconciliation.md` | [notes/external-cinder-goal-reconciliation.md](notes/external-cinder-goal-reconciliation.md) |
| `docs/p14-9c-real-lab.md` | [notes/p14-9c-real-lab.md](notes/p14-9c-real-lab.md) |
| `docs/quota-900-evidence.md` | [notes/quota-900-evidence.md](notes/quota-900-evidence.md) |
| `docs/security-remediation-matrix.md` | [notes/security-remediation-matrix.md](notes/security-remediation-matrix.md) |
| `docs/security-remediation-status.md` | [notes/security-remediation-status.md](notes/security-remediation-status.md) |
| `docs/tempest-gate-refactor-audit.md` | [notes/tempest-gate-refactor-audit.md](notes/tempest-gate-refactor-audit.md) |

### Directories moved intact

| Original path | Archived path |
| --- | --- |
| `docs/pp/` | [pp/](pp/) |
| `docs/pp0/` | [pp0/](pp0/) |
| `docs/reports/` | [reports/](reports/) |
| `docs/issues/` | [issues/](issues/) |
| `docs/proposals/` | [proposals/](proposals/) |
| `docs/prompts/native-api-closure/` | [prompts/native-api-closure/](prompts/native-api-closure/) |
| `docs/prompts/native-discovery/` | [prompts/native-discovery/](prompts/native-discovery/) |
| `docs/plan/real-gazpacho-cinder-goal/` | [plan/real-gazpacho-cinder-goal/](plan/real-gazpacho-cinder-goal/) |

### Historical files moved from `docs/operations/`

| Original path | Archived path |
| --- | --- |
| `docs/operations/pp4-one-line-demo.md` | [pp/pp4-one-line-demo.md](pp/pp4-one-line-demo.md) |
| `docs/operations/pp5-protected-harness-boundary.md` | [pp/pp5-protected-harness-boundary.md](pp/pp5-protected-harness-boundary.md) |

### Historical files moved from `docs/plan/`

| Original path | Archived path |
| --- | --- |
| `docs/plan/EDGE_FABRIC_MULTI_HOST_GATE_PLAN.md` | [plan/EDGE_FABRIC_MULTI_HOST_GATE_PLAN.md](plan/EDGE_FABRIC_MULTI_HOST_GATE_PLAN.md) |
| `docs/plan/a0-native-query-foundation-final.md` | [plan/a0-native-query-foundation-final.md](plan/a0-native-query-foundation-final.md) |
| `docs/plan/a1-native-read-runtime.md` | [plan/a1-native-read-runtime.md](plan/a1-native-read-runtime.md) |
| `docs/plan/alpha-2-release.md` | [plan/alpha-2-release.md](plan/alpha-2-release.md) |
| `docs/plan/fabric-v3-provider-key-binding-fix.md` | [plan/fabric-v3-provider-key-binding-fix.md](plan/fabric-v3-provider-key-binding-fix.md) |
| `docs/plan/one-line-installer.md` | [plan/one-line-installer.md](plan/one-line-installer.md) |
| `docs/plan/pp5-postgres-preflight-hardening.md` | [plan/pp5-postgres-preflight-hardening.md](plan/pp5-postgres-preflight-hardening.md) |
| `docs/plan/pp5-runner-isolation.md` | [plan/pp5-runner-isolation.md](plan/pp5-runner-isolation.md) |
| `docs/plan/pp6-restore-preflight.md` | [plan/pp6-restore-preflight.md](plan/pp6-restore-preflight.md) |
| `docs/plan/early-access-roadmap-reset.md` | [plan/early-access-roadmap-reset.md](plan/early-access-roadmap-reset.md) |

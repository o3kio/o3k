# Early Access roadmap traceability

Date: 2026-11-25
Authority: [ADR-0191](../adr/ADR-0191-owner-directed-early-access-adoption-and-installation-trust.md), as amended by [ADR-0196](../adr/ADR-0196-owner-directed-ea-security-review-gate-removal.md)
Acceptance contract: [SPEC-0052](../specs/SPEC-0052-early-access-profile-and-acceptance.md)
Adoption epic: [#1241](https://github.com/o3kio/o3k/issues/1241)
Status: issue transfer plan; no acceptance result is implied

This matrix replaces the PP.5/PP.6/PP.7 release dependency with the bounded EA
gate. It preserves the underlying issue status and existing evidence. “Pending”
and “not run” remain such until evidence is attached to the exact EA artifact.
Close PP parent issues only as `not_planned`/superseded after the EA epic and
this matrix are recorded; this is not certification. Do not close unresolved
defects to improve issue statistics.

## Parent issues

| Issue | Previous purpose/status | EA disposition | Follow-up and evidence treatment |
|---|---|---|---|
| #968 | Pilot decision; open, NO-GO due to C1 blocker #1225 and pending acceptance | Supersede as release root; replace with EA adoption epic | Preserve NO-GO history and outstanding evidence; no pilot/customer deployment before SPEC-0052 gate. |
| #974 | PP.5 production readiness; open, acceptance pending | Supersede as release prerequisite | Carry child work into EA blockers or future scalability; retain completed implementation and pending acceptance evidence. |
| #975 | PP.6 operational readiness; open/reopened | Supersede as release prerequisite | Carry recovery items to advanced DR and operational items to EA blockers/hardening; do not represent PP.6 certification. |
| #976 | PP.7 final certification; open | Supersede as mandatory release gate | S10/S20/K-min/K-full and comprehensive DR remain future milestones. Do not certify unrun suites. |

## PP.5 work

| Issue | Scope | Disposition |
|---|---|---|
| #1033, #1035 | Completed implementation children; parent acceptance remains pending | Preserve closed implementation state and evidence; exact-artifact/real-host acceptance remains an EA blocker only where it maps to SPEC-0052 checks. |
| #1036 | PostgreSQL failure behavior | EA release blocker: PostgreSQL 16 readiness/outage/restart and safe reconciliation. |
| #1037 | Five-host exact-artifact harness | Future scalability qualification. EA initially claims one to three hypervisors; five only after evidence and a separate owner claim decision. |
| #1038 | PP.5 failure/acceptance cases | Re-triage each extant failure against SPEC-0052. Critical security, data corruption, mandatory lifecycle, ownership, leak, foreign-state, or secret-redaction failures block EA; other PP-only failures move to their follow-up class. Keep defect issues open until resolved. |
| #1039 | S3/S10/S20/K-min/K-full scale/soak gates | Future scalability qualification; preserve runs/results and defer execution. |

## PP.6 work

| Issue | Scope | Disposition |
|---|---|---|
| #1084 | SQLite backup | Future operational hardening unless required by an existing advertised EA operation; EA rebuild guidance must make clear it does not recover controller/workload data. |
| #1085 | PostgreSQL backup/restore | Advanced disaster recovery; does not block EA clean rebuild, and no general DR claim is made. |
| #1086 | Restore activation/fencing | Advanced disaster recovery; C1 remains intact for recovery-qualified installs, while EA restore activation is rejected and that rejection is an EA blocker. |
| #1087 | PKI lifecycle | Basic TLS/agent identity validation and revocation/negative behavior are EA blockers; broader rotation/renewal lifecycle is future operational hardening. |
| #1088 | Diagnostics | Redacted, actionable operator diagnostics are an EA blocker; additional diagnostics are future operational hardening. |
| #1089 | Pressure/scale behavior | Future scalability qualification, except failures that violate an EA mandatory lifecycle or cause data/ownership/security harm. |
| #1098 | Upgrade/rollback | EA upgrade/rebuild policy and data-preservation guidance are blockers. General rollback/restore qualification is advanced disaster recovery or future operational hardening as scoped by the issue. |

Related existing work remains linked, not silently closed: #1225 (C1/pilot
blocker), #640 (rollback authority), and #944 (operator documentation) require
triage against ADR-0191/SPEC-0052. C1 recovery qualification remains a separate
supported path; an EA simplification must not weaken it.

## EA release blockers

The authoritative checklist is SPEC-0052 §8. At minimum, tracking must cover
the authenticated release artifact and manifest; fresh Ubuntu 24.04 install;
PostgreSQL 16 readiness; controller/compute health; single-host and
two-hypervisor VM lifecycle/placement (three-domain RC2 topology); tenant
network connectivity; storage create/attach/detach/delete;
restart/reconciliation; PostgreSQL outage/restart; host identity
join/drain/remove/re-enroll on an existing compute domain; IAM/TLS/agent
negative tests; EA recovery denial and C1 cross-profile preservation; zero
owned leaks and foreign mutations; redacted diagnostics; and tested clean
rebuild/data-protection guidance.

The RC2 acceptance record is
[`tests/ea-qualification/acceptance-matrix-rc2.json`](../../tests/ea-qualification/acceptance-matrix-rc2.json).
It records the owner-directed topology of three domains total (one active
controller plus two distinct compute hypervisors), a provisional/pending
candidate identity, status `NOT_RUN`, all sixteen SPEC-0052 §8 checks
`NOT_RUN`, authenticated-release acceptance not passed, and no owner GO
recorded. No historical development, RC1, or other-profile evidence is
promoted to RC2. The RC1 single-host attempt at
[`tests/ea-qualification/acceptance-matrix.json`](../../tests/ea-qualification/acceptance-matrix.json)
remains historical and unchanged.

Development-package evidence and authenticated-release acceptance are separate
columns. Development results below refer only to source
`8da98624539f734b1fa2b50b920f9ccae243df09`, tree
`a207d882af82d701ed2b9bc31aca3df823f81447`, and signed development archive
SHA-256
`784ee62898e57fe2d000802b4f93fef0cb12dcafd91aefcf5c8264c667a00293`. They do
not establish results for a newer source revision or for an authenticated
release. Retry10 was a successful one-host development run; retry12 on the same
artifact failed during authenticated compute join. The retry10 archive is
preserved at
`/home/ubuntu/o3k-cleanup-records/20261201/campaign-evidence/ea1280retry10-20261201/integrated-evidence.tar.gz`
(SHA-256
`fedc8b4dd88350b4e830ad74ce3a5a36b11b6ad028bc486212d3ce424d560edb`). Its
recorded run includes a CirrOS VM stop/start/reboot, native volume attach and
delete, and cleanup with no remaining domains or logical volumes. This is
historical development evidence for the pinned source only; it does not qualify
a newer source revision. The retry12 raw failure record is at
`/home/ubuntu/o3k-cleanup-records/20261201/campaign-evidence/ea1280retry12-20261201/failure-evidence/provider-registration-failure.txt`
(SHA-256
`7e92d2bbb84ffbe09ab5d08681f91d524783325a7d672ea94dfaf2aef109a5d4`).

`PASS`/`FAIL`/`NOT_RUN` in the development column describe the bounded evidence
available for that entire check; partial subchecks are explained in the notes.
`NO` means authenticated release acceptance has not passed. No authenticated
v0.4.1 release artifact has completed §8.

| SPEC-0052 §8 check | Development evidence | Authenticated release acceptance passed | Evidence and remaining gap |
|---|---|---:|---|
| 1. Release authentication/integrity | NOT_RUN | NO | Development admission verified the signed package and digest, but provenance/Sigstore, every executable, and changed-digest/wrong-identity/malformed-bundle rejection are not all evidenced. |
| 2. Fresh Ubuntu 24.04 installation | FAIL | NO | Retry10 succeeded and retry12 failed on the same development artifact. Five consecutive independent unattended installs after a correction have not run. |
| 3. PostgreSQL 16 readiness | NOT_RUN | NO | Retry12 installed PostgreSQL 16 and applied migrations; restart persistence, least privilege and unintended cluster/role mutation checks are incomplete. |
| 4. Services and canonical readiness | FAIL | NO | Retry12 started services and issued an enrollment identity, then authenticated join returned HTTP 409 on provider registration. |
| 5. Single-host VM lifecycle | PASS | NO | Retry10 archive records CirrOS stop/start/reboot on the pinned historical source. Not evidence for a newer candidate or authenticated release. |
| 6. Two-hypervisor placement (three-domain RC2 topology) | NOT_RUN | NO | No two-hypervisor RC2 qualification campaign; no three-hypervisor placement claim. |
| 7. Networking | NOT_RUN | NO | No source-current tenant isolation and connectivity campaign. |
| 8. Storage lifecycle | PASS | NO | Retry10 archive records native volume attach/delete and cleanup with no remaining logical volumes on the pinned historical source. Not evidence for a newer candidate or authenticated release. |
| 9. Restart/reconciliation | NOT_RUN | NO | No source-current controller/compute restart and reconciliation campaign. |
| 10. PostgreSQL outage/restart | NOT_RUN | NO | No EA-bound PostgreSQL outage campaign. |
| 11. Host identity lifecycle | NOT_RUN | NO | No qualified join/drain/remove/re-enroll campaign on an existing RC2 compute domain; no third VM or physical-host replacement claim. |
| 12. Negative security | NOT_RUN | NO | No complete IAM scope, TLS, agent identity/fencing, stale/revoked identity and secret-redaction campaign. |
| 13. Cross-profile security | NOT_RUN | NO | No complete EA recovery-denial and C1 non-admission/preservation campaign. |
| 14. Authority and leaks | NOT_RUN | NO | No complete success/failure/restart campaign proving zero O3K-owned leaks and zero foreign mutations. |
| 15. Diagnostics and docs | FAIL | NO | Retry10 `doctor` ran as `o3k` without installed endpoint configuration, defaulted to port 8080 instead of configured 18080, and could not read root-only admin credentials or access privileged libvirt/DHCP probes. `o3kd.env` also lacked the authorized-agent list. This historical retry10 development evidence remains historical for the pinned source only. The accepted 2026-12-13 installed-doctor database-profile handoff (`/etc/o3k/doctor-profile.json`, `o3k-doctor-profile-v1`) resolves the installed-doctor database-profile contract boundary within check 15 (implemented in PRs #1302/#1303/#1323); contract acceptance does not establish check-15 completion. Exact-candidate installed-doctor evidence remains NOT_RUN/absent, including positive/negative projection failure-path coverage. Online `o3k health --json` is a separate implemented read-only command; ADR-0192's online-health amendment is accepted for check 15 (owner acceptance 2026-12-24), but exact-candidate online-health evidence remains NOT_RUN/absent and does not establish check-15 completion. |
| 16. Rebuild and data protection | NOT_RUN | NO | No tested clean rebuild and workload-data protection guidance bound to the candidate. |

## Phase 0 owner decisions and supplemental records (#1241)

Owner-approved Phase 0 decisions for #1241 are recorded in
[`docs/decisions/EA_PHASE0_DECISIONS_1241.md`](../decisions/EA_PHASE0_DECISIONS_1241.md):
bounded compatibility-claim wording (no full parity or "100% OpenStack
compliant"), 4-host topology restricted to a supplemental test-lab target
(#1426; no advertised 4-host claim within the 1–3 hypervisor EA envelope), the
pinned unmodified Horizon witness as external release-adjacent evidence only
(#1427; not a Cloud Kernel dependency, not a 17th §8 check, and SPEC-0052
normative text unchanged), deferral of unmerged #1355/#1358 past EA, closed
#433 (claim validation via `python3 scripts/validate-profile-state.py`), and
ADR-0194 compute-role installer orchestration tracked in #1425.

The supplemental 4-domain matrix template
[`tests/ea-qualification/supplemental-matrix-4domain-template.json`](../../tests/ea-qualification/supplemental-matrix-4domain-template.json)
(`supplemental: true`, `advertised_claim: false`) keeps candidate identity
`PENDING` and every status `NOT_RUN`. It grants no PASS, closure, or support
claim; SPEC-0052 §8 and `acceptance-matrix-rc2.json` remain authoritative for
EA release acceptance.

## Adoption and follow-up milestones

1. **EA blockers:** implementation, authenticated artifact, bounded SPEC-0052
   acceptance, protected review/CI, owner GO. ADR-0196 removes the separate
   independent-security-review prerequisite without waiving technical checks.
2. **Known EA limitations:** single active controller, no HA/evacuation/live
   migration/enterprise SLA/general DR, initial 1–3 hosts, operator-managed
   infrastructure, replaceable non-critical workloads.
3. **Future operational hardening:** PKI lifecycle beyond the minimum EA
   identity checks, expanded diagnostics, backup/runbook improvements, upgrade
   reliability and support-process improvements.
4. **Future scalability qualification:** five-host evidence, S10/S20, K-min,
   K-full, capacity/endurance and wider deployment profiles.
5. **Advanced disaster recovery:** C1 restore activation/fencing, PostgreSQL
   restore and tenant workload recovery beyond clean rebuild.
6. **Future feature development:** customer-driven product capabilities that
   do not change or become unconditional prerequisites of the accepted EA
   profile; Araf tracks the accepted EA API baseline after its gate, with
   separate dashboard, Fabric, Volvisor, customer automation, diagnostics,
   recovery/scalability, and feature-request tracks.

## Governance actions

After the new adoption epic is created and this matrix is linked from it, the
PP parent issues may be closed with reason `not_planned` and an explicit comment
that they are superseded, not certified. A closure-guard workflow must not be
worked around; update it only through reviewed repository changes that encode
the new ADR-governed supersession semantics. Protect branch rules and keep
unresolved security findings visible.

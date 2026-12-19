# ADR-0189 — PP.6 control-plane backup and restore

Status: Accepted recovery technical contract; Early Access fresh-install trust is separately governed by ADR-0191
Date: 2026-10-15
Affected-services: cloud-kernel, deployment, identity, governance
Parent: PP.6 #975; general rollback/backup authority #640
Related: ADR-0163, ADR-0167, ADR-0182, ADR-0191, SPEC-0008, SPEC-0024, SPEC-0047, SPEC-0052

## Context

O3K has bounded local upgrade rollback support. The upgrade engine snapshots a
SQLite database with a WAL checkpoint and `VACUUM INTO`, captures selected
installation files and binaries, and records an upgrade rollback manifest.
This does not provide a portable backup/restore for a fresh control-plane host
or for the production-oriented PostgreSQL profile.

Accepted authorities already require SQLite backup/checkpoint/filesystem
constraints, PostgreSQL `pg_dump`/`psql`, and tested control-plane backup
including configuration/credentials/PKI and external-state boundaries
(SPEC-0024, ADR-0182 E2D-12). They do not define the backup artifact, how
secrets are protected, how a restored controller is fenced, or how partial
backup/restore operations recover.

## Decision

1. A PP.6 backup is a portable, versioned recovery artifact for authoritative
   O3K control-plane state and the minimum O3K-owned installation metadata
   needed to validate/restore that state. It is distinct from the local
   upgrade rollback chain and from tenant workload backup/DR.
2. A backup is valid only after its complete contents are staged, checked,
   authenticated, and atomically published as committed. A partial artifact is
   never discoverable as a successful backup.
3. Database snapshots use supported database-native consistency mechanisms:
   SQLite checkpoint plus `VACUUM INTO`; PostgreSQL consistent dump using the
   supported `pg_dump`/restore tooling. Cross-file configuration, release,
   identity, and trust material is captured at a coordinated control-plane
   quiescence point. That point accounts for API writes, background jobs,
   reconciliation/provider dispatch, in-flight Operations, and lease renewal,
   and binds each database/file member to one recorded consistency generation.
   The exact pause, drain, unknown-outcome, and resume protocol is a human
   decision. The consistency generation is artifact evidence only, not new
   canonical state or an authority. The mechanism must reuse accepted
   Operation/controller coordination or remain in the backup run context; it
   must not create a parallel lifecycle authority. Raw copying of a live
   database file is unsupported; backup fails if it cannot prove a common cut.
4. The manifest binds source O3K release/version and source SHA, deployment
   profile, store backend/version, schema version and migration identity,
   installation identity, snapshot method/time, inventory and digests for all
   artifact members, and the exact external-state exclusions.
5. Canonical database state is restored as one store image. It includes
   resources and durable Operations, Placement allocations/provider mappings,
   topology and BuildingBlocks, IAM/security scope, bootstrap/enrollment,
   audit and other durable kernel repositories. It does not include
   provider-owned VM disks, external storage payloads, or external-hosted
   service databases.
6. Secret-bearing material is never emitted in plaintext in artifacts,
   diagnostics, or evidence. Sensitive restore material uses an
   operator-managed encryption key whose recovery is outside the backup
   artifact. The artifact key-wrapping contract is specified in accepted D2;
   issuer-key recovery remains separately gated under D3. No encryption key is generated
   from a public installation identifier or stored beside the artifact. The
   authenticated metadata binds the canonical manifest, every payload
   ciphertext digest, encryption parameters, and format identity. Archive
   limits, supported entry types, and safe no-follow extraction rules must be
   chosen before implementation.
7. Restore targets a fresh O3K-owned installation/data target. Preflight
   validates artifact authenticity, compatibility, profile/backend/schema,
   destination ownership and emptiness before mutation. A foreign or nonempty
   target is rejected. Existing external provider state is not modified by
   restore.
8. Restore records durable phases and operation identity before side effects.
   If the operation is surfaced through the control plane, it uses the existing
   canonical Operation authority. Otherwise its protected journal is procedural
   recovery metadata only and cannot define cloud desired/observed state. After
   a crash, it observes target state and resumes safely or stops in an explicit
   recoverable failure state. It never blindly repeats a possibly completed
   destructive operation.
9. Before serving mutations or dispatching reconciliation after restore, the
   control plane must establish current controller ownership/fencing and
   prevent pre-restore leases/epochs from authorizing work. The exact identity
   preservation, epoch advancement, and activation procedure require human
   approval because existing authority does not define restore takeover.
10. Restore validates and exposes canonical state before reconciliation. Any
    provider action follows normal authorization, ownership, operation, and
    observe-before-retry contracts. Backup/restore creates no new resource,
    placement, topology, or lifecycle authority.

PostgreSQL database dumps do not by themselves define restoration of cluster
roles, passwords, or global privileges. Whether a minimal target role is
recreated from trusted installation configuration or by another allowlisted
mechanism requires security review; artifact-supplied global roles and
privileges must not be applied implicitly. PKI readiness is a hard activation
gate: restored database state remains inactive until the approved issuer/trust
recovery or re-enrollment path passes its checks.

## Scope

PP.6 profiles only: SQLite Demo/TestLab where retained and PostgreSQL
Small Edge production-oriented profile. Single-site recovery only. The design
does not introduce multi-region disaster recovery, HA, a stretched database,
or an external-service backup coordinator.

## Interface boundary

No native API is proposed. Existing conventions include the host-operator `o3k`
CLI (`o3k doctor`, `o3k upgrade`, `o3k rollback`) and internal store interfaces.
Whether PP.6 adds `o3k backup`/`o3k restore`, exact flags, confirmation,
machine-readable output, and restore activation controls is a human-reviewed
public CLI decision. No new API or CLI is part of this proposal's approved
surface.

## Consequences

- Upgrade rollback keeps its current bounded SQLite/local-host meaning and
  remains unchanged.
- SQLite and PostgreSQL get separately evidenced snapshot/restore paths under
  one manifest identity model.
- An O3K database backup does not restore tenant VM/storage bytes or an
  external-hosted service. Their independent restore and mapping consistency
  must be stated to the operator.
- If required encryption material or supported source version is unavailable,
  restore fails before target mutation.
- A restore that cannot prove fencing/ownership remains inactive and requires
  operator recovery; it must not claim readiness.

## Technical contract decision (2026-10-18)

Concrete implementation defaults for D2/D4/D7/D8/D9/D10/D12/D13, the
matching proposed schema fields, negative-test prototype results and the
single exact-revision technical decision request are consolidated in
[`PP6_TECHNICAL_CONTRACT_APPROVAL.md`](../archive/pp/PP6_TECHNICAL_CONTRACT_APPROVAL.md).
The named interim reviewer recorded `accepted` on #975, and approved PR #1156
at the exact submitted source revision above after the final signer-authorization
test update. The #975 tracking record identifies the accepted scope as the
technical conditions for ADR-0189, SPEC-0050 and the matching manifest schema
(D2/D4/D7/D8/D9/D10/D12/D13), with ADR-0190's PostgreSQL Option B / SQLite
Option A unchanged. This acceptance is non-independent under the interim
governance arrangement; no independent security review is claimed. The exact
technical acceptance does not accept later revisions, SPEC-0051, runtime
correctness, release readiness, or production evidence.

Amendments A1–A9 (2026-10-16) to the D1–D13 recommendations are listed
in [the decision packet](../archive/pp/PP6_BACKUP_RESTORE_DECISION_PACKET.md#proposed-amendments-2026-10-16).
Architecture proposal acceptance is recorded below. The interim
non-independent review arrangement is accepted under ADR-0190. The dated
architecture and governance records below preserve their historical state;
the exact-revision technical decision and protected integration were completed
later as recorded above and below.

### Review amendments (2026-10-17)

[Review comment 6239123579](https://github.com/o3kio/o3k/issues/975#issuecomment-6239123579)
expressly records recommendations, not architecture or independent security
acceptance. The existing packet incorporates the following proposal changes,
subsequently accepted by architecture at the revision recorded below.
The interim non-independent security/technical review route is accepted
under ADR-0190, subject to durable decision linkage and protected integration.
The following D1–D13/A1–A9 entries record the proposal and review state before
the 2026-10-18 technical decision. Where they say a technical detail was
pending, that statement is historical; the accepted exact-revision contract
and remaining runtime evidence are recorded separately below.
The accepted exact-revision contract records the following defaults and
conditions. Implementation must satisfy them; acceptance does not waive
unresolved measurements, capabilities or evidence:

- **D2 (proposed amendment after ADR-0190 decision):** PostgreSQL 16 uses
  bounded online signing only for authenticated backup artifacts belonging to
  the configured site/profile. That signing authority cannot authorize
  restore, fencing, restore-journal transitions, or controller activation.
  Offline recovery-key custody and restore-journal signing authority remain
  separate. SQLite small-edge/TestLab retains Option A (operator-assisted
  offline artifact signing) where supported. This records the selected
  operational mode at that earlier review stage. The concrete signer boundary,
  request authentication, replay control, key custody, trust provisioning,
  rotation, revocation, recovery, failure behavior and negative-test contract
  were subsequently accepted at the exact revision recorded above. Record protected
  custody details outside this ADR; do not publish secret material or
  sensitive storage locations here.
- **D4:** every O3K process opening the store, including CLI and maintenance
  paths, must honor the same startup/store-access lock. The existing storage
  execution lock is not this invariant. Stopping local daemons and taking a
  local lock is insufficient for PostgreSQL: preventing O3K writer-role login
  and proving no writer sessions remain, including remote controllers and
  Unix-socket reconnects, are mandatory before capture. The exact HBA admission
  barrier rejects all local connections after one already-open control session
  verifies/clears existing sessions; before dump begins, that control session
  must be gone and only the designated remote read-only dump session may exist.
- **D7:** recommend independently administered Redfish/BMC power-off, with
  per-site TLS trust, source serial binding, at most five-minute evidence age
  and a fresh authenticated observation before activation. The D2 offline
  Ed25519 journal/evidence key signs the record; the target recovery verifier
  uses its separately installed public trust anchor. Evidence collection must
  be independent of the source host. Demo/TestLab without independent fencing
  is limited to capture/verify; fresh-host activation is unsupported. D3 issuer
  replacement and old-source credential rejection at every verifier, plus
  target-only PostgreSQL writer access, are lasting activation gates in
  addition to independent source exclusion. Neither a signature nor lease
  expiry substitutes for that exclusion.
- **D8/A6:** recommend an `o3k:o3k` owner-only recovery directory (0700; files
  0600), consistent with the packaged service identity, on verified local
  ext4. Use distinct target-reservation and startup/store-access locks; retain
  reservation through commit and require a reviewed continuous startup-lock
  handoff to the intended controller before `STARTED`. Forward journal records
  require offline signing, including reconciliation and commit while the
  controller runs: roughly ten signing round-trips. Separate unsigned failure
  markers may only deny progress. They cannot modify the signed chain or
  authorize mutation, activation, recovery, discard or reuse. When safe marker
  persistence is impossible, preserve prior signed state and pending intent,
  report failure and require inspection. Signing does not defend the target
  database against a target-root attacker. Exact handoff, signing/transfer,
  filesystem versions and recovery authority remain PENDING.
- **D9/A7:** retain the proposed 4 GiB aggregate plaintext bound and raise the
  reservation cap to **9 GiB**, so `max(2 × measured source bytes + 1 GiB,
  6 GiB)` can reserve 9 GiB at that bound. Never truncate the reservation. The
  1 GiB per-member cap applies to the whole SQLite snapshot and the whole
  PostgreSQL custom dump. Representative peak-space measurements remain
  PENDING; these proposed numbers are not measured acceptance evidence.
- **D10:** validate the complete unfiltered `pg_restore --list` inventory
  before executing archive SQL, classifying all expected object/data entries
  and explicitly allowlisted tool-generated entries under a version-pinned
  mapping to the migration inventory. Then independently validate the restored
  catalog, definitions and privileges. A matching TOC name does not prove a
  function, trigger or default expression is safe; the exact-release
  pre-execution definition policy, grants and inventory revision remain
  PENDING. Unknown entries must be rejected, not silently filtered out.
- **D12/A8:** require the approved host-local `o3k` CLI and #944 runbook for
  operational recovery. The exact command names, flags, exit codes and
  no-HTTP-API boundary are accepted in SPEC-0050 and the technical contract
  approval record. Their implementation and exact-release runbook verification
  remain necessary before operational recovery claims.

ADR-0190's accepted interim governance decision names `senolcolak` as human
architecture and security/technical reviewer and risk owner for the bounded
PP.6 profiles through 2026-11-30 or the PP.6 final decision, whichever occurs
first. This review is explicitly non-independent and accepts the residual risk
that one reviewer can miss a defect. The exact decision is recorded in
[ADR-0190](ADR-0190-pp6-interim-single-maintainer-review-gate.md); each
contract decision must cite its exact reviewed revision and identify its
conditions. This governance decision does not accept this ADR, SPEC-0050,
SPEC-0051, the schema, or runtime behavior. ADR-0099 release-level human review
remains applicable.

### Architecture decision recorded (2026-10-17)

- **Authority:** senolcolak.
- **Decision:** architecture proposal **ACCEPTED**, including the stated
  conditions, for the amended D1–D13/A1–A9 packet, this ADR and SPEC-0050 at
  `610f914b4c25112f67798402db8b83c9caf0cf55`.
- **Decision evidence:** [explicit “accept” comment 6239984922](https://github.com/o3kio/o3k/issues/975#issuecomment-6239984922),
  responding to [exact-revision request 6239743723](https://github.com/o3kio/o3k/issues/975#issuecomment-6239743723).
  The [separate PR review](https://github.com/o3kio/o3k/pull/1143#pullrequestreview-5559773466)
  pins that reviewed source; PR approval alone is not contract acceptance.
- **Remaining conditions:** the decision supplies no missing custody/tool/deadline
  values (D2), startup-handoff contract (D8), deployment-specific BMC capability
  and authority (D7), measured artifact/staging evidence (D9), PostgreSQL
  grants/inventory/definition policy (D10), or operator interface/runbook (D12).
  Existing D4 exclusion and evidence requirements remain mandatory. Unresolved
  values, capabilities and evidence require explicit applicable reviewer
  resolution; none may be invented by implementation.
- **Independent security:** not performed or claimed. A bounded,
  non-independent interim review route is recorded under ADR-0190. No
  independent security review is claimed. The later exact-revision technical
  decision and integration are recorded above.
- **Normative status:** this ADR, SPEC-0050 and the matching artifact schema's
  technical contract are accepted at
  `9ce23ff81218e8e35d917ef6ee4478ae69e8f28e`. The exact accepted technical
  conditions are the D2/D4/D7/D8/D9/D10/D12/D13 package; implementation must
  produce its own executable evidence. This does not accept SPEC-0051 or
  subsequent changes to these contracts.

### Interim governance and signing-mode decision (2026-10-18)

The authorized human accepted the bounded interim, non-independent
single-maintainer review arrangement and selected PostgreSQL Option B and
SQLite Option A where supported under ADR-0190, against exact revision
`d62853bed83b7d5e1b63118a2d17bd48dac2e2aa`. The PostgreSQL online signing
authority is limited to authenticated backup artifacts for the configured
site/profile; it cannot authorize restore, fencing, restore-journal
transitions, or controller activation. Offline recovery and restore-journal
authority remain separate. See the [ADR-0190 decision
record](ADR-0190-pp6-interim-single-maintainer-review-gate.md#human-decision-recorded-2026-10-18).

This decision selected the signing mode and its authority limit. The later
technical decision above accepts the specified signer contract and tests only
at its exact revision. Concrete implementation correctness, key custody
operations, PostgreSQL real-backend evidence, protected integration, and all
release-level review requirements remain in force.

### Accepted amendment A10 isolated inactive materialization

Accepted for implementation/testing by owner decision [6423776117](https://github.com/o3kio/o3k/issues/1086#issuecomment-6423776117), reviewing PR #1176 head `b69b6b9b8abe913f1da4639cadb6df29509d4cde`, merged as `ca8fe3033ace09cf7b7a43286522dbd3e6ad326a`. This is not runtime, installed, production, or final PP.6 certification; the interim review was explicitly non-independent.

The proposal adds a signed, non-activating materialization branch for
virtualized PostgreSQL `o3k-small-edge-v1` under an explicitly selected
release-signed installation policy. It distinguishes isolated restoration of
control-plane data from authorized controller activation:

- the accepted annotated sequence and all D7 fencing, D3 issuer-replacement,
  D4 exclusive-access and D8 handoff gates are unchanged for activation;
- `INACTIVE_VERIFIED` means only that materialization and verification passed;
  it is not `COMMITTED`, cannot transition to `STARTED` or any other activation
  phase, and grants no controller, API, lease, provider or external-resource
  authority;
- physical small-edge and SQLite Demo/TestLab are outside this amendment;
- a target left inactive may be activated only by a separately accepted
  procedure with fresh independent fencing, fresh validation and invalidation
  of restored credentials and leases.
- D12 keeps its existing `o3k restore resume --operation-id UUID
  --confirm-artifact SHA256` command, confirmation mechanism and exit codes.
  Resume revalidates and observes the exact bound target. The target must be
  empty before its first mutation; after mutation, resume may continue only
  from state attributable to the same operation, artifact and reservation.
  Foreign or conflicting state is quarantined, and an unknown non-idempotent
  operation is never blindly repeated. Fresh D7 evidence remains mandatory for the existing activation
  branch. It is not required for the signed A10 inactive branch, whose
  release-signed installation policy and journal branch prohibit activation.

The exact transitions, signing bindings, mandatory safeguards, crash
classifications, profile restrictions, backward-compatibility rules and
residual risks are specified in
[SPEC-0050 §7.1](../specs/SPEC-0050-pp6-control-plane-backup-restore.md#71-accepted-amendment-a10-isolated-inactive-materialization).
The corresponding D12 resume distinction is specified in
[SPEC-0050 §8](../specs/SPEC-0050-pp6-control-plane-backup-restore.md#8-operator-interface).
The owner decision authorizes implementation and testing of this branch; it
does not certify implementation correctness, installed recovery, production
readiness, independent qualification, source takeover, or activation. Existing
D7-first activation gates remain unchanged.

### Accepted amendment C1 — durable recovery designation and installed journal trust

The accepted C1 amendment defines an installation-bound
recovery designation discoverable independently of optional `restore.json`, and
the installed journal/evidence signer and revocation distribution needed to
authenticate the chain. The corresponding proposal is
[SPEC-0050 §7.2](../specs/SPEC-0050-pp6-control-plane-backup-restore.md#72-accepted-amendment-c1-durable-recovery-designation-and-installed-journal-trust).

The accepted contract defines an RFC 8785 canonical Ed25519-signed
`o3k-installation-policy-v1` document, with its fixed discovery path, allowed
format, and verification key authenticated by the release-signed release
manifest. Monotonic policy revisions link to the prior digest, including
signing-key rotation. The policy binds recovery state to the installation and
target device/inode. It authenticates an initial
`NEVER_RECOVERED` state and requires an atomic `RECOVERY_DESIGNATED` transition
before the first restore mutation. The signed installation-state record has a
monotonic sequence and prior-record digest; installation-policy revisions are
also monotonic and linked, so prefix changes or release updates cannot silently
rebind or roll back recovery identity. Startup discovers that state from the
installation-authenticated stable O3K state root rather than `restore.json` or
an installation-prefix-derived path. Missing, unreadable, replaced, stale,
conflicting, expired, or revoked state denies startup. Only an offline-signed
`RELEASED` disposition bound to the terminal journal and authenticated evidence
can explicitly release quarantine. An authenticated `NEVER_RECOVERED`
installation has no journal or journal-trust dependency; designated or
previously recovered installations require current installed trust. `o3kd`
remains a read-only consumer, and the existing lifetime store-access lock
remains in force. To preserve D8's journal controls while preventing the
service identity from rolling back a valid `RECOVERY_DESIGNATED` state, C1
separates the two paths. The root-owned recovery-state directory is readable
by the `o3k` group but not writable by the service (`0750`, `root:o3k`; state
files `0640`, `root:o3k`) on verified local ext4. The D8 journal remains in a
separate `o3k:o3k` directory (`0700`) with `0600` journal, pending-request,
marker, and lock files on verified local ext4. Both paths use no-follow and
exclusive-create semantics with owner, mode, device, and inode revalidation;
atomic replacements retain the applicable D8 fsync/rename sequence. The
installation policy binds both paths and their device/inode identities. Any
signed alternate path must meet the exact controls for its respective role and
remain separated from the target and installation prefix. Filesystem write
access alone does not confer designation or quarantine-transition authority;
the proposed signature and actor restrictions still apply.

The proposal also defines separate offline journal and evidence trust
purposes, signer certificates scoped to exact site/installation/profile/
backend, signed revocation distribution with durable anti-rollback sequence
and digest, freshness/expiry, and offline rotation/compromise recovery. It
keeps artifact, decryption, journal, evidence, and release keys separate and
keeps all private offline keys out of `o3kd`.

The proposed certificate and revocation formats, signature envelopes, and
90-day certificate lifetime, 24-hour revocation refresh, and 30-day signer
overlap are new protocol/provisioning decisions that require explicit
acceptance or amendment. For the current packaged `o3k-small-edge-v1` profile,
privileged target-root attackers are outside the recovery security claim
without a qualified independent rollback-resistant anchor. C1 does not
authorize journal phases after `PREFLIGHTED`; those require the separately
accepted A10/journal-v2 contract. Trust-root rotation requires a monotonic,
prior-digest-linked policy revision from the separate installation-policy
authority; compromise of that authority requires independent release-path
re-provisioning.

Local files and signatures do not defend against a privileged target-root
attacker able to replace all local state or the binary. If that attacker is in
scope, an independently trusted rollback-resistant external anchor and
startup verifier are required; without one, the threat is explicitly out of
scope. This is a procedural recovery safeguard, not canonical Cloud Kernel
state or a second controller authority.

The owner decision authorizes C1 implementation and testing. It does not accept
A10 or authorize target mutation by itself, and it does not certify runtime,
installed, production, or independent-security evidence. Journal v1 remains
non-activating, and no v1 chain may be upgraded in place.

### Accepted amendment C1.1 — authenticated installation-policy/trust re-anchor and journal checkpoint

Accepted for implementation/testing on 2026-10-27 by owner decision
[6440284521](https://github.com/o3kio/o3k/issues/1086#issuecomment-6440284521),
reviewing PR #1187 head `df52e28471fee99b09807135a3823c6f8bd5326e`, merged as
`4d9d5108f4995b270144c3b29ad54704a62e61c8`. This is owner-directed,
non-independent architecture/technical acceptance under ADR-0190, not runtime,
installed, production, or independent-security qualification. It changes no
accepted C1 or A10 technical parameter.

Conflict and selected option. Accepted C1 authenticates every historical
journal/state signature against the installed, current signer certificate and
current signed revocation state, with old/new signer overlap of at most 30
days, so a retired root can no longer verify history unless it stays in the
live TCB. Historical policy-chain verification (Option B) would keep retired
roots in the live TCB, needs unbounded retention/expiry exceptions, and still
needs a sealing re-anchor; the smaller, safer explicit re-anchor (Option A)
is selected. The full design is specified in
[SPEC-0050 §7.3](../specs/SPEC-0050-pp6-control-plane-backup-restore.md#73-accepted-amendment-c11-authenticated-installation-policytrust-re-anchor-and-journal-checkpoint).

Design summary. The frozen v1 policy/state/trust/journal formats and the
accepted A10 journal-v2 are unchanged; three RFC 8785 canonical Ed25519
formats are added with strict envelopes and exact SHA-256 byte digests:
`o3k-installation-reanchor-v1` (R), `o3k-restore-journal-checkpoint-v1` (C),
and `o3k-recovery-revalidation-v1` (compromise recovery only).

R is a distinct record kind in the same installation-state sequence chain, not
an installation-state-v1 disposition and not a phase transition, signed only
by the release-manifest-authenticated installation-policy authority; it amends
C1's "every later state record journal-signed" uniformity only by
distinguishing disposition records from the re-anchor kind. R binds preserved
state, sequence = prior+1, prior-record digest, old/new policy revisions and
digests, old/new trust bundle digests, old/new per-purpose revocation
high-waters (root ID, sequence, document digest), the checkpoint digest (null
only for `NEVER_RECOVERED`), the compromise revalidation digest (null for
routine), preserved operation/artifact/recovery-directory identity for
`RECOVERY_DESIGNATED`, and the same identity plus terminal journal hash and
terminal evidence digest for `RELEASED`, target device/inode, and the signer
manifest digest. The new
policy prior-links the old policy and preserves installation/site/target
identity; same-sequence same-digest replay is idempotent, same-sequence
different-digest is equivocation, and lower/stale is rejected.

C is signed by the new offline journal authority under the new current
trust. C1.1 authorizes checkpoints for journal v1 only; checkpointing an
accepted A10 journal-v2 chain is not designed here and requires separate
acceptance. C is not a phase, occupies the next journal sequence with
`prior_record_digest` equal to the old journal tip, and binds the prior
checkpoint digest when any,
the prior state tip S0 (not R, avoiding circles), the old journal tip, journal
directory path/device/inode, operation/artifact, the unchanged phase, old/new
journal certificate key IDs and serials, old/new revocation high-waters,
`rotation_reason` = `routine`/`compromise`, and the revalidation evidence
digest on compromise. R binds digest(C); C never binds digest(R). Immutable C
is published before R and alone grants no authority; future records chain
after C. After R+C, older signatures are audit-only, carried by the
authenticated tips, while current-era records verify individually under
current trust; during the at-most-30-day overlap the old era is cross-checked
directly where possible and retired signers grant no new authorization. This
bounded attestation replaces historical per-signature verification and is an
explicit human security decision.

`NEVER_RECOVERED` requires R only; `RECOVERY_DESIGNATED` and `RELEASED` require
R+C. The installation-state lifecycle remains exactly those three values —
C1.1 adds no `QUARANTINED` state — and rotation during quarantine preserves
the applicable one of the three plus all journal quarantine phases and
unsigned denial markers byte-for-byte, while an ambiguous migrated state
without an authenticated old generation cannot rotate and first needs an
authenticated disposition. Preserved disposition, operation, artifact, target,
recovery directory and terminal evidence are unchanged, and no new
`NEVER_RECOVERED`/`RELEASED` self-transition is introduced. Routine rotation
requires outgoing trust fully verified, fresh and unrevoked at quiescence;
compromise rotation starts with an offline-root-signed revocation/high-water
increase, stays quarantined, and revokes the old root by a revocation signed
by the new trust root authenticated by the new policy — blocking new old-root
authorization without retroactively rewriting durable history, which is
carried only by a routine C or by a compromise C plus its revalidation
evidence. A compromise C requires the signed `o3k-recovery-revalidation-v1`
evidence under the new recovery-evidence authority with a unique 256-bit
nonce, an accepted 300-second validity, denial on clock rollback or
unavailability, and `custody_record_digest` plus a 2-of-3
`recovery_quorum_event_id`; it authorizes exactly one R/C pair through a
durable consumption record binding the evidence digest and the exact R and C
digests, written before acceptance and marked consumed only after full
authenticated publication, with byte-identical resume allowed and any second
or different use rejected; R and C name the evidence digest and the evidence
names only the prior tips it reviewed, so no circular digest bindings arise.
Missing, stale, wrong-scope or insufficient-custody evidence fails closed,
and revalidation never authorizes a phase change, `RELEASED` or activation.
Revocation high-waters are monotonic only within a root, with root changes
bound explicitly. Rotation quiesces all store openers with the existing
`StoreAccessLock` and forbids unsigned or in-flight signing requests before
tip observation; it may run during quarantine but cannot alter its
disposition, and `o3kd` stays read-only. R/C signing requests use the
accepted offline ceremony with fresh 256-bit request nonces, exact-byte retry
only, and a new nonce for an already requested record denied as a fork.
Publication is crash-safe (stage under distinct staged names, then publish
fixed policy, policy high-water {revision, digest}, fixed trust, trust
high-water {bundle digest, per-root revocation sequence and digest}, current
journal tip C, current state R, and re-read the whole generation, with
same-directory temp+fsync+rename+fsync+readback every step); partial
generations deny startup, the root installer resumes only the exact signed
R/C forward, and old trust retires only after full durable observation.
Pre-C1.1 verifiers reject unknown R/C records and deny startup, so rotation
happens only after every verifier supports C1.1, including R-only
`NEVER_RECOVERED` rotation. Rotation is a root-authorized installer operation
outside the accepted §8 recovery CLI; C1.1 accepts no new CLI. Filesystem
controls are unchanged, and rotation alone never clears quarantine, consumes
nonces, grants sessions/leases/provider dispatch/API listener/activation, or
changes D3/D4/D7/D8/A10. Acceptance requires future negative evidence:
replayed or reused single-use revalidation, equal-sequence R/C equivocation, a
crash at every publication step with exact-forward resume only,
byte-for-byte marker preservation, old-verifier denial, stale trust, and no
activation.

Owner decision
[6440284521](https://github.com/o3kio/o3k/issues/1086#issuecomment-6440284521)
explicitly accepted the policy-authority-only R signer; the
new-journal-authority C; current-era plus authenticated-tip verification
replacing every-historical-signature verification under current trust; the
compromise revalidation authority, custody/quorum binding, and 300-second
evidence validity; and quiescence/rotation during quarantine. This acceptance
covers implementation/testing only and leaves all runtime and production
evidence gates in force.

### Decisions to record

The following numbered list is the earlier proposal checklist, retained as
history. The exact technical decision accepted D2/D4/D7/D8/D9/D10/D12/D13 as
specified in the linked decision package. It does not approve additional
restore behavior or later contract/schema changes; fresh-host activation and
release evidence remain separately gated.

1. manifest identity, canonical state inventory, consistency boundary, and
   format evolution;
2. PostgreSQL snapshot/restore tooling and ownership/role requirements;
3. encryption, signing/authentication, trust anchors, secret and issuer-key
   recovery/custody;
4. installation identity and controller identity behavior on fresh-host
   restore;
5. stale lease/fencing invalidation and the gate before first reconciliation;
6. crash-safe phases, retries, target ownership/emptiness and foreign-state
   rejection;
7. whether to add a host-operator CLI and its confirmation/output contract.
8. quiescence generation and how API writes, background work, provider
   dispatch, in-flight Operations, and leases are paused, drained, or
   classified;
9. PostgreSQL role/privilege restoration and least-privilege target creation;
10. restore-journal protection, exclusive target reservation, and crash
    recovery after ambiguous filesystem/database outcomes;
11. installation/site identity preservation or regeneration, controller
    credential replacement, and out-of-band fencing of any surviving source
    controller;
12. archive member/count/size/path-depth limits and authenticated payload
    encoding details;
13. failure recovery after controller startup, including stopping/fencing
    dispatch and resolving in-flight canonical Operations without treating an
    already activated target as a pre-activation quarantine.

### Proposed amendment A10.1 — versioned signed installation policy

**Status: proposed for an owner-directed decision; not accepted normative
authority.** The accepted A10 contract requires a release-signed installation
policy to select its inactive branch and bind deployment, while frozen C1
`o3k-installation-policy-v1` has neither a deployment field nor A10 branch
selection. A10 journal-v2 therefore cannot obtain this authority from the
accepted v1 schema. SPEC-0050 §7.4 proposes the smallest versioned correction:
freeze v1, add a release-manifest-authenticated
`o3k-installation-policy-v2` for only virtualized PostgreSQL 16
`o3k-small-edge-v1`, and require an explicit `inactive-materialization-only`
authorization with full recovery-state and protected-journal identity.

The proposal selects a new signed policy format over a separately signed
selection extension because the authenticated installation-state chain selects
the format, while the release manifest authorizes each supported
format/path/signer; one exact policy digest remains the A10 authority. It adds
a migration event to the existing installation-state sequence with exact
prior/new policy and release bindings, preserves recovery state, continues
policy anti-rollback across formats, makes old verifiers fail closed, and
prohibits downgrade rollback. Existing v1 installations remain supported
without A10. Active journal-v2 chains cannot rotate policy or be checkpointed
under C1.1. Migration holds the existing D8 guard, quiesces consumers, stages
the v2-capable verifier before the state-chain format switch, and retains
startup exclusion through authenticated readback.

The proposal creates no runtime authority and authorizes no database or
restore-target mutation. It has not been accepted by the prior A10, C1, or
C1.1 decisions; the owner must record ACCEPT / AMEND / REJECT against the
exact reviewed PR head. ADR-0190's non-independent single-maintainer review
disclosure remains explicit; GitHub review/merge alone is not normative
acceptance.

## Historical architecture-proposal worksheet (2026-10-17)

This worksheet preserves the review state before the technical decision. Its
"Approval still required" cells are historical for the D2/D4/D7/D8/D9/D10/D12/D13
technical fields later accepted at the exact revision above; those fields are
defined by `PP6_TECHNICAL_CONTRACT_APPROVAL.md`. Questions outside that accepted
scope, plus implementation and release evidence, remain gated. This worksheet
does not authorize additional runtime behavior.

| Decision | Recommended bounded choice | Approval still required |
| --- | --- | --- |
| PostgreSQL snapshot format and restore privilege policy | PostgreSQL 16 `pg_dump` custom format (`-Fc`) as one opaque regular-file member; restore with the matching supported `pg_restore` into a newly provisioned empty O3K database. The approved invocation must use `--exit-on-error`, `--no-owner`, and `--no-acl`, or a reviewed equivalent that demonstrably enforces the ownership/ACL policy; if the tool cannot enforce it, fail before mutation. Restore only with an installation-provisioned, least-privilege database role and an approved extension/object allowlist. A known partial restore error before `STARTED` enters `FAILED_RECOVERABLE`; an unknown outcome enters `QUARANTINED`. The target stays inactive in both cases. It is discarded/recreated or recovered only by an approved idempotent path. Activate only after complete restore, integrity, privilege, and migration validation. Do not use `PGDATA` copies or cluster-wide `pg_dumpall`. | Confirm tool/version policy, extension/object allowlist, database ownership, exact role privileges, and least-privilege target-role provisioning. Artifact data must not mutate roles, passwords, tablespaces, ownership, or ACLs beyond approved object policy. |
| SQLite snapshot primitive | Reuse `SqliteStore::backup_to_file` and its `VACUUM INTO` behavior after the accepted SQLite WAL/checkpoint and consistency boundary has been proven. | Confirm the operation can be coordinated with config, bootstrap/trust material, API writes, workers, provider dispatch, and lease activity; the existing store primitive alone is not that barrier. |
| Public operator surface | Keep the first implementation slice internal, with no CLI or API addition. Revisit an `o3k` operator command only under a reviewed interface contract. | No public command, flags, confirmation behavior, or output format is accepted by this proposal. |
| Signing and encryption | Review the selected mode: bounded online artifact signing for PostgreSQL only, restricted to authenticated backup artifacts for configured site/profile; Option A offline artifact signing for SQLite small-edge/TestLab where supported. Keep recovery and restore-journal authority offline and separate from the online signer. | Accept the concrete signer boundary, authentication and replay protections, cryptographic profile, trust provisioning, custody, tool versions, rotation/revocation, recovery, failure behavior and tests. ADR-0190 selects modes but supplies none of these implementation values. The release Ed25519 key is not a backup key. |
| Restore activation | Review D3/D7 independent Redfish/BMC exclusion plus issuer replacement, rejection of old-source credentials, fresh target epoch and target-only PostgreSQL writer access. Never restore lease ownership as active. | Accept the profile restriction without BMC, exact evidence custody/verifier and deployment capability, PKI readiness and first reconciliation gate. |
| Restore journal and target reservation | Review D8 service-user ownership, offline signed transitions and separate denial-only failure markers. Keep target reservation distinct from startup exclusion through commit. | Accept exact path, filesystem, signing/transfer and controlled startup handoff, stale-operation recovery authority and unknown-outcome handling. |
| Outer artifact and limits | Review D9/A7 regular-file allowlist with no outer compression, 1 GiB member/4 GiB aggregate bounds and the full staging formula with a 9 GiB reservation cap. Authenticate before extraction or mutation. | Accept only after representative member/artifact/peak-space measurements; reject unsupported entries and never truncate the computed reservation. |

The technical conditions in this worksheet were accepted at
`9ce23ff81218e8e35d917ef6ee4478ae69e8f28e`; the acceptance does not prove their
implementation. #1084 may implement the accepted SQLite artifact and operator
contract. Each implementation slice must provide failure-first tests and its
required evidence. No PostgreSQL production or fresh-host activation claim
follows from this contract decision.

## Evidence required before claiming PP.6 support

See [PP.6 gap analysis and executable plan](../archive/pp/PP6_GAP_ANALYSIS.md) and
[SPEC-0050](../specs/SPEC-0050-pp6-control-plane-backup-restore.md). This
proposal is architecture intent, not runtime evidence.

## Amendment — profile scope after the Early Access decision (2026-11-25)

ADR-0191 establishes a separate `o3k-early-access-v1` profile with
installation-local trust for explicitly authenticated fresh installs. This
ADR continues to govern only the `recovery-qualified-v1` installation
authority and advanced backup/restore/recovery design. Its offline recovery
signers, custody requirements, journal authority, restore designation,
activation, fencing and evidence requirements do not gate ordinary EA fresh
installation because those recovery operations are unavailable in EA.

This amendment does not weaken any C1 rule for an existing recovery-qualified
installation and does not authorize EA restore activation. A C1 state problem
is a fail-closed recovery condition, never an EA selection signal. The
installation-profile transition and anti-downgrade requirements are defined
by ADR-0191 and SPEC-0052. PP.6 implementation/evidence work is transferred
to the advanced disaster-recovery milestone; no PP.6 test result is changed
by this roadmap decision.

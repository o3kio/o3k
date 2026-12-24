# SPEC-0052 — O3K Early Access profile and acceptance

Status: Accepted owner-directed profile contract; implementation and release evidence remain gated (independent-review prerequisite removed by ADR-0196)
Authority: [ADR-0191](../adr/ADR-0191-owner-directed-early-access-adoption-and-installation-trust.md), as amended by [ADR-0192](../adr/ADR-0192-proposed-spec-0052-online-health-amendment.md) for §8 check 15 online-health evidence and by [ADR-0196](../adr/ADR-0196-owner-directed-ea-security-review-gate-removal.md)
Date: 2026-11-25
Release target: `v0.4.1` (subject to versioning conventions and protected release workflow)
Parent: new Early Access adoption epic replacing the PP release dependency

## 1. Purpose and claim boundary

This specification defines a bounded O3K Core Early Access deployment and its
minimum evidence gate. Early Access is availability for selected adopters,
development/test use, and replaceable non-critical semi-production workloads.
It is not general availability, full production certification, or blanket
OpenStack parity.

The profile is not supported for customer deployment until every blocker in
§8 passes against the exact authenticated release artifact and an owner records
GO. Repository tests, simulated providers, an earlier release, a source build,
or another profile do not substitute for real-host evidence.

## 2. Deployment profile

| Dimension | Initial supported value |
|---|---|
| Product profile | `o3k-early-access-v1` |
| OS | Ubuntu 24.04 LTS, x86_64 |
| Controller | Single active controller |
| Database | PostgreSQL 16, operator-managed or explicitly installed/configured by the EA installer |
| Compute | KVM/libvirt |
| Hypervisors | One to three initially; five only after new evidence and owner decision |
| Interfaces | Native O3K CLI and API; existing advertised operations only |
| Capabilities | Normal supported compute, storage, networking, IAM, and canonical resource lifecycle |
| Operator | Customer/operator-managed infrastructure and access |
| Workloads | Development, test, and selected replaceable non-critical semi-production workloads |

The control plane must not treat PostgreSQL, the hypervisor, or a provider as
canonical cloud-resource authority. Existing Cloud Kernel and execution
boundaries remain normative.

The installed workflow currently enrolls the local compute agent. It does not
provide the authenticated remote enrollment path required to qualify placement
across remote hypervisors and host identity lifecycle. The remote join example
in the operator guide is not evidence that the controller exposes an accepted
secure issuance/listener flow. ADR-0194 and its API schema therefore remain an
EA implementation dependency. Remote enrollment must remain disabled and
unadvertised until its contract is accepted, implemented, and qualified.

### Owner-directed RC2 topology amendment (2026-12-13)

The project owner directs RC2 qualification to use three domains total: one
active controller and two distinct compute hypervisors. This narrows only §8
checks 6 and 11. Check 6 proves authenticated placement across both eligible
compute hypervisors; it makes no three-hypervisor placement claim. Check 11
proves drain, removal, fencing, and re-enrollment of a compute identity on one
of those two domains using a new agent ID, epoch, certificate, and provider
identity. It does not claim replacement of a third VM or physical host. The
profile's broader one-to-three-hypervisor deployment limit remains unchanged.
Expanding either acceptance check beyond this RC2 topology requires a later
protected SPEC-0052 amendment and its own installed evidence.

Explicitly unsupported claims and behaviors include HA, multiple active
controllers, automatic evacuation, live migration, enterprise SLA, general
disaster recovery, tested restoration of tenant workload bytes, arbitrary
1–20-host support, five-host support before its gate, and broad OpenStack
parity.

## 3. Release artifact and command

The public release contains prebuilt binaries and a small installer. Target
hosts do not compile O3K. Before extracting or executing bundled payloads, the
installer authenticates the exact release artifact through the release
verification contract: signed digest, Sigstore identity/transparency proof,
SBOM, provenance, manifest, executable hashes, safe archive structure, and
binary-set consistency.

The operator-facing command for an accepted release is:

```sh
curl -fsSL https://github.com/o3kio/o3k/releases/download/v0.4.1/install.sh | sudo sh -
```

The published wrapper is version-pinned. It must reject unsupported hosts,
ambiguous pre-existing state, signature/provenance/manifest mismatch, partial
installation, foreign PostgreSQL state that it cannot safely adopt, failed
migrations, and health/readiness timeout with deterministic messages. Cleanup
may remove only resources created by the current install transaction and must
preserve foreign state and operator workload data.

An install supports a documented explicit profile selection. It cannot infer
Early Access from missing C1 files or a bypass flag. Once installed, normal
daemon/host restarts use the local installation authority and must not request
a new manual signature ceremony.

## 4. Installation identity and security modes

### 4.1 Exclusive release selection

Authenticated release metadata selects exactly one tuple:

```text
early-access-v1 / installation-local
recovery-qualified-v1 / C1 project-policy authority
```

Unknown values, missing values, duplicate selectors, ambiguous fields, or
authority/profile mismatch fail closed. The profile and authority are also
bound in the durable root-owned installation identity and trusted runtime
configuration. Runtime startup verifies the exact release identity, profile,
authority, backend, canonical installation/site identity, and state root
before accepting API traffic or dispatching reconciliation/provider work.

### 4.2 EA fresh-install admission

EA admission requires an explicit authenticated EA release and a fresh target.
The installer generates a unique canonical installation/site ID and
installation-local trust with a cryptographically secure random source. Trust
material is not derived from public identity, is not included in release
artifacts, is not readable by unprivileged users, and is bound to the profile,
backend, release identity, and installation directories. Publication uses
atomic no-follow file operations, restrictive ownership/modes, and the
existing install ledger/ownership model.

The local authority verifies the installation identity/profile and local
EA-specific integrity records. It never signs recovery designation,
restore-activation, recovery-journal, reanchor, release, or cross-installation
authority. Compromise of the host root remains in the host's trust domain;
this local trust is not a remote custodian or hardware-root guarantee.

### 4.3 Anti-downgrade and ambiguous state

EA admission is permanently refused when any evidence of an existing C1 or
prior O3K installation is present, including valid, missing, partial,
malformed, corrupt, unreadable, copied, or mismatched C1 state. Inputs include
the release manifest, C1 policy/state/trust paths, recovery-state/journal
directories, durable profile marker, installation ledger, existing data root,
and service/configuration footprint. A failed read is not equivalent to
absence. The checks run before mutation and fail closed on races/concurrent
installers.

EA and C1 cannot transition in place. A recovery target cannot be admitted as a
fresh EA install. Copied state fails installation/site identity and
filesystem-object binding. The supported recovery boundary is clean rebuild
with explicit operator data preservation; it does not recover controller
state or external workload data.

No local software can distinguish a deliberately erased entire host from a
never-installed host without an external or hardware monotonic authority. The
supported guarantee is therefore enforced by refusing ordinary installer
cleanup/reinstall when durable state or installation footprints exist, and by
requiring an explicit documented destructive rebuild that retains no claim of
recovery. This limitation must be explained to operators and reviewed before
release.

### 4.4 Recovery denial on EA

Advanced restore designation, restore activation, recovery journal transitions,
reanchor, and recovery-qualified CLI commands are unavailable in EA. The
runtime returns stable unsupported-profile errors before any target/provider
mutation. Missing/corrupt EA trust fails closed; it never falls through to C1
or another mode. Existing C1 startup/recovery behavior remains unchanged.

## 5. Bootstrap and services

After artifact authentication, the installer must:

1. validate Ubuntu 24.04, architecture, KVM/libvirt capability and disk/resource prerequisites before mutation;
2. safely install/configure PostgreSQL 16 without overwriting foreign clusters or roles;
3. configure a least-privilege O3K database role/database, apply supported migrations, and verify PostgreSQL readiness;
4. establish local installation identity/trust and TLS/IAM material under existing ownership and secret-handling contracts;
5. enable the existing control-plane and compute services;
6. perform canonical `o3k init` and authenticated `o3k join` using existing topology, Placement, BuildingBlock, and agent identity authorities;
7. wait for controller, compute-agent and canonical cloud readiness; report the actionable failing component without exposing credentials;
8. preserve installation identity and credentials on idempotent rerun and ordinary service/host restart.

No installer-generated substitute topology, fake readiness, separate resource
store, or source compilation is allowed. Failure cleanup removes only resources
created by the attempted transaction, retains durable ownership records needed
for safe retry, and does not delete tenant data or foreign PostgreSQL state.

## 6. Supported lifecycle and operator data boundary

The profile includes only lifecycle operations already implemented and
advertised by the accepted compatibility/product manifests. Protected actions
continue to use O3K IAM/AuthContext, resource ownership, authorization,
Operations/idempotency, audit, scheduling, and reconciliation. Providers never
authorize callers or allocate public O3K IDs.

For the bounded EA profile, deleting a server that has any attached native
volume in `in_use` state is rejected with the existing conflict response before
server, attachment, or volume state is mutated. The response must not expose
cross-project resource existence. The server remains active and the same
attachment and volume remain observable; the operator must detach the volume
before deleting the server. This is an explicit, profile-scoped Nova v2.1
deviation recorded as `server-delete-while-volume-attached` in
`compatibility/openstack-targets.yaml`. It does not change delete behavior for
servers without attached native volumes.

Guest disks and external storage payloads are outside the O3K control-plane
database. The install guide must require operators to protect workload data
using the backend's own supported procedures. A clean rebuild must explicitly
preserve/reconcile external data mappings only under the existing authority
model; the guide must not imply that reinstall restores workloads.

## 7. Governance and issue classification

The Early Access adoption epic replaces #968 as the release-governance root.
Every former PP requirement is mapped to exactly one current disposition:

- **EA release blocker** — required to admit customer workloads under this profile;
- **Known EA limitation** — behavior intentionally unsupported and documented;
- **Future operational hardening** — valuable operational improvement not required by the bounded initial profile;
- **Future scalability qualification** — additional host-count, soak, capacity or K-min/K-full evidence;
- **Advanced disaster recovery** — backup/restore activation, fencing and workload recovery beyond clean rebuild;
- **Future feature development** — product capability not required for the accepted EA baseline.

Transfer preserves issue implementation, evidence, status, owner, and blocker
relationships. No issue closure changes evidence state. Defects remain open
until fixed; parent PP issues close as superseded with `not_planned` only after
the new epic and traceability matrix are recorded.

## 8. Bounded Early Access acceptance gate

All checks below are mandatory and bind the exact release version, source SHA,
artifact digest, SBOM/provenance/signature identity, installer digest, host,
profile, database and test harness. Evidence must be redacted and replayable.

1. **Release authentication:** verify release signature/provenance/Sigstore, manifest, bundle and each executable; reject changed digest, wrong identity and malformed bundle.
2. **Fresh install:** install on clean Ubuntu 24.04 from the authenticated public artifact without target source compilation.
3. **PostgreSQL:** prove PostgreSQL 16 readiness, least-privilege role, migrations, restart persistence and no unintended cluster/role mutation.
4. **Services:** prove controller, compute service, agent identity and canonical readiness. For remote enrollment, verify the controller and root issuer receive the same canonical installation data root from protected installation-managed configuration, derive the same installation/site identity, and fail closed on missing or divergent configuration. Verify the issuer journal remains in its separate root-only state directory.
5. **Single-host VM lifecycle:** tenant create, boot, connectivity, stop/start/reboot, reject server deletion while a native volume is attached without mutating server/attachment/volume state, then detach, delete and canonical cleanup.
6. **Two-hypervisor placement (three-domain RC2 topology):** repeat lifecycle and prove placement across both enrolled compute hypervisors. Enrollment uses only the accepted authenticated remote-host contract; prove exact installation/site, agent ID, epoch, CSR, certificate, and fresh inventory bindings on each host. A host is excluded from scheduling until its durable join result and Placement provider are committed; pending, draining, revoked, stale, or unknown identities must never be candidates, including after controller restart. This check does not claim placement across three hypervisors. The five-host claim remains deferred until separately qualified.
7. **Networking:** tenant isolation and required east-west/external connectivity; prove teardown and no foreign network mutation.
8. **Storage:** on a fresh EA install, prove the installer initialized the explicitly selected dedicated blank disk under the accepted transaction contract. Exercise storage creation, attachment, in-guest filesystem/data-path checks, reject server deletion while the native volume is attached and prove unchanged attached state, then detach, verify data, delete and prove zero owned-resource leaks. Preserve all foreign or ambiguous disk/LVM state across rejection and recovery tests.
9. **Restart/reconciliation:** controller and compute restarts converge without duplicates or manual signing.
10. **Database outage:** PostgreSQL outage/restart produces bounded failure, resumes safely, and reconciles without state corruption or duplication.
11. **Host identity lifecycle:** use the accepted authenticated enrollment contract to join, drain, and remove one compute identity, then re-enroll that domain with a replacement identity. Drain must durably disable scheduling and report resident workload, volume, and attachment blockers; removal is permitted only after blockers are terminal and must revoke the old identity, project its provider to `Deleted`, and retain an audit tombstone. Re-enrollment must use a new agent ID, epoch, certificate, and provider identity, and cannot become `Ready` while the old identity is unfenced. Replays and crash/unknown outcomes must converge by durable operation identity. Prove stale identity/epoch/certificate rejection, no unsafe evacuation or live migration assumption, no duplicate provider, and no foreign-state deletion. This RC2 check proves identity replacement on the existing domain; it does not claim replacement of a third VM or physical host.
12. **Negative security:** use two independently provisioned projects and principals through a supported IAM operator workflow to prove cross-project isolation, project-scope denial, TLS validation, agent identity/fencing, supported credential-disable/membership-removal behavior, stale agent fencing, and secret redaction. Do not create test identities directly in the database or use authentication bypasses. Immediate revocation of an already-issued token is not claimed unless an accepted IAM contract explicitly adds it.
13. **Cross-profile security:** EA restore/activation rejection; missing/altered/corrupt/copied C1 inputs never admit EA; copied recovery state and unsupported profile transitions reject before mutation; C1 recovery tests still pass.
14. **Authority/leaks:** zero O3K-owned resource leaks and zero foreign-state mutations across success, failure, restart and cleanup scenarios.
15. **Diagnostics/docs:** operator can diagnose failures from redacted diagnostics without source access; docs accurately state profile, limits, security and escalation path. Online operator diagnostics must satisfy the accepted ADR-0192 §8.15 contract below and record exact-artifact `o3k health --json` evidence including source, artifact digest, endpoint configuration, sanitized JSON result and exit status.
16. **Rebuild/data protection:** documented, tested clean rebuild; external workload-data protection and recovery limitations explicit; no implication that rebuild restores tenant data.

Any unresolved critical security defect, data corruption, mandatory lifecycle
failure, loss/duplication of canonical identity, provider mutation before
authorization, owned-resource leak, foreign-state mutation, or secret leak is
NO-GO. Tests that cannot run remain `NOT_RUN`; evidence from one host-count or
profile does not establish another.

## 9. Release publication

Release title: **O3K v0.4.1 — Early Access**. The release page, artifact and
docs must distinguish Early Access from GA and full production certification.
Publication requires:

- all §8 evidence passing on the exact signed artifact;
- protected PR review and required CI;
- explicit owner GO and protected release workflow;
- immutable v0.4.0 artifact and test-only declaration unchanged.

No customer deployment is authorized before this gate. A missing testbed or
artifact is a blocker, not a waiver.

## 10. Required operator/customer material

Publish an installation guide, supported profile, supported workload types,
known limitations, security model, upgrade and rebuild policy, workload-data
protection requirements, onboarding checklist, issue-reporting process, and
maintainer support process. Include explicit statements that EA has no HA,
automatic evacuation, live migration, enterprise SLA, or general DR.

## 11. Future milestone boundaries

- Scalability qualification: S10, S20, K-min, K-full and any five-host expansion.
- Operational hardening: broader upgrade/rollback, diagnostics, metrics and
  pressure matrices.
- Advanced DR: authenticated backup/restore, restore fencing/activation, PKI
  recovery/rotation, external workload-data coordination.
- Feature tracks after EA baseline: Araf dashboard, Fabric integration,
  Volvisor integration, deployment automation, diagnostics, customer features.

These are not unconditional dependencies of a supported EA release. The owner
may prioritize them without changing the existing profile unless a new
accepted ADR or profile amendment makes them mandatory.
### Installer-managed fresh native storage

The owner accepted ADR-0193 and ADR-0194 on 2026-12-12 for #1241.
ADR-0196 removes their separate independent architecture/security-review
prerequisite. Protected integration, required CI, and installed acceptance
evidence remain activation gates. Owner acceptance grants no installed
evidence credit or release approval.

For fresh EA installation, the operator explicitly selects one dedicated
blank whole disk. The authenticated installer, and only the installer,
initializes its PV, VG, and thin pool under a durable transaction bound to the
artifact digest, installation identity, canonical disk path, stable udev
`ID_SERIAL` or `ID_WWN`, and expected VG/pool names. The transaction records
phase and native LVM PV/VG/thin-pool UUIDs before permitting each subsequent
publication step. Native LVM CLI UUIDs use seven base-62 groups
(`6-4-4-4-4-4-6`, alphabet `0-9a-zA-Z!#`); RFC-4122 UUIDs are invalid here.

Every disk and LVM inspection must distinguish a successful empty result from
command failure. Unreadable, failed, malformed, duplicate, foreign, or
ambiguous state fails closed. Continuation requires exact artifact,
installation, disk, stable identity, name, phase, UUID, and membership matches.
The new VG must contain only the selected PV, and the expected LV must be its
sole thin pool. Mutations never use force to overwrite existing state. Unknown
mutation outcomes stop without cleanup or automatic recovery. Arbitrary
pre-existing VG adoption remains unsupported; the only recovery for state
that cannot be proven exact is a documented clean disposable rebuild after
external data is preserved.

The qualification helper proves the domain UUID and guest disk mapping against
the campaign ownership record, verifies artifact admission and blank-disk
state, then passes the selected device to the installer. It performs no LVM
mutation. This decision does not alter C1, non-EA profiles, storage
executor authority, or the EA topology. Protected CI and real-host
install/continuation/foreign-state evidence remain release gates.

### ADR-0193 acceptance detail: storage transaction and negative tests

The owner has directed installer-managed native storage to be an EA
requirement. ADR-0193 requires the installer to bind the
explicitly selected whole disk by canonical path, opened device identity,
`dev_t`, sysfs identity, and a unique stable serial/WWN; serialize O3K
installer transactions; recheck identity immediately before every mutation;
and record durable mutation intent before invoking LVM. PV, VG, and thin-pool
ownership must be proven by the durable transaction, exact device binding,
native UUIDs, expected type/name/sole membership, and transaction tags. Tags
alone never authorize adoption.

Unknown outcomes and crash recovery begin with read-only observation. Recovery
may continue only from one exact transaction-owned state; it never blindly
reissues a possibly completed mutation. Foreign, partial, duplicated,
unreadable, or ambiguous state is preserved and blocks progress. Ordinary
installation has no destructive cleanup path. A separate disposable rebuild
may destroy only fully proven objects from this exact transaction after
explicit confirmation of the canonical device identity; it cannot erase
foreign or uncertain storage, and no force-overwrite option is permitted.

Protected acceptance requires executable negative coverage for device
replacement and duplicate/missing stable identity, concurrent installers and
external mutation races, foreign partitions/signatures/mounts/swap/holders/PV
and VG/LV state, transaction-tag/UUID/name/type/membership mismatch, process
termination and unknown outcomes at every mutation and journal boundary, and
destructive rebuild rejection of foreign or ambiguous objects. Tests must
assert no mutation on rejection and no force options. Stateful command-boundary
fakes must model partial effects; real-host evidence must show restart
continuation and foreign-state preservation on a disposable device.

The acceptance artifact must also prove that the transaction lock and all
transaction/intent/phase/audit records reside under the root-only
`<config>/storage/.transaction` directory, while the non-secret scope
projection remains in its sibling storage directory. The transaction lock is
installation-scoped, root-owned, bounded, and never auto-broken; concurrent
O3K installers receive a busy result without mutation. Transaction and intent
records must be flushed to stable storage before the next external mutation.
The evidence must include the exact command/output fixtures accepted as a
successful empty inspection and show that every error, timeout, malformed
record, duplicate, or unknown result fails closed.

Any disposable rebuild evidence must include an audit record containing the
canonical path, `dev_t`, sysfs identity, stable serial/WWN, transaction ID, and
all object UUIDs. The test must prove that rebuild commands target only those
proven transaction-owned objects and reject whole-disk wipes, wildcard or
name-only selection, force flags, foreign objects, and ambiguous ownership.
The ordinary installer path must have no rebuild capability.

The accepted storage contract must define the installer-to-provider handoff:
an atomically published non-secret `o3k-storage-scope-v1` record, owned by
`root:o3k` with mode `0640`, binds the
installation/site, artifact, canonical device identity, PV/VG/thin-pool UUIDs,
names/types, sole-membership relations, and existing O3K ownership markers.
The provider must verify the record and existing marker binding at startup and
re-verify exact read-only PV/VG/LV identity and membership before each inspect
or mutation. Missing, stale, malformed, unreadable, mismatched, or ambiguous
records fail closed before mutation. The record is a local configuration
handoff and introduces no new network, environment, command-line, or secret
delivery channel. Credential and ownership-key files remain root-only. An
installed-account regression must read and validate the projection as `o3k`,
reject root-only or malformed projections, reject symlink replacement and
group/world-writable parent directories, and prove no privilege expansion is
needed. Provider reads must use a regular non-symlink open (`O_NOFOLLOW` or
equivalent), bounded schema input, and pre/post device/inode/owner/mode/size
consistency checks. The authority boundary and failure-category mapping must
be reviewed in the protected PR and validated by tests before activation.

The installer must use a root-owned mode-`0700` dedicated
transaction directory at `<config>/storage/.transaction` and one stable
regular root-owned mode-`0600` lock file at
`<config>/storage/.transaction/o3k-storage-transaction.lock`, opened without
following symlinks. The parent `<config>/storage` directory that contains the
non-secret provider projection remains root-owned and traversable/readable by
`o3k`; the projection is never placed inside `.transaction`. During the first
authenticated fresh initialization only, create `.transaction` with a
directory-relative no-symlink operation, root ownership, and mode `0700`, then
flush its parent directory before creating the lock; an existing
`.transaction` with any other type, owner, or mode fails closed. Create the lock
atomically with root-only `O_CREAT|O_EXCL` after validating the parent,
then `fsync` the lock and containing directory before admitting transaction
state or any external mutation; once a transaction or ownership record exists,
a missing, replaced,
non-regular, or permission-invalid lock fails closed. A user-writable parent
always fails closed. Open each parent component as a directory without
following symlinks, verify root ownership and non-group/world-writable mode,
and hold the validated directory descriptor while opening the lock so a path
swap cannot redirect lock acquisition. Acquire a non-blocking advisory
exclusive `flock`, held across recheck, mutation, and post-mutation observation.
The kernel releases it on process exit or reboot; persistent transaction state
is observed before safe continuation, and no stale-lock deletion, blind retry,
or destructive action is authorized. Flush intent and phase records with file
and directory `fsync` before mutation. Each recovery record must carry the
same transaction identity, a strictly monotonic phase, and a unique attempt
ID; phase regression, duplicate attempt, or identity mismatch fails closed.
Accept only the strict successful-empty
forms and native LVM UUID grammar defined by ADR-0193 §3.2; all other reports
fail closed. Disposable rebuild requires the typed root-only
`o3k-disposable-rebuild-v1` confirmation, complete ownership proof, duplicate
confirmation, expiry, and audit digest, and is unreachable from install/retry.

Executable acceptance must cover lock races, lock symlink/replacement and
user-writable-parent rejection, stale reboot state, fsync fault
boundaries, every rejected output/UUID form, duplicate or extra LVM rows,
unknown outcomes before/after each mutation, and typed rebuild rejection of
foreign/ambiguous/wildcard/force targets. Evidence maps to SPEC-0052 checks 3,
14, and 16 and records the exact candidate/artifact identity. These are
owner-accepted minimums subject to protected integration and executable
acceptance evidence.

### ADR-0194 EA dependency decision

The existing supported installer enrollment is local to the installed host.
It does not satisfy mandatory two-hypervisor placement or remote host-identity
lifecycle. Therefore remote enrollment remains required for this SPEC-0052
scope. ADR-0194
defines credential issuance
and delivery, listener enablement and TLS/mTLS, server-derived installation
authority, durable attempt/grant/provider transactions, replay behavior,
unknown outcomes, crash recovery, credential/certificate expiry and rotation,
safe errors and audit, and executable independent-host qualification.
The root issuer must have its own root-owned durable transactional SQLite
journal and exact-attempt status operation. Initialize it exactly once under
authenticated installation authority before enabling remote enrollment. Bind
its immutable identity to the installation and site in root-protected
installation state and validate that identity on every open. The journal binds
the installation/site/agent/epoch/CSR,
CA and signing-key identity, serial, result, lifecycle, expiry, and audit
metadata; it persists intent before signing and the certificate result before
exposing it. Equivalent retries recover the exact result, conflicting requests
reject before signing, and unknown outcomes are observed before continuation.
The serial is durably reserved with the intent before signing. A failure before
intent persistence leaves no attempt and permits a normal retry. Once intent is
committed, any outcome without a completed result remains unresolved and must
not be signed again; preserve it and fail closed if exact safe continuation
cannot be proven. An authorized controller retry resends the exact grant and
CSR through the existing signing interface, whose issuer-side journal lookup
must happen under the issuer lock before signing. It returns an exact completed
result or fails closed on unresolved intent. The controller does not receive
the root-only status operation. That separate local operation exposes bounded
metadata without certificate PEM to root operators. A completed result is
replayed exactly after a lost response, including after CA rotation or
signing-key retirement. Unresolved attempts are preserved. The EA issuer has
no automatic journal pruning: retain all entries
for the installation lifetime and permit cleanup only during explicit
installation teardown after enrollment authority retirement. EA evidence must
exercise every issuer crash window, concurrent and conflicting attempts,
journal failure/corruption, serial uniqueness, CA rotation/key retirement,
retention, revocation, and stale identity fencing. The issuer status interface
is root-only and returns bounded metadata without certificate PEM; it is local,
not an HTTP or controller/issuer-socket operation. The controller never
receives the CA key and no issuer socket is remotely exposed. SQLite is the
minimal EA journal, using the reviewed repository persistence conventions.
The journal database, parent directory, and SQLite sidecars are root-owned
(directory mode `0700`, files mode `0600`). Reject symlinks, unsafe ownership or
modes, and unexpected journal file identity. SQLite commits must be durable and
writes serialized across issuer processes, with database-enforced unique
grant-to-attempt and serial bindings. Missing, copied, replaced, truncated,
reset, mismatched, corrupt, or unavailable journal state is an ambiguous 503,
never an empty healthy journal; do not recreate it, reset history, reuse a
serial, or sign after ambiguous loss. Root-only diagnostics identify the exact
attempt and bounded lifecycle metadata without exposing PEM or credentials.
The controller's local bootstrap secret and root-only issuer socket must never
be exposed to remote hosts or over a network listener. The owner-directed RC2
topology amendment above narrows placement and identity lifecycle evidence
while retaining authenticated remote enrollment. Deferring remote enrollment
later requires a protected profile change and replacement acceptance criteria.

### Check 12 IAM qualification contract

SPEC-0020 permits invalid, expired, disabled-principal/project, and
profile-enabled revoked credentials to fail validation; it does not define
immediate distributed token revocation. SPEC-0044 explicitly leaves
distributed token revocation out of scope and documents that membership
removal affects newly issued credentials immediately while an already-issued
project token retains its lifetime. Role-based authorization re-derives roles
on verification, but removal of a principal's last project membership does
not immediately fence owner-scoped actions that do not require a role. The
supported guarantee is therefore: disabling credentials or an identity must
reject newly authenticated exchanges according to the selected credential
profile; membership removal prevents new credentials/scopes and updates
role-based decisions; existing token authority is bounded by token TTL unless
the underlying principal/project is disabled or an independently accepted
fencing contract applies. Immediate token revocation is not an EA guarantee.

The selected Keystone compatibility profile does not expose project/principal
administration, and SPEC-0044 v1 governance currently supports reads and role
assignments but not creation of projects, principals, password credentials, or
tokens. The Early Access profile therefore requires a new authenticated,
system-scoped native administrative workflow before check 12 can pass. This
workflow is an extension of canonical O3K governance; it does not add Keystone
administration routes or make Keystone vocabulary authoritative.

The minimum workflow is:

1. authorize a system-scoped operator action using the canonical `AuthContext`
   and governance action/resource policy;
2. create an enabled project and enabled principal with durable canonical IDs,
   rejecting duplicate or conflicting identities without disclosing foreign
   existence;
3. create or register the principal's authentication credential under the
   selected credential-lifecycle policy, and separately issue a project-scoped
   access token whose immutable integer timestamps satisfy `0 < exp - iat <=
   900` seconds, measured from the token's immutable timestamps. The credential
   secret and the access-token value are different materials: credential
   lifetime/rotation is governed by its own reviewed policy and is not implied
   by the 900-second access-token bound;
4. assign and remove project membership through durable, idempotent mutations;
5. disable the qualification principal or project through an explicit,
   auditable mutation that rejects newly authenticated exchanges; and
6. record each mutation with the actor, effective system scope, action, target
   IDs, request identity, and outcome in the same durable transaction as the
   IAM change.

The protected implementation must register the bounded actions
`governance:ManageProject`, `governance:ManagePrincipal`,
`governance:ManageCredential`, `governance:IssueProjectToken`, and
`governance:DisableIdentity` against the `governance:governance` resource type,
with an enabled durable `operator_assignments` record for the authenticated
principal using the `operator-console` profile and an effective `System` scope.
Membership changes
remain under `governance:ManageAssignment`. Every mutation requires an opaque
request identity/idempotency key; keys and error responses must not carry or
echo passwords, credential secrets, access tokens, or other bearer material.

The minimum credential disclosure protocol follows SPEC-0044's
`disclosure-committed` semantics. It provides at-most-once application-level
disclosure authorization, not guaranteed client receipt or durable storage.
The service commits disclosure authorization before responding, returns the
secret only to the winning authenticated request, and sets `Cache-Control:
no-store`. Retries and all read/audit/trace/log/idempotency surfaces remain
secret-free. The verifier, disclosure authorization, audit event, and
secret-free request result commit in one transaction. No durable `pending`
issuance exists: a transaction that does not commit leaves no credential or
request pin, and retry is safe once durable state is available. If commit
outcome cannot yet be observed, serving fails closed until durable request
identity can be resolved. After commitment, a lost or unknown response is never
reconstructed or replayed with the secret, and recovery requires authenticated
rotation or revocation. A client acknowledgement does not prove durable
storage, and EA requires no acknowledgement protocol.

Project-token replay persists immutable secret-free claims and an
identity-service integrity proof, with exact deterministic reconstruction
tied to the original signing-key identity and timestamps. The raw JWT is never
persisted and the proof is not a bearer token. Retry authorization and request
identity are bound; concurrent equivalent retries converge. Expired replay,
tampering, unavailable signing key, disabled identities, or any inability to
reconstruct the exact original token fails closed without minting a replacement.
The 900-second EA TTL and existing SPEC-0020 membership-removal authority
semantics remain unchanged.

The workflow must use durable request identity for replay, fail closed on
partial or unknown outcomes, support crash/restart continuation or a documented
safe terminal state, and preserve the existing SPEC-0020 token semantics. It
must not introduce a parallel IAM store, database seeding, authentication
bypass, or an immediate distributed token-revocation architecture.

Equivalent retries return the original durable result without repeating a
mutation or authorizing secret disclosure a second time. Reusing a request
identity with a different request is rejected without cross-project or
cross-principal existence
disclosure. If the response outcome is unknown after disclosure commitment,
retries return only the durable operation and `disclosure-committed` state; they
never redisclose or reconstruct the secret. Rotation or revocation is a
separate authenticated operation and request identity.

The existing `O3K_EXTRA_TENANT_*` bootstrap variables are testbed fixtures, not
an installed operator workflow. Until this native workflow is implemented,
integrated through protected review, and qualified by its acceptance tests,
check 12 remains `NOT_RUN`/blocked.

The executable check must use two independently provisioned projects and
principals and must prove: legitimate principal-credential creation followed
by project-scoped access-token issuance; cross-project resource isolation and
unauthorized access denial; and redacted secret-safe diagnostics. It must then
exercise each identity boundary separately:

- **Authentication-credential disable:** disabling the long-lived
  authentication credential blocks new token issuance with that credential. It
  does not, by itself, immediately revoke an already-issued access token; the
  test records the token's existing accepted authority and expiry.
- **Membership removal:** removing the principal's project membership prevents
  newly issued tokens from acquiring that project scope and updates role-based
  authorization after the durable snapshot refresh. A previously issued token
  may retain its accepted owner-scoped authority only until its recorded
  access-token expiry (at most 900 seconds).
- **Principal/project disable:** disabling the principal or project must follow
  SPEC-0020 disabled-identity validation and reject token validation and
  authorization for already-issued tokens as well as new issuance. The test
  must prove this immediate disabled-identity boundary separately from
  membership removal.
- **Agent identity:** certificate and epoch fencing is a separate supported
  agent mechanism; it must be tested independently and must not be inferred
  from IAM token behavior.

Every access token used by this EA qualification workflow, including the token
held across membership removal, must be issued under the EA profile with
`0 < exp - iat <= 900` seconds; a pre-existing longer-lived (for example,
3600-second) token is not eligible evidence for this check. The test records
each token's immutable issue and `exp` timestamps and proves the
membership-removal bound (no later than that `exp` and never more than 900
seconds). This does not set the lifetime of the underlying principal
authentication credential. No general immediate token-revocation guarantee or
new revocation architecture is introduced. Any deviation from these semantics
requires an explicit SPEC-0020 amendment and independent review.

No SPEC-0020 amendment is proposed for this profile-bound lifetime cap:
SPEC-0052 is authoritative for the EA acceptance profile's maximum access-token
lifetime, while SPEC-0020 remains authoritative for credential validation,
disabled-principal/project rejection, scope checks, and the absence of a
general immediate-revocation guarantee. A future change to those canonical
identity semantics would require a separate SPEC-0020 amendment.

This contract requires protected acceptance and exact-artifact evidence. It
does not claim that either provisioning path or check 12 has passed.

#### Initial operator bootstrap and production governance mounting amendment

**Status: Accepted contract amendment (2026-12-18).** This subsection is the
accepted bounded amendment for #1241 check 12. Acceptance confers no
implementation, installed-evidence, or release credit: exact-artifact evidence
for the selected Early Access profile remains mandatory before any installed or
release claim, and no such credit is asserted by this text or by repository
tests alone.

Real-process reproduction against `8d5a678fd4558afa334ff82381569fd728aa9880`
confirmed three gaps:

1. a fresh EA identity seed has zero `operator_assignments` rows and no
   supported password exchange for a `System` token, so no caller can reach
   `System`-scoped governance without direct database seeding or an external
   OIDC deployment;
2. the check-12 mutation handlers registered on `o3k_native_api::router` are
   not mounted by `o3k_api::router_with_state`, which production `o3kd` serves,
   so `POST /o3k/v1/operator/governance/projects`, `/principals`,
   `/credentials`, `/tokens`, and `/memberships` answer `405` and the
   `/actions/disable` and `/actions/remove` paths fall through to the generic
   resource-action handler and answer `422`; and
3. startup identity seeding can re-enable and reset the legacy
   `bootstrap-user` password, so qualification disable/restart checks against
   `bootstrap-user` do not prove durable governance disable semantics.

This amendment closes only (1) and (2) and bounds (3) for qualification. The
wire contract is [native-iam.yaml](../../contracts/openapi/native-iam.yaml)
and [native-governance-v1.schema.json](../../contracts/native-governance-v1.schema.json).

##### 1. Canonical installation identity and local trust boundary

- **Sole canonical source:** installation and site identity come exclusively
  from the root-protected signed envelope at
  `/etc/o3k/installation-identity.json` with `payload.format =
  "o3k-installation-identity-v1"`, `payload.profile = "early-access-v1"`,
  `payload.authority = "installation-local"`, `payload.backend =
  "postgresql"`, and distinct canonical lowercase hyphenated **UUIDv4**
  `payload.installation_id` and `payload.site_id` generated by `Uuid::new_v4()`
  and required to be **distinct** (`payload.installation_id != payload.site_id`;
  equal values are malformed and fail verification before startup readiness).
  Verification requires the exact release-manifest/profile/authority binding,
  Ed25519 signature over the JCS-canonical payload using the root-only
  `/etc/o3k/installation-local.key` verification key, `O_NOFOLLOW` regular-file
  open, `root` ownership, non-group/world-writable mode, bounded size
  (`<= 16 KiB`), and `/var/lib/o3k` + `/etc/o3k` device/inode binding.
- **Verified-EA runtime backend:** a verified `early-access-v1` installation
  retains only a payload with `payload.backend == "postgresql"`. The selected EA
  profile is PostgreSQL 16; SQLite remains the portable TestLab/TestLab-style
  default and is not an accepted verified-EA runtime backend. Consequently the
  real-process concurrent bootstrap race proof runs on PostgreSQL 16 at default
  `READ COMMITTED`, while the store conformance suite additionally proves the
  shared SQLite transaction semantics with
  `concurrent_sqlite_bootstrap_has_exactly_one_winner`; the evidence record
  documents both and never substitutes SQLite for a verified-EA runtime gate.
- **Explicitly distinct from remote enrollment:** the ADR-0194 remote
  enrollment identifiers returned by `o3k_store::remote_enrollment_identity`
  are deterministic **UUIDv5** values (`NAMESPACE_URL`,
  `o3k:remote-enrollment:{installation|site}:{sha256(token)}`) derived from
  data-directory identity tokens. They are a separate namespace and are never
  accepted as, compared with, or substituted for the `o3k-installation-
  identity-v1` UUIDv4 pair. `bootstrap_state.cloud_identity_id`
  (`"cloud-default"`), request headers, environment variables, and caller-
  supplied IDs are likewise never installation authority.
- **Retained runtime payload:** `o3kd` verifies the EA identity at startup
  before API readiness and retains the verified immutable payload (at minimum
  `format`, `profile`, `authority`, `installation_id`, `site_id`,
  `release_version`, `release_artifact_sha256`) in `NativeApiState` (absent on
  non-EA profiles). Bootstrap and password System-scope handlers read only
  this retained verified value; they never re-resolve identity from request
  data or per-request filesystem/environment overrides.
- **Local operator CLI:** the installation-owner command
  `o3k bootstrap operator --operator-name <name> --request-id <id> --secret-out <path> [--api-url <url>]`
  requires `geteuid() == 0` and an explicit `--request-id` (1..=128 UTF-8
  bytes, so the caller retains the idempotency key across unknown-outcome
  retries). It reads and verifies `/etc/o3k/installation-identity.json`
  locally under the same root-only checks, and reads `O3K_BOOTSTRAP_SECRET` or
  `O3K_BOOTSTRAP_SECRET_FILE` (rejecting empty values and CR/LF).
  `O3K_BOOTSTRAP_SECRET_FILE` is opened with `O_NOFOLLOW | O_NONBLOCK`; its
  file descriptor must be a single-link regular file owned by the invoking
  root effective UID, with no group/other or special mode bits and
  owner-readable, validated both before and after the bounded read so symlink,
  disposal, or replacement races fail closed.
- **Preflight before network:** before sending any bootstrap request (including
  a potential secret-free replay), the CLI preflights `--secret-out`: it
  traverses the parent path component-by-component with
  `O_NOFOLLOW | O_DIRECTORY` (rejecting symlink intermediate components),
  requires the final parent directory to be root-owned and not group/other
  writable, requires the destination to be nonexistent, and creates then
  removes a probe file in that parent to prove create, file `fsync`, and
  directory `fsync` capability. It retains that preflighted parent directory
  descriptor across the network/bootstrap call and performs the later
  destination check, exclusive secret creation, file/directory `fsync`, and
  cleanup with `openat`/`statat`/`unlinkat` relative to the retained descriptor
  (using `O_CREAT | O_EXCL | O_NOFOLLOW` for creation), so replacing the parent
  path or an intermediate component with a symlink after preflight cannot
  redirect the write. Any preflight failure exits before network access and
  therefore cannot consume the one-time server latch. An existing
  `--secret-out` is always refused, including on replay, so callers retrying a
  replay must choose a new nonexistent path and the CLI still never creates it.
  Operators who hit a write failure after an unknown-outcome or committed
  response must not retry with an existing path or attempt re-bootstrap;
  recovery is authenticated credential rotation by an authorized operator or
  the documented host-root clean-rebuild boundary.
- **Request and disclosure:** the CLI sends the verified `installation_id` and
  `site_id` as a binding assertion in the JSON body and the secret only in
  `X-O3K-Bootstrap-Secret` to `--api-url` (default `O3K_API_URL` or
  `http://127.0.0.1:18080/o3k/v1`; plaintext HTTP refused for non-loopback
  destinations). On a secret-bearing `200`, it writes the disclosed password
  only to `--secret-out` as a root-owned mode-`0600` regular file created
  relative to the retained preflighted parent dirfd with
  `O_CREAT | O_EXCL` and `O_NOFOLLOW` (refusing overwrite, with file and
  parent-directory `fsync`), and prints only the redacted JSON result
  (`secret` omitted) to stdout. On a secret-free replay, it never creates or
  overwrites `--secret-out`. Secrets never appear on stdout, stderr, logs, or
  process arguments.

##### 2. Installation-bound one-time initial operator bootstrap

`POST /o3k/v1/bootstrap/operator` is the single supported first-operator path
for an installed EA controller.

**Deterministic check order (fail closed, no state/replay disclosure before authentication):**

1. **Verified profile and identity gate:** consult the retained startup-
  verified installation context. If EA startup selected EA but could not
  verify a safe identity, the daemon is not ready and returns `503
  NOT_AVAILABLE`. If the controller is not a verified `early-access-v1` /
  `installation-local` installation (TestLab, C1/recovery-qualified, legacy,
  or unselected), return `403 FORBIDDEN` before reading request state, replay
  records, or IAM rows.
2. **Bootstrap secret authentication:** require `X-O3K-Bootstrap-Secret`;
  missing, empty, control/CR/LF-bearing, or mismatched values (compared in
  constant time against configured `O3K_BOOTSTRAP_SECRET`) return `401
  UNAUTHORIZED` before body-driven state or replay access.
3. **Structural request validation:** enforce the 1 MiB body limit, JSON
  syntax, and strict member/type validation (below); failures return `400
  BAD_REQUEST`.
4. **Installation/site binding:** normalize and compare `installation_id` and
  `site_id` against the retained verified payload. Any mismatch returns `403
  FORBIDDEN` without reading replay records or disclosing expected values.
5. **Durable replay resolution:** look up the body `request_id` in
  `governance_requests`. An existing pin with action
  `governance:BootstrapInitialOperator` and an identical canonical request
  fingerprint returns `200 OK` with the pinned secret-free creation-time
  snapshot (no writes, no live authority read, no new audit). A pin with a
  different action or fingerprint returns `409 CONFLICT`.
6. **Semantic name pre-check:** if `operator_name` already exists as a
  `keystone_users.name` (including `admin` / `bootstrap-user` and service
  users), return `409 CONFLICT` without consuming the latch, writing a request
  pin, emitting an audit event, or modifying/upserting the existing user.
7. **Atomic commit:** execute the single database transaction below. Any
  raced uniqueness or latch conflict rolls back all writes and returns `409
  CONFLICT`; unobservable commit outcome returns `503 NOT_AVAILABLE`.

**Request validation and normalization:**

- Allowed body members are exactly `request_id`, `installation_id`, `site_id`,
  and `operator_name` (`additionalProperties: false`, duplicate JSON keys
  rejected).
- `installation_id` and `site_id` must be RFC-4122 **UUIDv4** values; accepted
  hyphenated hex case is normalized to canonical lowercase hyphenated form
  (`8-4-4-4-12`) before binding comparison and before computing the canonical
  request fingerprint. Non-UUID, non-v4, or equal (`installation_id ==
  site_id`) values return `400 BAD_REQUEST`; the normalized pair must remain
  distinct.
- `request_id` is an opaque idempotency key of 1..=128 **UTF-8 bytes** with no
  C0 control characters (`U+0000`–`U+001F`) or DEL (`U+007F`); it is never
  trimmed or case-folded. `operator_name` is 1..=256 **UTF-8 bytes**, with no
  C0/DEL control characters and no leading or trailing whitespace; display
  text is otherwise preserved exactly. All server-allocated IDs
  (`principal_id`, `credential_id`, `operator_assignment_id`, `operation_id`,
  audit `event_id`) are canonical lowercase hyphenated UUIDs.
- The `X-Request-Id` correlation header follows the existing native rule
  (`[A-Za-z0-9._:-]{1,128}`, otherwise replaced by a server UUIDv7) and is
  distinct from the body idempotency key.

**Dedicated principal and insert-only semantics:** the server allocates a
fresh canonical UUID for an enabled human `User` principal in the `default`
domain with an unusable random placeholder row verifier. The request cannot
select `principal_id`, roles, domain, or operator profile. Principal creation
is strictly insert-only (`ON CONFLICT (name) DO NOTHING` / unique-violation
rollback, never `ON CONFLICT DO UPDATE` or seed-style upsert), so
`bootstrap-user` or any existing principal can never be overwritten,
re-enabled, or have its password reset by this path.

**Schema migration numbering:** the implementation adds
`crates/o3k-store/migrations/0068_installation_operator_bootstrap.sql` and the
matching `installation_operator_bootstrap` state-inventory entry, following
the merged #1352 migrations `0066_audit_scope_kind` and
`0067_metering_scope_kind` in both migration trees. The checked-in state
inventory was regenerated with `O3K_REGENERATE_INVENTORY=1 cargo test -p
o3k-store --all-features state_inventory` (without `CI` set) and includes
0066/0067/0068 in order with their catalog hashes; regenerate it again after
any later schema change.

**Atomic database-enforced singleton latch:** through `GovernanceRepository`
with identical SQLite and PostgreSQL semantics, one transaction first acquires
database-global bootstrap serialization — on PostgreSQL, a fixed-key
transaction-scoped `pg_advisory_xact_lock` as the first statement of the
transaction, with a stable key independent of caller-supplied `installation_id`
(released automatically on commit or rollback); on SQLite, the immediate write
transaction — and then:

1. Claims the singleton latch keyed by canonical `installation_id` using a
   database-enforced compare-and-swap — `INSERT ... ON CONFLICT
   (installation_id) DO NOTHING` on the singleton bootstrap row or `UPDATE
   installation_operator_bootstrap ... WHERE installation_id = ? AND site_id =
   ? AND consumed_at IS NULL` — and requires `rows_affected() == 1`. Under
   PostgreSQL's default `READ COMMITTED` isolation, concurrent claimants are
   serialized by the database-global lock above so distinct `installation_id`
   values cannot both observe zero enabled operators and commit; a same-ID
   concurrent claimant also blocks on the row/unique-index lock and, after the
   winner commits, re-evaluates the predicate on the committed row and affects
   **0 rows**. Under SQLite, the immediate write transaction serializes
   claimants. A process-local mutex or a prior `SELECT` count is never the
   correctness boundary. The store conformance suite proves both adapters:
   `postgres_bootstrap_initial_operator_concurrency_and_rollback` exercises
   PostgreSQL 16 under default `READ COMMITTED` including full rollback, and
   `postgres_bootstrap_distinct_installation_ids_are_globally_serialized`
   races distinct installation IDs to prove one committed enabled
   `operator-console` assignment and latch with bounded conflicts for losers;
   `concurrent_sqlite_bootstrap_has_exactly_one_winner` exercises the SQLite
   store contract; neither test substitutes for the PostgreSQL-only verified-EA
   runtime gate. If `rows_affected() != 1`, the transaction rolls back before
   any IAM/audit/pin write; the handler re-reads the request pin to return an
   equivalent committed replay (`200 OK`) or `409 CONFLICT`.
2. Verifies zero enabled `operator_assignments` rows while holding the latch
   lock; if any enabled operator assignment already exists, it rolls back
   without consuming the latch (`409 CONFLICT`).
3. Inserts (a) the dedicated enabled principal (insert-only; a raced name
   conflict rolls back the latch claim), (b) an active `password` credential
   in `governance_credentials` holding only the PBKDF2 verifier of a
   CSPRNG-generated 43-character base64url secret (32 random bytes), (c) an
   enabled `operator_assignments` row with profile `operator-console`,
   (d) **exactly one** `AuditEventRecord`, and (e) the secret-free
   `GovernanceRequestRecord` creation-time snapshot pin, and commits. Any
   audit or pin failure (including duplicate `event_id` or raced `request_id`)
   rolls back the principal, credential, assignment, and latch consumption.

**Single audit event contract:** the one committed `AuditEventRecord` carries:

- `principal_id = "o3k-bootstrap"`, `principal_kind = "service"`;
- `effective_scope = "system"`, `owner_scope = "system"`;
- `service = "governance"`, `action = "governance:BootstrapInitialOperator"`,
  `resource_type = "governance:governance"`;
- `resource_id = <new dedicated principal_id>` (explicit, non-null);
- `request_id = <HTTP correlation request_id>` from the request context —
  **never** the body's idempotency `request_id` (which is stored only in
  `GovernanceRequestRecord.request_id`);
- `audit_id`, `operation_id = <operation_id>`, `outcome = "succeeded"`, and a
  bounded secret-free `reason_category` recording `installation_id`, `site_id`,
  `credential_id`, and `operator_assignment_id`. It never contains the
  bootstrap secret, password, verifier, access token, or idempotency key.

**Extraction versus semantic validation:** on `/bootstrap/operator` and
`/identity/tokens`, transport/JSON extraction failures (oversized body,
malformed JSON, duplicate keys, wrong JSON types, unknown or cross-method
members) are mapped to `400 BAD_REQUEST` `application/problem+json` (via
explicit `JsonRejection` handling). Semantic checks (UUIDv4 version/
normalization, byte-length/control rules, installation binding, replay,
duplicate name, latch state) run in the handler/workflow after extraction with
the status codes above. Existing check-12 `governance_admin` DTOs keep their
documented SPEC-0044 extractor `422 UNPROCESSABLE_ENTITY` behavior for
malformed/unknown JSON fields, which real-process tests distinguish from
route-miss `422`.

**Disclosure, replay snapshot, and no re-open:** the winning response returns
`200 OK` with `Cache-Control: no-store`, `operation_id`, `principal`,
`credential` (`disclosure_state = "disclosure-committed"`), `operator_assignment`,
and the one-time `secret`. The pinned `response_json` stores the immutable
**creation-time snapshot** (`secret` omitted, `principal.enabled = true`,
`credential.status = "active"`, `operator_assignment.enabled = true`, original
timestamps). Equivalent retries return that exact stored snapshot verbatim
even after the principal, credential, or assignment is later disabled, rotated,
or deleted; replay never reads live authority or re-enables any record. Once
committed, disabling any record never clears the latch or permits a second
bootstrap. Recovery after a lost response or lockout requires authenticated
credential rotation by an authorized operator or the documented host-root
clean-rebuild boundary, never re-bootstrap.

##### 3. Strict per-method token request union and EA password `System` exchange

`POST /o3k/v1/identity/tokens` must validate `auth` as a strict tagged union on
`method` (equivalent to `#[serde(deny_unknown_fields)]` on every variant and
nested credential object, plus rejection of duplicate JSON keys). Any
cross-method or unknown member returns `400 BAD_REQUEST` before authentication:

| `method` | Allowed `auth` members | Required members | Forbidden members |
| --- | --- | --- | --- |
| `password` | `method`, `password`, `project_id?`, `scope?` | `method`, `password` (`{user_id, password}` only); exactly one of `project_id` or `scope` (`{kind: "system"}` only) | `token`, `federated`, both/neither of `project_id`+`scope`, unknown fields |
| `token` | `method`, `token` | `method`, `token` | `password`, `project_id`, `scope`, `federated`, unknown fields |
| `federated` (project) | `method`, `project_id`, `federated` | `method`, `project_id`, `federated` (`{access_token}` only) | `password`, `token`, `scope`, `federated.scope`, unknown fields |
| `federated` (system) | `method`, `federated` | `method`, `federated` (`{access_token, scope}` only, `scope = {kind: "system"}`) | `password`, `token`, `project_id`, unknown fields |

- **Strict EA gate for password `System` scope:** `PasswordAuth` carrying
  `scope` is accepted only when the controller retains a verified
  `early-access-v1` / `installation-local` installation identity. On any non-EA,
  C1/recovery-qualified, TestLab, legacy, or unverified installation, any
  `PasswordAuth` request containing `scope` returns `403 FORBIDDEN` before
  credential verification or token issuance, regardless of whether the user or
  an operator assignment exists. Existing federated `SystemFederatedAuth` is
  unchanged by this amendment.
- **Issuance checks:** on verified EA, `scope: {kind: "system"}` succeeds only
  when `user_id` and `password` authenticate an enabled canonical human
  principal in the **enabled** `Default` domain against an active password
  credential (governance credential or canonical user-row verifier) AND the
  principal holds an enabled durable `operator_assignments` row for
  `operator-console`. A disabled or missing `Default` domain fails closed for
  System issuance (and federated System authorization) with the same
  non-enumerating `401 UNAUTHORIZED`. Unknown principal, disabled principal,
  missing/inactive/mismatched credential, missing/disabled/unknown-profile
  assignment, or disabled `Default` domain all return the same
  non-enumerating `401 UNAUTHORIZED`. Supplying neither `project_id` nor
  `scope` returns `400 BAD_REQUEST`; `project_id: "system"` is only an
  ordinary project identifier string and never a System scope alias (it fails
  closed with `401` when no such project exists and can only yield ordinary
  project scope if a durable project with that id exists).
- **Exact EA `<= 900`-second token scope:** `o3kd` currently loads
  `TokenService` with a 3600-second TTL, so the EA cap must be enforced
  explicitly as `min(configured_token_ttl, 900)` seconds (`0 < exp - iat <=
  900` from immutable integer timestamps) for **exactly** these three native
  variants on a verified EA installation:
  1. `POST /o3k/v1/identity/tokens` with `PasswordAuth` + `scope: {kind: "system"}`;
  2. `POST /o3k/v1/identity/tokens` with `PasswordAuth` + `project_id` (required
     so project tokens used in EA qualification, including across membership
     removal, satisfy the same bound); and
  3. `POST /o3k/v1/operator/governance/tokens` (`governance:IssueProjectToken`).

  This cap does **not** alter Keystone `/v3/auth/tokens` (password, unscoped,
  or token reauthentication), federated OIDC exchanges (bounded by validated
  external expiry and configured TTL), native `TokenAuth` reauthentication, or
  long-lived password credentials. On non-EA profiles (TestLab/C1), all
  existing token TTLs remain unchanged.
- **Token model and verification fencing:** issuance uses the typed System
  token and `AuthContext` model from the bounded tenant-role contract
  (`TokenScope::System`, explicit `ClaimScope::System`,
  `effective_scope_kind = "system"`, `effective_scope_id = "system"`, method
  `password`), with `token.system = {all: true}` and no `token.project`, roles
  projected solely from `operator-console` (`operator`), an empty catalog, and
  `token.user.password_expires_at = null`; the native token response projects
  `system: {all: true}` and never a legacy project sentinel. Native
  `TokenAuth` reauthentication of a presented typed System token re-verifies
  that token under the refreshed durable snapshot and issues a fresh typed
  System token with method `token`, `token.system = {all: true}`, no
  `token.project`, canonical `operator` role projection, and the configured
  TTL (not subject to the EA 900-second cap); project-scoped `TokenAuth`
  reauthentication remains project-scoped and unscoped tokens fail closed
  `401`. Token-bearing
  responses set
  `Cache-Control: no-store`. Every bearer verification path must reload the
  durable identity snapshot before validating authority and reject the token
  with `401 UNAUTHORIZED` if the principal (or its project, for a project
  scope) is disabled; a System token additionally requires the enabled
  `Default` domain, the user to remain in that enabled `Default` domain, and
  an enabled `operator-console` assignment. This includes:
  native `TokenAuth` reauthentication and native bearer `auth_context`
  verification, native token issuance/federated discovery, OpenStack
  compatibility `require_auth_context`/`project_auth_context`/`auth_context`/
  `verify`, and Keystone `/v3/auth/tokens` reauthentication and validation
  paths. Keystone token validate/check paths report a fenced token as `404 Not
  Found` (the existing non-enumerating token-validity contract); native,
  Keystone issuance/reauth, and compatibility project routes report `401`.
  Non-operator bearer semantics are explicit and additive: a valid
  project-scoped bearer authenticates but fails system-scoped governance policy
  with `403 FORBIDDEN`; a `System` bearer whose durable `operator-console`
  assignment was removed or disabled fails token verification with `401
  UNAUTHORIZED`; and a defense-in-depth injected non-operator `System`
  `AuthContext` (a test/router context lacking the `operator` role) is
  denied by authorization policy with `403 FORBIDDEN`. Every `403`/`401` path
  must perform zero mutation. Disabling only the password credential blocks new
  exchanges but does not by itself revoke already-issued tokens before `exp`.
  No immediate distributed token revocation is introduced.

##### 4. Production router mounting and real-process acceptance matrix

`o3kd` serves `o3k_api::router_with_state`. The production router must mount
`POST /o3k/v1/bootstrap/operator` and every `/o3k/v1/operator/governance/*`
read and mutation route from a single shared route-mounting definition with
`o3k_native_api::router`. No path, prefix, or process topology changes.

The implementation PR must add real-process tests spawning `o3kd`
(`CARGO_BIN_EXE_o3kd`) over HTTP — not only in-process router unit tests —
covering:

1. **Complete route matrix (all 24 check-12 operations = 1 bootstrap + 1
   identity token + 22 governance):** `POST /bootstrap/operator`,
   `POST /identity/tokens` (all four tagged-union variants, cross-method
   rejections, and non-EA password `System` `403`), and **all 22**
   `/o3k/v1/operator/governance/*` operations: the 9 reads (`GET projects`,
   `projects/{id}`, `principals`, `principals/{id}`, `roles`, `capabilities`,
   `assignments`, `operator-assignments`, and `credentials/{id}`) and the 13
   mutations (`POST projects`, `principals`, `credentials`,
   `credentials/{id}/actions/rotate`, `credentials/{id}/actions/disable`,
   `tokens`, `identities/actions/disable`, `memberships`,
   `memberships/actions/remove`, `assignments`, `operator-assignments`, and
   `DELETE assignments/{id}`, `operator-assignments/{id}`). Every bearer route
   must prove missing/invalid bearer -> `401`; on all 22 governance operations
   a project-scoped bearer -> `403` with zero mutation; a `System` bearer whose
   durable `operator-console` assignment was removed or disabled -> `401` with
   zero mutation; and a valid System operator -> canonical handler dispatch
   (never `405` or generic-action `422` fallthrough; extractor `422` on
   malformed JSON is asserted separately). Native bearer routes
   (`/identity/me`, `/operator/profile`, token issuance/discovery/reauth as
   applicable) and the secret-authenticated `/bootstrap/operator` route are
   covered according to their authentication contract. Defense-in-depth
   authorization policy tests inject a non-operator `System` `AuthContext`
   across the governance surface and must observe `403` with zero mutation.
2. **`/bootstrap/operator` gates:** non-EA `403`, missing/wrong secret `401`,
   mismatched installation/site `403`, malformed/cross-field `400`, duplicate
   `operator_name` (including `admin`) `409` with no latch/pin consumption and
   no modification of the existing user, key-reuse `409`, and new-key-after-
   commit `409`.
3. **Concurrent first-operator race:** N parallel distinct-`request_id`
   bootstrap calls against one fresh EA installation yield exactly one `200`
   secret-bearing commit and N-1 `409`s, with exactly one principal, credential,
   operator assignment, latch row, and audit event. Concurrent identical
   `request_id` calls converge to one commit and secret-free replays with no
   second secret disclosure. The real-process verified-EA race proof must run
   on PostgreSQL 16 at default `READ COMMITTED` (the verified-EA runtime is
   PostgreSQL-only). The shared store conformance suite separately proves
   SQLite's identical transaction semantics with
   `concurrent_sqlite_bootstrap_has_exactly_one_winner`, and the PostgreSQL
   store test `postgres_bootstrap_distinct_installation_ids_are_globally_serialized`
   additionally races distinct installation IDs to prove database-global
   serialization; those store-level proofs are documented as conformance, not
   as an EA runtime gate.
4. **Audit/pin rollback fault injection:** forced audit insert failure (e.g.,
   duplicate `event_id`) or request-pin failure rolls back the principal,
   credential, operator assignment, and latch claim, leaving zero partial rows
   and allowing a later fresh `request_id` to succeed.
5. **Unknown outcome and crash windows:** crash/timeout before commit permits
   safe retry with the same `request_id`; crash after commit before response
   replays the secret-free `disclosure-committed` snapshot without regenerating
   or redisclosing the secret; unobservable durable state returns `503` until
   resolved.
6. **Replay after disable:** after disabling the bootstrap principal (and
   separately its operator assignment), replaying the original bootstrap
   `request_id` returns the original creation-time snapshot (`enabled: true`,
   `status: "active"`, `secret` omitted) while live state stays disabled and
   no new token can be issued.
7. **Verification fencing and TTL bounds:** disabling the principal, disabling
   the `Default` domain, or removing/disabling its `operator-console`
   assignment immediately rejects an already-issued System token (`401`) on
   `/identity/me`, governance routes, native `TokenAuth` reauthentication, and
   OpenStack compatibility / Keystone bearer paths (`401` on project/compat
   routes, `404` on Keystone validate/check) after a durable snapshot reload;
   while those prerequisites remain enabled, native `TokenAuth` System
   reauthentication succeeds with the typed System/operator projection at the
   configured TTL (not the EA 900-second cap), so the fencing assertion is
   non-vacuous;
   disabling only the credential rejects new exchanges while existing tokens
   remain bounded by their recorded `exp` (the three password/project-issuance
   variants remain `<= 900` seconds; System TokenAuth reauthentication remains
   at the configured TTL). On verified EA, all three capped token variants
   satisfy `0 < exp - iat <= 900` even with the 3600-second `TokenService`
   default; on non-EA, password `System` scope is `403` and existing TTLs are
   unchanged. Equivalent governance `request_id`
   retries across `o3kd` restart return the original durable result without
   duplicate authority or audit events.
8. **CLI preflight and secret-file posture:** overwrite/existing-path,
   group/other-writable or non-root-owned parent, symlink intermediate
   component, unwritable/non-directory parent, and `fsync`-unsupported
   preflight failures fail before any network request and leave the server
   latch unconsumed; path parent/destination replacement after preflight cannot
   redirect the retained dirfd-relative secret write or overwrite an existing
   destination; secret-free replay uses a fresh nonexistent path and creates
   nothing; a symlinked, wrong-owner, loose-mode, or multi-link
   `O3K_BOOTSTRAP_SECRET_FILE` is rejected; operator recovery guidance documents
   authenticated rotation or clean rebuild instead of re-bootstrap.
9. **Protected evidence lane:** the PostgreSQL 16 EA real-process suite
   (including concurrent race) and SQLite/PostgreSQL store conformance race
   tests are wired into a protected CI lane and reproducible locally; evidence
   is recorded in
   [docs/evidence/ISSUE_1241_CHECK12_OPERATOR_BOOTSTRAP.md](../evidence/ISSUE_1241_CHECK12_OPERATOR_BOOTSTRAP.md).

##### 5. Qualification identity scope, owner decisions, and non-goals

SPEC-0052 check-12 credential-disable, membership-removal, principal/project
disable, and restart-persistence acceptance must use identities created
through the authenticated governance workflow (and may verify the dedicated
installation operator's `System` token re-check). Qualification must not rely
on disabling legacy seeded `bootstrap-user`. Legacy startup seed behavior,
including re-enabling or resetting `bootstrap-user` from
`O3K_BOOTSTRAP_PASSWORD`, is unchanged and outside this amendment.

Accepted owner decisions (2026-12-18):

1. Accept `/etc/o3k/installation-identity.json` (`o3k-installation-identity-v1`
   UUIDv4, distinct from remote-enrollment UUIDv5, with distinct
   installation/site IDs and PostgreSQL backend) as the sole installation/
   site source, retained verified in `NativeApiState` and read locally by a
   root-only CLI that preflights `--secret-out` before network access
   (component-wise no-symlink traversal, root-owned non-group/other-writable
   parent, retained parent dirfd for descriptor-relative creation/cleanup),
   validates `O3K_BOOTSTRAP_SECRET_FILE` posture, and writes the disclosed
   secret to a `0600` `O_EXCL` file.
2. Accept `POST /o3k/v1/bootstrap/operator` with the deterministic check order,
   a fresh dedicated principal (insert-only, never upserting `bootstrap-user`),
   and a database-enforced atomic singleton latch CAS under `READ COMMITTED`
   that never re-opens after disable.
3. Accept server-generated initial password disclosure under SPEC-0044
   `disclosure-committed` semantics (`Cache-Control: no-store`, creation-time
   snapshot replay), one `system`-scoped audit event using the HTTP correlation
   `request_id`, with token acquisition via a separate password `System`
   exchange.
4. Accept strict per-method tagged-union validation on `/identity/tokens`,
   `PasswordAuth.scope = {kind: "system"}` gated strictly to verified EA
   `installation-local` (`403` on non-EA), and the `<= 900`-second cap limited
   to the three enumerated native EA token variants without changing Keystone,
   federated, token-reauth, or non-EA TTLs.
5. Accept shared mounting of `/bootstrap/operator` and all 22 governance
   operations in `o3k_api::router_with_state` with the full real-process race,
   rollback, unknown-outcome, replay-after-disable, and fencing matrix, and
   restrict check-12 disable/restart acceptance to governance-created
   identities.

Explicit non-goals: no production Rust change in this contract amendment; no
Keystone `/v3` administration routes or OpenStack compatibility expansion; no
new daemon, crate, process, route-prefix topology, or parallel IAM store; no
change to legacy `bootstrap-user` seeding or `O3K_EXTRA_TENANT_*`; no change
to ADR-0194 remote-enrollment identity derivation; no immediate distributed
token revocation; no federation/IdP changes; and no HA, multi-controller, or
production-readiness claim.

### Installed-doctor database-profile handoff

**Status: Accepted contract amendment (2026-12-13).** This bounded handoff is
accepted for SPEC-0052 §8 check 15. The implementation is integrated in PRs
#1302, #1303, and #1323. Contract acceptance does not make the diagnostics
check pass; exact-artifact installed evidence remains mandatory.

Installed `o3k doctor` must fail closed when it cannot read a valid database
profile. The current root-only `o3kd.env` may contain database credentials and
must remain unreadable to the `o3k` service account. The installer should
atomically publish `/etc/o3k/doctor-profile.json` as root:`o3k`, mode `0640`.
Its strict `o3k-doctor-profile-v1` schema contains only `format`, explicit
`database_backend`, `data_dir`, `listen_addr`, and, for the libvirt profile,
`provider`, `compute_data_dir`, and `compute_health_addr`. `database_url` is
present only for PostgreSQL and must be the password-free local socket DSN
`postgresql://o3k@%2Fvar%2Frun%2Fpostgresql/o3k`; SQLite omits it. Values must
match the installed service profile. Unknown, duplicate, inconsistent, or
credential-bearing values are invalid. The projection must not copy the server
environment, password, token, or other secret. The doctor validates the
non-symlink regular file, exact ownership and mode, schema, and profile values.
Missing, unreadable, malformed, or ambiguous projection yields an explicit
redacted failure; doctor never infers SQLite or substitutes process-environment
values for the installed profile. The installer writes a complete temporary
file, fsyncs it, atomically renames it, fsyncs the containing directory, and
records it in the ownership ledger. Reinstallation regenerates it from the
validated service configuration. The credential-bearing environment and
client credential files retain their protected permissions.

Acceptance must run doctor as the installed `o3k` account and prove that valid
SQLite and PostgreSQL projections are recognized; missing, unreadable,
malformed, duplicate-key, unknown-field, symlinked, wrong-owner, wrong-mode,
inconsistent, and secret-bearing projections fail closed without printing
their contents or attempting a different backend. A valid PostgreSQL
projection must reach PostgreSQL peer authentication as `o3k`; a protected
`o3kd.env` that the service account cannot read must not cause SQLite fallback.
The existing credential-bearing environment file remains root-only. This is
the minimum accepted handoff contract; profile and failure-path requirements
remain subject to the exact-artifact acceptance checks above.

### Online operator-health diagnostics (Accepted 2026-12-24)

**Status: Accepted contract amendment (2026-12-24).** The project owner
accepted [ADR-0192](../adr/ADR-0192-proposed-spec-0052-online-health-amendment.md)
for SPEC-0052 §8 check 15. Contract acceptance does not make the diagnostics
check pass; exact-artifact evidence remains mandatory.

Against the exact authenticated release artifact, `o3k health --json` must use
the configured API endpoint, supported TLS validation and an authorized
operator credential to report controller, compute, storage/service and
Placement diagnostic projections. The command must distinguish healthy,
unhealthy, unauthorized, unavailable and unknown results, redact credentials
and response secrets, and return a nonzero exit status for an unhealthy
aggregate. Evidence must include the exact source, artifact digest, endpoint
configuration, sanitized JSON result and exit status.

Component observations use the accepted diagnostics status vocabulary
(`healthy`, `degraded`, `unavailable`, `stale`, or `unknown`) with bounded
reasons; the aggregate follows the documented worst-status precedence.
Unauthorized authentication is represented in JSON as an `unauthorized` failure
result, dependency failure as `unavailable`, and an absent or unsupported
projection as `unknown`; none may be inferred healthy. The CLI returns zero
only for an aggregate accepted as healthy (including any explicitly documented
degraded/advisory result), and returns nonzero for unhealthy, unauthorized,
unavailable, or unknown aggregates. JSON remains the source of the precise
distinction; exit status is only the automation gate.

This amendment does not make `o3k health` an offline diagnostic tool and does
not alter the accepted D8 semantics. `o3k doctor` remains the mandatory
offline, exclusive-store-lock, deep installation diagnostic. Online `o3k
health` and offline `o3k doctor` are separate checks; neither substitutes for
the other. A passing doctor result is not online operator-health evidence, and
a passing health result is not offline installation-integrity evidence.

The operator credential must satisfy the existing diagnostic authorization
contract, including required system scope and operator role. Project-scoped
credentials that receive HTTP 401/403 remain negative evidence and must not be
reinterpreted as healthy. PostgreSQL and storage health may be claimed only
when represented by supported diagnostic projections; absent projections are
reported as `unknown` rather than inferred healthy. The archived SPEC-0045
online-health projection extension remains non-normative; this amendment
adopts only the bounded check-15 online-health contract recorded in accepted
ADR-0192.

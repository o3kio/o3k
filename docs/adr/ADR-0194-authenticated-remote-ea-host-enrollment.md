# ADR-0194 — authenticated remote Early Access host enrollment

Affected-services: installer, compute, IAM, storage, governance

Status: Accepted — owner decision, activation requires protected integration, required CI and SPEC-0052 evidence (independent-review prerequisite removed by ADR-0196)
Owner acceptance: 2026-12-12, direct project-owner instruction for #1241 against main `360c133b87a8432449bf3e5161ff2970fc65d51d`
Date: 2026-12-05
Amends: ADR-0191, ADR-0188, SPEC-0052, contracts/openapi/remote-enrollment.yaml
Related: ADR-0160, ADR-0165, ADR-0167, ADR-0188, ADR-0191, ADR-0193, SPEC-0020, SPEC-0052, #1241

## Context

SPEC-0052 requires enrollment and lifecycle qualification across up to three
hypervisors. The current installer supports only local enrollment and fails
closed for a remote compute role. This ADR records the owner-accepted bounded
authority and transport contract. Further implementation and activation require
protected acceptance, required CI, and the installed acceptance evidence in
SPEC-0052. A separate independent architecture/security review is not required
under ADR-0196.

The decision is limited to one active controller and one to three
enrolled EA hypervisors. Until protected integration, required CI,
implementation, and the applicable SPEC-0052 acceptance checks pass, keep the
enrollment issuer Unix socket unexposed, the remote listener disabled, and the
installer and agent roles fail-closed.

### RC2 qualification topology amendment (2026-12-13)

The project owner directed RC2 qualification to use three domains total: one
active controller plus two distinct compute hypervisors, as recorded in the
owner-directed amendment to SPEC-0052. This narrows only SPEC-0052 §8 checks 6
and 11: check 6 proves authenticated placement across both eligible compute
hypervisors and makes no three-hypervisor placement claim; check 11 proves
join, drain, removal, fencing, and re-enrollment of a compute identity on one
of those two existing domains using a new agent ID, epoch, certificate, and
provider identity, and does not claim replacement of a third VM or physical
host. The profile's broader one-to-three-hypervisor deployment limit remains
unchanged. Expanding either acceptance check beyond this RC2 topology requires
a later protected SPEC-0052 amendment and its own installed evidence.

Pre-amendment references below to three independently identified hosts, three
enrolled hypervisors, or three-host placement and remote host replacement
describe the original 2026-12-05 ADR text and are historical. The current RC2
qualification topology is the amended one-controller/two-compute-domain scope
above; remote enrollment and activation remain gated by protected integration,
required CI, implementation, and SPEC-0052 evidence.

## Transport and bootstrap authority

For a remote host, the controller exposes an explicitly enabled HTTPS
management listener on the configured controller address and enrollment port.
The listener is disabled by default, is advertised only after an operator
enables the accepted remote-enrollment profile, and is restricted by the supported
management network policy. It never proxies or exposes the root-only issuer
Unix socket. Plain HTTP is rejected when HTTPS is configured.

The installer creates a short-lived, installation-scoped bootstrap credential
for each operator-directed host enrollment. The credential is delivered
out-of-band through the existing authenticated operator/install channel and is
stored on the target with owner-only permissions; it is not placed in images,
cloud-init metadata, logs, or the public API response. The controller stores
only a verifier/digest for this bearer credential and binds it to one
installation, site, and enrollment attempt. On the first authenticated `init`,
the credential is conditionally bound to the canonical agent ID, epoch, and
CSR fingerprint. The credential can then authorize only `init`/`issue` for
that exact tuple: an equivalent retry returns the same durable grant or
certificate result, while any changed tuple is rejected before mutation.
After durable certificate binding, the credential remains valid only to
retrieve that same certificate for the bound tuple until matching `join`,
operator revocation, or expiry. Revocation immediately denies later `init` and
`issue`. If no provider-operation intent exists, it marks the credential and
grant `revoked`, and `join` is rejected before provider mutation. If an
operation intent is already durable, revocation must preserve that operation
state and observe it by identity: confirmed no-mutation state may then be
terminalized as revoked; an applied mutation must be recorded and reconciled
as an enrollment, never described as rolled back. Revocation after a completed
join does not silently remove an enrolled host: removal and replacement use
the separately authorized drain/remove/epoch-fencing lifecycle. The certificate
may still complete TLS authentication after grant revocation, but the
controller must reject it at the durable grant/epoch authorization check.
Rotation revokes outstanding credentials and issues new ones through the same
operator authority. Credential issuance, delivery, revocation, consumption,
and operator identity must be audited without recording the credential value.

Credential creation, rotation, and revocation are local installation-owner
operations. They are authorized only through the existing root-owned local
installer/bootstrap channel, under the authenticated installation identity,
while the operator has explicitly enabled the bounded remote-enrollment
profile. The authorization tuple is
`InstallationAuthority(installation_id) ×
Issue|Rotate|RevokeEnrollmentCredential ×
InstallationSite(agent_id, agent_epoch, csr_sha256) ×
{EA profile enabled, target role = compute}`. The controller derives
`installation_id` and `site_id` from its protected installation record and
rejects caller-supplied values. This authority is not available on the remote
HTTPS listener and does not grant Keystone, tenant, provider, or arbitrary
host-management actions. The authenticated installation actor and outcome are
audited; credential bytes are never included in the audit record.

`grant_id` is a stable, opaque, non-secret database identifier, not a bearer
credential. It is persisted as an identifier so the controller can return the
same value on an equivalent retry. Possession of `grant_id` alone authorizes
no operation: `init`/`issue` also require the bound bootstrap credential and
`join` requires the matching installation-local mTLS certificate. Only the
bootstrap credential is stored as a verifier/digest.

The remote client uses this credential only for `init` and `issue`, with exact
tuple-bound idempotent retry as defined above; `join` requires the resulting
installation-local mTLS certificate. Until the
transport, provisioning authority, rotation rules and security review are
accepted, the listener and credential path remain unimplemented and remote
enrollment remains fail-closed.

This proposed remote enrollment credential is distinct from the existing
installation bootstrap secret. The existing secret remains local-only: it is
used by the current installer/controller bootstrap channel and is never copied
to a remote host, accepted on the remote HTTPS listener, or returned through an
API. The proposed credential is a separate, per-attempt bearer verifier whose
only remote transport is the explicitly enabled, certificate-validated HTTPS
management listener described above; its out-of-band delivery channel is an
operator-controlled provisioning boundary, not an O3K API or a proxy for the
local secret. No implementation may treat one credential as interchangeable
with the other.

## Protocol

`POST /o3k/v1/bootstrap/init` remains controller-mediated. For the existing
local workflow it is authenticated with the existing installation bootstrap
secret over the controller's local bootstrap channel. A future remote workflow
would authenticate the same operation with the distinct, per-attempt
credential over the explicitly enabled HTTPS management listener; it would not
accept the local secret remotely. In either case it is not a public
unauthenticated endpoint. The server resolves installation and site identity
from the authenticated installation record and configuration. Client-supplied
installation/site fields are not authority and are rejected if present or
mismatched.

The proposed request is JSON (all identifiers are lowercase canonical strings):

```json
{
  "agent_id": "<canonical-agent-id>",
  "agent_epoch": "<opaque epoch>",
  "csr_pem": "<CSR bytes>"
}
```

The response is JSON and contains no secret material:

```json
{
  "grant_id": "<opaque id>",
  "agent_id": "<canonical-agent-id>",
  "agent_epoch": "<opaque epoch>",
  "csr_sha256": "<64 lowercase hex characters>",
  "grant_expires_at": "<RFC3339 UTC>",
  "state": "issued"
}
```

The server validates the installation identity and site membership before
creating the grant and computes the CSR fingerprint from `csr_pem`; the CSR
bytes are discarded after validation and are not written to controller state,
logs, or audit. The client retains its CSR and sends it again in the
authenticated `issue` request. The controller checks that its digest equals
the grant's stored fingerprint before contacting the issuer. `grant_id`
is a UUID-shaped stable database identifier, not an authorization secret; its
only returned value is the identifier needed for idempotent retry and later
join binding. A grant is
durable state with status `issued`, `issuing`, `certificate_bound`,
`provider_pending`, `provider_applied`, `consumed`, `expired`, `revoked`, or
`rejected`;
it includes the bound tuple above, `created_at`, `expires_at`, the certificate
fingerprint when issued, provider-operation intent/result, and a single
canonical join/provider result when completed. The
bootstrap bearer credential is stored only as a salted verifier/digest.
The non-secret `grant_id` is a stable durable identifier. The database enforces
unique `(installation_id, site_id, agent_id, agent_epoch, csr_sha256)` for
non-terminal grants and unique `(installation_id, site_id, agent_id,
agent_epoch)` for a completed enrollment. A retry of the same tuple returns
the existing non-expired grant or completed result; a different tuple never
adopts it. Enrollment uses durable conditional state transitions and a
bounded saga. The controller commits the grant/agent binding and a
deterministic provider-operation intent before invoking an execution provider;
the provider call is outside the controller database transaction. The
controller then observes and records the exact provider result before retrying
or completing. Provider success followed by an unknown controller outcome is
resolved by operation identity and canonical binding, and is never replaced by
an unrelated provider. The proposal does not claim a cross-system transaction
or rollback of an already committed provider mutation.

The server returns `400` for malformed identifiers/fingerprints, `401` for
missing or invalid authentication, `403` for an authenticated caller lacking
the bootstrap authority, `404` for an unknown grant, `409` for an existing
conflicting binding or replay with different material, `410` for expired grants
or consumed/revoked grants without a recorded completion, `422` for a
certificate/CSR/epoch binding mismatch, and `503`
for unavailable issuer/store dependencies. Error bodies contain request IDs
and safe reason codes only; they never contain grants, tokens, keys, CSRs, or
certificate contents.

The controller obtains the client certificate through the existing root-only
`/run/o3k/enrollment-issuer.sock` Unix issuer. The issuer is never published
over TCP and never made reachable through the API. The controller submits a
CSR plus the server-derived installation/site and grant-bound tuple; the issuer
signs only after validating the installation/site/agent/epoch/CSR bindings.
This issuance is a distinct controller-mediated step, not a second client
authority decision. Its response is the signed client certificate chain and
the opaque grant ID; the client stores the private key locally and the
certificate fingerprint is persisted with the grant before the certificate is
usable for join.

The root-only issuer protocol binds every sign request to a durable
`attempt_id`, grant ID, installation/site/agent/epoch tuple, and CSR
fingerprint. A repeated sign request with that same identity and fingerprint
returns the original completed result; reuse of an attempt ID with changed
bindings is rejected. Before any signing operation, the issuer observes the
attempt under its lock: a durable intent without a completed result stays
unresolved and fails closed. A separate root-only read-only status request by
exact attempt ID reports bounded lifecycle and binding metadata without
certificate PEM and never signs. The issuer owns a root-owned SQLite journal
with full synchronous durability, serial uniqueness, and durable intent/result
ordering. Unresolved attempts are preserved; completed results remain
replayable after CA rotation or key retirement. Automatic pruning is disabled;
cleanup is allowed only during explicit installation teardown after
enrollment authority retirement. Controller state stores only the CSR
fingerprint and enrollment tuple, never CSR bytes.

The issuance operation is `POST /o3k/v1/bootstrap/issue` with the grant ID and
the original CSR bytes. The local workflow uses the installation bootstrap
authority; the remote workflow uses the exact tuple-bound per-attempt
credential described above.
The agent resends the CSR in this request. Before contacting the issuer, the
controller verifies the CSR signature, canonical agent/SAN/epoch, and SHA-256
fingerprint against the original durable grant. The controller persists only
the fingerprint and exact enrollment tuple, never CSR bytes. Initial issuance
is allowed only for an `issued` grant whose tuple is unchanged. An `issuing`
grant accepts only an authorized exact retry with the same CSR and tuple. Its
response is:

```json
{
  "grant_id": "<opaque id>",
  "state": "certificate_bound",
  "client_certificate_pem": "<signed certificate chain>",
  "client_certificate_sha256": "<64 lowercase hex characters>"
}
```

The certificate is returned over the authenticated bootstrap channel; a lost
response is resolved by repeating the request, which returns the same
certificate only to the same authenticated installation and grant. The issuer
commits the exact certificate result before it crosses the issuer boundary.
After receiving that result, the controller may persist a public certificate
copy and its grant binding for the enrollment result; the issuer journal
remains authoritative for an uncertain issuer outcome. The private key is
never sent to or retained by the controller. Each issuance has a durable
`attempt_id`, request fingerprint, CA/signing-key identity, reserved
certificate serial, and lifecycle metadata. The controller records `issuing`
before calling the issuer. An authorized retry resends the same grant and CSR
through the existing local signing interface. Under the issuer lock, the
issuer reads the durable attempt before any signing: a completed attempt
returns its exact certificate result; an intent without a completed result
stays unresolved and fails closed without another signing operation. The
controller does not receive issuer status access. A separate root-only local
status operation reports bounded attempt metadata without certificate PEM for
operator diagnosis and recovery decisions. Unresolved attempts remain blocked
unless the exact completed result is durably available; they are never retried
as a fresh signing operation. A completed result remains replayable after CA
rotation or signing-key retirement. Unresolved attempts are never pruned;
completed entries are retained for the installation lifetime, with cleanup
only during explicit installation teardown after enrollment authority
retirement. This prevents duplicate certificates after a lost response.

`POST /o3k/v1/bootstrap/join` is mutually TLS authenticated with the
installation-local CA and requires the grant ID as an authorization field,
canonical agent ID and epoch, the issued certificate fingerprint, and the
capability/inventory declaration. The controller validates the certificate
fingerprint against the grant and authenticated TLS peer, then performs the
durable join binding and provider-operation saga. Repeated equivalent joins
after a lost response return the recorded completed enrollment and canonical
provider ID when completion is recorded; while a provider intent is pending,
they return its durable pending state and do not start a second operation.
They do not return `410` merely because the response was lost. A consumed
grant with a different tuple, an expired grant, or a terminal grant without a
matching recorded completion fails closed. Unknown transport outcomes are
observed before retry.

The ordered flow is:

1. The agent generates its key and CSR locally.
2. Authenticated `init` derives installation/site identity server-side, validates
   the agent/epoch/CSR, and atomically creates or replays an `issued` grant.
3. The controller asks the root-only issuer to sign that exact CSR and
   atomically records the certificate fingerprint, moving the grant to
   `certificate_bound`; the certificate chain is returned to the agent.
4. The agent opens mTLS using that certificate and submits `join` with the grant
   ID and exact bound tuple.
5. A controller transaction conditionally records the enrolled-agent binding
   and a deterministic provider-operation intent, then commits. The provider
   is invoked outside that transaction with the operation identity. The
   controller observes the provider result and durably records either
   `provider_applied` and completion or a retryable/terminal failure. An
   already-mutated provider is never described as rolled back.
6. Lost responses are resolved by the durable grant/completion lookup and
   replayed only when every binding is identical.

### Root issuer durable recovery

Durable issuer-side recovery is mandatory for EA and is independent of the
controller's enrollment grant store. The journal is initialized exactly once
during installation under authenticated installation authority, before remote
enrollment is enabled. Initialization binds an immutable journal identity to
the installation and site identity in root-protected installation state. Every
open validates that binding and expected journal identity before reading or
writing. A missing, copied to another installation, replaced, truncated,
reset, mismatched, corrupt, or unavailable journal is ambiguous state, never
an empty healthy journal. It returns 503 and requires bounded operator
recovery; the issuer must not recreate it, reset signing history, reuse serials,
or sign after ambiguous loss.

The root-owned issuer uses a local transactional SQLite journal. The database,
its parent directory, and SQLite sidecar files are root-owned and
mode-restricted (directory `0700`, database and sidecars `0600`); the issuer
rejects symlinks, unsafe ownership, unsafe modes, or an unexpected file
identity. SQLite transactions use durable commit settings and serialize writes
across processes; grant-to-attempt and serial uniqueness constraints are
enforced by the database. Database and sidecar creation, replacement, and
permission checks are performed without following symlinks. Journal access and
any status interface are root-only; there is no remotely exposed issuer
socket, and the controller never receives the CA private key.
The issuer provides a root-only exact-attempt status operation keyed by the
durable attempt identity; no broad journal dump is exposed.

Each journal record binds the attempt identity, installation and site IDs,
canonical agent ID and epoch, CSR fingerprint, CA identity and signing-key
identity, certificate serial, immutable validity/expiration timestamps,
issuance result, lifecycle status, and bounded audit metadata. The issuer
derives installation and site identity from root-protected local installation
state, not caller-supplied values. Before contacting it, the controller
validates the resent CSR and full agent/epoch/fingerprint tuple against the
original durable grant. The issuer durably binds that exact authorized attempt,
allocates a serial under a durable uniqueness constraint in the same
transaction as intent, and rejects any conflicting attempt before signing.
For SQLite, a write-serializing transaction and unique constraints must fence
concurrent issuer processes as well as threads. It persists intent before
signing and the completed certificate result before returning any certificate
bytes outside the issuer. Equivalent authorized retries return that exact persisted result.
An unknown outcome is observed by exact attempt identity before any
continuation; an unresolved attempt is preserved and fails closed. The issuer
never blindly repeats a signing operation whose outcome is uncertain.

The required crash/failure matrix covers: before intent persistence; after
intent persistence; during signing; after signing but before result persistence;
after result persistence but before response; concurrent equivalent attempts;
conflicting CSR or identity; journal corruption or unavailability; serial
uniqueness; CA rotation and signing-key retirement; retention and cleanup;
revocation and stale identity fencing. Crash after intent persistence without
a durable completed result remains unresolved: the issuer never repeats the
uncertain signing operation, regardless of timeout or process state. Journal
cleanup must retain unresolved attempts and completed results through explicit
installation teardown after authority retirement. Status, retry, and
revocation behavior must remain fail closed across CA rotation and key
retirement. The issuer exposes
only an exact-attempt status operation on its root-local interface; it returns
attempt identity, immutable bindings, serial, and lifecycle status, never CSR,
private-key, or certificate bytes.

For this remote EA protocol, the CSR is required on every public `issue`
request and on every authenticated controller retry. It is request-local
transport data: the controller stores only its fingerprint and tuple, and the
local issuer receives the resent CSR through its internal interface after
validation. That interface is not a second public CSR protocol or authority
decision. The existing local bootstrap `init`/`join` contract and C1 behavior
remain unchanged; if a future implementation shares issuer internals with
those callers, any protocol adaptation must be coordinated without changing
their public contract. Authentication and authority
precede request validation: 401 covers invalid credentials; installation and
grant authorization is checked before grant state, with foreign or absent
grants hidden as 404 and an authenticated but unauthorized action returning
403. Revoked, expired, joined/consumed, or epoch-fenced grants return 410 before
CSR validation. Malformed CSR returns 400, a valid but conflicting tuple
returns 409, and unavailable durable state or an unresolved issuer outcome
returns 503. A first successful issuance returns 201. Before calling the
issuer, the controller durably binds exactly one immutable issuer attempt to
the grant and transitions `issued` to `issuing`. An `issuing` retry must use
that same attempt and observe its journal: an absent row in a healthy,
installation-bound initialized journal may start that reserved attempt, a
completed row is durably bound by the controller and replayed as 200, and an
unresolved row remains 503 without signing again. `certificate_bound` only
replays the exact previously bound result as 200. A join, revocation, expiry,
or epoch fence that wins before result binding prevents later binding or
readiness; retaining a result never restores grant or certificate trust.

There is exactly one issuer attempt per grant, regardless of CSR or caller
attempt identifiers. The durable grant-to-attempt binding includes the CSR
fingerprint, installation/site, agent/epoch, CA and signing-key identities,
and reserved serial; any alternate attempt ID or changed binding for that grant
is rejected before signing. Journal initialization is installation-bound. A
missing, replaced, reset, mismatched, corrupt, or unavailable journal is an
unknown 503 outcome, not evidence that signing did not occur; no empty-journal
fallback or replacement attempt is permitted. The root-owned issuer journal is
execution-local signing durability, not a canonical grant, IAM, or cloud
resource store. Unresolved rows and serial reservations are never automatically
pruned. An operator may revoke the old grant and fence its identity, but must
preserve the unresolved record; a new enrollment requires a separately
authorized grant and must not allow a late result to restore old authority.
Completed and unresolved records remain until explicit installation teardown
after grant/certificate authority retirement, with no time-based cleanup that
could remove a result needed for exact replay or diagnosis.

The join request is:

```json
{
  "grant_id": "<opaque grant id>",
  "agent_id": "<canonical-agent-id>",
  "agent_epoch": "<opaque epoch>",
  "csr_pem": "<CSR bytes supplied over the authenticated request>",
  "client_certificate_pem": "<certificate chain>",
  "capabilities": { "vcpus": 1, "memory_mb": 1024, "disk_gb": 10 }
}
```

`csr_pem` and certificate bytes are transport fields, never logged or stored
as durable authority; only their verified SHA-256 fingerprints are persisted.
The controller verifies the certificate chain to the installation-local CA,
requires the authenticated TLS peer certificate fingerprint to equal the
grant-bound fingerprint, and requires the certificate subject/SAN canonical
agent identity to equal `agent_id`. A certificate signed by another CA,
expired/not-yet-valid certificate, missing client certificate, or TLS identity
mismatch is rejected before grant consumption and provider mutation.

The controller must persist the following fields atomically with certificate
issuance: grant digest, installation ID, site ID, agent ID, epoch, CSR
fingerprint, certificate fingerprint, issuance status, and issuer key/cert
version. The storage API must provide create-or-replay-by-bound-tuple,
conditional status transition, lookup-by-grant-digest, completion-result
lookup, and provider-operation intent/result lookup. SQLite and PostgreSQL
implementations must expose the same conflict,
serialization, and rollback semantics; PostgreSQL uniqueness and transaction
isolation are part of the conformance tests.

If issuance fails before durable certificate binding, the grant remains
retriable as `issued` (or becomes `rejected` for a binding error). If the
issuer outcome is unknown, the controller must resolve the grant by its
durable ID before issuing again. If certificate binding is durable but the join
response is lost, retry returns the recorded completion result. A provider
operation that fails before provider commit leaves its durable intent retryable
(or terminally rejected by contract); an unknown provider outcome is observed
by operation identity and exact canonical binding before any retry. The
protocol never claims to roll back an already committed provider mutation and
never adopts an unrelated provider.

The join client must support configured HTTP and certificate-validated HTTPS
endpoints, with no plaintext fallback for an HTTPS configuration. Tokens,
private keys, CSRs, and issuer socket paths are never logged or returned.

## Threat analysis and qualification traceability

This section identifies the security boundary and required evidence. It adds
no implementation authority or release acceptance.

| Threat / asset at risk | Contract boundary and required disposition | Required negative evidence / design question | Current campaign evidence |
|---|---|---|---|
| An attacker reaches or floods the remote listener | Listener remains disabled until explicit accepted-profile enablement; HTTPS and the management-network boundary are mandatory. | Prove disabled-by-default and unauthorized network reachability rejection. Review whether exposure limits and abuse controls are sufficient; this proposal does not claim rate limiting or denial-of-service resistance. | No remote enrollment listener is implemented or qualified. |
| Bootstrap credential theft, reuse, or cross-install use | Per-attempt credential is distinct from the local installation secret, stored as a verifier, bound to installation/site/attempt and then one agent/epoch/CSR tuple, short-lived, delivered out of band, and never logged. Equivalent retries can only retrieve that exact durable result; `grant_id` is non-secret and cannot authorize an operation. | Test expiry, equivalent replay, changed-tuple replay, post-join use, revocation, credential substitution, cross-install/site use, concurrent use, and secret absence from logs/errors. Review the trust and compromise assumptions of the out-of-band delivery channel. | No remote credential path or implementation evidence exists. |
| Operator or service authority is confused with possession of a bootstrap credential | Only the authenticated installation authority through the root-owned local installer/bootstrap channel may issue, rotate, or revoke a credential, and only for the installation's compute-host tuple while the bounded profile is explicitly enabled. The remote bearer credential can perform only exact-tuple `init`/`issue`; mTLS-bound `join` cannot issue credentials or authorize unrelated cloud/provider actions. | Test wrong installation/site/host role, disabled profile, non-root/local-channel denial, remote issuance/revocation attempts, changed tuple, and cross-install credential use before mutation. Verify installation identity and operator outcome are audited without credential bytes. | No implementation or authorization-matrix evidence exists for this proposal. |
| Network downgrade or certificate/CSR/agent identity substitution | HTTPS configuration cannot fall back to plaintext. Join requires installation-local mTLS and exact CSR, certificate fingerprint, canonical agent and epoch bindings. | Wrong CA/hostname, absent client certificate, expired certificate, substituted CSR/certificate, wrong agent/epoch, or mismatched installation/site must fail before grant consumption/provider mutation. | Existing candidate TLS tests cover a separate TLS surface only; they are not remote-enrollment conformance evidence. |
| Grant replay, concurrency, or database conflict creates duplicate host/provider authority | Durable conditional transitions and uniqueness bind the installation/site/agent/epoch/CSR tuple; equivalent retry returns only its recorded result. | Race equivalent and conflicting requests under SQLite and PostgreSQL; interrupt between every durable transition; prove at most one agent/provider operation and no cross-binding. | No enrollment grant store, schema, runtime implementation, or conformance evidence exists. |
| Issuer or provider fails after an unknown outcome | Persist attempt/operation identity first, observe issuer/provider state by that identity before retry, and never describe committed provider mutation as rolled back. | Lose each response around signing and provider mutation; prove no duplicate certificate, agent, or provider object and preserve recoverable durable state. | No remote issuer saga or provider enrollment evidence exists. |
| A compromised or misconfigured enrolled host lies about identity or capabilities | mTLS proves possession of the bound private key and certificate; it does not prove host integrity or hardware identity. | Review whether the EA claim intentionally excludes measured boot/host attestation and physical-host identity. Test false, malformed and out-of-policy capability declarations. | No remote host enrolled; no attestation claim is made by this proposal. |
| Secrets or private material leak through diagnostics, audit, errors or recovery | Grant values, tokens, private keys, CSRs, certificate bodies and issuer socket paths remain absent from logs and safe error responses; audit records actor and outcome only. | Capture and scan success, failure, restart, issuer outage and provider-outage logs; verify redaction and audit completeness. | No remote path exists to test. |

The only currently supported enrollment path remains the existing local workflow.
Remote HTTPS init/issue/join, remote listener exposure, remote host lifecycle,
host attestation, arbitrary enrollment, plaintext fallback and cross-cloud
delegation remain unsupported until this contract is integrated through
protected governance, implemented, and qualified.

Traceability is to SPEC-0052 checks 6 and 11, ADR-0188, ADR-0191, SPEC-0020,
and the proposed API schema. Historically, PR #1300 at 8a4605e7 merged
ADR-0194 as Proposed; the only recorded approval on that PR was by its author.
That historical decision predates owner acceptance. PR #1327 disabled the
remote entry points. Owner acceptance supplies no installed evidence or
release approval. Checks 6 and 11 remain BLOCKED until their exact-artifact
acceptance evidence passes.

## Bounded remote host lifecycle contract

The accepted EA scope is one active controller and one to three operator-managed
Ubuntu 24.04/KVM hosts. Each additional host uses the authenticated remote
`init`/`issue`/mTLS `join` flow above. A host is schedulable only after its
durable enrollment result, current agent epoch, certificate fingerprint, and
Placement provider are all committed. A join that is pending, unknown, stale,
revoked, or missing any binding is never a scheduling candidate.

Drain is a control-plane operation authorized with the existing O3K operator
action/resource model. Before the drain transition is committed, the controller
records the expected BuildingBlock generation and current resident workload,
volume, and attachment blockers. The transition to `Draining` immediately
removes the provider from scheduling and remains durable across restart. Drain
completion requires observation that every blocker is terminal; the controller
does not evacuate or migrate workloads automatically.

Removal is a separate authorized operation after a successful drain. It fences
the old `(installation, site, agent_id, agent_epoch, certificate_fingerprint)`
tuple, revokes the agent identity, projects the provider to `Deleted`, and
retains a tombstone and audit record. It never deletes foreign host state or
reuses the old provider identity. A failed or unknown retirement outcome remains
durably pending and is observed by operation identity before retry.

Replacement is a durable two-identity operation. The old host must reach the
fenced removed state before the replacement host can become `Ready`; the new
host receives a new agent ID, epoch, certificate, grant, and provider identity.
Replaying either side with equivalent bindings returns its recorded result.
Changed bindings, stale epochs, old certificates, and attempts to re-enroll a
removed identity fail before provider mutation. This contract does not add HA,
multiple active controllers, automatic evacuation, live migration, or a general
federation/cross-cloud enrollment mode.

Executable negative criteria for acceptance are mandatory: (a) a draining or
pending host never appears in placement candidates, including after restart;
(b) drain with a resident workload/volume/attachment returns blockers and makes
no removal mutation; (c) removal rejects until blockers are terminal and then
rejects stale epoch/certificate rejoin; (d) replacement cannot enable the new
provider while the old identity is unfenced; (e) concurrent equivalent
join/drain/remove/replacement requests produce one durable result; and (f) a
crash or lost response at every issuer/provider boundary is resolved by the
durable operation identity without duplicate providers or claims of rollback.

The remote enrollment operations are normative in the companion OpenAPI
contract: `createRemoteEnrollmentGrant`,
`issueRemoteEnrollmentCertificate`, and `joinRemoteComputeAgent`. Host
lifecycle reuses the existing named operator API
`/o3k/v1/operator/building-blocks/{id}/actions/{action_name}` with `drain` and
`remove`, O3K IAM/AuthContext authorization, and an `expected_generation`
compare-and-fence request. The bounded two-identity replacement operation is
`POST /o3k/v1/operator/building-blocks/{id}/actions/replace`, operation ID
`replaceRemoteComputeHost`. Its request binds the expected generation,
idempotency key, exact old identity, and exact new installation/site,
agent/epoch, certificate, grant, and provider identities. Its result exposes a
durable operation ID, resulting BuildingBlock generation, provider state, and
phase (`accepted`, `fencing`, `old_removed`, `provider_pending`,
`provider_applied`, `completed`, `rejected`, or `unknown`). Reusing an
idempotency key with changed bindings is rejected. Equivalent retries return
the recorded result; timeout or lost transport is `unknown`/observed by
operation ID and never inferred as success. The endpoint cannot make the new
provider Ready until the old identity is fenced and terminally removed. The
replacement result also records whether the old identity is fenced and revoked
and carries the durable audit event ID. `provider_state: Ready` is legal only
after the `provider_applied` or `completed` phase with both fencing and
revocation flags true; an `unknown` phase can never expose a ready provider.
The provider ID in each identity is an expected canonical binding resolved by
the controller; callers cannot create, adopt, or select an arbitrary provider
ID. Join results use the explicit `unknown` state when a provider response is
lost, so a `202` response never silently aliases an unknown outcome to a
pending or successful state.

Startup and recovery are fail-closed: malformed, missing, unreadable, or
ambiguous enrollment state, epoch-fencing data, issuer status, or provider
operation result prevents the remote listener from becoming ready and keeps
affected providers out of scheduling. Recovery may resume only from an
authenticated durable transition or an observed issuer/provider result; it
must never infer success from a journal phase, timeout, process exit, or
missing row.

At the time of this ADR (2026-12-05), the installed qualification requirement
was one controller and three independently identified Ubuntu 24.04 hosts,
remote join on hosts B and C, then drain with blockers, terminal drain, remove,
replacement, controller/agent restart, stale certificate/epoch attempts, and
lost issuer/provider responses. Under the RC2 qualification topology amendment
(2026-12-13), installed qualification is mandatory on the exact authenticated
EA candidate for one active controller plus two distinct compute hypervisors
(three domains total): check 6 proves placement across both compute
hypervisors without a three-hypervisor claim, and check 11 proves drain,
removal, fencing, and re-enrollment on one of those existing domains without
claiming replacement of a third VM or physical host. Evidence must bind source
SHA, artifact digest, host identities, durable generations, provider states,
blockers, and audit tombstones. Any unrun item is `NOT_RUN`; local-only,
mocked, or repository-only results cannot satisfy checks 6 or 11.

Acceptance requires the companion public contract at
`contracts/openapi/remote-enrollment.yaml`, installer/agent identity changes
under ADR-0188, implementation tests, protected review, and required CI. The
companion API contract is proposed with this ADR. Owner acceptance alone does
not activate either contract. Tests must cover:

- single-use grant and expiry;
- every binding mismatch and conflicting identity;
- CSR/certificate fingerprint mismatch;
- interrupted issuance and retry;
- equivalent join concurrency and provider idempotency;
- issuer unavailability and unknown transport outcome;
- HTTPS validation and rejection of downgrade;
- provider mutation only after durable grant/certificate binding.
- replacement rejects a changed idempotency key or expected generation, any
  old-identity mismatch, any stale/duplicate new identity, and any request
  while the old identity is not terminally fenced; concurrent equivalent
  replacement retries return one operation result, while an injected timeout
  or lost provider response returns `unknown` and requires observation by
  operation ID before any retry.

The schema migration must be additive and versioned. It must create the grant
table, indexes, status check, and foreign keys without rewriting existing
enrollment or provider rows. Migration failure rolls back atomically. Downgrade
is not supported after any remote grant is issued; the documented rollback is
to stop remote enrollment, retain the new table as inert state, and roll back
the binary only after all grants are expired or terminal. Existing local
`init`/`join` rows and the current installer contract remain readable during a
rolling upgrade. No migration may delete, retag, adopt, or disable an existing
provider.

Until the activation gates pass, the existing bootstrap workflow remains the
only supported contract and the feature is not enabled for installation or
release profiles.

## EA scope finding and disposition

The supported installer path currently enrolls the compute agent on the host
where the installer runs. `o3k init` and `o3k join` use the local controller
bootstrap flow for that host. The documented multi-host `o3k join` example is
not backed by an accepted remote listener, remote grant issuance/delivery
workflow, or installed multi-host qualification evidence. A URL-shaped
`O3K_API_URL` and a join CLI command do not establish remote enrollment
support.

At the time of this ADR (2026-12-05), SPEC-0052 required placement across three
enrolled hypervisors and join/drain/remove/replace of a host. Under the
owner-directed RC2 qualification topology amendment (2026-12-13), check 6
requires placement across two distinct compute hypervisors in the three-domain
topology (one active controller plus two compute hypervisors), and check 11
requires join, drain, removal, fencing, and re-enrollment on an existing
compute domain without claiming replacement of a third VM or physical host.
The local-only workflow cannot satisfy those acceptance checks. Remote
enrollment therefore remains an EA dependency for the current profile and
checks 6 and 11. This is a scope finding; owner acceptance of this ADR is not
implementation authorization, activation, or evidence that remote enrollment
has passed. The listener remains disabled and remote enrollment remains
unsupported until protected integration, required CI, implementation, and
installed qualification pass.

The minimum implementation sequence required before activation is:

1. Reconcile this ADR and `contracts/openapi/remote-enrollment.yaml` with the
   bootstrap, installation-identity, storage, and execution boundaries.
2. Add the versioned durable credential/grant/attempt schema and equivalent
   SQLite/PostgreSQL uniqueness, conditional-transition, rollback, and
   crash-recovery conformance.
3. Add a local-only installer operation to create, rotate, and revoke a
   credential for one approved installation/site/agent/epoch/CSR tuple. It
   uses the installation authority defined above, stores only a salted
   verifier, persists expiry and audit identity before delivery, and writes
   the credential once to an explicitly selected mode-0600 file without
   placing secret bytes in argv, environment, logs, images, or cloud-init.
   Revoke/rotate must deny later `init`/`issue` operations. Revoke a grant
   before provider intent without mutation; once an intent exists, preserve and
   observe it before deciding whether the grant can become revoked or must
   complete reconciliation. A completed join is handled by the separate
   drain/remove/epoch-fencing lifecycle.
4. Implement server-derived installation authority, a disabled-by-default
   certificate-validated HTTPS listener, exact-tuple `init`/`issue`, and
   mTLS `join`; the local bootstrap secret and issuer socket remain unavailable
   remotely. Enforce bounded request sizes, expiry, attempt limits, and a
   configured management-network allowlist before credential processing.
5. Implement conditional grant/issuer/provider transitions, deterministic
   operation identity, equivalent replay, observe-before-retry for unknown
   outcomes, bounded expiry/rotation, and safe audit. Keep issuer calls on the
   local Unix socket and never export host private keys.
6. Update the installer and agent to generate keys/CSRs on the target, transfer
   only CSR/public binding data to the local credential operation and resend
   the CSR with `issue`, accept the
   credential through a protected mode-0600 file, install the returned
   certificate atomically, and erase the bootstrap credential after join,
   revocation, or expiry.
7. Implement and verify the root-owned durable issuer journal and exact-attempt
   status operation, including the complete crash/concurrency/key-rotation
   matrix above. No unresolved attempt may be discarded or blindly re-signed.
   The packaged controller and root issuer must consume the same canonical
   installation data root from the installation-managed, root-controlled
   runtime environment when deriving installation/site identity. Missing,
   divergent, or non-root-controlled data-root configuration is an
   installation/startup failure; neither process may silently substitute a
   default identity root. The issuer journal remains in its separate root-only
   state directory and is not placed under or made accessible through the
   controller data root. Installed qualification verifies matching derived
   identities for the selected data root and rejects a mismatched or absent
   configuration before signing.
8. Integrate the contract through protected review and required CI, and pass
   the negative, process, store-conformance, and restart tests before enabling
   the listener.
9. Qualify fresh joins and replay, drain/remove/replace, controller/agent
   restarts, TLS and credential failures, and foreign-provider preservation on
   independently identified remote hosts.

No step may enable or advertise remote enrollment before all preceding
contract, review, and evidence gates pass.

The acceptance scope does not add multiple active controllers, a general
federation or cross-cloud connector, a public enrollment API, arbitrary
operator credentials, or remote exposure of local bootstrap authority. At the
time of this ADR (2026-12-05), the text here stated that if the project owner
later chose to defer remote enrollment, a protected SPEC-0052 profile change
must also replace the three-host placement and remote host-replacement checks
with explicitly qualified narrower criteria. That wording is historical: the
owner-directed RC2 qualification topology amendment (2026-12-13) already
narrows checks 6 and 11 to one active controller plus two distinct compute
hypervisors and re-enrollment on an existing domain, while leaving the
profile's broader one-to-three-hypervisor deployment limit unchanged. Remote
enrollment remains a dependency for those amended checks and is not activated
by the amendment.

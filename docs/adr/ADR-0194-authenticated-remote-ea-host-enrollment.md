# ADR-0194 — authenticated remote Early Access host enrollment

Affected-services: installer, compute, IAM, storage, governance

Status: Proposed — protected acceptance and independent architecture/security review required
Date: 2026-12-05
Amends: ADR-0191, ADR-0188, SPEC-0052, contracts/openapi/remote-enrollment.yaml
Related: ADR-0160, ADR-0165, ADR-0167, ADR-0188, ADR-0191, ADR-0193, SPEC-0020, SPEC-0052, #1241

## Context

SPEC-0052 requires enrollment and lifecycle qualification across up to three
hypervisors. The current installer supports only local enrollment and fails
closed for a remote compute role. This ADR records the proposed bounded
authority and transport contract; it does not authorize implementation until
protected acceptance and focused independent architecture/security review.

The proposed decision is limited to one active controller and one to three
enrolled EA hypervisors. Until the ADR is accepted, it does not expose the
enrollment issuer Unix socket, enable a remote listener, or change the current
fail-closed installer/agent roles.

## Proposed transport and bootstrap authority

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
only a verifier/digest, binds the credential to installation, site and a
specific enrollment attempt, and rejects reuse after expiry or successful
`init`. Rotation revokes outstanding credentials and issues a new one through
the same operator authority. Credential issuance, delivery, revocation and
operator identity must be audited without recording the credential value.

The remote client uses this credential only for `init` and `issue`; `join`
requires the resulting installation-local mTLS certificate. Until the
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

## Proposed protocol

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
creating the grant and computes the CSR fingerprint from `csr_pem`. A grant is
durable state with status `issued`, `issuing`, `certificate_bound`,
`provider_pending`, `provider_applied`, `consumed`, `expired`, or `rejected`;
it includes the bound tuple above, `created_at`, `expires_at`, the certificate
fingerprint when issued, provider-operation intent/result, and a single
canonical join/provider result when completed. The
opaque grant value is stored only as a salted digest. The database enforces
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
or consumed grants without a recorded completion, `422` for a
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

The issuance operation is `POST /o3k/v1/bootstrap/issue` with the grant ID.
It uses the same authenticated installation bootstrap authority and is allowed
only for an `issued` grant whose tuple is unchanged. Its response is:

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
certificate only to the same authenticated installation and grant. The private
key is never sent to or retained by the controller. Each issuance has a
durable `attempt_id`, request fingerprint, issuer key/cert version and lease.
The controller records `issuing` before calling the issuer. On restart or
lease expiry it resolves that attempt by `attempt_id` and grant binding using
the issuer's read-only status operation. An observed certificate is recorded
once and transitions the grant to `certificate_bound`; an observed failure
returns it to `issued` or moves it to `rejected` for a binding error. An
unresolved issuer outcome remains blocked until status is resolved or the
documented expiry/rejection procedure is applied; it is never retried as a
fresh signing request. This prevents a permanently stranded `issuing` grant
and duplicate certificates after a lost response.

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

This section identifies the proposed security review surface. It adds no
implementation authority and does not change this ADR's Proposed status.

| Threat / asset at risk | Contract boundary and required disposition | Required negative evidence / reviewer question | Current campaign evidence |
|---|---|---|---|
| An attacker reaches or floods the remote listener | Listener remains disabled until explicit accepted-profile enablement; HTTPS and the management-network boundary are mandatory. | Prove disabled-by-default and unauthorized network reachability rejection. Review whether exposure limits and abuse controls are sufficient; this proposal does not claim rate limiting or denial-of-service resistance. | No remote enrollment listener is implemented or qualified. |
| Bootstrap credential theft, reuse, or cross-install use | Per-attempt credential is distinct from the local installation secret, stored as a verifier, bound to installation/site/attempt, short-lived, single-use, delivered out of band and never logged. | Test expiry, replay, revocation, credential substitution, cross-install/site use, concurrent use, and secret absence from logs/errors. Review the trust and compromise assumptions of the out-of-band delivery channel. | No remote credential path or implementation evidence exists. |
| Operator or service authority is confused with possession of a bootstrap credential | Issuance must remain under the authenticated operator/install authority; possession alone must not grant unrelated host or cloud actions. | Define and test the exact principal, action, resource and context that authorize grant issuance and revocation, plus unauthenticated and insufficient-privilege denial. | No implementation or authorization matrix exists for this proposal. |
| Network downgrade or certificate/CSR/agent identity substitution | HTTPS configuration cannot fall back to plaintext. Join requires installation-local mTLS and exact CSR, certificate fingerprint, canonical agent and epoch bindings. | Wrong CA/hostname, absent client certificate, expired certificate, substituted CSR/certificate, wrong agent/epoch, or mismatched installation/site must fail before grant consumption/provider mutation. | Existing candidate TLS tests cover a separate TLS surface only; they are not remote-enrollment conformance evidence. |
| Grant replay, concurrency, or database conflict creates duplicate host/provider authority | Durable conditional transitions and uniqueness bind the installation/site/agent/epoch/CSR tuple; equivalent retry returns only its recorded result. | Race equivalent and conflicting requests under SQLite and PostgreSQL; interrupt between every durable transition; prove at most one agent/provider operation and no cross-binding. | No enrollment grant store, schema, runtime implementation, or conformance evidence exists. |
| Issuer or provider fails after an unknown outcome | Persist attempt/operation identity first, observe issuer/provider state by that identity before retry, and never describe committed provider mutation as rolled back. | Lose each response around signing and provider mutation; prove no duplicate certificate, agent, or provider object and preserve recoverable durable state. | No remote issuer saga or provider enrollment evidence exists. |
| A compromised or misconfigured enrolled host lies about identity or capabilities | mTLS proves possession of the bound private key and certificate; it does not prove host integrity or hardware identity. | Review whether the EA claim intentionally excludes measured boot/host attestation and physical-host identity. Test false, malformed and out-of-policy capability declarations. | No remote host enrolled; no attestation claim is made by this proposal. |
| Secrets or private material leak through diagnostics, audit, errors or recovery | Grant values, tokens, private keys, CSRs, certificate bodies and issuer socket paths remain absent from logs and safe error responses; audit records actor and outcome only. | Capture and scan success, failure, restart, issuer outage and provider-outage logs; verify redaction and audit completeness. | No remote path exists to test. |

The only currently supported enrollment path remains the existing local workflow.
Remote HTTPS init/issue/join, remote listener exposure, remote host lifecycle,
host attestation, arbitrary enrollment, plaintext fallback and cross-cloud
delegation remain unsupported until this contract is independently reviewed,
accepted through protected governance, implemented and qualified.

Traceability is to SPEC-0052 checks 6 and 11, ADR-0188, ADR-0191, SPEC-0020,
and the proposed API schema. On protected source 8a4605e7, PR #1300 merged
ADR-0194 as Proposed; the only recorded approval on that PR was by its author.
No independent review or implementation evidence is claimed. The host campaign
therefore records checks 6 and 11 as BLOCKED, not PASS.

## Required governance and tests

Acceptance requires the companion public contract at
`contracts/openapi/remote-enrollment.yaml`, installer/agent identity changes
under ADR-0188, implementation tests, protected review, and focused independent
architecture/security review. The companion API contract is proposed with this
ADR; neither document is accepted until protected integration. Tests must cover:

- single-use grant and expiry;
- every binding mismatch and conflicting identity;
- CSR/certificate fingerprint mismatch;
- interrupted issuance and retry;
- equivalent join concurrency and provider idempotency;
- issuer unavailability and unknown transport outcome;
- HTTPS validation and rejection of downgrade;
- provider mutation only after durable grant/certificate binding.

The schema migration must be additive and versioned. It must create the grant
table, indexes, status check, and foreign keys without rewriting existing
enrollment or provider rows. Migration failure rolls back atomically. Downgrade
is not supported after any remote grant is issued; the documented rollback is
to stop remote enrollment, retain the new table as inert state, and roll back
the binary only after all grants are expired or terminal. Existing local
`init`/`join` rows and the current installer contract remain readable during a
rolling upgrade. No migration may delete, retag, adopt, or disable an existing
provider.

Until accepted, the existing bootstrap workflow remains the only supported
contract and the feature is not enabled for installation or release profiles.

## EA scope finding and disposition

The supported installer path currently enrolls the compute agent on the host
where the installer runs. `o3k init` and `o3k join` use the local controller
bootstrap flow for that host. The documented multi-host `o3k join` example is
not backed by an accepted remote listener, remote grant issuance/delivery
workflow, or installed multi-host qualification evidence. A URL-shaped
`O3K_API_URL` and a join CLI command do not establish remote enrollment
support.

SPEC-0052 currently requires placement across three enrolled hypervisors and
join/drain/remove/replace of a host. The local-only workflow cannot satisfy
those acceptance checks. Remote enrollment therefore remains an EA dependency
for the current profile and checks 6 and 11. This is a scope finding, not
acceptance of this ADR, security approval, implementation authorization, or
evidence that remote enrollment has passed. The listener remains disabled and
remote enrollment remains unsupported until protected contract acceptance,
implementation, and installed qualification.

The minimum implementation sequence after acceptance is: (1) reconcile this
ADR and `contracts/openapi/remote-enrollment.yaml` with the bootstrap,
installation-identity, storage, and execution boundaries; (2) add the
versioned durable grant/attempt schema and SQLite/PostgreSQL conformance;
(3) implement server-derived installation authority, narrowly enabled
certificate-validated HTTPS init/issue and mTLS join, with local bootstrap
secret and issuer socket unavailable remotely; (4) implement conditional
grant/issuer/provider operation transitions, replay and unknown-outcome
observation, expiry/rotation, and safe audit; (5) update installer and agent
identity provisioning without exporting private keys; (6) add independent
security review and negative/process tests; (7) qualify fresh joins and
replay, drain/remove/replace, controller/agent restarts, TLS failures, and
foreign-provider preservation on independently identified remote hosts.
No step may enable or advertise remote enrollment before all preceding
contract, review, and evidence gates pass.

The acceptance scope does not add multiple active controllers, a general
federation or cross-cloud connector, a public enrollment API, arbitrary
operator credentials, or remote exposure of local bootstrap authority. If
the project owner later chooses to defer remote enrollment, a protected
SPEC-0052 profile change must also replace the three-host placement and remote
host-replacement checks with explicitly qualified narrower criteria.

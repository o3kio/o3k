# Proposal — authenticated remote Early Access compute enrollment

Status: **Proposal only; not an accepted contract**

This proposal records the maintainer direction for a future three-host EA
enrollment path. It does not expose the enrollment issuer Unix socket, enable
a remote loopback listener, or change the current fail-closed installer/agent
roles.

## Proposed protocol

`POST /o3k/v1/bootstrap/init` remains controller-mediated. It is authenticated
with the existing installation bootstrap secret over the controller's local
bootstrap channel; it is not a public unauthenticated endpoint. The server
resolves installation and site identity from that authenticated installation
record and configuration. Client-supplied installation/site fields are not
authority and are rejected if present or mismatched.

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
durable state with status `issued`, `issuing`, `certificate_bound`, `consumed`,
`expired`, or `rejected`; it includes the
bound tuple above, `created_at`, `expires_at`, the certificate fingerprint
when issued, and a single canonical join/provider result when consumed. The
opaque grant value is stored only as a salted digest. The database enforces
unique `(installation_id, site_id, agent_id, agent_epoch, csr_sha256)` for
non-terminal grants and unique `(installation_id, site_id, agent_id,
agent_epoch)` for a completed enrollment. A retry of the same tuple returns
the existing non-expired grant or completed result; a different tuple never
adopts it. Consumption is one transaction using a conditional status update
(`certificate_bound` → `consumed`) and a unique provider binding. No provider
mutation is permitted before this durable transition. Unknown transaction
outcomes are observed by grant ID and canonical binding before retrying.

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
key is never sent to or retained by the controller.

`POST /o3k/v1/bootstrap/join` is mutually TLS authenticated with the
installation-local CA and requires the grant ID as an authorization field,
canonical agent ID and epoch, the issued certificate fingerprint, and the
capability/inventory declaration. The controller validates the certificate
fingerprint against the grant and authenticated TLS peer, then performs the
durable join/provider transaction. Repeated equivalent joins after a lost
response return the recorded completed enrollment and canonical provider ID;
they do not return `410`. A consumed grant with a different tuple, an expired
grant, or a grant without a matching recorded completion fails closed. Unknown
transport outcomes are observed before retry.

The ordered flow is:

1. The agent generates its key and CSR locally.
2. Authenticated `init` derives installation/site identity server-side, validates
   the agent/epoch/CSR, and atomically creates or replays an `issued` grant.
3. The controller asks the root-only issuer to sign that exact CSR and
   atomically records the certificate fingerprint, moving the grant to
   `certificate_bound`; the certificate chain is returned to the agent.
4. The agent opens mTLS using that certificate and submits `join` with the grant
   ID and exact bound tuple.
5. One transaction conditionally moves `certificate_bound` to `consumed`,
   persists the enrolled-agent/provider binding, and records the completion
   result. Provider mutation occurs only within this transaction after the
   durable identity binding; an already-mutated provider is never described as
   rolled back.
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
conditional status transition, lookup-by-grant-digest, and completion-result
lookup. SQLite and PostgreSQL implementations must expose the same conflict,
serialization, and rollback semantics; PostgreSQL uniqueness and transaction
isolation are part of the conformance tests.

If issuance fails before durable certificate binding, the grant remains
retriable as `issued` (or becomes `rejected` for a binding error). If the
issuer outcome is unknown, the controller must resolve the grant by its
durable ID before issuing again. If certificate binding is durable but the join
response is lost, retry returns the recorded completion result. A provider
transaction that fails before commit leaves `certificate_bound` and no new
provider; an unknown provider transaction outcome is observed by the exact
provider binding before any retry. The protocol never claims to roll back an
already committed provider mutation and never adopts an unrelated provider.

The join client must support configured HTTP and certificate-validated HTTPS
endpoints, with no plaintext fallback for an HTTPS configuration. Tokens,
private keys, CSRs, and issuer socket paths are never logged or returned.

## Required governance and tests

Acceptance requires amendments to the bootstrap API contract and installer/
agent identity contract, plus independent security review. Tests must cover:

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

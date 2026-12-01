# Proposal — authenticated remote Early Access compute enrollment

Status: **Proposal only; not an accepted contract**

This proposal records the maintainer direction for a future three-host EA
enrollment path. It does not expose the enrollment issuer Unix socket, enable
a remote loopback listener, or change the current fail-closed installer/agent
roles.

## Proposed protocol

`POST /o3k/v1/bootstrap/init` remains controller-mediated. The proposed request
is JSON (all identifiers are lowercase canonical strings):

```json
{
  "installation_id": "<installation-id>",
  "site_id": "<site-id>",
  "agent_id": "<canonical-agent-id>",
  "agent_epoch": "<opaque epoch>",
  "csr_sha256": "<64 lowercase hex characters>",
  "client_certificate_sha256": "<64 lowercase hex characters>"
}
```

The response is JSON and contains no secret material:

```json
{
  "grant_id": "<opaque id>",
  "expires_at": "<RFC3339 UTC>",
  "installation_id": "<installation-id>",
  "site_id": "<site-id>",
  "agent_id": "<canonical-agent-id>",
  "agent_epoch": "<opaque epoch>",
  "csr_sha256": "<64 lowercase hex characters>",
  "client_certificate_sha256": "<64 lowercase hex characters>"
}
```

The server validates the installation identity and site membership before
creating the grant. A grant is durable state with status `issued`, `issuing`,
`issued_certificate`, `consumed`, `expired`, or `rejected`; it includes the
bound tuple above, `created_at`, `expires_at`, the certificate fingerprint
when issued, and a single canonical join/provider result when consumed. The
opaque grant value is stored only as a salted digest. The database enforces
unique `(installation_id, site_id, agent_id, agent_epoch, csr_sha256)` for
non-terminal grants and unique `(installation_id, site_id, agent_id,
agent_epoch)` for a completed enrollment. A retry of the same tuple returns
the existing non-expired grant or completed result; a different tuple never
adopts it. Consumption is one transaction using a conditional status update
(`issued_certificate` → `consumed`) and a unique provider binding. No provider
mutation is permitted before this durable transition. Unknown transaction
outcomes are observed by grant ID and canonical binding before retrying.

The server returns `400` for malformed identifiers/fingerprints, `401` for
missing or invalid authentication, `403` for an authenticated caller lacking
the bootstrap authority, `404` for an unknown grant, `409` for an existing
conflicting binding or replay with different material, `410` for expired or
consumed grants, `422` for a certificate/CSR/epoch binding mismatch, and `503`
for unavailable issuer/store dependencies. Error bodies contain request IDs
and safe reason codes only; they never contain grants, tokens, keys, CSRs, or
certificate contents.

The controller obtains the client certificate through the existing root-only
`/run/o3k/enrollment-issuer.sock` Unix issuer. The issuer is never published
over TCP and never made reachable through the API. The controller submits a
CSR plus the grant-bound tuple; the issuer signs only after validating the
installation/site/agent/epoch/CSR bindings. The signed certificate fingerprint
is persisted with the grant before any provider mutation.

`POST /o3k/v1/bootstrap/join` requires the grant ID, canonical agent ID and
epoch, CSR/certificate, and capability/inventory declaration. The controller
validates the certificate fingerprint against the grant and authenticated TLS
peer, consumes the grant exactly once, and only then performs idempotent
provider registration. Repeated equivalent joins converge to the same
provider; conflicting identity, epoch, CSR, certificate, installation or site
bindings fail closed. Unknown transport outcomes are observed before retry.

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
durable ID before issuing again. If the certificate binding is durable but the
join response is lost, retry returns the recorded completion result. A failed
provider mutation rolls back the enrollment transaction or leaves a durable
`issued_certificate` state that can only be resumed with the exact tuple; it
must never create an unowned provider. Rollback must preserve existing foreign
provider rows and operator data.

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

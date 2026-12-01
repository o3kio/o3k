# Proposal — authenticated remote Early Access compute enrollment

Status: **Proposal only; not an accepted contract**

This proposal records the maintainer direction for a future three-host EA
enrollment path. It does not expose the enrollment issuer Unix socket, enable
a remote loopback listener, or change the current fail-closed installer/agent
roles.

## Proposed protocol

`POST /o3k/v1/bootstrap/init` remains controller-mediated. A successful init
returns a single-use, short-lived grant containing an opaque grant ID and
bindings for installation identity, site identity, canonical agent ID, agent
epoch, CSR fingerprint and expected client-certificate fingerprint. The grant
is consumed atomically; reuse, expiry, binding mismatch, and unknown grants
fail closed.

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

Until accepted, the existing bootstrap workflow remains the only supported
contract and the feature is not enabled for installation or release profiles.

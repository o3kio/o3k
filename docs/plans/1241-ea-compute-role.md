# Issue #1241 — bounded EA controller/compute role plan

Profile: `o3k-early-access-v1` (Ubuntu 24.04, one active controller, one to
three KVM/libvirt hypervisors).

Authority: `o3kd` remains the canonical cloud authority; compute hosts remain
bounded execution agents. No new service, store, scheduler, or ownership
authority is introduced.

Scope: make the controller role explicit and fail closed for compute-role
installation until the authenticated enrollment transaction exists. Once that
contract is implemented, make the install role explicit (`controller` or `compute`), persist a
configured HTTPS controller endpoint and controller CA for compute agents, and ensure a
compute-role installation does not start `o3kd`. The existing authenticated
`o3k init`/`o3k join` workflow remains responsible for canonical identity,
enrollment, and provider creation.

Expected files: `packaging/install.sh`, `packaging/o3k-compute.service`,
`contracts/installer-v1.yaml`, and focused installer/configuration tests.

Falsification tests: reject unknown roles, reject compute on the fake profile,
reject non-HTTPS endpoints, preserve the endpoint in the compute environment,
and verify controller-only activation of `o3kd`.

Current blocker: the existing issuer/CLI can issue a host-local certificate
from a CSR and perform authenticated join, but the release installer has no
safe remote orchestration for distributing each host's unique ID, controller
CA, token, and private key. This must be implemented before remote guest
qualification.

Smallest required contract amendment before enabling compute role:

1. The controller publishes one canonical HTTPS API authority and enrollment
   authority; the join client must use TLS for both certificate enrollment and
   bootstrap/join, with hostname derived from the validated controller URL.
2. The installer accepts only a regular, root-owned, mode-restricted CA file
   whose digest is transaction-bound; symlinks, writable anchors, malformed
   URLs, mismatched hostnames, and duplicate agent IDs/epochs fail closed.
3. Each compute transaction owns a unique agent ID, host-local private key,
   CSR/certificate, and single-use enrollment token. Tokens never appear in
   argv or logs. Retry resumes the exact transaction and cannot adopt another
   identity.
4. The controller persists the authorized certificate fingerprint and rejects
   conflicting identity, epoch, or installation/site bindings before provider
   mutation. The bootstrap/join API must expose an authenticated HTTPS client
   transport rather than the current plaintext `SystemHttpClient` path.
5. The proposed controller transport uses a separate listener configured by
   `O3K_API_TLS_LISTEN_ADDR`, `O3K_API_TLS_SERVER_CERTIFICATE`,
   `O3K_API_TLS_SERVER_PRIVATE_KEY`, and `O3K_API_TLS_CLIENT_CA`. All four are
   required together. The listener requires a client certificate chaining to
   the configured CA; incomplete or invalid material fails before binding.
   The existing HTTP listener remains local-only and is never a remote join
   fallback. The client must validate the configured CA and canonical
   controller hostname before sending bootstrap/join.

Until this amendment and implementation exist, `--role compute` is rejected
before mutation and no remote topology claim is supported.

Non-goals: HA, automatic evacuation, live migration, shared storage, new
public APIs, arbitrary provider adoption, or a three-host qualification claim.

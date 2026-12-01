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

Non-goals: HA, automatic evacuation, live migration, shared storage, new
public APIs, arbitrary provider adoption, or a three-host qualification claim.

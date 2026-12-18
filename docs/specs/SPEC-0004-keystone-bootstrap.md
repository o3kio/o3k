# SPEC-0004 — Keystone v3 bootstrap token flow

Status: Implemented subset

Normative trust model: [SPEC-0020](SPEC-0020-keystone-trust-catalog-and-auth-context.md)

## Decision

O3K supports `POST /v3/auth/tokens` with exactly one `password` identity method
in the TestLab bootstrap profile, for both a project scope and an unscoped
request. An unscoped request is one with no `scope` member, the `"unscoped"`
keyword, or an object without a `project`; any other scope shape is a bounded
rejection. Bootstrap credentials are configured explicitly with
`O3K_BOOTSTRAP_PASSWORD` and `O3K_TOKEN_SIGNING_KEY`; the signing key is
separate and must be at least 32 bytes. The route is unavailable until both are
configured.

An unscoped token authenticates the subject user only. It carries no project,
roles, or catalog, requires no role assignment, and is rejected with 401 by
every operation that requires a normalized `AuthContext` (OpenStack
compatibility routes and native `/o3k/v1` routes alike).

`GET /v3/auth/projects` supports client project discovery: it accepts an
unscoped or project-scoped token and returns only the enabled projects the
subject may scope into according to its durable role assignments. A subject
with no assignment receives an empty list. It is not project administration and
exposes no pagination, links, or write operations.

`GET /v3/projects` is the same authorization question under the route the
unmodified Horizon 2026.1 Instances panel issues: the panel resolves each
server's project name through `api.keystone.tenant_list`, which lists projects
with `keystoneclient`. It accepts an unscoped or project-scoped token and
returns the enabled projects in an enabled domain where the subject's durable
role assignments grant at least one role — the identical computation as
`GET /v3/auth/projects` — and an empty list for a subject with no assignment.
It is deliberately a bounded, authorization-filtered project-visibility read,
not Keystone project administration: project create/update/delete, an
administrator list-all, pagination, and links remain unsupported. No
general Keystone project-administration parity is claimed.

The token is a compact JWS JWT signed with HS256 (HMAC-SHA256) using the
workspace-managed `jsonwebtoken` (aws-lc-rs) library. Its header carries
`typ: "JWT"`, `alg: "HS256"`, and a `kid` that is the SHA-256 fingerprint of the
active signing key (`sha256:<base64url>`); its claims carry `sub`, optional
`project`, `issued`, `expires`, `token_id`, and `method`. Verification rejects
`alg: none`, any non-HS256 algorithm, a missing or wrong `kid`, the wrong key, a
tampered payload or signature, an expired token, a malformed token, and tokens
longer than 4096 bytes. A valid signature is never sufficient by itself: the
subject user and any scoped project must still exist and be enabled in the
durable identity snapshot.

Signing-key rotation is verification-compatible but not asymmetric. The active
`token_signing_key` (`O3K_TOKEN_SIGNING_KEY`) signs all new tokens, while
optional `token_verification_keys` (`O3K_TOKEN_VERIFICATION_KEYS` or repeated
`--token-verification-key`) are accepted for verification only so previously
valid, unexpired tokens remain verifiable during a bounded rotation window.
Removing an old key from the verification list retires its tokens. O3K does not
implement or claim RS256/ES256, public-key/JWKS distribution, or asymmetric
token verification; the shared symmetric key remains the sole signing authority.

Tokens issued by releases that predate the `kid` requirement lack a `kid`
header and are rejected fail-closed after upgrade; verification is not weakened
to accept kid-less tokens. During a rolling upgrade, requests may be served by
either an older or an upgraded replica, so pre-change tokens can produce
intermittent 401 responses until clients re-authenticate. Operators should
drain in-flight sessions or wait out the maximum token TTL (one hour in this
bootstrap profile) around the rollout.

Tokens expire after one hour in this bootstrap profile and remain verifiable
across restart when the same key is retained (or retained as a verification
key after rotation). Immediate token revocation (`DELETE /v3/auth/tokens`) is
not implemented: the compatibility profile continues to list
`token-revocation` as unsupported, and an issued token remains valid until
expiry unless its principal or scoped project is disabled in the durable
identity snapshot (see SPEC-0044 for the EA TTL-bounded deviation).

Password verifiers use PBKDF2-HMAC-SHA256 through `ring::pbkdf2` with a
CSPRNG-generated salt and a production default of 600,000 iterations. The
legacy `pbkdf2-sha256$<iterations>$<salt>$<dk>` encoding remains verifiable; a
successful password login through a durable store boundary transparently
re-hashes weaker legacy verifiers (such as low iteration counts) with current
parameters using a compare-and-swap update and never weakens a stronger
configured verifier.

This spec defines only the implemented bootstrap subset. Durable identity
resources, service identity, authorization context, catalog policy, and future
expansion are governed by SPEC-0020 and ADR-0166 (superseding ADR-0161).

## Bootstrap records

```text
user ID:      bootstrap-user
user name:    admin
project ID:   eba29e2d-53de-461d-ae91-ede7402713cb
project name: admin
domain ID:    default
domain name:  Default
role IDs/names: admin, member, reader, service
bootstrap-user assignments: admin and member in the bootstrap project
```

Project and user names are not internal IDs. In particular, the project name
`admin` must never be used where the durable project ID
`eba29e2d-53de-461d-ae91-ede7402713cb` is required by stores, authorization
checks, operations, provider commands, or runner probes.

The durable project ID is a fixed lowercase UUID. External OpenStack services
route project-scoped URLs through a hex-only `project_id` validation regex
(for example Cinder's `[DEFAULT] project_id_regex`, default `[0-9a-f\-]+`),
so a non-hex slug is unrouteable to a real external service (protected run
30993341589: `POST /v3/bootstrap-project/volumes` returned 404 from real
Cinder 28.0.0). The ID was amended from the former slug `bootstrap-project`
to keep O3K-issued tokens addressable by external services under test.

## Catalog

The bootstrap catalog advertises only implemented and enabled service
profiles:

- identity (`/v3`);
- image (`/v2`);
- network (`/v2.0`);
- compute (`/v2.1`);
- Placement only when its public profile is implemented and enabled.

The catalog must not advertise `volumev3` until the Cinder-compatible baseline,
policy, and contract tests pass. Planned services are omitted rather than
represented by placeholder endpoints.

Catalog URLs are derived from validated configuration. Authentication failures
use a generic 401 message and never echo credentials, names, raw tokens,
signing material, or internal errors.

## Authorization context

A successful bootstrap authentication produces the same normalized internal
`AuthContext` required by SPEC-0020. Service modules consume the durable user
and project IDs, roles, expiry, audit identity, and request identity from that
context. They do not parse or reinterpret the raw token independently.

## Evidence

The in-process API tests cover:

- successful issuance;
- `X-Subject-Token`;
- project scope;
- unscoped issuance (omitted `scope` and the `"unscoped"` keyword) with no
  `project`, `roles`, or `catalog` in the response body;
- rejection of a valid unscoped token by a project-scoped OpenStack
  compatibility route and by a native `/o3k/v1` route;
- bounded rejection of unsupported scope shapes and identity methods;
- `GET /v3/auth/projects` returning only the caller's role-assignment projects;
- `GET /v3/projects` returning the same authorization-filtered set, an empty
  list for a subject with no assignment, and 401 for invalid, missing, or
  expired tokens;
- project ID/name distinction;
- invalid password redaction;
- response shape;
- catalog omission for unsupported services.

Identity unit tests cover signing, verification, expiry, invalid credentials,
and restart behavior. Process-level and OpenStack CLI evidence remains part of
the declared TestLab compatibility and full-cloud gates.

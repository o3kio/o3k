# SPEC-0044 — Native IAM governance v1

Status: accepted target contract for #901 (implementation in progress).

## Authority boundary

Native IAM governance administers the **existing canonical durable O3K IAM
authority** and nothing else:

- `keystone_domains`, `keystone_projects`, `keystone_users`, `keystone_roles`;
- `keystone_role_assignments` (project membership / role assignment);
- `operator_assignments` (durable system/operator authority).

There is no second IAM database and no parallel native membership model. An
external IdP proves **external subject identity** only; it never becomes cloud
project/role/operator authority, and no IdP group or role claim creates durable
O3K authority. Araf, CLI, and SDK clients are consumers of this authority, never
authorities.

## Authorization

Every route requires an explicit system-scoped canonical action plus the durable
`operator` role (resolved from `operator_assignments`, exactly as P12-IAM system
tokens are):

- `governance:ReadGovernance` — collection and entity reads;
- `governance:ManageAssignment` — project membership/role-assignment mutation;
- `governance:ManageOperatorAssignment` — operator (system) assignment mutation.

All three are registered with expected resource type `governance:governance`,
accepted principal `User`, `require_ownership = false`, and required role
`operator`. `StaticAuthorizer` additionally rejects any of the three when the
effective scope is not `System` (`ScopeMismatch`), so a project-scoped caller
that happens to hold an `operator`-named role inside a project is still denied.
Ordinary tenants cannot enumerate or administer global IAM, and a caller cannot
grant authority it does not itself hold: grant authority is the system-scoped
action, never a role-name string comparison or a UI filter.

Routes are served by `o3kd` under `/o3k/v1/operator/governance/...`:

| Method | Path | Action |
| --- | --- | --- |
| GET | `/operator/governance/projects` | `governance:ReadGovernance` |
| GET | `/operator/governance/projects/{id}` | `governance:ReadGovernance` |
| GET | `/operator/governance/principals` | `governance:ReadGovernance` |
| GET | `/operator/governance/principals/{id}` | `governance:ReadGovernance` |
| GET | `/operator/governance/roles` | `governance:ReadGovernance` |
| GET | `/operator/governance/capabilities` | `governance:ReadGovernance` |
| GET | `/operator/governance/assignments` | `governance:ReadGovernance` |
| POST | `/operator/governance/assignments` | `governance:ManageAssignment` |
| DELETE | `/operator/governance/assignments/{id}` | `governance:ManageAssignment` |
| GET | `/operator/governance/operator-assignments` | `governance:ReadGovernance` |
| POST | `/operator/governance/operator-assignments` | `governance:ManageOperatorAssignment` |
| DELETE | `/operator/governance/operator-assignments/{id}` | `governance:ManageOperatorAssignment` |

Responses are versioned `v1`.

## Collections and representation

All collections are bounded at the repository boundary: the store applies a SQL
`LIMIT` of `page limit + 1` and orders by the stable canonical primary key.
There is no load-all-and-filter-in-application path. Page size is `1..=200`
(default 50). Continuations are opaque, HMAC-authenticated cursors that bind the
effective scope (`system`), the collection identity, and the full accepted filter
set, so a cursor issued under one scope or filter cannot be replayed under
another.

- **Projects** — canonical safe metadata only (`id`, `domain_id`, `name`,
  optional `description`, `enabled`, `created_at`). No organization, account,
  owner, or customer hierarchy is fabricated, and no project status mutation is
  exposed because the canonical model has no such durable semantics.
- **Principals** — canonical `keystone_users` (`id`, `domain_id`, `name`,
  `kind`, optional `email`, `enabled`, `created_at`). `kind` is `service` when
  the user holds the canonical `service` role in any project, else `user`; this
  is a projection of durable role membership, not a new identity store.
  `password_hash`, tokens, private keys, and service secrets are structurally
  absent from the type and can never be serialized.
- **Roles** — canonical role identity (`id`, `name`, optional `description`,
  `created_at`). Role names are display identity only.
- **Capabilities** — the canonical authorization action inventory projected from
  the kernel `Authorizer` (`action`, `resource_type`, `required_roles`,
  `require_ownership`). Clients must not infer permissions from role names; this
  projection reuses the canonical policy contract instead of introducing a
  second permissions model.
- **Assignments** — canonical `(principal_id, project_id, role_id, id,
  created_at)`, optionally filtered by any of the three references. Filters are
  pushed into SQL and bound into the cursor identity.
- **Operator assignments** — canonical (`id`, `principal_id`, `profile`,
  `enabled`, `created_at`, `updated_at`). Only the recognized `operator-console`
  profile is accepted; an unknown profile is a `BAD_REQUEST`.

## Mutation semantics

- **Assignment create** validates that the referenced principal and project
  exist and are enabled and that the role exists, in a single store check.
  Dangling references are rejected (`BAD_REQUEST`) rather than persisted; the
  durable `UNIQUE(user_id, project_id, role_id)` constraint prevents duplicate
  cloud authority. Creation is **idempotent**: replaying an identical assignment
  returns the existing canonical assignment and creates no new authority and no
  new audit event. Two concurrent identical creates converge to exactly one row
  through the durable unique constraint, never a process-local lock.
- **Assignment delete** removes the referenced assignment and returns `204`; an
  absent assignment is `RESOURCE_NOT_FOUND`.
- **Operator assignment create** validates the principal exists and is enabled
  and is likewise **idempotent** against the durable `UNIQUE(user_id, profile)`
  constraint. It is deliberately a distinct action so operator authority can
  never be granted through the ordinary assignment action.

## Audit

Every governance mutation commits its required durable `AuditEvent` **in the
same transaction** as the domain change (SPEC-0042). If the audit insert fails or
collides, the domain change is rolled back and the request fails; there is no
observable partial authority. The audit record carries the actor and effective
scope from the `AuthContext`, the action, the target durable identifier
(including project, principal, credential, token-issuance operation,
assignment, or operator-assignment as applicable), the target project (or
`system`) as the owner scope, and the request/audit correlation identifiers.
Audit records never contain credentials, tokens, request keys, or secret
material. An idempotent replay that performs no write emits no audit event.

## Authorization convergence

Governance mutations change the durable IAM authority. The identity snapshot
that backs token issuance, federated scope discovery, and `AuthContext`
derivation is reloaded from durable storage after a successful governance
mutation, so a subsequent canonical re-authentication / token exchange / scope
discovery reflects the new membership and revocation without a process restart.
Reloads are serialized so an earlier commit's reload can never overwrite a later
commit's, and a reload failure after a committed mutation is surfaced to the
caller (fail-closed) rather than silently leaving stale in-process authority.

Distributed token revocation is explicitly out of scope; no #901-specific
recovery state is introduced.

### Existing-token semantics (TTL-bounded)

An **already-issued** token keeps its original lifetime. Its project `AuthContext`
roles are re-derived from the refreshed snapshot on the next verification, so a
role grant/revoke is reflected in role-based decisions. However, the canonical
authorizer decides owner-scoped actions by scope ownership, not by membership
roles: removing a principal's **last** membership in a project does not make
that principal's already-issued project token stop performing owner-scoped
actions (which carry no required role) until the token expires. New token
exchanges after revocation never receive the removed membership because
federated scope discovery excludes projects without assignments. Operators must
treat revocation of owner-scoped authority as bounded by the configured token
TTL; shortening TTL is the accepted control. Making removal of the final
membership immediately invalidate in-flight owner-scoped authorization would be
a P12-IAM authorization-model change and is deliberately not part of #901.

## Store parity

SQLite and PostgreSQL implement the same behavior through a shared
`GovernanceRepository` contract. Both apply the bounded keyset page, the same
unique-constraint conflict semantics, and the same same-transaction audit
commit. Migration `0044_governance_indexes` (SQLite) and
`0027_governance_indexes` (PostgreSQL) add the filtered-listing indexes; no new
IAM tables are created and existing memberships are preserved.

## Error semantics

Errors use RFC 9457 `application/problem+json` with the canonical native codes:
malformed request → `BAD_REQUEST`; missing authentication → `UNAUTHORIZED`;
insufficient scope/role → `FORBIDDEN`; absent (or non-visible) record →
`RESOURCE_NOT_FOUND`; invalid reference → `BAD_REQUEST`; unavailable/degraded
storage or audit → `NOT_AVAILABLE`; internal/corrupt state → `INTERNAL_ERROR`.
Responses never leak SQL, database URLs, tokens, credential material, provider
details, or private paths. Transport-level rejections that occur before handler
logic (unknown or malformed JSON body fields, wrong content type) are answered
by the axum extractor with `422 UNPROCESSABLE_ENTITY` outside the
`problem+json` application contract, consistent with the rest of the native
surface.

## EA qualification extension (protected contract required)

The Early Access profile requires a bounded extension to this canonical
governance authority for installed IAM qualification. The extension consists
only of authenticated, system-scoped O3K-native governance operations to create
an enabled project, create an enabled principal, issue a short-lived
project-scoped access token through an authenticated TLS response, assign/remove
project membership, and disable the qualification principal or project. The
principal's long-lived authentication credential is separate from the
short-lived access token, whose immutable integer timestamps satisfy
`0 < exp - iat <= 900` seconds for the EA qualification. The underlying
credential follows its own reviewed creation and rotation policy. Credential
disclosure is at-most-once at the application response boundary. It does not
guarantee client receipt or durable client storage, and a client acknowledgement
does not prove durable storage. The service uses a cryptographically secure
random generator and persists only a verifier and non-secret metadata. It
durably commits disclosure authorization before returning a secret-bearing
response, and exactly one concurrent request can win for a given issuance.
`disclosure-committed` means the application durably authorized one response;
it does not assert client receipt or storage. The verifier, disclosure
authorization, audit event, and secret-free request result commit atomically.
No durable `pending` issuance exists: a transaction that does not commit leaves
no credential or request pin, and retry is safe once durable state is
available. If the commit outcome cannot yet be observed, serving fails closed
until the store can resolve the durable request identity. Once committed, a
lost or unknown response is never replayed with the secret; recovery requires
explicit authenticated rotation or revocation. Secret-bearing responses set
`Cache-Control: no-store`; secrets are absent from retries, reads, logs, traces,
audit events, and idempotency records. No mandatory client acknowledgement is
required for EA.

Project-token idempotency persists immutable claims and an identity-service
integrity proof, never the raw JWT. Exact replay reconstructs the token from
those claims and the same signing-key identity, with immutable original issue
and expiration timestamps and no increase to the 900-second EA TTL. The proof
is not a bearer access token. Replay binds authenticated actor, effective
scope, operation identity, and request body; concurrent equivalent retries
converge on one durable result. Tampering, expired replay, unavailable or
changed signing keys, and any inability to reconstruct the exact token fail
closed without minting a replacement. Disabled principals/projects retain
canonical IAM rejection semantics. Membership-removal behavior remains bounded
by the accepted token authority contract. These operations must use the canonical `AuthContext`,
registered governance actions, durable IDs, same-transaction audit, request
idempotency, and fail-closed crash/unknown-outcome recovery. Secret material is
never returned in ordinary responses or written to audit, logs, or evidence.

This is an O3K-native system operator capability only. It does not add Keystone
project/user/credential administration routes, change the selected Keystone
compatibility profile, create a second IAM store, or make Keystone vocabulary
authoritative. The extension requires a protected implementation PR and owner
acceptance before it is usable for EA acceptance (the separate independent
security-review prerequisite for the EA scope is removed by ADR-0196; protected
review, required CI, and executable evidence remain). The bounded check-12
handlers and routes are registered in `o3k_native_api::router`; as of
`8d5a678f`, production `o3kd` (`o3k_api::router_with_state`) does not yet mount
them, and no first-operator path exists. Until the amendment below is accepted,
implemented, and qualified, SPEC-0052 check 12 remains `NOT_RUN`/blocked.

The extension's actions are explicit and use the same system-scoped policy
registration as the v1 actions: `governance:ManageProject`,
`governance:ManagePrincipal`, `governance:ManageCredential`,
`governance:IssueProjectToken`, and `governance:DisableIdentity`. Each action
uses the `governance:governance` resource type, requires an enabled durable
`operator_assignments` record for the authenticated principal with the
`operator-console` profile, and rejects a non-`System` effective scope. Project membership mutations
continue to use `governance:ManageAssignment`. The implementation must expose
stable operation IDs for these actions and require a caller-supplied request
identity/idempotency key; the key is opaque metadata and must not contain or
echo credential or token material.

Create, credential, token-issue, assignment, and disable requests must be
replay-safe. A replay with the same key and an equivalent request returns the
original durable result without creating authority or authorizing secret
disclosure a second time. Reuse of a key with a different request is rejected
without revealing whether a foreign resource exists. If the handler cannot
observe whether disclosure commitment won, it fails closed until the durable
request identity can be read. Once committed, retries return only the durable
`disclosure-committed` state and operation identity; they never include,
reconstruct, or redisclose the credential secret. Credential rotation or
revocation is a new explicitly authorized operation with its own request
identity.

### Initial operator bootstrap and production route mounting (proposed amendment)

**Status: Proposed for owner acceptance (2026-12-16), bounded to SPEC-0052
`early-access-v1` / `installation-local`.** This subsection governs only the
one-time first-operator path and production serving of the governance routes;
it adds no general unauthenticated administration capability.

- **Canonical repository boundary:** initial operator bootstrap executes
  through `GovernanceRepository` on the existing canonical IAM tables
  (`keystone_users`, `governance_credentials`, `operator_assignments`, audit,
  and `governance_requests`). No second store, seed fixture, or Keystone
  admin API is introduced.
- **Atomicity and audit:** one store transaction verifies zero enabled
  `operator_assignments` rows and an unconsumed per-installation bootstrap
  latch, then inserts the fresh dedicated human principal (server-allocated
  UUID, `default` domain, unusable placeholder row verifier; never
  `bootstrap-user`), its active `password` credential (PBKDF2 verifier only),
  its enabled `operator-console` assignment, the durable `AuditEvent`, the
  secret-free `GovernanceRequestRecord` pin, and the permanent latch. An audit
  or pin failure rolls back the entire bootstrap. If audit or storage is
  unavailable or the commit outcome cannot be observed, the request fails
  closed (`503 NOT_AVAILABLE`).
- **Replay and disable safety:** the audit record identifies the existing
  `o3k-bootstrap` service principal as the installation bootstrap actor (never
  `bootstrap-user`), `governance:BootstrapInitialOperator` action, target
  principal/credential/operator-assignment IDs, `installation_id`, `site_id`,
  and request/operation correlation, and never contains the bootstrap secret,
  password, verifier, or token. Equivalent retries return the pinned
  secret-free response without writes or a new audit event, and never
  re-enable a disabled principal, credential, or assignment. Once committed,
  the latch permanently rejects any new `request_id` with `409 CONFLICT`,
  including after all operators are disabled. The bootstrap route returns no
  access token; `PasswordAuth` with `scope: {kind: "system"}` exchanges the
  disclosed credential for a `System` token only while the principal and its
  `operator-console` assignment remain enabled, and verification re-checks
  both on every request.
- **Production route parity:** `o3kd` serves `o3k_api::router_with_state`, so
  the production router must mount all v1 governance reads, assignment
  mutations, and check-12 mutations from the same shared route-mounting
  definition as `o3k_native_api::router`. Every mounted route performs bearer
  authentication (`401` on missing/invalid/disabled identity) before
  system-scope and `operator` policy authorization (`403` on project scope or
  missing/disabled `operator-console` assignment) and only then enters request
  validation and the workflow. Real-process `o3kd` tests must prove `401`,
  `403`, and authorized handler dispatch (no `405` or generic-action `422`
  fallthrough) for every mutation route.

Wire schemas are in
[native-iam.yaml](../../contracts/openapi/native-iam.yaml) and
[native-governance-v1.schema.json](../../contracts/native-governance-v1.schema.json).

## Non-goals

Organization/account/customer hierarchy; IdP user lifecycle provisioning; IdP
password or token custody; arbitrary policy-expression editing; browser custody
of service secrets; rewriting P12-IAM authentication/token exchange; and
project-scoped self-service administration. The EA extension is limited to the
authenticated system-scoped operator actions described above.

The response schemas are in
[native-governance-v1.schema.json](../../contracts/native-governance-v1.schema.json).

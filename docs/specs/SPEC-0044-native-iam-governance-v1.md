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

### Signing-key rotation, revocation deviation, and verifier upgrade (EA)

Token-signing key rotation is a bounded verification overlap, not asymmetric
signing. The active signing key (`token_signing_key`) signs every new JWT and
its SHA-256 fingerprint is the token header `kid`; configured
`token_verification_keys` accept unexpired tokens signed by previously active
keys for verification only. Removing a previous key retires its tokens.
Governance project-token replay remains bound to the active key identity: a
token accepted through a previous verification key still validates for ordinary
requests, but replay extraction/reconstruction fails closed rather than
minting or replaying under a changed active key. Tokens issued before the
`kid` requirement lack a `kid` header and are rejected fail-closed after
upgrade; rolling upgrades may therefore produce intermittent 401 responses for
pre-change tokens until clients drain or re-authenticate within the configured
TTL. No RS256/ES256, public-key, or JWKS distribution behavior is claimed.

The selected Keystone compatibility profile continues to list
`token-revocation` under `unsupported_operations`; this is an explicit EA
deviation. `DELETE /v3/auth/tokens` is not exposed, no durable revocation list
or distributed revocation state is introduced, and the registered canonical
action `identity:RevokeToken` has no public route. Disabling a principal or
project rejects subsequent authentication and token validation; disabling a
credential rejects subsequent exchanges using that credential. Membership
removal limits new scopes and role-based decisions, but an already-issued token
retains its original lifetime up to the configured TTL (and the 900-second EA
governance bound). Operators shorten TTL or remove an old signing key from the
verification list to bound outstanding token authority.

Legacy `pbkdf2-sha256$<iterations>$<salt>$<dk>` password verifiers remain
accepted and production verifiers use 600,000 PBKDF2-HMAC-SHA256 iterations
through `ring::pbkdf2` with a CSPRNG salt. A successful password login through
the authenticating durable boundary upgrades a weaker user-row or
governance-credential verifier with a compare-and-swap store update; stale
updates and store failures leave the existing verifier unchanged and never
weaken an explicitly stronger verifier. A replica that loses a cross-process
compare-and-swap attempts a best-effort identity snapshot refresh from durable
storage so later logins can verify the winning verifier instead of repeating
derivation and CAS. If that refresh fails, the replica logs only a generic
failure, leaves the existing snapshot untouched, and still completes the
already-verified authentication; later logins may repeat derivation and CAS
until a reload succeeds.

Bootstrap reseeding reuses an existing verifier only when it has full salt and
digest lengths, meets the configured iteration floor, and is current at
production strength when the configured count is production. Malformed legacy
parameters are re-derived even when their digest happens to verify.

Governance-created user rows carry a non-authenticating placeholder rather than
a user password verifier. Rows created by the pre-sentinel workflow hold a
random PBKDF2-shaped placeholder; when the principal has governance credential
records and the user-row value matches that legacy placeholder shape, password
authentication skips the user-row verifier and authenticates only through
governance credentials. Disabled governance credentials do not fall back to the
placeholder. Real user-row password verifiers remain accepted alongside
governance credentials. The shape check is a non-destructive compatibility
heuristic, not a durable migration: a legacy placeholder row whose governance
credential records were all removed is still treated as an ordinary verifier
and fails closed after verifying no password. The probability that an
independently generated random production verifier matches the legacy UUID-v4
shape (six fixed bits in each of the salt and two digest halves) is
approximately 1 in 262,144. If a genuine user password verifier matches that
shape while the principal has governance credential records, the user-row
verifier is suppressed and its password login fails closed; this is never an
authentication bypass, disabled governance credentials also fail closed, and
without governance credential records the genuine user-row verifier remains
accepted.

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

**Status: Proposed for owner acceptance (2026-12-16, revised after independent
contract/security review), bounded to SPEC-0052 `early-access-v1` /
`installation-local`.** This subsection governs only the one-time
first-operator path, strict native token-request validation, and production
serving of the governance routes; it adds no general unauthenticated
administration capability.

- **Canonical identity and repository boundary:** installation/site authority
  is solely the startup-verified `/etc/o3k/installation-identity.json`
  (`o3k-installation-identity-v1`, canonical lowercase UUIDv4 `installation_id`
  and `site_id`, distinct from ADR-0194 remote-enrollment UUIDv5 identifiers),
  retained in `NativeApiState`. Initial operator bootstrap executes through
  `GovernanceRepository` on the existing canonical IAM tables
  (`keystone_users`, `governance_credentials`, `operator_assignments`, audit,
  `governance_requests`, plus a minimal per-installation singleton bootstrap
  latch record). No second IAM store, seed fixture, or Keystone admin API is
  introduced. The root-only local CLI entrypoint is `o3k bootstrap operator
  --operator-name <name> --request-id <id> --secret-out <path> [--api-url
  <url>]`, which reads the verified identity locally and writes a first-time
  disclosed secret only to a new root-owned `0600` `O_EXCL` file (never
  overwriting on replay).
- **Deterministic admission order:** verified EA profile/identity (`403` on
  non-EA, `503` if selected EA identity is unobservable) -> constant-time
  `X-O3K-Bootstrap-Secret` authentication (`401`) -> structural body/member
  validation (`400`) -> normalized `installation_id`/`site_id` binding (`403`)
  -> durable `request_id` replay lookup (`200` creation-time snapshot or `409`
  on fingerprint/action mismatch) -> duplicate `operator_name` pre-check
  (`409`, never consuming the latch or writing a pin/audit) -> atomic commit.
- **Atomic singleton latch and insert-only transaction:** one store
  transaction claims the `installation_id` singleton latch by database
  compare-and-swap (`INSERT ... ON CONFLICT (installation_id) DO NOTHING` or
  conditional `UPDATE ... WHERE consumed_at IS NULL`, requiring
  `rows_affected() == 1` under PostgreSQL `READ COMMITTED` and SQLite immediate
  write serialization; never a process-local lock or bare `SELECT` count),
  verifies zero enabled `operator_assignments` under that lock, and inserts
  (a) the fresh dedicated human principal (server-allocated canonical UUIDv4,
  `default` domain, unusable placeholder row verifier, strictly insert-only —
  never `ON CONFLICT DO UPDATE` or upsert of `bootstrap-user`/`admin`), (b) its
  active `password` credential (PBKDF2 verifier of a 43-character base64url
  CSPRNG secret only), (c) its enabled `operator-console` assignment, (d)
  **exactly one** `AuditEventRecord`, and (e) the secret-free
  `GovernanceRequestRecord` pin. `rows_affected() != 1`, a raced name
  conflict, or any audit/pin failure rolls back every write including latch
  consumption. Unobservable commit outcome returns `503 NOT_AVAILABLE` until
  the durable request identity resolves.
- **Single audit event and correlation identity:** the one audit record uses
  `principal_id = "o3k-bootstrap"` (`service`), `effective_scope = "system"`,
  `owner_scope = "system"`, `service = "governance"`, `action =
  "governance:BootstrapInitialOperator"`, `resource_type =
  "governance:governance"`, `resource_id = <new principal_id>`, `outcome =
  "succeeded"`, and `request_id = <HTTP correlation request_id>` (never the
  body idempotency key, which lives only in `governance_requests`).
  `reason_category` carries only bounded `installation_id`, `site_id`,
  `credential_id`, and `operator_assignment_id` metadata — never secrets,
  verifiers, tokens, or idempotency keys.
- **Normalization, replay snapshot, and disable safety:** UUIDv4 inputs are
  normalized to canonical lowercase hyphenated form before binding comparison
  and request fingerprinting; `request_id` (1..=128 UTF-8 bytes) and
  `operator_name` (1..=256 UTF-8 bytes, no leading/trailing whitespace) reject
  C0/DEL control characters. The pinned `response_json` is the immutable
  creation-time snapshot (`secret` omitted, `enabled: true`, `status:
  "active"`). Equivalent retries return that exact snapshot verbatim without
  reads of live authority, writes, or new audit, even after later disable or
  rotation, and never re-enable any record. Once committed, the latch
  permanently rejects any new `request_id` with `409 CONFLICT`, including
  after all operators are disabled.
- **Strict token-request union and EA password `System` exchange:**
  `/identity/tokens` enforces the per-method allowed-member table in SPEC-0052
  §check-12 (matching the OpenAPI `oneOf` with `deny_unknown_fields` on all
  variants and nested objects, rejecting `password`+`federated`, `scope` on
  `token`, and all other cross-method members with `400`). `PasswordAuth` with
  `scope: {kind: "system"}` is gated strictly to verified EA
  `installation-local` controllers (`403 FORBIDDEN` on non-EA before
  authentication). On EA, `0 < exp - iat <= 900` (`min(configured_ttl, 900)`)
  applies to exactly three variants: native password `System`, native password
  project scope, and `governance:IssueProjectToken`; Keystone `/v3`, federated
  OIDC, native `TokenAuth` reauthentication, credential lifetimes, and non-EA
  TTLs are unchanged. Verification re-checks enabled principal and enabled
  `operator-console` assignment on every request.
- **Extraction versus semantic validation:** `/bootstrap/operator` and
  `/identity/tokens` map extractor failures (size, syntax, duplicate keys,
  types, unknown/cross-method members) to `400 BAD_REQUEST` `problem+json`
  and run semantic checks after extraction. The existing check-12
  `governance_admin` DTOs retain their documented extractor `422` behavior.
- **Production route parity and response schemas:** `o3kd` serves
  `o3k_api::router_with_state`, so the production router must mount
  `/bootstrap/operator` and all 22 v1 governance operations from the same
  shared route-mounting definition as `o3k_native_api::router`. Real-process
  `o3kd` tests must cover all 24 check-12 operations (1 bootstrap + 1 identity
  token + 22 governance) plus concurrent first-operator
  races (`READ COMMITTED` and SQLite), audit/pin rollback, unknown outcomes,
  replay-after-disable creation-time snapshots, and verification fencing as
  enumerated in SPEC-0052. Touched response schemas are aligned with the
  serializers: `OperatorAssignmentView.profile` is constrained to
  `operator-console`, and `PrincipalProjection` in `native-iam.yaml` admits
  the serializer-emitted `password_expires_at: null` field.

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

# Issue #1241 — SPEC-0052 check-12 operator bootstrap evidence

Status: Local repository and real-process evidence for the accepted SPEC-0052
§8 check-12 contract amendment. This is **not** installed-host or
exact-release-artifact qualification evidence and confers no release credit.
SPEC-0052 §8 exact-artifact evidence and owner GO remain required.

- **Issue:** [#1241](https://github.com/o3kio/o3k/issues/1241), check 12.
- **Branch/base:** `feat/1241-first-operator-bootstrap` rebased onto
  `3903bce6` (origin/main including merged #1352/#1380 tenant-role/audit/
  metering changes and its `0066`/`0067` migrations); implementation,
  independent-review, re-review corrections, and the migration renumber to
  `0068` are on this branch.
- **Deployment/evidence profile:** `o3k-early-access-v1`; Ubuntu 24.04 LTS
  x86_64, PostgreSQL 16 verified-EA runtime, root installation-owner CLI, Linux
  mount namespace for the real-process test fixture. SQLite remains the
  supported minimal TestLab/portable default and is **not** a verified-EA
  runtime backend.
- **Canonical domain/authority:** O3K IAM / Cloud Kernel retains canonical
  principal, credential, operator-assignment, operation, audit, and bootstrap
  latch authority. The bootstrap handler is secret-authenticated; governance
  and native bearer routes use O3K `AuthContext` authorization. Execution
  providers are not involved.
- **Compatibility impact:** shared operator/governance routes are mounted once
  for both the native router and the production `o3k_api::router_with_state`
  path; every OpenStack compatibility/Keystone bearer path reloads the durable
  identity snapshot and fences disabled authority. No OpenStack compatibility
  operation or profile is added.
- **Database/footprint:** adds
  `crates/o3k-store/migrations/0068_installation_operator_bootstrap.sql` and
  `migrations_postgres/0068_installation_operator_bootstrap.sql` (following
  merged `0066_audit_scope_kind` and `0067_metering_scope_kind`) plus the
  `installation_operator_bootstrap` state-inventory entry. SQLite and
  PostgreSQL store adapters share the same atomic latch transaction semantics.
  No new daemon or process is added.
- **Contract:** accepted SPEC-0052 §8 check-12 amendment (2026-12-18);
  [contracts/openapi/native-iam.yaml](../../contracts/openapi/native-iam.yaml)
  and [native-governance-v1.schema.json](../../contracts/native-governance-v1.schema.json)
  govern the wire contract.

## Covered review corrections

1. **Accepted contract status:** SPEC-0052 and the OpenAPI description are
   marked accepted (2026-12-18) while explicitly withholding installed or
   release credit absent exact-artifact evidence.
2. **PostgreSQL-only verified EA:** installation verification retains only
   `payload.backend == "postgresql"`; the real-process concurrent race proof
   uses PostgreSQL 16 at default `READ COMMITTED`. The SQLite store race test
   is documented below as store conformance, never as an EA runtime gate.
3. **Explicit non-operator bearer semantics:** project-scoped bearer on
   system-scoped governance routes returns `403`; a `System` bearer whose
   durable `operator-console` assignment was removed or disabled returns `401`;
   a defense-in-depth injected non-operator `System` `AuthContext` is denied
   with `403`. Real-process coverage exercises all 24 check-12 operations
   (1 bootstrap + 1 identity token + 22 governance) and native bearer/token
   routes with zero mutation on denial.
4. **Distinct identity IDs:** `installation_id != site_id` is enforced in local
   CLI installation-identity verification, retained-native installation
   validation, and bootstrap request validation (equal IDs are malformed).
5. **Verification fencing:** native `TokenAuth` reauthentication,
   `auth_context`, token issuance/federated discovery, and OpenStack
   compatibility `require_auth_context`/`project_auth_context`/`authenticated_subject`/
   `/v3/auth/tokens` issuance, validate, and check reload the durable snapshot
   before validation. Disabled principal/domain/assignment yields `401` on
   native/reauth/compat project routes and `404` on Keystone validate/check.
6. **Disabled `Default` domain:** System password issuance, System token
   verification, and federated System authorization reject a disabled or
   missing `Default` domain.
7. **CLI `--secret-out` preflight and descriptor-relative write:** the
   root-only CLI traverses the parent path component-by-component without
   following symlink intermediate components, requires the parent directory to
   be root-owned and not group/other writable, verifies a nonexistent
   destination, and proves create/file-`fsync`/directory-`fsync` capability
   before any network request, so preflight failure cannot consume the
   one-time latch. It retains the validated parent dirfd across the network
   call and uses `openat`/`statat`/`unlinkat` relative to it for the later
   secret write and cleanup, eliminating parent-path replacement TOCTOU.
   Existing destinations are always refused (including secret-free replay);
   replay must use a fresh nonexistent path and creates nothing. Recovery
   guidance directs operators to authenticated credential rotation or the
   clean-rebuild boundary, never re-bootstrap.
8. **CLI secret-file posture:** `O3K_BOOTSTRAP_SECRET_FILE` is opened with
   `O_NOFOLLOW | O_NONBLOCK`, then file-descriptor metadata is validated before
   and after the bounded read: single-link regular file, root-effective-UID
   owner, no group/other/special bits, owner-readable.
9. **Constant-time comparison:** secret length difference is compared as
   `usize` (not truncated to `u8`) while still scanning the maximum length.
10. **Governance TTL cleanup:** removed the unused
    `GovernanceAdminAdapter.installation` field; governance token issuance
    retains its pre-existing unconditional 900-second bound.
11. **Migration collision resolved after #1352 merge:** the migration is
    numbered **0068** in both `crates/o3k-store/migrations/` and
    `migrations_postgres/`, after merged #1352 migrations
    `0066_audit_scope_kind` and `0067_metering_scope_kind`. The checked-in
    state inventory was regenerated with
    `O3K_REGENERATE_INVENTORY=1 cargo test -p o3k-store --all-features state_inventory`
    (without `CI` set) and includes 0066/0067/0068 in order with matching
    SQLite/PostgreSQL catalog hashes and migration-id inventory entries.
12. **Protected CI evidence lane:** `.github/workflows/ci.yml` defines the
    mandatory `ea-check12-operator-bootstrap` job pinned to `postgres:16.4`,
    running the SQLite and PostgreSQL 16 store conformance race tests and the
    root/mount-namespace EA real-process suite; `tests/ci-workflow.sh`
    structurally rejects job/step guards or contract drift.

### Re-review follow-up corrections

13. **PostgreSQL database-global bootstrap serialization:** PostgreSQL
    `bootstrap_initial_operator` acquires a fixed-key transaction-scoped
    `pg_advisory_xact_lock` as the first statement of its `READ COMMITTED`
    transaction, before claiming the latch keyed by `installation_id`
    (binding preserved), verifying zero enabled operators, and creating IAM
    state. The new store conformance test
    `postgres_bootstrap_distinct_installation_ids_are_globally_serialized`
    races eight distinct installation IDs and proves exactly one committed
    enabled `operator-console` assignment/latch with seven bounded conflicts
    and all loser latch/IAM/audit/pin writes rolled back; the existing
    same-installation race and forced audit/pin rollback test remains intact.
14. **CLI `--secret-out` TOCTOU and parent-posture hardening:** preflight
    rejects symlink intermediate components and non-root-owned or group/other
    writable parent directories, and retains the preflighted parent dirfd
    through the network/bootstrap call for all later `openat`/`statat`/
    `unlinkat`/`fsync` operations. Unit tests cover unsafe parent modes,
    wrong ownership, symlink components, parent-path replacement with a
    symlink after preflight, and destination creation after preflight; the
    root/mount-namespace CLI real-process test proves writable-parent and
    symlink-parent failures occur before network access and leave the latch
    unconsumed.
15. **Operation-count arithmetic:** SPEC-0052 and this evidence now state
    **24 check-12 operations** consistently: 1 bootstrap (`POST
    /bootstrap/operator`) + 1 identity token route (`POST /identity/tokens`)
    + 22 governance operations.
16. **Path-level disabled `Default` domain coverage:** the verified-EA
    PostgreSQL real-process test
    `check12_ea_disabled_default_domain_fences_native_governance_and_compat_bearers`
    disables `keystone_domains.enabled` for `default` and proves over HTTP that
    an already-issued System bearer is fenced (`401`) on `/identity/me`,
    `/operator/profile`, `/operator/governance/capabilities`, native token
    exchange/reauth, and compatibility `/v3/auth/projects`/`/v2/images`, with
    `404` on Keystone validate/check (`GET`/`HEAD /v3/auth/tokens`) and `401`
    on Keystone token reauth issuance (`POST /v3/auth/tokens`). The
    compatibility SQLite HTTP test `keystone_and_compatibility_paths_fence_disabled_default_domain`
    in `crates/o3k-api/tests/identity_verification_fencing.rs` covers the same
    disabled-domain compatibility paths including `POST /v3/auth/tokens`
    reauth; SPEC-0044 and SPEC-0052 operation counts are aligned at 24
    check-12 operations, and SPEC/evidence wording is scoped accurately to
    System-token issuance/verification/authorization behavior.
17. **Residual risk — per-request snapshot reload amplification:** each bearer
    verification path reloads the durable identity snapshot to preserve
    immediate fencing. Under high bearer traffic this per-request database read
    can amplify DB load; an invalidation/batching optimization is a follow-up
    and must not weaken the durable fencing boundary. No code change was made
    for this item.
18. **Post-#1352 rebase integration:** the rebase preserves #1352's bounded
    tenant-role/audit/metering behavior and typed `System` token scope
    (`TokenScope::System`, explicit `ClaimScope` discriminators, `system.all`
    token projection) together with #1241 check-12 bootstrap. The Default
    domain and operator-console assignment fencing now apply to the typed
    System scope; EA System issuance/verification and native response
    projection emit the typed `system: {all: true}` shape (no legacy project
    sentinel), while the 22 governance operations remain on the merged
    system-role/audit APIs. Bootstrap and all 24 check-12 routes were re-run
    against the rebased tree.
19. **Non-vacuous System TokenAuth reauthentication:** `TokenService::reauthenticate_system`
    re-verifies the presented token under the current durable snapshot,
    requires the typed `TokenScope::System` scope (project and unscoped tokens
    fail closed), and issues a fresh typed System token with method `token`,
    `system: {all: true}`, no `project`, canonical `operator` role projection,
    and the configured TTL (native TokenAuth reauthentication is not subject
    to the EA 900-second cap). `TokenIssuerAdapter::issue_native` uses it after
    the durable snapshot reload, while the project TokenAuth path is
    unchanged. Unit coverage proves enabled success with typed
    System/operator/no-project projection and 3600-second TTL plus post-reload
    fencing on disabled principal, removed operator assignment, and disabled
    Default domain; the non-EA SQLite real-process test asserts enabled
    `POST /identity/tokens` token-reauth `201` with typed System projection and
    configured TTL before asserting disabled/removed assignment `401` fencing,
    while the verified-EA PostgreSQL real-process test asserts the enabled
    success before asserting disabled `Default`-domain `401` fencing.

## Concurrency and rollback proof

- **Verified-EA runtime race (PostgreSQL 16, default `READ COMMITTED`):**
  `bins/o3kd/tests/check12_ea_operator_bootstrap_process.rs` test
  `check12_ea_concurrent_distinct_and_identical_bootstrap_races` issues
  parallel distinct-`request_id` bootstrap requests against one fresh verified
  EA installation and asserts exactly one secret-bearing `200`, N-1 `409`s,
  one latch row, one principal, one credential, one operator assignment, and
  one audit event; identical `request_id` calls converge without a second
  secret disclosure.
- **Store conformance race (SQLite):**
  `crates/o3k-store/src/governance.rs` test
  `concurrent_sqlite_bootstrap_has_exactly_one_winner` proves one committed
  winner and seven conflicts across eight concurrent callers on a file-backed
  SQLite store.
- **Store conformance race and rollback (PostgreSQL 16):**
  `crates/o3k-store/tests/postgres_governance.rs` test
  `postgres_bootstrap_initial_operator_concurrency_and_rollback` proves the
  PostgreSQL `READ COMMITTED` singleton latch race and full transaction
  rollback on forced audit failure; test
  `postgres_bootstrap_distinct_installation_ids_are_globally_serialized`
  proves distinct installation IDs racing under the fixed-key
  `pg_advisory_xact_lock` yield one committed enabled `operator-console`
  assignment/latch while all losers conflict and roll back.
- The verified-EA runtime is PostgreSQL-only; none of the store-level tests
  substitutes for the PostgreSQL real-process EA gate.

## Reproduction (Ubuntu 24.04, PostgreSQL 16, root)

```bash
# Build the sibling o3k CLI used by the root-only real-process CLI test.
cargo build -p o3k --bin o3k --all-features

# Shared store conformance: SQLite and PostgreSQL 16.
cargo test -p o3k-store --lib --all-features \
  concurrent_sqlite_bootstrap_has_exactly_one_winner -- --nocapture
O3K_DATABASE_URL='postgresql://postgres:o3k-test-password@127.0.0.1:5432/postgres' \
  cargo test -p o3k-store --test postgres_governance --all-features \
  postgres_bootstrap_initial_operator_concurrency_and_rollback -- --nocapture
O3K_DATABASE_URL='postgresql://postgres:o3k-test-password@127.0.0.1:5432/postgres' \
  cargo test -p o3k-store --test postgres_governance --all-features \
  postgres_bootstrap_distinct_installation_ids_are_globally_serialized -- --nocapture

# PostgreSQL 16 verified-EA real-process suite (root + unshare(1) required).
O3K_DATABASE_URL='postgresql://postgres:o3k-test-password@127.0.0.1:5432/postgres' \
  cargo test -p o3kd --test check12_ea_operator_bootstrap_process \
  --all-features -- --ignored --nocapture

# Non-EA SQLite real-process 24-operation/auth-matrix test.
cargo test -p o3kd --test check12_native_iam_process --all-features -- --nocapture

# Focused verification-fencing, adapter, contract, and workflow checks.
cargo test -p o3k-identity --all-features disabled_default_domain -- --nocapture
cargo test -p o3k-api --test identity_verification_fencing --all-features -- --nocapture
cargo test -p o3kd --lib --all-features token_workflow_tests -- --nocapture
cargo test -p o3k-native-api --all-features governance_ -- --nocapture
cargo test -p o3k --lib --all-features bootstrap_cli -- --nocapture
bash tests/native-iam-contract.sh
bash tests/ci-workflow.sh
```

The local disposable PostgreSQL URL above is a test-only credential; the suite
creates and drops unique databases and never contacts an installed O3K host.

## Local results (2026-12-19, rebased onto `3903bce6`)

- `cargo test -p o3k-store --lib --all-features state_inventory -- --nocapture`:
  33 passed; the regenerated baseline includes `0066`/`0067`/`0068` in both
  migration trees with matching migration hashes and object ownership entries.
- `cargo test -p o3k-identity --all-features disabled_default_domain -- --nocapture`:
  1 passed.
- `cargo test -p o3k-native-api --all-features governance_system_context_without_operator_role -- --nocapture`:
  1 passed; `admin_mutations_require_system_operator_scope`: 1 passed.
- `cargo test -p o3k-api --test identity_verification_fencing --all-features -- --nocapture`:
  3 passed (including path-level disabled `Default` domain compatibility
  fencing).
- `cargo test -p o3kd --lib --all-features token_workflow_tests -- --nocapture`:
  9 passed (including typed System TokenAuth reauthentication success, TTL,
  and post-reload principal/assignment/Default-domain fencing).
- `cargo test -p o3k-native-api --all-features governance_ -- --nocapture`:
  13 passed.
- `cargo test -p o3kd --test check12_native_iam_process --all-features -- --nocapture`:
  1 passed (non-EA bootstrap gate, strict identity token route/reauth,
  enabled typed System TokenAuth reauth with operator-console projection and
  3600-second configured TTL, all 22 governance operations, and native bearer
  fencing).
- `sudo ... cargo test -p o3k --lib --all-features bootstrap_cli -- --nocapture`:
  6 passed (including unsafe parent posture, symlink components, and retained
  dirfd replacement coverage). The root-only secret-output cases skip under a
  non-root `cargo test` and execute in the protected check-12 lane as root.
- `cargo test -p o3k-store --lib --all-features concurrent_sqlite_bootstrap_has_exactly_one_winner -- --nocapture`:
  1 passed.
- `O3K_DATABASE_URL=... cargo test -p o3k-store --test postgres_governance --all-features postgres_bootstrap -- --nocapture`:
  2 passed (`postgres_bootstrap_initial_operator_concurrency_and_rollback` and
  `postgres_bootstrap_distinct_installation_ids_are_globally_serialized`).
- `O3K_DATABASE_URL=... cargo test -p o3kd --test check12_ea_operator_bootstrap_process --all-features -- --ignored --nocapture`:
  9 passed, 0 failed (PostgreSQL 16.16, root, Linux mount namespace; includes
  disabled `Default` domain HTTP fencing and CLI parent-posture/no-latch tests).
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`:
  passed (includes the affected CLI, store, API, and daemon targets).
- `cargo fmt --all -- --check`: passed.
- `bash tests/native-iam-contract.sh`: passed (27 operations, generated-client
  smoke).
- `bash tests/ci-workflow.sh`: passed.

## Caveats and non-claims

- No installed EA controller, package, authenticated release artifact, SBOM,
  provenance, or exact-artifact §8 campaign was exercised here. This record is
  repository evidence only.
- The PostgreSQL-only verified-EA runtime, SQLite portable TestLab default,
  and SQLite store-conformance proof are distinct claims and are not
  interchangeable.
- Migration renumbering is complete: #1352 owns `0066_audit_scope_kind` and
  `0067_metering_scope_kind`; this change owns
  `0068_installation_operator_bootstrap` in both migration trees, and the
  regenerated state inventory reflects all three in order.
- OpenStack compatibility verification now reloads durable identity state per
  bearer path, which is the bounded correctness boundary for this amendment;
  no distributed immediate token revocation beyond those paths is claimed.
- **Residual risk / follow-up:** the per-request durable identity snapshot
  reload amplifies database read load under high bearer traffic. Batching,
  caching, or invalidation optimization is a follow-up that must preserve the
  immediate durable-fencing boundary; no code change was made for this item.
- Workspace tests excluding the `o3k` package pass with
  `cargo test --workspace --exclude o3k --all-features -- --skip targeted_checkpoint_unprivileged_boundary_publishes_and_releases`:
  the skipped `o3k-compute` test spawns the test binary as the `o3k` user, and
  this checkout's executable path is under `/root` (mode `0700`), so the child
  cannot traverse to `exec` it; that is an environment-path failure, not a
  code regression.
- Known unrelated root-UID local `o3k` package test failures and the backup
  hook hang recorded in the stabilization plan are outside this check-12
  change.

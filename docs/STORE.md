# Durable store

Issue #3 introduces `o3k-store`, a domain-facing durable-store boundary with a
SQLite adapter. SQLx types and row mapping stay inside the adapter; callers use
typed records, UUIDs, operation states, and typed store errors.

## Persistence model

- `resources` stores O3K-owned identity, project scope, desired/observed state,
  generation, observed generation, and an opaque provider ID.
- `operations` stores the operation state, provider operation identity, and
  redacted error fields. `unknown_outcome` is persisted as a first-class state.
- `provider_refs` stores the O3K resource ID to provider name/resource ID
  mapping with uniqueness constraints in both directions.

Migrations are embedded in the crate and run on every open. SQLite foreign keys
are enabled on connections and a bounded busy timeout is configured. File-based
stores create only their requested parent directory; no database is silently
repaired or replaced.

## Concurrency and recovery

Resource updates require the caller's expected generation. A stale update is
reported as `StaleGeneration`, so application logic can retry without silently
overwriting newer intent. Persisting a resource and operation uses one SQLite
transaction and rolls back all writes on constraint failure.

`readiness_check` runs an integrity check and verifies the required schema. A
failed open, migration, integrity check, or schema check is an error that the
runtime must expose as not ready; it is never converted into an empty database.

The public `run_conformance` routine defines the reusable baseline for future
store adapters: persistence, stale-write rejection, unknown-outcome retention,
operation updates, and provider-reference mapping. Additional SQLite tests
cover duplicate IDs, atomic rollback, file restart, and corrupt database input.

### Migration ledger checksum repair

SQLx records a SHA-384 checksum of each applied migration's SQL bytes in
`_sqlx_migrations` and fails closed when the recorded checksum differs. The
SQLite runtime automatically normalizes only one exact legacy version 37
checksum; it does not rewrite version 57 or any other row. A disposable
pre-release qualification host that applied the unpublished `b8059d26` 0057
variant must use the exact guarded PostgreSQL or SQLite ledger-repair
procedure and hashes in the
[v0.4.1-rc.2 release notes](releases/v0.4.1-rc.2.md#pre-release-0057-migration-checksum-repair).
Never edit `_sqlx_migrations` for any other mismatch, failed row, or unknown
state; fail closed and restore or rebuild instead.

## Repository ports

Application services depend on narrow repository ports defined in this crate,
not on the concrete adapters. `SqliteStore`, `PostgresStore`, and the backend
dispatching `O3kStore` implement the same ports, and the reusable conformance
routines exercise the same behavioral contract against each adapter.

### Method budget and leaf traits

Repository leaf traits keep at most ~30 direct methods so implementations and
test fakes stay bounded and composable. `scripts/check-store-trait-budget.py`
measures both direct and transitive effective method counts from every trait
declaration under `crates/o3k-store/src` regardless of visibility or name
(`pub`, `pub(crate)`, `pub(super)`, `pub(in ...)`, or private). The budget is
fixed at 30 and is not configurable upward; every non-aggregate trait is within
30 direct and effective methods. Current direct-method counts are all at or
below 27:

| Port group | Trait | Direct methods |
| --- | --- | ---: |
| Durable (`port/durable.rs`) | `NetworkPlanWorkRepository` | 8 |
| Durable | `ResourceRepository` | 11 |
| Durable | `OperationRepository` | 16 |
| Durable | `StoreControlRepository` | 2 |
| Durable | `ProviderReferenceRepository` | 2 |
| Durable | `AgentCommandRepository` | 6 |
| Durable | `ArtifactTransferRepository` | 6 |
| Durable | `ImageOverlayRepository` | 6 |
| Durable | `RelationshipRepository` | 6 |
| Service (`port/service_repos.rs`) | `CompositionRepository` | 5 |
| Service | `BootstrapRepository` | 8 |
| Service | `RemoteEnrollmentRepository` | 27 |
| Service | `BuildingBlockRepository` | 4 |
| Service | `AuditRepository` | 5 |
| Service | `IdentityRepository` | 26 |
| Service | `KeypairRepository` | 7 |
| Service | `VolumeAttachmentRepository` | 11 |
| Service | `ImageRepository` | 14 |
| Service | `FabricHostIdentityRepository` | 3 |
| Service | `CanonicalNetworkRepository` | 7 |
| Service | `CanonicalRealmRepository` | 13 |
| Service | `CanonicalL3GatewayRepository` | 14 |
| Service | `CanonicalEndpointRepository` | 16 |
| Service | `NetworkIntentRepository` | 4 |
| Service | `NetworkProjectionRepository` | 20 |
| Service | `SecurityGroupRepository` | 11 |
| Service | `PlacementRepository` | 24 |
| Governance (`governance.rs`) | `GovernanceReadRepository` | 18 |
| Governance | `GovernanceMutationRepository` | 16 |
| Storage/quota/coordination | `StorageRepository` | 19 |
| Storage/quota/coordination | `QuotaRepository` | 11 |
| Storage/quota/coordination | `CoordinationRepository` | 10 |
| Storage/quota/coordination | `CanonicalPolicyRepository` | 27 |

### Compatibility aggregate traits

Broad compatibility aggregates are accepted only with their effective method
counts documented and pinned in `scripts/store-trait-budget-allowlist.json`.
The budget checker counts the trait's direct methods plus every transitive
supertrait's direct methods (each reachable trait once), so inherited surface
cannot hide behind a low direct count. It requires every non-allow-listed trait
to stay at or below 30 direct and effective methods. The allow-list schema is
strict: both top-level `budget` (fixed to `30`) and `aggregate_exceptions` are
required, unknown top-level or per-entry fields and duplicate JSON keys are
rejected, every entry must carry strict integer `direct_methods` and
`effective_methods` counts (booleans rejected) plus a non-empty `reason`, and
entries must match the exact current direct/effective counts. Stale entries are
rejected, and a fail-closed `--self-test` exercises parser, budget, and
allow-list schema fixtures.

The trait-header parser handles nested `<...>`, `(...)`, `[...]`, and `{...}`
delimiters (including const-generic defaults such as `{ 1 << 2 }`), `where`
clauses with `Self:` supertrait bounds (parenthesized `Self`, comma-separated
predicates, lifetimes, and higher-ranked `for<'a> Self: Trait<'a>` bounds),
parenthesized bound groups such as `where Self: (A + B)`, `for<'...>`
supertrait bound prefixes, leading-`::` and qualified function-trait bounds
(`::std::ops::Fn() -> u32`, `Fn`/`FnMut`/`FnOnce`, skipped as non-store
traits), qualified marker bounds such as `std::marker::Send` and
`::std::marker::Sync`, and raw identifiers such as `trait r#Hidden`
(normalized to `Hidden`; `r#trait` is not mistaken for a declaration keyword).
Macro invocations at trait-body top level (`many!()`, `foo::bar! { ... }`,
`foo![...]`, or `macro_rules!`) and in supertrait bounds or `where`-predicate
left sides (for example `where ty!(): A` or `where (ty!()): A`) fail closed
with a clear error, while `!` in never-type returns and `#[cfg(...)]`
attributes is accepted. Missing trait bodies, top-level `;`, mismatched header
delimiters, unparseable supertrait bounds, and unknown supertraits fail closed
rather than being ignored.

Residual limitations: the checker analyzes literal syntax in scanned source
only. It cannot see a whole trait generated by an item-level macro invocation,
proc macro, or `include!` when the trait declaration is not present in scanned
source; macro-expanded trait predicates or bounds produced outside the literal
trait header; or trait-body methods generated by attribute proc macros applied
to the trait or its items. These cases remain manual-review concerns even
though literal trait-body macro invocations and macro invocations in
where-predicate left sides or supertrait bounds are rejected fail-closed. The
current store source has no literal trait-body macro invocations, no macro
invocations in parsed trait headers or where-predicate left sides, and no known
whole-trait macro generation; recheck these assumptions when introducing
generative macros. The self-test documents the residual limitation explicitly.

Three former broad traits are now method-free compatibility aggregates with
blanket implementations, so existing generic bounds and callers keep working
without re-implementing a wide surface:

- `DurableStore: Send + Sync + NetworkPlanWorkRepository + ResourceRepository +
  OperationRepository + StoreControlRepository + ProviderReferenceRepository +
  AgentCommandRepository + ArtifactTransferRepository + ImageOverlayRepository`
  — direct 0, effective 57;
- `NetworkRepository: Send + Sync + DurableStore + QuotaRepository +
  CanonicalPolicyRepository + FabricHostIdentityRepository +
  CanonicalNetworkRepository + CanonicalRealmRepository +
  CanonicalL3GatewayRepository + CanonicalEndpointRepository +
  NetworkIntentRepository + NetworkProjectionRepository +
  SecurityGroupRepository` — direct 0, effective 183;
- `GovernanceRepository: Send + Sync + GovernanceReadRepository +
  GovernanceMutationRepository` — direct 0, effective 34 (read 18 + mutation
  16).

Before this split, `DurableStore` and `NetworkRepository` declared 57 and 88
direct methods respectively. `GovernanceRepository` declared 32 direct methods
before #1381 added the two governance operations now carried by the read/mutation
leaf traits. The aggregates are blanket-implemented for any type that implements
their supertraits. A generic bound over an aggregate resolves supertrait
methods; importing an aggregate trait alone does not bring leaf methods into
scope for concrete-type calls, so callers importing compatibility aggregates
must also import the applicable leaf trait(s).

All accepted aggregate exceptions have exact direct/effective counts pinned in
the allow-list:

| Trait | Direct | Effective | Disposition |
| --- | ---: | ---: | --- |
| `DurableStore` | 0 | 57 | Method-free aggregate over 8 durable leaf traits |
| `GovernanceRepository` | 0 | 34 | Method-free aggregate over governance read/mutation leaves |
| `NetworkRepository` | 0 | 183 | Method-free aggregate over durable, quota, policy, and 8 network leaves |
| `StorageRepository` | 19 | 76 | Accepted legacy aggregate (`19` direct + `DurableStore` `57`) |
| `ComputeRepository` | 1 | 87 | Accepted legacy aggregate (`list_resources_by_kind` + durable/keypair/volume-attachment/quota `86`) |
| `StoreUnderTest` | 0 | 329 | Conformance test-support aggregate over all repository ports with no production call sites (`conformance.rs`) |

`StorageRepository` and `ComputeRepository` are retained for existing callers
and fakes because they combine a small direct surface with compatible durable or
service supertraits; their effective counts are above budget but explicitly
accepted, pinned, and justified in the allow-list. They must not be expanded,
and new code should depend on the narrow leaf trait it needs. `StoreUnderTest`
is exported with the unconditionally public `conformance` module as test-support
infrastructure for the shared conformance suite; it is not `cfg(test)`-gated but
has no production call sites. `ImageRepository` extends `QuotaRepository` but
remains within budget (14 direct, 25 effective). No new broad repository trait
should be added without splitting it or adding a reviewed aggregate exception.

CI runs `python3 scripts/check-store-trait-budget.py --self-test` followed by
`python3 scripts/check-store-trait-budget.py` in the `rust` job;
`tests/ci-workflow.sh` pins the exact normalized run block (including
`set -euo pipefail` and command order) and rejects negative mutations such as
early `exit 0`, `|| true`, or conditional wrapping.

### Pending merge coordination

Unmerged sibling branches #1355 (metrics) and #1357 (module split) overlap this
change set. Rebase and reconcile these exact spots once they land:

- `crates/o3k-store/src/unified/mod.rs` conflicts with #1355/#1357 on the crate
  imports: combine this branch's leaf `crate::port::durable::StoreControlRepository`
  import with #1355's `DurableStore` / `OperationState` imports and keep #1355's
  pool metrics and operation state-count behavior.
- `bins/o3kd/src/composition/network.rs` conflicts with #1357 at the top-level
  imports. #1357 splits production code into
  `network/{binding,config,dispatcher,fabric,lease}.rs` while keeping tests
  inline in `network.rs` (`mod network_lease_drain_tests`, `mod dispatcher_tests`,
  and `mod tests`, at lines 195, 625, and 5775 on #1357 tip `fa011693`), and
  replaces the root imports with `use super::unix_time_millis;`. Keep #1357's
  root imports and module declarations, retain this branch's `#[cfg(test)]`
  `use o3k_store::NetworkPlanWorkRepository;` at the root, and keep the six
  leaf-trait imports available to inline tests by reapplying
  `CanonicalEndpointRepository`, `CanonicalRealmRepository`,
  `NetworkProjectionRepository`, `OperationRepository`, and `ResourceRepository`
  inside the inline `mod dispatcher_tests` alongside the root-imported
  `NetworkPlanWorkRepository`.

Other overlapping files auto-merge cleanly in a merge-tree audit.

### Shared adapter logic

Dialect-independent persistence helpers shared by both adapters live in
`src/adapter_common.rs`; SQL dialect differences (placeholders, upserts,
locking clauses, transaction/connection types, and driver error-code mapping)
remain in `src/sqlite/` and `src/postgres/`:

- validation shared across adapters: network-intent validation, update, and
  lifecycle transitions; canonical IPv4 allocation-prefix parsing and host
  bounds (network-intent creation now applies the lifecycle status validation
  on both adapters, matching the validation already used by PostgreSQL
  updates, and shared conformance asserts an invalid insert-time status returns
  `StoreError::Corrupt` on both SQLite and PostgreSQL);
- deterministic metering identity and usage assembly: interval ids
  (including legacy project-scope ids), usage completeness status, metering
  store-error mapping, and bounded meter response assembly;
- topology wire decoding and error helpers: class/kind parsing and wire names,
  conflict/store/audit error mapping, generation/time/metadata helpers;
- shared `sqlx::Row` decoding macros for cloud profiles, building blocks,
  audit events, bootstrap state/grants/enrollment results, remote enrollment
  credentials/grants/replacements, and topology bindings, plus the shared
  remote-grant column list. The macros generate one source definition for each
  concrete SQLx row type while preserving adapter-specific binding and SQL.

Across the two adapter trees (`sqlite/` and `postgres/`) this change set is
978 insertions and 1961 deletions (983 net fewer lines) alongside the new
`adapter_common.rs`; this includes deleted duplicate row mappers/helpers and
mechanical trait-implementation split formatting while keeping the
backend-specific SQL explicit.

### Remaining duplication and known gaps

- Some small duplicated pieces remain intentionally, mainly thin
  dialect-specific wrappers and a few minor row/transition helpers in less
  central modules. They should be consolidated only with behavior-preserving
  tests, not by forcing SQL-level differences into shared code.
- `validate_image_overlay_transition` is still adapter-local because the two
  adapters currently define different transition sets and different error
  wording. Consolidating it requires an explicit lifecycle-behavior decision;
  it was not silently broadened or narrowed.
- The 15 known schema gaps listed below are accepted, allow-listed debt with
  follow-up entries, not parity claims.
- Shared conformance routines cover durable persistence/lifecycle, identity,
  keypair, volume-attachment, image, network, and placement repositories, plus
  the topology store. Adapter tests additionally cover audit, governance,
  remote enrollment, metering, quota, and schema/reopen behavior on SQLite and
  PostgreSQL. PostgreSQL tests that require dedicated CI pressure/outage lanes
  remain ignored and require their dedicated harnesses.

## SQLite/PostgreSQL schema parity gate

`scripts/check-store-schema-parity.py` is the mechanical parity gate between
the two committed store migration trees:

- `crates/o3k-store/migrations` (SQLite);
- `crates/o3k-store/migrations_postgres` (PostgreSQL).

The gate is a maintenance check over schema structure. It is not a runtime,
HA, production, or EA evidence claim.

### Modes and CI wiring

Live comparison:

```bash
python3 scripts/check-store-schema-parity.py
```

The live mode applies every migration in numeric filename order to fresh
databases. For SQLite it also mirrors the runtime schema step performed by
`migrate_operation_resource_scope` in
`crates/o3k-store/src/sqlite/core.rs`: `operations` is rebuilt without the
historical generic-resource foreign key and the runtime operation/agent-command
triggers are installed. For PostgreSQL it creates a uniquely named disposable
database, applies the migration tree, reads the catalog, and drops the
disposable database in a `finally` path.

This is direct SQL application, not an execution of the SQLx migrators. The
SQLite path opens a Python `sqlite3` connection in autocommit mode, enables
foreign keys, and feeds each migration file to `executescript`; the PostgreSQL
path runs `psql -f` for each file with its normal autocommit behavior. Neither
path creates or validates `_sqlx_migrations`, computes migration checksums, or
reproduces SQLx transaction boundaries, SQLx handling of migration directives,
or SQLite's legacy checksum normalization. Runtime migration behavior remains
owned and tested by the SQLx adapters; this gate checks the resulting schema
structure only.

The PostgreSQL admin URL is selected from, in order:
`--postgres-admin-url`, `O3K_SCHEMA_PARITY_ADMIN_URL`, `O3K_DATABASE_URL`, or
`postgresql:///postgres`. The script only creates and drops a random
`o3k_schema_parity_*` database from that admin connection; it never resets or
mutates the admin database. It needs only the Python standard-library
`sqlite3` module and the `psql` CLI.

Fail-closed self-test (no PostgreSQL required):

```bash
python3 scripts/check-store-schema-parity.py --self-test
```

The self-test exercises type/default/expression normalization (including
quote-aware handling of `::`, comment markers, doubled quotes, prefixed string
literals, cast type modifiers and numeric operands, and dialect-aware comments,
dollar-quoted strings, bracket identifiers, and PostgreSQL subscripts),
fail-closed comparator mutations (missing/extra column, type, nullability,
default, primary key, unique constraint, index, foreign-key presence/action,
CHECK, table), unsupported-attribute rejection, strict allow-list validation,
stale allow-list entries, SQLite catalog extraction, and synthetic migration
fixtures with a deliberately injected column mismatch and a deliberately
changed CHECK constraint. It also applies the real SQLite migration tree to
verify that extraction and the runtime `operations` rebuild still succeed, and
checks that the mirrored runtime CREATE statements still match the raw SQL in
`sqlite/core.rs`.

CI runs both commands in the `rust` job of `.github/workflows/ci.yml` against
the configured PostgreSQL 16.4 service before the main test suite. The workflow
contract is pinned by `tests/ci-workflow.sh`.

### Current parity evidence

For issue #1356 the parity gate is landed and verified as follows:

- CI wiring runs `python3 scripts/check-store-schema-parity.py --self-test` and
  then the live check; `tests/ci-workflow.sh` pins that order and the exact
  commands;
- the no-PostgreSQL fail-closed self-test passes, including
  `_test_injected_migration_mismatch`, which injects a synthetic migration tree
  with a changed column and a changed CHECK constraint and proves the checker
  fails with an empty allow-list and that the production allow-list cannot hide
  the injected mismatch;
- the live check against local PostgreSQL passed with:
  `Store schema parity PASS: SQLite 86 tables/659 columns; PostgreSQL 86
  tables/661 columns; 3 intended dialect difference(s), 15 known schema gap(s)
  explicitly allow-listed.`;
- the allow-list (`scripts/store-schema-parity-allowlist.json`) contains the
  3 `intended_dialect_difference` entries and 15 `known_schema_gap` entries
  documented below, and stale entries fail closed.

### Compared scope and normalization

The gate compares:

- tables;
- columns: normalized type family, nullability, and default;
- primary keys;
- unique constraints and unique indexes (structurally equivalent);
- non-unique indexes, including normalized partial-index predicates;
- foreign keys, including update/delete actions;
- CHECK constraints, normalized to a canonical expression tree.

The following dialect representation differences are normalized mechanically,
rather than being listed as allow-list debt:

| SQLite declaration family | PostgreSQL types normalized to the same family |
| --- | --- |
| `TEXT`, `TIMESTAMP`, `DATETIME` | `text`, `character varying(n)`, `uuid`, `inet`, `cidr`, `timestamp with time zone`, `timestamp without time zone` |
| `INTEGER`, `INT`, `BOOLEAN` | `integer`, `bigint`, `smallint`, `boolean` |
| `REAL`, `DOUBLE`, `NUMERIC` | `real`, `double precision`, `numeric` |
| `BLOB` | `bytea` |

Column order, index/constraint names, PostgreSQL cast decoration (`::type`),
boolean defaults (`true`/`false` versus `1`/`0`), timestamp default spellings
(`CURRENT_TIMESTAMP`, `now()`, `datetime('now')`), redundant identifier
parentheses, `= ANY`/`<> ALL` array forms versus `IN`/`NOT IN`, and byte-length
spelling (`length(CAST(x AS BLOB))` versus `octet_length(x)`) are normalized.
SQLite primary-key columns are treated as non-null even when `PRAGMA table_xinfo`
reports `notnull=0`. Unique constraints and unique indexes are compared by
column/predicate signature rather than by origin.

Unknown column types, unsupported CHECK/predicate syntax, PostgreSQL
expression or included-column indexes, non-btree indexes, `NULLS NOT DISTINCT`
indexes, generated/identity/hidden columns, unsupported SQLite table options
(`AUTOINCREMENT`, `WITHOUT ROWID`, `STRICT`, per-constraint `ON CONFLICT`), and
unsupported constraint types fail the check instead of being ignored. Material
attributes that are not part of the compared structural signature also fail
closed rather than being silently dropped: non-default index sort direction or
non-default NULLS ordering, index operator-class or collation differences,
non-default column collations, PostgreSQL foreign-key `MATCH FULL`/`PARTIAL`,
`ON DELETE`/`ON UPDATE SET NULL`/`SET DEFAULT` column lists, and deferrability,
SQLite foreign-key `MATCH` clauses other than `NONE`/`SIMPLE`, CHECK
`NOT VALID`/`NO INHERIT`, and deferrable unique/primary constraints. Current
migrations use only the supported defaults, so a migration introducing one of
these constructs must extend the extractor/comparison or receive an explicit
reviewed decision rather than passing unnoticed.

Trigger bodies and procedural functions are dialect-specific enforcement and
are outside this mechanical structural gate. The runtime
`operations`/`agent_commands` triggers installed by
`migrate_operation_resource_scope` are mirrored in the checker's SQLite runtime
schema and drift-checked by the self-test, but their trigger bodies are not
structurally compared across adapters.

### Runtime schema mirror and limitations

The SQLite runtime schema mirror in the checker is maintained manually as the
named SQL constants plus `_apply_sqlite_runtime_schema` and
`_sqlite_trigger_if_not_exists`. The self-test performs a practical drift check:
it reads `migrate_operation_resource_scope` from `sqlite/core.rs`, extracts the
quoted SQL strings that begin with `CREATE`, normalizes whitespace and
`IF NOT EXISTS`, and compares that set with the checker's mirrored CREATE
statements. This catches added, removed, or changed runtime table/index/trigger
definitions in that function during `--self-test`.

The drift check is textual and deliberately narrow. Because it compares a set
of extracted statements, it catches changed, added, or globally removed CREATE
statement text but does not detect duplicate occurrences of an identical
statement in different conditional branches or prove branch equivalence. It
also does not execute the Rust runtime, validate the Rust rebuild's non-CREATE
statements (`INSERT`, `DROP`, `ALTER`, transaction/integrity handling), or
prove that the Python mirror's conditional branches are behaviorally identical.
If `migrate_operation_resource_scope` changes non-CREATE rebuild logic or the
mirror's branches, update `_apply_sqlite_runtime_schema` in the same change and
keep the self-test passing. Likewise, trigger/function bodies outside the
mirrored runtime operations rebuild remain outside the structural parity gate.

The live check is also not a migration-upgrade or runtime-behavior test: it
starts from fresh databases and does not exercise upgrades from older store
files, SQLx migration metadata/checksums, transaction rollback semantics, or
runtime data backfills.

### Allow-list and update procedure

The explicit allow-list is
`scripts/store-schema-parity-allowlist.json`. It has an integer
`schema_version: 1` (JSON booleans and floats are rejected) and an `entries`
list. Each entry has an exact comparison key, a `classification`
(`intended_dialect_difference` or `known_schema_gap`), and a non-empty
`rationale`; `known_schema_gap` entries also require a non-empty `follow_up`.
Unknown fields, duplicate allow-list keys or duplicate JSON object fields,
non-string or invalid classifications, whitespace-only keys, missing rationale
or follow-up, unexpected top-level fields, and malformed JSON fail closed.

An unlisted schema difference fails the gate. A stale allow-list entry also
fails the gate, so fixing a divergence or adding an unintended one cannot leave
silent debt behind. Successful live runs still print every remaining
`known_schema_gap` key so accepted debt stays visible.

To update schema parity:

1. Change the migration tree(s) normally. Do not hand-edit the allow-list to
   paper over an unintended migration divergence.
2. If the SQLite runtime schema step in `sqlite/core.rs` changes, update the
   mirrored runtime schema constants/branches in
   `scripts/check-store-schema-parity.py` and the self-test fixtures together.
   `--self-test` fails if the mirrored CREATE statements drift from the raw
   SQL in `migrate_operation_resource_scope`.
3. Run `python3 scripts/check-store-schema-parity.py --self-test`.
4. Run the live check with PostgreSQL available, for example:
   ```bash
   O3K_DATABASE_URL=postgres://o3k:password@127.0.0.1:5432/o3k_workspace_test_ci \
     python3 scripts/check-store-schema-parity.py
   ```
   or use `--postgres-admin-url postgresql:///postgres` for local peer auth.
5. Fix unintended differences in the migrations/adapters. Add an allow-list
   entry only for an intended dialect representation difference or an explicitly
   deferred known gap with a concrete follow-up. If a gap is fixed, delete its
   allow-list entry in the same change.

### Current allow-list

`intended_dialect_difference` entries (3): SQLite uses
`INTEGER NOT NULL CHECK (... IN (0, 1))` for boolean columns where PostgreSQL
uses native `BOOLEAN NOT NULL`:

- `check:sqlite_only:canonical_address_realms:IN(ID:overlapping_prefixes,[NUM:0,NUM:1])`
- `check:sqlite_only:canonical_l3_gateways:IN(ID:enable_snat,[NUM:0,NUM:1])`
- `check:sqlite_only:native_storage_backends:IN(ID:available,[NUM:0,NUM:1])`

`known_schema_gap` entries (15): these are real current differences, not
intended dialect equivalence. They remain visible in every successful run:

- `operations`: PostgreSQL-only `retry_count`; SQLite `kind` is `NOT NULL`
  with default `'create'` while PostgreSQL `kind` is nullable without a
  default.
  - `column:only_in_postgresql:operations.retry_count`
  - `column_nullable:operations.kind`
  - `column_default:operations.kind`
- `keypairs` and `server_keypairs`: SQLite has a `created_at` default while
  PostgreSQL does not; PostgreSQL has `server_keypairs.created_at` while SQLite
  does not; SQLite `keypair_id` foreign key is `NO ACTION` while PostgreSQL is
  `ON DELETE CASCADE`; SQLite has an explicit `keypairs_scope_idx`.
  - `column_default:keypairs.created_at`
  - `column:only_in_postgresql:server_keypairs.created_at`
  - `foreign_key:actions:server_keypairs:keypair_id->keypairs.id`
  - `index:only_in_sqlite:keypairs:user_id,project_id:pred=-`
- `agent_commands`: PostgreSQL has five length/fingerprint CHECK constraints
  absent from SQLite; SQLite has two non-negative sequence CHECK constraints
  absent from PostgreSQL.
  - `check:postgres_only:agent_commands:AND(GTE(CALL(length;ID:agent_epoch),NUM:1),LTE(CALL(length;ID:agent_epoch),NUM:256))`
  - `check:postgres_only:agent_commands:AND(GTE(CALL(length;ID:agent_id),NUM:1),LTE(CALL(length;ID:agent_id),NUM:128))`
  - `check:postgres_only:agent_commands:AND(GTE(CALL(length;ID:command_id),NUM:1),LTE(CALL(length;ID:command_id),NUM:128))`
  - `check:postgres_only:agent_commands:AND(GTE(CALL(length;ID:idempotency_key),NUM:1),LTE(CALL(length;ID:idempotency_key),NUM:128))`
  - `check:postgres_only:agent_commands:EQ(CALL(length;ID:payload_fingerprint_sha256),NUM:64)`
  - `check:sqlite_only:agent_commands:GTE(ID:accepted_sequence,NUM:0)`
  - `check:sqlite_only:agent_commands:GTE(ID:last_sequence,NUM:0)`
- `operation_retry_state`: SQLite has `attempts >= 0`; PostgreSQL has no CHECK.
  - `check:sqlite_only:operation_retry_state:GTE(ID:attempts,NUM:0)`

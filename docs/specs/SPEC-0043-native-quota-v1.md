# SPEC-0043 — Native quota contract v1

Status: Implemented + evidenced

The native quota projection is served by `o3kd` at `/quota` and
`/quota/{namespace}/{dimension}`. Responses are versioned as `v1` and use the
canonical `LimitKey`, `LimitValue`, and committed `Usage` authority. Reserved
amounts are deliberately omitted from the public projection. Tenant scope is
always taken from `AuthContext`; the operator collection at
`/operator/quotas/{project}` requires the canonical `quota:ReadQuota` action in
system/operator scope. Limit writes use `quota:ManageQuota`, reject unknown
dimensions and invalid values, and publish a durable `AuditEvent` with the
quota dimension and owner scope. `generation` is a durable,
per-(scope,namespace,dimension) version. An absent override reads as
`Unlimited` at generation `0`; every accepted replacement, including clear or
reset to the explicit unlimited value, atomically advances the generation by
one. Mutations require `expected_generation` and use a database compare-and-set,
so stale writers receive a conflict across restarts and independent processes.
Quota state and its required audit record commit in the same SQLite/PostgreSQL
transaction. Reserved amounts remain internal; `usage` is committed
consumption only. Clear/reset is not an unconditional delete and therefore
requires the same generation precondition as a finite limit; its request body
contains only `expected_generation` and the server applies `Unlimited`.
Effective tenant
scope is always taken from `AuthContext`; a project path is accepted only for
an authorized system/operator action.

Limits, generations, reservations, and usage are keyed by the typed ownership
scope `(scope_kind, scope_id)` with kinds `project`, `domain`, and `system`. A
project literally named `"system"` is an ordinary Project scope and never shares
limit state, reservations, or usage with the System scope. Each quota dimension
reports its `scope` as the scope-kind string (`project`, `domain`, or `system`)
while the envelope's `scope` is the typed ownership scope object carrying both
kind and identifier. Stored reservation rows with an unrecognized or legacy scope-kind string
are reconstructed as Project scope.

An `operation_id` is globally unique and bound to the reservation's durable
typed scope. Reusing an existing `operation_id` under a different scope
identifier or scope kind (including Project `"system"` versus System) is a
reservation conflict whether the requested amounts match or not; an idempotent
replay returns the stored reservation with its stored typed scope, never scope
metadata supplied by the retrying caller.

Committed `usage` is in-use usage only (the public projection omits reserved
amounts). In-use usage is defined for Project scopes only: a Project scope's
usage counts resources owned by that project. System and Domain scopes never
aggregate ordinary project resources, so their committed in-use usage reads as
`0` rather than a misleading cloud-wide sum; operators inspect explicit project
scopes through `/operator/quotas/{project}`. Limits and pending reservations for
System/Domain scopes remain separately keyed by `(scope_kind, scope_id)` and do
not affect project usage.

The response schema is [native-quota-v1.schema.json](../../contracts/native-quota-v1.schema.json).

# SPEC-0053 — Bounded O3K process metrics v1

Status: Proposed — not normative until human approval
Authority: proposed by [ADR-0199](../adr/ADR-0199-proposed-bounded-o3kd-process-metrics-surface.md)
Date: 2026-12-19
Related: ADR-0160, ADR-0163, ADR-0165, ADR-0167, ADR-0182, SPEC-0045

## 1. Purpose and scope

This specification defines the bounded Prometheus text exposition surface for
`o3kd` and the aligned `o3k-compute` readiness metric. It is an observability
adapter at the process edge, not Cloud Kernel domain state, not an
OpenStack-compatible API, and not a readiness or support-bundle authority.

Format: Prometheus text exposition format 0.0.4 with
`Content-Type: text/plain; version=0.0.4; charset=utf-8`.

## 2. Listener and exposure

| Property | Requirement |
|---|---|
| Default | Disabled (`metrics_listen_addr = None`) |
| Configuration | Config file key `metrics_listen_addr`; environment `O3K_METRICS_LISTEN_ADDR`; CLI `--metrics-listen-addr` |
| Address restriction | Must parse as a socket address and have a loopback IP; non-loopback is rejected at config validation |
| Methods/routes | `GET /metrics` only; other paths/methods are not part of the contract |
| Separation | Dedicated listener separate from public API, `/healthz`, `/readyz`, TLS API, and remote enrollment |
| Lifecycle | Listener bound before composition starts; shut down with daemon shutdown; bind failure fails startup before detached workers; an unexpected metrics-listener stop is logged and ends `o3kd` with an error consistently with the remote enrollment listener |
| Authentication | No caller auth; loopback-only is the exposure boundary. No token, tenant identity, or secret is accepted or echoed |

## 3. Cardinality and redaction invariants

- Hard logical-series cap: 2048 per registry. New series beyond the cap are
  dropped and increment `o3k_metrics_dropped_observations_total`.
- Label names must match `[a-zA-Z_][a-zA-Z0-9_]*`. Observations with a malformed
  label name or duplicate label name are dropped without creating or mutating a
  series and increment `o3k_metrics_dropped_observations_total`.
- A histogram is one logical series regardless of its fixed bucket count.
- Label values are restricted to fixed vocabularies, matched route templates,
  numeric status codes, bounded backend names, and fixed service labels.
- Never export as metric names, labels, HELP, or values: raw request paths or
  query strings, headers, bearer/basic credentials, tokens, passwords, secret
  keys, connection strings, tenant/project IDs, user IDs, resource/operation/
  agent IDs, hostnames, or provider payloads.
- HTTP request labels use the router's matched route template; unmatched
  requests use the fixed value `unmatched`. Methods map to `GET`, `POST`, `PUT`,
  `DELETE`, `HEAD`, `PATCH`, `OPTIONS`, or `OTHER`. Status is the decimal status
  code.

## 4. Metric families

All labels are exact; no additional labels are permitted.

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `o3k_http_requests_total` | counter | `service`, `method`, `route`, `status` | Handled HTTP requests by bounded method, matched route template, and status |
| `o3k_http_request_duration_seconds` | histogram | `service`, `method`, `route`, `status` | Request duration using fixed buckets `0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10` |
| `o3k_reconciler_runs_total` | counter | `service`, `reconciler`, `outcome` | Reconciler loop passes; `outcome` is `success` or `error` |
| `o3k_reconciler_duration_seconds` | histogram | `service`, `reconciler` | Reconciler loop pass duration using fixed buckets `0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30` |
| `o3k_reconciler_lag_seconds` | gauge | `service`, `reconciler` | Seconds a pass started after its scheduled tick deadline (zero when the pass starts on schedule at the deadline; late or overrun passes report accumulated lateness) |
| `o3k_operations` | gauge | `service`, `state` | Last successfully sampled durable non-terminal operations; `state` is `pending`, `running`, `retryable`, or `unknown_outcome` |
| `o3k_lease_acquisitions_total` | counter | `service`, `kind`, `outcome` | Work-lease acquisition attempts; `outcome` is `acquired`, `busy`, or `error` |
| `o3k_lease_losses_total` | counter | `service`, `kind`, `reason` | Observed lease loss, failed renewal, or failed/unconfirmed release; fixed bounded reason tokens |
| `o3k_fencing_rejections_total` | counter | `service`, `kind`, `reason` | Operations rejected because the controller/workflow fence was not current (for example stale epoch, leasing conflict, renewal rejection); fixed bounded reason tokens |
| `o3k_lease_guard_rejections_total` | counter | `service`, `kind`, `reason` | Operations rejected locally by a bounded lease guard before mutation for non-fence causes such as quiescence, in-use attempt, unavailable execution lock, renewal task failure, synchronous renewal transport/store failure, or unconfirmed release; fixed bounded reason tokens |
| `o3k_metrics_sampler_errors_total` | counter | `service`, `sampler` | Failed bounded metrics samples; on failure the sampler retains the last successful gauge values instead of exporting fabricated zeros |
| `o3k_db_pool_connections` | gauge | `service`, `backend`, `state` | Connection-pool connections; `backend` is `sqlite` or `postgresql`; `state` is `total` or `idle` |
| `o3k_db_probe_duration_seconds` | histogram | `service`, `backend` | Bounded database readiness probe duration using fixed buckets `0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5` |
| `o3k_db_probe_failures_total` | counter | `service`, `backend` | Failed bounded database readiness probes |
| `o3k_agent_sessions` | gauge | `service`, `state` | Current compute-agent sessions; `state` is `registered_node` or `active_connection` |
| `o3k_compute_ready` | gauge | `service` | `o3k-compute` local readiness (`1` ready, `0` not ready); preserves existing readiness semantics |
| `o3k_metrics_dropped_observations_total` | counter | none | Observations or initializations dropped by the series cap or invalid/duplicate label names |

Reconciler label values are fixed per service:
`o3kd` currently uses none on the metrics sampler; `o3k-compute` uses
`attachment`, `create_convergence`, `lifecycle_convergence`, and
`orphan_endpoint`. Lease `kind` values are bounded instrumentation tokens such
as `attachment_reconcile`, `create_convergence`, `lifecycle_operation`,
`orphan_repair`, `storage_workflow`, `fabric_reconciliation`, and
`agent_control`. Reason tokens are fixed literals at instrumentation sites and
must not include error text or identifiers.

Buckets are cumulative Prometheus histogram buckets with `_bucket{le=...}`,
`_sum`, and `_count`, plus `+Inf`.

## 5. Required coverage and semantics

1. HTTP request count and duration by matched route template and status.
2. Reconciler loop duration, pass outcome, and scheduling lag measured from
   each tick's scheduled deadline for the compute attachment,
   create-convergence, lifecycle-convergence, and orphan-endpoint loops. A
   healthy pass that waits for its deadline reports near-zero lag, not the
   interval length; a late or overrun pass reports accumulated lateness.
   Initialization inserts only absent series and never resets an existing
   counter, histogram, or gauge.
3. Last-successfully-sampled durable operation gauges for pending, running,
   retryable, and unknown-outcome states. A store query failure retains the
   previous values, logs a bounded warning, and increments
   `o3k_metrics_sampler_errors_total`; it must not report zero operations.
4. Lease acquisitions, lease losses, fencing rejections, and local lease-guard
   rejections for compute, storage workflow, and network/fabric lease
   instrumentation points actually wired in the process. Fencing-rejection
   counters cover stale fence/epoch or rejected renewal conditions; local
   non-fence guard causes (quiescence, in-use attempt, lock unavailability,
   renewal-task failure, unconfirmed release) use the lease-guard family
   instead. A synchronous renewal answering `Ok(false)` reports a proven fence
   rejection (`renewal_rejected`), while a transport/store `Err` is an uncertain
   lease loss recorded in `o3k_lease_losses_total` plus the lease-guard family
   (`renewal_failed`), not a proven fencing rejection. Instrumentation is
   best-effort and bounded; an absent observation means no instrumented event
   occurred, not proof of absence of an event.
5. Database pool counts and a bounded readiness probe duration/failure count
   sampled by `o3kd` using the durable store readiness check. Pool counts never
   include connection strings or database identity.
6. Compute-agent session counts derived from registry lengths only; agent IDs
   are never exported.
7. `o3k-compute` `/metrics` reports `o3k_compute_ready` with HELP/TYPE metadata
   from a long-lived bounded registry and preserves `/readyz` behavior.

## 6. Non-goals and explicit limits

- No OTLP export, distributed tracing, exemplars, logs, or support-bundle
  replacement.
- No per-tenant, per-project, per-resource, per-operation, per-agent, or
  per-host labels.
- No SLA, capacity, billing, or security-audit claim from this surface.
- No claim of complete metrics coverage. The contract intentionally covers a
  bounded minimum set only.
- Local process tests and footprint measurements are local evidence only and do
  not establish EA, real-host, PostgreSQL scale, edge-fleet, or datacenter
  evidence.

## 7. Local evidence for #1355

The implementation baseline records its bounded repository evidence in
`docs/evidence/ISSUE_1355_BOUNDED_METRICS_EVIDENCE.md`: process lifecycle
scrape/cardinality/redaction tests, config default/loopback validation, storage
fence lease/fencing metric tests, route-template tests, and a truthful local
debug-build size/RSS measurement. The measurement is explicitly a local
development-build observation, not a release footprint or product-profile
claim.

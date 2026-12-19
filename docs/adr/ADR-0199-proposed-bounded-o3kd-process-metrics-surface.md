# ADR-0199 — Bounded O3K process metrics surface

Affected-services: control-plane, compute, store, metrics

Status: Proposed — local implementation baseline recorded for #1355; not accepted or normative until human approval
Date: 2026-12-19
Related: #1355, ADR-0160, ADR-0163, ADR-0165, ADR-0167, ADR-0182, SPEC-0053

## Context

`o3kd` exposes structured tracing, `/healthz`, `/readyz`, operator diagnostics
(SPEC-0045), durable audit, and metering, but it has no declared Prometheus
`/metrics` surface. `o3k-compute` had a single raw `/metrics` line
(`o3k_compute_ready`) without HELP/TYPE metadata or a bounded contract. Operators
need a small, truthful, non-public-by-default signal surface for request
latency/error rate, reconciler duration and scheduling lag, non-terminal and
unknown-outcome operations, lease/fencing behavior, database pool/probe health,
and compute-agent session counts without creating a second health authority or a
cardinality/secret-exfiltration hazard.

Prometheus text exposition format 0.0.4 is a public stability contract; this ADR
does not introduce Prometheus or OpenTelemetry as Cloud Kernel dependencies.

## Decision

1. **Shared dependency-free bounded registry.** `crates/o3k-metrics` owns a
   small deterministic Prometheus text 0.0.4 renderer and a hard logical-series
   cap (`DEFAULT_MAX_SERIES = 2048`). Observing a new series beyond the cap is
   dropped and counted in `o3k_metrics_dropped_observations_total`; existing
   series keep updating. Observing malformed or duplicate label names is also
   dropped and counted without mutating the registry. A histogram is one
   logical series regardless of its fixed bucket count. Label values are bounded
   and sanitized defensively. Reconciler initialization is one registry critical
   section and inserts only absent series so re-initialization never resets
   counters, histograms, or gauges.
2. **Dedicated, disabled-by-default, loopback-only listener.** `o3kd` adds
   optional `metrics_listen_addr` configuration from file, environment
   (`O3K_METRICS_LISTEN_ADDR`), or CLI (`--metrics-listen-addr`). Default is
   `None` (no listener). A configured non-loopback address is rejected before
   startup. The listener is bound before composition, serves only `GET /metrics`
   on a separate listener, is never part of the public API router, and shuts
   down with the daemon; an unexpected metrics-listener stop is logged and
   treated as a daemon error consistently with the other listeners. It has no
   authentication token, tenant identity, or write surface. Exposing it beyond
   loopback requires a future accepted ADR.
3. **Bounded metric families.** The contract in SPEC-0053 defines the allowed
   names, types, label names, and fixed label value vocabularies. Instrumentation
   uses only matched route templates, bounded method/status vocabularies, fixed
   service/reconciler/state/kind/reason names, numeric counts, and durations.
   Reconciler lag is measured from each scheduled tick deadline rather than from
   the prior wait start, and a failed operation-state sample retains the last
   successful gauges while incrementing a bounded sampler-error counter instead
   of reporting zero operations.
4. **Forbidden labels and values.** Raw URI paths/query strings, headers,
   tokens, passwords, keys, connection strings, project/tenant IDs, user IDs,
   resource/operation/agent IDs, hostnames, and provider payloads must never
   appear as metric names, labels, HELP text, or example values.
5. **No second health authority.** `/metrics` reports observation for operators;
   `/readyz` and diagnostics projections remain the readiness authority.
   Metrics failures or dropped observations never fabricate readiness.
6. **Compute runtime alignment.** `o3k-compute` keeps its existing loopback
   `/readyz` behavior and aligns `/metrics` with this contract: `o3k_compute_ready`
   is a gauge with HELP/TYPE metadata and a bounded `service="o3k-compute"`
   label. Its value preserves the existing local readiness semantics.
7. **Evidence boundary.** Repository/process tests and local footprint
   measurements are bounded local evidence only. They do not claim real-host,
   EA acceptance, PostgreSQL scale, edge-fleet, or datacenter telemetry
   completeness.

## Consequences

- Operators can scrape a small loopback Prometheus surface only when explicitly
  configured; default deployments gain no new network listener.
- New instrumentation must fit the fixed contract; adding a high-cardinality or
  sensitive label requires an accepted ADR/SPEC amendment.
- `o3k-metrics` is a non-application shared crate and does not own domain truth.
- The ADR/SPEC remain `Proposed` until human governance approval; runtime
  implementation must not be described as accepted governance.

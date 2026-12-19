# Issue #1355 — bounded O3K process metrics local evidence

Status: local repository and process evidence for proposed ADR-0199 /
SPEC-0053. The contract remains `Proposed`; nothing here claims human
governance acceptance, Early Access, real-host, PostgreSQL-scale, edge-fleet,
datacenter, SLO, or release-footprint evidence.

## Profile and authority boundary

- Product/deployment profile: minimal local TestLab run of `o3kd` with the
  `fake` provider and a temporary SQLite data directory.
- Included O3K process for footprint: `o3kd` only.
- Excluded/reported separately: no external database, Cinder, RabbitMQ, libvirt,
  QEMU guest, Ceph/LVM, or datacenter services were running. `o3k-compute` is
  reported only as a separate binary size.
- Authority mode: `o3k-implemented` bounded process-edge observability adapter;
  it is not a Cloud Kernel domain authority and does not replace `/readyz` or
  operator diagnostics (SPEC-0045).
- OpenStack compatibility impact: none. No OpenStack route, manifest, catalog,
  or microversion is added or advertised.

## Verification commands and observed results

All commands were run from the issue worktree on branch
`feat/1355-o3kd-metrics`, based on commit
`ba6726a5920280a06aebe46bebf586ede3d4475c`:

```bash
cargo fmt --all -- --check
CARGO_BUILD_JOBS=2 cargo clippy -p o3k-metrics -p o3k-config -p o3k-api -p o3k-store -p o3k-compute-agent -p o3k-compute --all-targets --all-features -- -D warnings
CARGO_BUILD_JOBS=2 cargo clippy -p o3kd -p o3k-compute-bin --all-targets --all-features -- -D warnings
CARGO_BUILD_JOBS=2 cargo test -p o3k-metrics -p o3k-config --all-features
CARGO_BUILD_JOBS=2 cargo test -p o3k-api --lib --all-features http_metrics
CARGO_BUILD_JOBS=2 cargo test -p o3k-store --lib operation_state_counts
CARGO_BUILD_JOBS=2 cargo test -p o3kd --lib --all-features storage_fence_metrics
CARGO_BUILD_JOBS=2 cargo test -p o3kd --test bounded_metrics_process
```

Observed results:

- `o3k-metrics`: 4 passed; series-cap dropping, Prometheus HELP/TYPE/histogram
  cumulative buckets, label escaping/scrubbing, and lease/fencing helpers.
- `o3k-config`: 31 passed; `metrics_listen_addr` is disabled by default, accepts
  loopback via env/CLI, and rejects non-loopback/invalid addresses.
- `o3k-api`: route-template/secret-redaction test passed; raw paths and bearer
  secrets are not exported and unmatched requests use the fixed `unmatched`
  label.
- `o3k-store`: SQLite non-terminal operation-state grouping test passed.
- `o3kd` storage fence metrics test passed; acquisition, failed-release loss,
  and stale-epoch/release-unconfirmed fencing rejection labels were observed.
- `bounded_metrics_process`: both tests passed. The real `o3kd` subprocess
  served the dedicated loopback `/metrics` listener with Prometheus text 0.0.4,
  did not expose `/metrics` on the public API router, exercised a fake-provider
  server create/ACTIVE/delete lifecycle, observed reconciler run/duration/lag
  and computed lease-acquisition families, collapsed many distinct project and
  resource identifiers onto route templates, kept rendered samples under the
  bound, kept dropped observations at zero, and leaked no bearer tokens,
  bootstrap password, signing key, raw paths, query strings, project IDs, or
  resource IDs. The non-loopback listener configuration failed startup with a
  loopback-requirement error.

## Local footprint measurement (development build only)

- Source base: `ba6726a5920280a06aebe46bebf586ede3d4475c` plus this issue
  worktree.
- Toolchain: `rustc 1.97.1 (8bab26f4f 2026-07-14)` / `cargo 1.97.1
  (c980f4866 2026-06-30)`.
- Host/kernel/filesystem context: Ubuntu 24.04.5 LTS, Linux
  `6.8.0-155-generic x86_64`, managed local workspace filesystem.
- Build profile/features: `cargo build` development profile, default features,
  unoptimized with debug information. These binary sizes are debug artifacts and
  are not a release or 50 MB control-plane claim.
- Binary sizes:
  - `target/debug/o3kd`: 627,860,960 bytes (599 MiB)
  - `target/debug/o3k-compute-bin`: 337,651,072 bytes (322 MiB)
- Runtime method: started `target/debug/o3kd --provider fake` with a temporary
  SQLite data directory and loopback `--metrics-listen-addr`, waited for
  `/readyz`, scraped `/metrics`, waited one 5-second sampler interval, then
  sent SIGTERM and verified exit status 0. RMS was sampled from
  `/proc/<pid>/status` (`VmRSS`/`VmHWM`).
- Observed `o3kd` process values:
  - after readiness, before scrape: `VmRSS`/`VmHWM` 109,756 KiB
  - after one `/metrics` scrape: `VmRSS`/`VmHWM` 110,048 KiB
  - after one sampler interval and scrape: `VmRSS`/`VmHWM` 112,036 KiB
  - scrape size 11,577 bytes; 107 non-comment sample lines; exit status 0.

These values are a single local development-build observation. They do not
establish release footprint, long-running leak freedom, multi-controller scale,
PostgreSQL memory behavior, or any product-profile claim.

## Known limits and unresolved risks

- ADR-0199 and SPEC-0053 are `Proposed` and require human approval before being
  treated as normative.
- Network/fabric lease instrumentation is wired and compiles, but the targeted
  tests exercise storage-fence lease/fencing metrics and compute reconciler
  leases rather than every network lease loss/renewal failure path.
- PostgreSQL pool/operation-count SQL compiles against the shared trait, but no
  live PostgreSQL metrics process test was run; SQLite was exercised locally.
- No OTLP/OpenTelemetry exporter, scheduler-decision telemetry, per-tenant
  labeling, or complete observability coverage is implemented.
- The loopback-only listener has no caller authentication by design; exposing it
  beyond loopback or adding authentication requires a future accepted ADR.

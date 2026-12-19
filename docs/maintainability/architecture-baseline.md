# Current Architecture Snapshot

Generated from the current workspace inventory for this committed snapshot
(post-#1357 module split).

The source revision SHA is intentionally not embedded in this committed
snapshot to avoid a self-referential stale hash; the generated
`target/generated-maintainability/summary.md` records the revision used for the
inventory run.

This is a current-tree monitoring snapshot, not the immutable P13.4 baseline.
That historical evidence remains under
`docs/maintainability/baselines/p13-4/` and is never regenerated here.

## Snapshot

- 509 Rust source files across 36 workspace crates
- ~213,601 production LOC, ~194,004 test LOC
- 205 candidate hotspot files identified

## Crate Roles

See `architecture-roles.md` for the full classification. Unresolved crate roles
are intentionally reported there (5 currently) as inventory
classification follow-up, not architecture-guard failures.

## Key Numbers

- SQL usage sites: 1941 (45 unexplained)
- Host command execution sites: 520 production
- Dependency cycles: 0
- Production safety occurrences: 379

## Production LOC by Responsibility

| Responsibility | Files | Production LOC (approx) |
|---|---:|---:|
| Compute application | 14 | 7,054 |
| Compute host/runtime composition | 8 | 3,292 |
| Image application | 1 | 2,579 |
| Image execution | 1 | 180 |
| Network Linux execution | 23 | 9,423 |
| Network application | 32 | 9,791 |
| Network execution/runtime composition | 3 | 1,137 |
| PostgreSQL persistence | 21 | 14,832 |
| SQLite persistence | 18 | 13,358 |
| o3kd control-plane composition | 15 | 10,509 |
| o3kd native adapters | 24 | 10,768 |
| o3kd process entry | 32 | 812 |
| other workspace responsibility | 243 | 106,074 |
| store domain | 4 | 1,769 |
| store ports | 3 | 1,441 |
| store specialized persistence | 67 | 20,582 |


## Monitoring interpretation

The inventory reports hotspots, application roots, composition roots, SQL and
host-execution ownership, and dependency cycles for review. It does not enforce
arbitrary file-size or LOC thresholds; the explicit 1,500-production-line module
budget and its frozen shrinking baseline allow-list are enforced by Guard 5 in
`scripts/check-maintainability-guards.py`. Issue #1357 split
`bins/o3kd/src/composition/network.rs` (3,521 production lines) and
`crates/o3k-compute-agent/src/lib.rs` (5,110 production lines) into production
submodules while preserving tests inline in the original root modules; each
newly split module is now below that budget. The frozen shrinking baseline in
`docs/maintainability/baselines/module-production-lines.json` records
31 remaining legacy over-budget modules with exact counts.

## Integrity

Run `scripts/maintainability-inventory.py` to refresh this current snapshot.

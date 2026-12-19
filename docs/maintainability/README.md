# Maintainability Program

This directory contains the Issue #758 maintainability evidence and the
permanent architecture policy established after the structural refactoring.
The current-tree inventory is also the structural monitoring report for the
completed R7 program.
The immutable P13.4 baseline remains historical evidence for dependency-cycle
regression; it is not an ongoing permission to place SQL or host execution in
arbitrary modules.

## Contents

| File | Description |
|------|-------------|
| `README.md` | This file |
| `architecture-baseline.md` | Current snapshot of architecture metrics (not the immutable baseline) |
| `architecture-roles.md` | Current architectural role classification for every crate and binary |
| `refactor-contract.md` | Checklist for verifying refactoring PRs preserve behavior |

## Generated Outputs

The inventory script in `scripts/maintainability-inventory.py` produces
deterministic machine-readable output under:

```
target/generated-maintainability/
    baseline.json
    dependencies.json
    sql-inventory.json
    host-command-inventory.json
    safety-inventory.json
    architecture-roles.json
    hotspots.json
    summary.md
```

## Regenerating

```bash
python3 scripts/maintainability-inventory.py
```

The script is idempotent and deterministic for the same git SHA.

Rust production/test classification recognizes dedicated test files, inline
`#[cfg(test)]` modules using lexical brace depth, and item-level
`#[cfg(test)]` attributes (including imports and functions). Nested function
or block braces do not end an enclosing test module, and safety occurrences in
test-only items are excluded from production reporting. Repository-specific
regressions are exercised by:

```bash
python3 tests/maintainability-inventory.py
```

The generated report includes production LOC by responsibility, application
and composition roots, hotspots, SQL ownership, host-execution ownership, and
dependency cycles. These inventory signals are review aids; they do not replace
the explicit production-line module budget enforced by Guard 5 below. The
machine-readable responsibility report is written to
`target/generated-maintainability/responsibility-inventory.json`.

## Immutable historical baseline

- **SHA**: `edb464ec43b1d12207faae903ea14b7824123f39`
- **Branch**: `r0-maintainability-baseline`
- **Date**: 2026-08-28

## Permanent architecture policy

The executable policy is `scripts/check-maintainability-guards.py`, and its
regression matrix is `tests/maintainability-guards.sh`. A newly introduced
path is not approved merely because it appeared in the P13.4 baseline.

### Module production-line budget

A single production Rust module is budgeted at **1,500 production lines**.
The metric uses the inventory's `prod_loc_approx` line counting and
`scripts/rust_source_scope.py` classification: non-blank, non-`//` comment lines
outside test-only code. Inline `#[cfg(test)]` modules, dedicated test files
(`tests.rs`, `*_tests.rs`, and paths under `tests/`), examples, and conformance
paths do not count.

The budget is enforced by Guard 5 in `scripts/check-maintainability-guards.py`.
New over-budget production modules fail unless the reviewed, frozen allow-list
in `docs/maintainability/baselines/module-production-lines.json` records the
path at its exact current production-line count. That baseline exists only to
freeze legacy over-budget files while they are split; it may only shrink:

- production growth beyond a recorded count is a budget regression violation;
- a module split below its recorded count but still over budget requires
  ratcheting the baseline entry down to the new exact count;
- a baseline entry that is now within budget or no longer exists must be
  removed from the allow-list;
- new over-budget modules are split or reduced rather than added to the
  allow-list.

The baseline is a normal reviewed file under `docs/maintainability/baselines/`,
separate from the immutable historical P13.4 material. Baseline edits are
reviewed like policy changes and may only remove entries or ratchet counts
downward; they must not add paths or raise counts. Guard 5 self-tests in
`tests/maintainability-guards.sh` cover new oversized production fixtures,
ignored oversized test-only fixtures, baseline-approved modules, growth,
ratcheting reductions, and stale entries. Issue #1357 split
`bins/o3kd/src/composition/network.rs` (3,521 production lines) and
`crates/o3k-compute-agent/src/lib.rs` (5,110 production lines) into cohesive
submodules, each now below the 1,500-line budget, while preserving behavior and
public APIs. The remaining 31 legacy over-budget modules are recorded in the
reviewed baseline with exact counts.

### SQL ownership

Production SQL is allowed only in explicit persistence implementations and
named database diagnostic/upgrade tooling. In the store, this means the
`sqlite/`, `postgres/`, and currently accepted specialized persistence
modules. `domain/`, `port/`, `unified/`, `o3kd/src/composition/`, and service
application code remain SQL-free. A new SQL-owning adapter requires
architecture review and a deliberate exact path or boundary addition. First
identify the persistence, diagnostic, or upgrade responsibility and record its
ownership in the relevant issue or ADR. Then add the narrowest path-aware guard
entry as part of that reviewed change; do not append a path merely to make CI
green.

The exact-file allowance for `crates/o3k-image/src/execution.rs` owns the
sandboxed `run_qemu_img` qemu-img invocation and its directly related process
safety. `crates/o3k-image/src/lib.rs` is intentionally not approved for host
execution. A future Image execution change must remain in this explicit
adapter boundary rather than broadening the allowance.

### Host-execution ownership

Host subprocess execution is allowed only in explicit execution-adapter files
or adapter crates. `o3kd` composition, Compute `main.rs` and `runtime.rs`,
and canonical Network modules are host-command-free; Linux Network realization
stays under `o3k-network/src/linux_fabric/`. Shell wrapping is not an approved
execution mechanism. A new host tool requires architecture review answering:
“Is this path itself an explicit persistence or execution boundary?” If not,
move the implementation to the proper boundary rather than extending an
allowlist.

The same review is required for a new host-execution adapter: identify the
provider or execution responsibility, keep canonical/application code free of
host mutation, and approve only the exact adapter path or cohesive execution
directory.

## Final ownership map

- `o3kd`: control-plane composition root; `composition/` owns service wiring,
  storage/network/compute adapters, controller setup, and runtime helpers.
- `o3k-compute`: Compute application/service; `bins/o3k-compute` owns host
  runtime composition and lifecycle adapters.
- `o3k-network`: canonical Network application/service; `linux_fabric/` owns
  Linux realization and host mutation; `bins/o3k-network` owns process/runtime
  composition.
- `o3k-store`: domain vocabulary and repository ports plus explicit
  `sqlite/` and `postgres/` persistence implementations; `unified/` owns
  backend dispatch and remains SQL-free.
- `o3k-image`: Image application/cache service; `execution.rs` owns the
  bounded qemu-img execution adapter.

The generated inventory identifies larger cohesive modules for review. Guard 5
applies the explicit 1,500-production-line budget; a new split below that
budget still requires a real ownership or change-isolation reason, and splitting
a baseline module must ratchet or remove its baseline entry.

The focused R2b, Network, and Compute boundary scripts provide local evidence;
the permanent Python guard is the authoritative repository-wide policy and is
run by the protected Rust CI check.

## Historical baseline context

1. **No runtime behavior changes.** This phase is measurement and classification only.
2. **No code moves.** Production code stays in its current crate/file.
3. **No interface redesigns.**
4. **No SQL modification.**
5. **No API modification.**
6. **No provider behavior modification.**

The R0 baseline was measurement-only. The current architecture policy above is
the authoritative guidance for new work after the #758 convergence program.

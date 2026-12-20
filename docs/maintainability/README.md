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
| `architecture-roles.md` | Current architectural role classification for every crate and binary; unresolved entries are reported intentionally as inventory classification follow-up, not guard failures |
| [`governance.md`](governance.md) | Governance and branch protection requirements |
| `refactor-contract.md` | Checklist for verifying refactoring PRs preserve behavior |
| `test-script-classification.json` | Checked classification of `tests/` and `scripts/` entries as active-CI, evidence-only, or historical |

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

## Test/script classification inventory

`test-script-classification.json` classifies every file under `tests/` and
`scripts/` as one of:

- `active-CI` (generated from `.github/workflows` references and transitive
  references/imports);
- `evidence-only` (retained manual/qualification evidence, with an explicit
  reason);
- `historical` (retained provenance record, with an explicit reason).

Active-CI derivation is intentionally limited to explicit references in
executable contexts:

- file paths in workflow/shell commands, shell assignments, and shell command
  substitutions (`$(...)`);
- relative file references from the referencing file (`$(dirname "$0")/name`
  and `$VAR/name`);
- true shell `for VAR in ...; do ... "$VAR" ... done` loops where the body
  invokes the variable, with literal/glob items resolved through the loop's
  static path prefix (for example `tests/$VAR`);
- shell globs in invocation contexts (for example `cp tests/project/*.tf dest/`
  or `for file in tests/*.sh; do bash "$file"; done`), expanded only to matching
  repository files;
- Python AST imports, Python heredoc imports passed to a Python command, and
  explicit Python path/string data references outside message/assertion calls;
- chained Python `Path(...) / "literal" / "file"` expressions whose left
  operand is a path expression and whose relative suffix exactly matches a
  repository entry (including filenames with spaces and
  `spec_from_file_location`/`exec_module` loaders);
- simple shell command strings passed directly to Python execution calls such
  as `subprocess.run(..., shell=True)`, `os.system`, and `os.popen` (including
  keyword `args`/`cmd`/`command` and import aliases), parsed with the same
  shell rules as shell scripts.

The derivation deliberately does not expand:

- bare directory mentions into every file below the directory;
- comments, inline comments, docstrings, or `echo`/`printf`/`logger`/`print`
  output and `assert`/log messages;
- `grep`-only content checks, `bash -n` syntax checks, absolute path
  expressions, non-path `/` expressions, or paths whose concrete filename
  cannot be resolved statically;
- prose strings containing whitespace outside explicit Python execution-call
  command arguments.

Entries used only manually, by evidence campaigns, or by static content checks
must be classified explicitly as `evidence-only` or `historical` with an
accurate reason. The guard fails when a new `tests/` or `scripts/` entry is
unclassified, when an explicit entry conflicts with derived active-CI, or when
the generated active-CI list is stale.

Check it with:

```bash
python3 scripts/check-test-script-classification.py --self-test
python3 scripts/check-test-script-classification.py
```

After adding or removing a workflow reference, refresh the generated
active-CI list (explicit classifications and reasons are preserved):

```bash
python3 scripts/check-test-script-classification.py --write
```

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
The metric uses the inventory's `prod_loc_approx` line counting and the shared
`scripts/rust_source_scope.py` scope predicate: non-blank lines that do not
start with `//` after trimming, outside non-production paths. Block-comment
lines are not stripped and count as production lines. Inline `#[cfg(test)]`
items/modules, `tests.rs`, `*_tests.rs`, and paths under `tests/`, `examples/`,
or `conformance/` do not count in either the inventory or Guard 5.

The budget is enforced by Guard 5 in `scripts/check-maintainability-guards.py`.
New over-budget production modules fail; they cannot be approved by editing the
working-tree baseline file. The initial legacy ceilings are fixed in reviewed
guard policy, and the reviewed working baseline in
`docs/maintainability/baselines/module-production-lines.json` may only name a
subset of those approved paths with exact current counts at or below their
frozen ceilings. It exists only to freeze legacy over-budget files while they
are split; it may only shrink:

- production growth beyond a recorded count is a budget regression violation;
- a baseline edit that adds a new path or raises a count above its frozen
  ceiling is rejected;
- a module split below its recorded count but still over budget requires
  ratcheting the baseline entry down to the new exact count;
- a baseline entry that is now within budget or no longer exists must be
  removed from the allow-list;
- new over-budget modules are split or reduced rather than added to the
  allow-list.

The baseline is a normal reviewed file under `docs/maintainability/baselines/`,
separate from the immutable historical P13.4 material. Frozen ceilings alone
cannot prevent a later edit from re-raising a previously ratcheted count or
re-adding a removed path, so Guard 5 also enforces monotonicity against the base
revision: it loads the baseline at the base revision and rejects any path added
or count raised relative to that revision, while allowing decreases and entry
removals. CI supplies the protected base revision through
`O3K_MAINTAINABILITY_BASELINE_BASE` (`pull_request.base.sha`,
`merge_group.base_sha`, or `before` for pushes). Locally, when that variable is
unset, Guard 5 uses the merge-base with `origin/main` when available and
otherwise `HEAD^`; if the baseline file did not exist at the base revision
(such as its initial reviewed introduction), initial entries are allowed. Git
or base-revision failures, including malformed previous baselines, fail closed.

Baseline edits are reviewed like policy changes and may only remove entries or
ratchet counts downward; they must not add paths or raise counts relative to the
base revision. Guard 5 self-tests in `tests/maintainability-guards.sh` cover new
oversized production fixtures, ignored oversized test-only paths (`tests.rs`,
`*_tests.rs`, `tests/`, `examples/`, `conformance/`), inline `#[cfg(test)]`
modules, loader validation (missing/malformed/unreadable/duplicate-key JSON,
bad schema/budget/metric or paths/counts), full-guard rejection of baseline path
additions or ceiling raises, base-revision monotonic rejection of re-raised
counts and re-added paths, valid decreases and removals, unverifiable/malformed
base handling, growth and stale entries, inventory/guard scope agreement, and
symlinked source-directory rejection. Issue #1357 split
`bins/o3kd/src/composition/network.rs` (3,521 production lines) and
`crates/o3k-compute-agent/src/lib.rs` (5,110 production lines) into cohesive
production submodules, each newly created module now below the 1,500-line
budget, while preserving tests inline in the original root modules and
preserving behavior and public APIs without test logic changes. The remaining 31 legacy over-budget modules
are recorded in the reviewed baseline with exact counts.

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

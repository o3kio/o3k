# ADR-0198 — Bounded host-command execution and network-tool batching decision

Affected-services: network, compute, storage, dhcp, image, migration, operations, governance

Status: Proposed — local baseline recorded in #1361; not accepted or normative until human approval
Date: 2026-12-17
Related: #1361, `docs/measurements.md`

## Context

Production O3K execution adapters invoke host tools such as `ip`, `nft`, `wg`,
`dnsmasq`, `pg_dump`, `qemu-img`, `ceph`, `lvm`, and `tofu`. Issue #1361
required every request/response host-command call site to have:

- a bounded execution timeout and kill/reap behavior;
- bounded output capture;
- typed, redacted error mapping;
- a shared argv-only execution helper that never invokes a shell and never
  places raw command output, arguments, or inherited secrets in errors.

The audit also needed a measured baseline and an explicit decision about
whether to replace process-per-command network tools with netlink or batched
invocations. The baseline below is local fake-harness evidence only; it is not
real-host, edge-fleet, datacenter, or product-profile evidence.

## Decision

1. **Shared bounded helper is the production boundary.** Request/response host
   commands run through `crates/o3k-host-command` (`run`, `run_with_input`,
   `run_with_stdin`, `run_cancellable`): argv-only execution, a deadline governing
   spawn, stdin delivery, stdout/stderr drain, and wait, process-group SIGKILL
   plus bounded wait/reap triggered on deadline expiry or cancellation,
   bounded concurrent stdout/stderr capture, bounded stdin delivery, and typed
   redacted errors. Deadline expiry triggers the bounded kill/reap path; it is
   not a strict return-by-deadline guarantee, because reaping may extend the
   return by the bounded `REAP_GRACE` cleanup window (200 ms plus normal
   poll/scheduling latency) after the deadline. Transient `ETXTBSY` spawn
   failures are retried with a small bounded backoff; all other spawn errors
   are returned immediately. An already cancelled `run_cancellable` call
   returns `Cancelled` before touching or spawning the child. The
   maintainability guard rejects direct process
   lifecycle calls (including `try_wait`, `kill`, `exec`, UFCS forms, and
   `Command`/`Child`/`CommandExt` import aliases) in approved production
   adapters unless they route through the helper. Each `Command` construction
   must be in the flow that reaches the helper, a `Command`-returning builder,
   or a documented exception; another helper call in the same function does not
   exempt an unrelated raw construction. The only current production exception
   is the `DnsmasqSupervisor` serving process in
   `crates/o3k-dhcp/src/lib.rs` (`is_running`, `stop`, `launch`), which owns a
   long-lived daemon lifecycle rather than a bounded request/response command
   and carries a real comment exception marker attached to each allowed
   construction and lifecycle call (one marker per call; strings do not count).
2. **Keep bounded argv tools for the current flat and fabric network scope.**
   Do not add a netlink implementation now, and do not rewrite the external
   `o3kio/fabric` crate. The measured baseline does not demonstrate a
   latency or spawn-count need that justifies replacing the existing
   ownership, error-classification, and reconciliation contracts.
3. **Batching is the first staged option if evidence crosses the threshold.**
   If a supported profile later requires lower network-command overhead, first
   batch independent `ip` mutations while preserving per-mutation error
   attribution, ownership fences, and observe-before-retry rules. Batching must
   still use the shared bounded helper and must not weaken rollback or
   idempotency behavior.
4. **Netlink requires a separate accepted ADR.** A netlink implementation would
   introduce a new privileged protocol boundary, its own typed error and
   permission model, and kernel-message conformance requirements. It is not
   authorized by this record. It may be proposed only with real-host baseline
   evidence showing that process spawn overhead dominates a supported profile
   and a design that preserves O3K ownership, authorization-before-mutation,
   and reconciliation invariants.

## Local baseline evidence

Reproduce with:

```bash
O3K_MEASURE_HOST_COMMANDS_SAMPLES=10 \
O3K_MEASURE_HOST_COMMANDS_ARTIFACT_DIR=target/measurements/host-commands \
bash tests/measure-host-commands.sh
```

The harness drives the production `HostNetworkManager` (backed by
`SystemNetworkCommand` and `crates/o3k-host-command`) against a stateful fake
`ip` executable that logs every invocation. It measures bridge creation and
deletion and creating/deleting 1, 4, and 16 TAP ports on one host. Measurements
were taken on the #1361 worktree based on commit `ffa853a5` on Linux x86_64
(kernel `6.8.0-155-generic`, 32 logical CPUs) with 10 samples per operation.
The fake `ip` script's process startup and logging overhead is included in
latency, and the 200 ms TAP address-stabilization window is included once per
created port. Raw artifact digest for that local run:
`a127e274148ce52c54efe689235f00808d8f971bc1ff5c2dda9b2a3184f5ccb9`.
That artifact lives only under the ignored local directory
`target/measurements/host-commands/` and is not committed; the digest is a
local-run record, not repository-verifiable evidence. The table records one
local run and is reproducible with the command above.

| Ports | Operation | Production command spawns | Median latency | p95 latency |
| ---: | --- | ---: | ---: | ---: |
| 1 | `bridge_create` | 8 | 83.17 ms | 83.78 ms |
| 1 | `ports_create` | 12 (12/port) | 325.10 ms | 325.85 ms |
| 1 | `ports_delete` | 3 (3/port) | 31.37 ms | 31.74 ms |
| 1 | `bridge_delete` | 3 | 31.37 ms | 31.78 ms |
| 4 | `ports_create` | 48 (12/port) | 1300.15 ms | 1301.57 ms |
| 4 | `ports_delete` | 12 (3/port) | 125.22 ms | 125.84 ms |
| 16 | `ports_create` | 192 (12/port) | 5204.12 ms | 5211.44 ms |
| 16 | `ports_delete` | 48 (3/port) | 502.44 ms | 509.61 ms |

Bridge create/delete counts and latencies were stable across 1, 4, and 16-port
configurations: 8 spawns at about 83 ms median for create and 3 spawns at about
31 ms median for delete. Spawn counts are deterministic across samples and are
verified against the fake-binary invocation log. Each port creation includes
three `ip -d link show` stabilization observations; without that fixed wait
window the per-port command count is 9. `bridge_create` includes the stable
bridge MAC assignment and provisional rename sequence. Spawn count and latency
scale linearly with port count in this harness; this is evidence about
per-command spawn overhead, not real `iproute2` or kernel network latency.

## Revisit thresholds

Re-open the netlink/batching decision if representative evidence from a
supported profile shows any of:

- a single flat port/bridge create or delete needs more than 20 command spawns
  (excluding the fixed TAP stabilization polling) or its command-only p95
  latency exceeds 100 ms on the supported real-host environment;
- a supported lifecycle requires high-churn port creation/deletion where
  per-command process overhead is a demonstrated bottleneck rather than a
  small fraction of operation time; or
- a new network feature cannot express its required atomicity through bounded
  argv commands without violating ownership or reconciliation contracts.

Crossing a threshold authorizes evaluating batching with real-host measurements;
it does not itself authorize netlink or change any product-profile claim.

## Non-claims and limits

- No netlink implementation exists because of this ADR.
- No datacenter-scale, edge-fleet, or production-scale network claim is made.
- The measurements are local fake-harness diagnostic evidence only; they are
  neither release-eligible nor real-host evidence and do not measure kernel
  `ip` tool latency on a real host.
- The existing `o3kio/fabric` dependency remains external and unchanged; this
  ADR does not assume or require its internals.

## Consequences

- Every production request/response host-command call site has an enforceable
  boundedness guard and typed error path.
- A future optimization has a measured trigger and a staged batching-first
  path without prematurely widening the kernel protocol boundary.
- The long-lived dnsmasq exception remains explicit and documented; any new
  exception requires its own justification and guard update.

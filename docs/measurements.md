# TestLab measurements

Run the reproducible control-plane measurement harness with a fixed sample
count and artifact directory:

    O3K_MEASURE_PROFILE=fake O3K_MEASURE_SAMPLES=10 \
      O3K_MEASURE_ARTIFACT_DIR=target/measurements \
      bash tests/measure-testlab.sh

raw.json includes environment metadata, a measurement completion timestamp,
binary size, startup/readiness,
token samples/p95, and idle RSS. summary.json evaluates the initial targets
without hiding failures and carries `raw_sha256`, a SHA-256 digest of the
canonical raw JSON. The digest is calculated after `raw.json` is written,
using sorted keys, compact separators, UTF-8, and escaped non-ASCII
characters, matching the release gate.

Fake-profile artifacts are explicitly marked `release_eligible: false` with
an exclusion reason: they are measurement/diagnostic evidence, not libvirt
release evidence. Guest/libvirt measurements are marked `not_measured` for
the fake profile; a real profile reports skipped when KVM or libvirt is
unavailable. The harness makes no OpenStack comparison and does not turn
these alpha thresholds into production claims.

## Host-command boundedness baseline (#1361)

Reproduce the local fake-binary baseline with:

    O3K_MEASURE_HOST_COMMANDS_SAMPLES=10 \
      O3K_MEASURE_HOST_COMMANDS_ARTIFACT_DIR=target/measurements/host-commands \
      bash tests/measure-host-commands.sh

The harness drives the production `HostNetworkManager` through
`SystemNetworkCommand` and the shared `crates/o3k-host-command` helper against
a stateful fake `ip` executable that logs each spawn. It measures bridge
creation/deletion and creating/deleting 1, 4, and 16 TAP ports on one host.
Artifacts (`raw.json`, `summary.json`) are marked
`evidence_scope: "local-fake-harness"` with `release_eligible: false`,
`real_host_evidence: false`, and `datacenter_evidence: false`.

Measured once on the #1361 worktree based on commit `ffa853a5` on Linux x86_64
(kernel `6.8.0-155-generic`, 32 logical CPUs), 10 samples per configuration:

| Ports | Operation | Production spawns | Median latency | p95 latency |
| ---: | --- | ---: | ---: | ---: |
| 1 | `bridge_create` | 8 | 83.17 ms | 83.78 ms |
| 1 | `ports_create` (includes 200 ms stabilization wait per port) | 12 (12/port) | 325.10 ms | 325.85 ms |
| 1 | `ports_delete` | 3 (3/port) | 31.37 ms | 31.74 ms |
| 1 | `bridge_delete` | 3 | 31.37 ms | 31.78 ms |
| 4 | `bridge_create` | 8 | 83.02 ms | 83.19 ms |
| 4 | `ports_create` | 48 (12/port) | 1300.15 ms | 1301.57 ms |
| 4 | `ports_delete` | 12 (3/port) | 125.22 ms | 125.84 ms |
| 4 | `bridge_delete` | 3 | 31.25 ms | 31.34 ms |
| 16 | `bridge_create` | 8 | 83.07 ms | 83.79 ms |
| 16 | `ports_create` | 192 (12/port) | 5204.12 ms | 5211.44 ms |
| 16 | `ports_delete` | 48 (3/port) | 502.44 ms | 509.61 ms |
| 16 | `bridge_delete` | 3 | 31.27 ms | 31.64 ms |

Spawn counts were verified against the fake-binary invocation log and were
deterministic across all samples. Each port creation includes three `ip -d link
show` stabilization observations; its command-only count without the fixed wait
window is 9. Spawn count and latency scale linearly with port count on this
fake tool. Latency includes the fake shell script startup/logging overhead and
is not a real-host kernel `ip` or production-latency measurement. The raw
artifact digest for that local run was
`a127e274148ce52c54efe689235f00808d8f971bc1ff5c2dda9b2a3184f5ccb9`.
That digest is a local-run artifact record only: the raw artifact is written
under the ignored local directory `target/measurements/host-commands/` and is
not committed, so the digest is not repository-verifiable. The table records
one local run, not committed release evidence; rerun the harness command above
to reproduce local artifacts.

This baseline supports the decision record
[ADR-0198](adr/ADR-0198-bounded-host-command-baseline-and-network-tool-batching.md):
retain bounded argv host tools for the current scope, prefer staged batching
if measured real-host evidence crosses the documented thresholds, and do not
claim a netlink implementation or datacenter-scale network behavior. The ADR
remains Proposed and non-binding until accepted by a human.

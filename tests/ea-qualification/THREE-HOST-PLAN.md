# Three-host campaign implementation plan

Issue: #1241, Workstream E. Profile: `o3k-early-access-v1` under SPEC-0052.

The runner is a qualification harness, not a new service. O3K remains the
resource authority; OpenStack CLI calls are compatibility-edge observations.
Provider execution is delegated to enrolled KVM/libvirt compute hosts.

The change is limited to `ea-three-host-campaign.sh` and its dynamic contract
test. No Rust package, database schema, API route, or compatibility profile is
changed. Read-only `preflight` and `evidence` collect endpoint, enabled compute
service, canonical Placement provider, inventory, server, network, volume, and
service observations. `lifecycle` requires an explicit mutation flag, a unique
campaign prefix, and caller-supplied image, flavor, and network; it creates and
creates and deletes three prefixed servers and recollects evidence. The
lifecycle path proves server-to-provider allocation coverage only; it does not
claim host-distribution proof or broader cleanup scenarios. When supplied with
the source-bound `EA_WORKLOAD_SCRIPT` and digest, the gated lifecycle also
invokes `ea-workload.sh` in a separate evidence directory. That workload
records tenant guest SSH/network reachability and native LVM volume create,
attach, guest data checksum, detach, controller/storage restart, reattach and
checksum verification. Its resources use a derived unique prefix and its own
cleanup; no shared-storage claim is made. The campaign writes explicit
`NOT_RUN` evidence for cross-host guest east-west connectivity because that
requires a workload bound to the three scheduled server IDs, and for native
volume provider-locality because the current public API does not expose that
placement assertion. The single workload VM is never presented as evidence for
those checks.

The smallest falsifying tests are shell syntax, fake OpenStack evidence for
three providers and positive inventory usage, and refusal to enter lifecycle
mode without the explicit mutation flag. A real guest campaign additionally
requires an authorized disposable Ubuntu 24.04 topology and source-bound
artifact; no existing host disks or pools are allocated by this change.

Out of scope are HA, live migration, automatic evacuation, shared storage,
general DR, host replacement automation, PostgreSQL outage injection, and any
scenario whose supported API or authorized disposable infrastructure is absent.

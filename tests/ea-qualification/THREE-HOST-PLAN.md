# Three-domain/two-compute campaign implementation plan

Issue: #1241, Workstream E. Profile: `o3k-early-access-v1` under SPEC-0052.

The runner is a qualification harness, not a new service. O3K remains the
resource authority; OpenStack CLI calls are compatibility-edge observations.
Provider execution is delegated to enrolled KVM/libvirt compute hosts.

The runner admits exactly two compute providers for this owner-directed
three-domain RC2 scope. This change amends SPEC-0052 checks 6 and 11 and updates
the campaign instructions/config example alongside the runner and dynamic
contract test. No Rust package, database schema, API route, or compatibility
profile is changed. Read-only `preflight` and `evidence` collect endpoint, enabled compute
service, canonical Placement provider, inventory, server, network, volume, and
service observations. `lifecycle` requires an explicit mutation flag, a unique
campaign prefix, and caller-supplied image, flavor, and network; it creates and
deletes three prefixed servers and recollects evidence. The
lifecycle path proves server-to-provider allocation coverage only; it does not
claim host-distribution proof or broader cleanup scenarios. When supplied with
the source-bound `EA_WORKLOAD_SCRIPT` and digest, the gated lifecycle also
invokes `ea-workload.sh` in a separate evidence directory. That workload
records SSH reachability to an isolated tenant guest and native LVM volume create,
attach, guest data checksum, detach, controller/storage restart, reattach and
checksum verification. Its resources use a derived unique prefix and its own
cleanup; no shared-storage claim is made. The campaign writes explicit
`NOT_RUN` evidence for cross-host guest east-west connectivity because that
requires a workload bound to the three scheduled server IDs, and for native
volume provider-locality because the current public API does not expose that
placement assertion. The single workload VM is never presented as evidence for
those checks.

The owner-directed RC2 topology is one controller plus two enrolled compute
hypervisors. The smallest falsifying tests are shell syntax, fake OpenStack
evidence for exactly two providers, one-to-one provider-to-host mapping and
positive inventory usage, and refusal to enter lifecycle mode without the
explicit mutation flag. A real guest campaign additionally
requires an authorized disposable Ubuntu 24.04 topology and source-bound
artifact; no existing host disks or pools are allocated by this change.

Out of scope are three-hypervisor placement, physical/VM host replacement, HA,
live migration, automatic evacuation, shared storage, general DR, PostgreSQL
outage injection, and any scenario whose supported API or authorized
disposable infrastructure is absent.

Multi-guest ADR-0194 installation of the bundle across `a`, `b`, and `c` is
orchestrated separately by `ea-remote-campaign-install.sh`; see
[README.md](README.md) ("ADR-0194 remote multi-guest bundle installation").
That installer emits redacted `provider_id`/`agent_id` observations and
`EA_EXPECTED_PROVIDERS` candidates only; it does not replace the read-only
qualification collector above or claim SPEC-0052 qualification.

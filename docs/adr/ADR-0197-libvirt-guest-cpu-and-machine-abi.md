# ADR-0197 — Explicit libvirt guest CPU and machine-type ABI

Status: Proposed
Date: 2026-12-17
Supersedes: none
Superseded-by: none
Affected-services: compute, placement, governance

Related: [ADR-0052](ADR-0052-libvirt-capability-resource-reporting.md),
[ADR-0057](ADR-0057-libvirt-tap-interface-attachment.md),
[ADR-0160](ADR-0160-service-topology-and-execution-boundaries.md),
[ADR-0180](ADR-0180-openstack-cold-migration-authority-and-cutover.md),
execution-boundary contract, issue #1358.

## Context

The libvirt domain builder emitted `<os><type machine="pc">hvm</type></os>`
without a `<cpu>` element. `pc` is the legacy unversioned i440fx alias, and an
implicit QEMU CPU default exposes a qemu64-class CPU model rather than the
host features ordinary workloads expect. Both choices make the guest ABI
implicit and sensitive to QEMU/libvirt upgrades.

Host capabilities are resolved by `o3k-compute` from libvirt; the control
plane never opens libvirt directly. Guest CPU and machine selection therefore
belongs to the host execution adapter and its validated configuration.

## Decision

1. Define an explicit `GuestHardware` pair (`cpu_mode`, `machine_type`) that is
   resolved and validated against `LibvirtCapabilities` before domain XML is
   generated.
2. The default CPU mode is `host-model`. Operators may configure
   `host-passthrough` or a named custom CPU model. A named custom model must be
   reported by host capabilities (domain `<model>` entries not marked
   `usable='no'`); unsupported or malformed selections fail closed with a typed
   `InvalidRequest` error.
3. The default machine policy is `latest-q35`: select the newest
   host-supported versioned `pc-q35-*` machine type reported in host
   capabilities. An operator may pin an exact machine type, but it must be a
   versioned `pc-q35-*` type present in host capabilities. Legacy unversioned
   `pc`/`q35` aliases and unsupported machine types fail closed; there is no
   fallback to legacy `pc`.
4. Domain XML emits the resolved CPU element explicitly (`host-model`,
   `host-passthrough` with `check="none"`, or custom exact/forbid model), the
   pinned versioned machine type in `<os><type machine="...">`, and a
   `virtio-rng` device backed by `/dev/urandom`.
5. `o3k-compute` accepts host configuration through
   `O3K_COMPUTE_CPU_MODE` (`host-model`, `host-passthrough`, or `custom`),
   `O3K_COMPUTE_CPU_MODEL` (required only for `custom`), and
   `O3K_COMPUTE_MACHINE_TYPE` (unset/`latest-q35` or an exact versioned
   `pc-q35-*`). Resolution occurs at agent startup against live capabilities;
   if resolution fails, the agent does not advertise libvirt readiness and
   create fails closed before host mutation.
6. Host capability discovery reports available CPU models and machine types;
   the protocol capability projection exposes bounded `cpu_models` and
   `machine_types` flags.

### Guest ABI and migration impact

The selected guest CPU mode and exact versioned machine type are recorded in
the host-local libvirt domain XML and are observable through existing domain
inspection. This change does not add a control-plane migration ABI record and
does not rewrite already-defined domains; it applies to new domain
definitions.

- **Versioned machine type:** Pin the machine model so a QEMU upgrade does not
  silently change the guest hardware ABI. A future cold migration to another
  host must preflight that the destination reports the exact pinned machine
  type; otherwise migration must fail closed rather than redefine the guest.
- **CPU mode:**
  - `host-model` resolves against each destination host's capabilities, so
    expanded CPU features can differ across hosts with different CPUs.
  - `host-passthrough` exposes the source host CPU directly and is the least
    portable across heterogeneous hosts.
  - A named custom model is the most explicit portable ABI, but still requires
    the destination host to support that model.
- **Cold migration:** Not implemented or claimed by this change. A future
  implementation must compare the source domain ABI with destination
  capabilities and reject unsupported machine types or CPU models.
- **Live migration:** Explicitly unsupported and not claimed. This change adds
  no live-migration capability or compatibility guarantee; any future live
  migration design must separately prove CPU/machine compatibility and
  failure handling for each selected mode.

## Consequences

### Positive

- New guests receive an explicit, modern q35 ABI and useful host CPU features.
- Unsupported CPU/machine selection fails closed instead of silently falling
  back to a legacy model.
- Domain XML remains deterministic and self-describing for host-local
  inspection.
- `virtio-rng` provides a low-risk entropy source for cloud-init and other
  early-boot workloads.

### Negative

- A host without any versioned `pc-q35-*` capability, or an operator-pinned
  machine model unavailable after a host upgrade, blocks new creates until
  configuration is corrected.
- `host-model`/`host-passthrough` domain XML can differ between hosts with
  different CPU capabilities, which future migration code must check.
- Existing domains defined with legacy `pc` remain as defined until deleted
  and recreated; this change does not silently redefine them.

## Evidence and open gates

Unit tests cover golden XML for default and explicit configuration, capability
XML parsing, and negative unsupported CPU-model/machine-type cases. This ADR
does **not** claim real-host guest-boot evidence. The issue remains open for
the protected real-host gate: boot existing images (for example CirrOS and
Ubuntu) on versioned q35, verify guest `/proc/cpuinfo` exposes host-model
features, and confirm config-drive and serial console still work.

## Sources

- libvirt domain XML format, CPU model/topology and OS machine-type sections:
  <https://libvirt.org/formatdomain.html>
- QEMU machine options and `q35` machine documentation:
  <https://www.qemu.org/docs/master/system/qemu-manpage.html>
- OpenStack Nova `[libvirt] cpu_mode` configuration documentation:
  <https://docs.openstack.org/nova/latest/admin/configuration/config-options.html>

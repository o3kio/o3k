# ADR-0197 — Explicit libvirt guest CPU and machine-type ABI

Status: Proposed
Date: 2026-12-17
Supersedes: none
Superseded-by: none
Affected-services: compute, placement, governance

> **Status note:** This ADR is Proposed and non-normative pending acceptance
> through the repository ADR governance process. It does not amend
> `contracts/execution-boundaries.md`, any accepted ADR, or any spec until
> accepted. Issue #1358 implementation and test work does not self-accept this
> ADR; a human maintainer decision recorded through ADR-0154 and the ADR index
> is still required before changing `Status:` to `Accepted`.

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
2. The default machine policy is `latest-q35`: select the newest
   host-supported versioned `pc-q35-*` machine type reported in host
   capabilities. An operator may pin an exact machine type, but it must be a
   versioned `pc-q35-*` type present in host capabilities. Legacy unversioned
   `pc`/`q35` aliases and unsupported machine types fail closed; there is no
   fallback to legacy `pc`.
3. Domain-capability discovery is scoped to the selected versioned machine
   type and the `kvm` virttype. CPU support is parsed per mode and fails
   closed when domain capabilities are missing or unavailable:
   - `host-model` and `host-passthrough` require explicit
     `<mode name="..." supported="yes">` entries.
   - The default CPU mode is `host-model`. Operators may configure
     `host-passthrough` or a named custom CPU model.
   - A named custom model is accepted only from a
     `<mode name="custom" supported="yes">` entry whose model carries explicit
     `usable="yes"`. Models marked `usable="no"`, `usable="unknown"`, or
     lacking an explicit `usable` attribute are rejected, and the host node
     CPU model is never used as a fallback.
   - Unsupported modes, unsupported custom models, and malformed selections
     fail closed with typed errors.
4. Domain XML emits the resolved CPU element explicitly (`host-model`,
   `host-passthrough` with `check="none"`, or custom exact/forbid model), the
   pinned versioned machine type in `<os><type machine="...">`, an explicit
   q35 PCIe topology (`pcie-root` index 0, `pcie-root-port` index 1,
   `pcie-to-pci-bridge` index 2) for hotplugged disks on bus `0x02`, and a
   `virtio-rng` device backed by `/dev/urandom`.
5. `o3k-compute` accepts host configuration through
   `O3K_COMPUTE_CPU_MODE` (`host-model`, `host-passthrough`, or `custom`),
   `O3K_COMPUTE_CPU_MODEL` (required only for `custom`), and
   `O3K_COMPUTE_MACHINE_TYPE` (unset/`latest-q35` or an exact versioned
   `pc-q35-*`). Malformed or contradictory configuration values are rejected
   while parsing configuration, so the process exits before serving. Live
   capability resolution failures (domain-capability fetch failure, an
   unsupported host CPU mode/model, or an unsupported machine type) leave the
   agent process running but libvirt readiness false; create fails closed
   before network/TAP preparation or any libvirt definition.
6. Host capability discovery retains the raw host machine inventory for policy
   resolution, while the protocol capability projection advertises only
   adapter-supported versioned `pc-q35-*` machine types (excluding `pc`, `q35`,
   and non-q35 families) and only usable custom CPU models from the supported
   custom domain-capability mode. The bounded `cpu_models` and `machine_types`
   flags report `supported=true` only when those filtered lists are non-empty.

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
- **Disk hotplug on existing domains:** Existing domains are not redefined;
  pre-#1358 legacy domains with `pci-bridge` (index 1, downstream bus `0x01`)
  and new q35 domains with `pcie-to-pci-bridge` (index 2, downstream bus
  `0x02`) both remain attachable. Disk hotplug derives all supported
  downstream buses from the inspected domain XML controller model/index,
  rejects index/bus zero, selects the first bridge in XML order with a free
  non-zero slot, scans slots per bus, rejects duplicate supported bridge
  indexes and malformed PCI address bus/slot values, and fails closed with a
  typed error when no supported bridge has capacity. The XML inspection helpers
  tokenize attributes outside quoted values, require whitespace between
  attributes, reject whitespace between `/` and `>` and leading whitespace in
  closing tags, handle both single- and double-quoted canonical output, decode
  named and numeric character references, skip comments/CDATA/processing
  instructions without interpreting their content as tags, validate comment
  bodies and processing-instruction targets, reject unsupported declarations
  (including `DOCTYPE` and DTD declarations) fail closed, and fail closed on
  malformed or unterminated tags, attributes, comments, CDATA, or processing
  instructions.
- **Cold migration:** Not implemented or claimed by this change. A future
  implementation must compare the source domain ABI with destination
  capabilities and reject unsupported machine types or CPU models.
- **Live migration:** Explicitly unsupported and not claimed. This change adds
  no live-migration capability or compatibility guarantee; any future live
  migration design must separately prove CPU/machine compatibility and
  failure handling for each selected mode.

## Consequences

### Positive

- New guests receive an explicit, modern q35 ABI with valid PCIe topology and
  useful host CPU features.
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

Unit tests cover full golden domain XML for the default `host-model` plus
latest versioned `pc-q35-*` selection and for explicit custom-model/pinned-q35
and `host-passthrough` selections, mode-scoped domain-capability parsing
(including unusable/unknown models and unsupported modes), domain-capability
fetch failure and scoped query arguments, start/executor fail-closed behavior
(including unsupported custom model), filtered capability advertisement,
legacy and current PCI bridge bus derivation, multi-bridge capacity selection,
single-quoted canonical XML slot scanning, quote-aware attribute tokenization
and entity decoding with comment/CDATA/processing-instruction and
spoof/malformed-XML rejection, malformed comments/PIs/declarations and tag
spacing rejection, malformed PCI address and duplicate bridge rejection,
full-field XML escaping/recovery for metadata, image/config-drive/console paths
(the escaping test places XML metacharacters in the surviving state-root
component so the derived console path itself exercises escaping and parser
recovery), and negative unsupported CPU-mode/model/machine-type cases.

The protected real-libvirt gate is implemented as
`scripts/real-libvirt-guest-abi-gate.sh` and wired into the existing
protected workflow `.github/workflows/real-host-validation.yml` after the
P13.4 disposable CirrOS and pinned Ubuntu 24.04 inputs are prepared. Domain XML
is generated through the production `o3k_libvirt::build_domain_xml` builder
by the `guest-abi-domain` example binary, which the protected workflow builds
with `cargo build --locked -p o3k-libvirt --example guest-abi-domain`; the
gate carries no duplicate hand-written domain XML/device template. The gate
validates absolute safe paths, rejects symlinks on every existing path
component, requires the exact derived run-scoped state root, validates
artifact paths before creation/write, and removes or overwrites stale/unverified
artifacts. Results bind the full run ID, run attempt, and tested source SHA;
the workflow validates both CirrOS and Ubuntu result artifacts (schema,
identity, passed status/evidence fields, cleanup status) before accepting them
and uses fail-closed artifact uploads. The gate fails closed when tools or
libvirt capabilities are missing, verifies `virsh dumpxml` for production
metadata, explicit `host-model` CPU, versioned `pc-q35-*` machine, PCIe
controller topology, `virtio-rng` backend, root disk, config-drive, network
interface, and serial/console devices, boots the guest, and requires guest
`/proc/cpuinfo` host-model feature evidence plus config-drive and
serial-console markers. Cleanup uses the same path validation and refuses
unowned/non-matching domains or TAPs. Mock-command self-tests cover happy-path
CirrOS/Ubuntu branches (including cloud-config YAML parsing for a
representative quoted SSH key and bounded config-drive marker retry with
persistent-failure diagnostics) and negative
capability/CPU/config-drive/serial marker/define/start, stale-artifact,
malformed/non-derived/symlinked path, and
unowned-domain/TAP cleanup refusal cases; those self-tests are **not**
real-host evidence. The exact invocation, Ubuntu image pin, and cleanup
contract are documented in `docs/real-libvirt-testing.md`.

State of evidence:

- Unit/golden/negative/self-test evidence: implemented and run in CI.
- Real-host guest boot on versioned q35, guest `/proc/cpuinfo` host-model
  features, config-drive, and serial console: **NOT_RUN** (the protected
  workflow run and Wave 3 real-host execution have not happened in this
  change; no result is fabricated).
- ADR acceptance: **blocked on human maintainer governance decision**
  (ADR-0154 / `docs/adr/README.md`); remain `Proposed` and non-normative.

This ADR does **not** claim real-host guest-boot evidence, live migration,
NUMA pinning, hugepages, or PCI/GPU passthrough.

## Sources

- libvirt domain XML format, CPU model/topology and OS machine-type sections:
  <https://libvirt.org/formatdomain.html>
- QEMU machine options and `q35` machine documentation:
  <https://www.qemu.org/docs/master/system/qemu-manpage.html>
- OpenStack Nova `[libvirt] cpu_mode` configuration documentation:
  <https://docs.openstack.org/nova/latest/admin/configuration/config-options.html>

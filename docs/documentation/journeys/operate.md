# Operate: Operator / admin + Deployer / SRE

!!! info "Page metadata"
    - title: Operate — Operator and deployer journey
    - canonical_path: docs/documentation/journeys/operate.md
    - authority: explanatory
    - lifecycle: current
    - claim_scope: current
    - audience: operator/admin, deployer/SRE
    - type: guide
    - domain: governance, deployment
    - service: cloud-kernel
    - related_adrs: ADR-0163, ADR-0182, ADR-0191, ADR-0196, ADR-0193, ADR-0194
    - related_specs: SPEC-0024, SPEC-0045, SPEC-0048, SPEC-0052
    - related_contracts: contracts/execution-boundaries.md, contracts/o3k-doctor-output.schema.json, contracts/installer-v1.yaml
    - profile: selected per task; governed claims remain compatibility/product-profiles.yaml and docs/status/current-state.yaml

!!! warning "Profile, lifecycle, and evidence scope"
    - **Current qualification candidate — `o3k-early-access-v1`**
      (parent `o3k-small-edge-v1`): maturity
      `accepted-contract-evidence-pending`, evidence state `not-run`.
      `v0.4.1-rc.2` is a qualification-only candidate; customer deployment is
      prohibited until the exact-artifact SPEC-0052 gate, protected
      review/CI, and owner release GO pass. There is no current supported
      public release.
    - **Historical TestLab / `v0.2.0` material:** the `v0.2.0-alpha.2`
      prerelease is superseded and test-use-only; historical alpha/TestLab
      instructions and the `v0.4.0-rc.5` `o3k-demo-v1` single-host fresh-install
      evidence are historical observations, not current Early Access claims.
    - **Small-edge profile — `o3k-small-edge-v1`:** frozen contract (PP.0)
      and hardening target; its 1–20 hypervisor target envelope is unproven
      and is not a support claim. Early Access initially targets one to three
      hypervisors with one active controller and local-host enrollment only.
    - **Evidence posture:** evidence is profile-scoped; one profile does not
      prove another. Governed profile and claim truth live in
      [compatibility/product-profiles.yaml](../../../compatibility/product-profiles.yaml)
      and [docs/status/current-state.yaml](../../status/current-state.yaml);
      this page explains and links, and does not copy mutable claims.

!!! note "Task-oriented operator and deployer journey"
    This is the published "Operate" entry for operator/admin and deployer/SRE
    readers. It routes each task to the owning profile-scoped guide and
    governed claim source rather than restating them. If this page and an
    owning ADR, SPEC, contract, profile registry, or status record differ, the
    owning source prevails. This page is explanatory and invents no product,
    release, or support claim.

## Persona and outcome

Operator / admin and Deployer / SRE. Starting from the published docs home,
choose the exact product profile and release lifecycle, verify the exact
artifact/release identity, install and check health, inspect diagnostics and
capacity, perform planned maintenance only where the selected profile accepts
it, use backup/recovery only within documented boundaries, and clean up
without mutating foreign state. Return to the
[repository documentation map](../../README.md) or the
[documentation site home](../site-home.md) for another route.

## 1. Choose the profile, lifecycle, and release

Do not infer support from a document, branch, issue, binary presence, or
evidence artifact. Read the selected profile in
[product profiles](../../../compatibility/product-profiles.yaml) and
[current state](../../status/current-state.yaml), then confirm the owning
accepted ADR/SPEC. The current guided paths are:

| Profile / lifecycle | Bounded use and status | Start here |
|---|---|---|
| `o3k-early-access-v1` — current qualification candidate | Ubuntu 24.04 LTS x86_64, one active controller, PostgreSQL 16, KVM/libvirt, initial one-to-three-hypervisor target with local-host enrollment only. Maturity `accepted-contract-evidence-pending`; `v0.4.1-rc.2` is qualification-only and customer deployment is prohibited. No supported public release exists. | [Early Access operator guide](../../operator/EARLY_ACCESS.md), [SPEC-0052](../../specs/SPEC-0052-early-access-profile-and-acceptance.md), [ADR-0191](../../adr/ADR-0191-owner-directed-early-access-adoption-and-installation-trust.md), [ADR-0196](../../adr/ADR-0196-owner-directed-ea-security-review-gate-removal.md) |
| Historical TestLab / `v0.2.0` / `o3k-demo-v1` | `v0.2.0-alpha.2` is superseded and test-use-only; the `v0.4.0-rc.5` `o3k-demo-v1` single-host fresh-install campaign is historical evidence, not a current Early Access claim. Historical `get.o3k.io` and Debian 12 material is retained only as labeled history. | [Installer](../../INSTALLER.md), [Installation and health](../../operator/INSTALLATION_AND_HEALTH.md), [current state](../../status/current-state.yaml) |
| `o3k-small-edge-v1` — frozen/hardening target | PP.0 frozen contract and hardening target; the 1–20 hypervisor envelope is unproven and is not a support claim. [PP.5 host maintenance](../../operations/pp5-host-maintenance.md) is conditioned contract guidance, not proof that the envelope is supported. | [product profiles](../../../compatibility/product-profiles.yaml), [current state](../../status/current-state.yaml), [SPEC-0048](../../specs/SPEC-0048-pp0-demo-and-small-edge-baseline-freeze.md) |
| Other registered profiles | `p13-iac-compatibility-v1`, `p14-openstack-cold-migration-v1`, `openstack-service-testbed`, `native-rust-testlab`, and parent profiles have separate scope and evidence; they are not implied by Early Access. | [product profiles](../../../compatibility/product-profiles.yaml), [compatibility profiles and manifests](../../compatibility/README.md), [current state](../../status/current-state.yaml) |

Owner-directed Early Access work follows
[ADR-0191](../../adr/ADR-0191-owner-directed-early-access-adoption-and-installation-trust.md),
[ADR-0196](../../adr/ADR-0196-owner-directed-ea-security-review-gate-removal.md),
[SPEC-0052](../../specs/SPEC-0052-early-access-profile-and-acceptance.md), and
the [Early Access roadmap traceability](../../roadmap/early-access-traceability.md).
PP.6 ([#975](https://github.com/o3kio/o3k/issues/975)) and owner-directed
Early Access ([#1241](https://github.com/o3kio/o3k/issues/1241)) material is
conditioned guidance only where accepted and evidenced; #944 remains the sole
documentation-system authority.

## 2. Verify the exact artifact and release identity

1. Use the exact authenticated `v0.4.1-rc.N` tag you intend to qualify. The
   release-specific verification block in the
   [Early Access guide](../../operator/EARLY_ACCESS.md#release-status-and-installation)
   verifies the signed digest manifest, the GitHub Actions identity and Sigstore
   bundle, and the installer, archive, and provenance hashes. Treat any
   verification error as a hard failure and do not run the installer.
2. Confirm that the authenticated manifest explicitly selects the expected
   profile and installation trust mode (`o3k-early-access-v1` /
   `early-access-v1` / `installation-local` for the Early Access candidate).
   Missing or ambiguous selection fails closed.
3. Record the exact release tag, source commit, artifact digest/manifest,
   selected profile, and the installed release identity reported by the
   installed CLI. Do not use a moving `latest` channel or a source checkout as a
   substitute for an exact artifact; the installer is pinned to one release and
   never auto-upgrades.
4. Keep generated credentials private. Source credential files only in the
   shell that needs them; never paste `admin-openrc` or `clouds.yaml`
   contents, tokens, private keys, database URLs, or environment files into
   logs, tickets, support reports, or evidence.

See the [installer guide](../../INSTALLER.md) for shared packaging and
verification boundaries, and verify the current claim scope in
[product profiles](../../../compatibility/product-profiles.yaml) and
[current state](../../status/current-state.yaml).

## 3. Install and check health

- For the current Early Access qualification candidate, follow the
  [Early Access operator guide](../../operator/EARLY_ACCESS.md) and
  [SPEC-0052](../../specs/SPEC-0052-early-access-profile-and-acceptance.md).
  The target host must be fresh; do not provide an existing PostgreSQL cluster
  or copied installation-local trust. Current installation enrolls only the
  local compute agent; remote enrollment remains a future gate.
- For read-only health checks, use the
  [Installation and health runbook](../../operator/INSTALLATION_AND_HEALTH.md)
  and its Early Access section: verify service readiness, PostgreSQL 16
  readiness where selected, `/healthz` and `/readyz`, and offline
  `o3k doctor` as the `o3k` service account rather than root. The command does
  not repair or mutate state.
- Online Early Access health is the separate read-only `o3k health --json`
  projection described in the same runbook. It does not replace `o3k doctor`,
  does not acquire the offline store lock, and never prints credentials,
  tokens, or API response bodies.
- Historical TestLab one-line installation (`get.o3k.io`) and Debian 12
  material is labeled historical in the
  [Installation and health runbook](../../operator/INSTALLATION_AND_HEALTH.md)
  and [installer guide](../../INSTALLER.md); it is not the current Early Access
  installation procedure.
- Collect only bounded, redacted observations. Review `systemctl status`,
  journal output, and diagnostic files for secrets or provider payloads before
  sharing; remove temporary diagnostic files after sharing a redacted result.

## 4. Diagnostics and capacity

Follow the [diagnostics and capacity runbook](../../operator/DIAGNOSTICS_AND_CAPACITY.md)
and its owning [SPEC-0045](../../specs/SPEC-0045-native-operator-diagnostics-v1.md)
contract. The routes are read-only and require a System-scoped operator identity
with the `operator:ReadDiagnostics` action and `operator` role; a project-scoped
caller is denied. Send your own `X-Request-Id` and record it with the response.

- Treat `healthy`, `degraded`, `unavailable`, `stale`, and `unknown` exactly as
  defined by the runbook; `unknown` is never healthy, and a partial fleet cannot
  be hidden by one healthy member.
- Capacity comes only from the bounded Placement aggregate for `VCPU`,
  `MEMORY_MB`, and `DISK_GB`. Storage, network, Ceph, quota, tenant health, and
  provider-specific telemetry are not capacity claims here.
- After a controller restart or source loss, expect `unknown`/`stale` until
  fresh observations arrive. Do not retry a mutation merely because a read was
  stale; preserve request IDs and bounded redacted evidence.
- The projection does not provide tenant-facing health, mutation/provider
  administration, a default Prometheus endpoint, OTLP export, support bundles,
  backup/restore or PKI lifecycle status, or HA/scale certification. Bounded
  metrics proposed by ADR-0199/SPEC-0053 remain pending approval and disabled
  by default.

## 5. Planned maintenance and upgrades

- Planned host maintenance guidance in
  [PP.5 host maintenance](../../operations/pp5-host-maintenance.md) is
  conditioned on the `o3k-small-edge-v1` frozen/hardening target and its
  pending verification. It explicitly claims no HA, availability SLA, live
  migration, automatic evacuation, or survival of workloads across an unplanned
  hypervisor reboot, and it does not prove the 1–20 hypervisor envelope.
- For the current Early Access profile, do not treat PP.5/PP.6 work as a
  promoted EA support claim. Follow the selected profile's governed state and
  only accepted/evidenced procedures.
- The installer's
  [upgrade and rollback](../../INSTALLER.md#upgrade-and-rollback) interfaces
  are engineering interfaces under validation until the required
  exact-published-artifact, fresh-host, and interrupted real-host evidence is
  accepted. They are not a certified production upgrade/rollback or disaster
  recovery procedure. Do not treat a warning or unhealthy `doctor` result as
  proof that an upgrade or rollback completed.

## 6. Backup, recovery, and restore where supported

- Use only the documented boundary in
  [backup and recovery](../../INSTALLER.md#backup-and-recovery-boundary):
  authenticated `o3k backup create` and `o3k backup verify` operate on O3K-owned
  paths and retain a bounded result with the exact installed release identity
  and backend. Published artifact evidence is bounded SQLite/TestLab evidence,
  not PostgreSQL restore or production recovery evidence.
- `o3k restore preflight` is non-mutating validation only. `restore resume`,
  target restoration, and controller activation are not implemented or
  supported by this profile. Never improvise a restore by copying live database
  files, editing recovery markers, deleting `restore.json`, starting restored
  binaries directly, or reusing an artifact on a non-empty target.
- Early Access clean rebuild guidance in the
  [Early Access guide](../../operator/EARLY_ACCESS.md#workload-data-and-clean-rebuild)
  makes clear that a clean rebuild creates a new installation identity and does
  not restore controller state or workloads. Protect guest disks and external
  storage with their own backend procedures before onboarding workloads.
- PostgreSQL backup/restore, restore activation/fencing, fresh-host recovery,
  HA, and tenant workload disaster recovery remain outside the supported profile
  until their exact contracts and real-process evidence gates pass. PP.6
  recovery material does not become an Early Access claim merely by appearing in
  a runbook.

## 7. Cleanup and removal

- Delete workloads and owned resources through the public API/CLI and verify
  that network ports, storage attachments, and owned resources are removed;
  follow the lifecycle check in the
  [Early Access guide](../../operator/EARLY_ACCESS.md#first-vm-networking-and-storage).
  Do not delete foreign state to make cleanup appear complete.
- Shared installer removal boundaries are in
  [uninstall, reset, purge](../../INSTALLER.md#uninstall-reset-purge):
  uninstall preserves state by default; reset preserves credentials and removes
  only marked O3K-owned data/log contents; purge requires explicit flags and
  fails closed if ownership manifests, live domains/networks/DHCP processes, or
  foreign state violate its preconditions. Foreign files and foreign state are
  always preserved.
- The separate root-only disposable storage rebuild action is not ordinary
  installer retry and requires proof of complete transaction ownership; it is
  not controller-state restore. Record the exact profile, release identity,
  operation result, and redacted evidence when completing cleanup.

## 8. Unsupported and out-of-scope boundaries

- No supported public release exists; customer deployment remains prohibited
  until the exact-artifact SPEC-0052 section 8 acceptance gate, protected
  review/CI, and explicit owner release GO. `v0.4.1-rc.2` is a qualification
  candidate only.
- No HA, availability SLA, live migration, automatic evacuation, general
  disaster recovery, PostgreSQL restore, restore activation, enterprise SLA,
  broad OpenStack parity, Kubernetes HA, multi-region/cells/sharding, arbitrary
  host count, or proven 1–20 hypervisor support is claimed. Approximately
  50 MB remains an unmeasured footprint target, not a guarantee; E2D-18 remains
  `PARTIAL` in the governed claim record; no exact-candidate guest/real-host
  evidence is claimed here.
- Historical TestLab/`v0.2.0`/Debian 12/`get.o3k.io` procedures are not current
  Early Access commands or a current support path. Do not present a historical
  or qualification artifact as a current supported release.
- Do not publish credentials, tokens, `admin-openrc`/`clouds.yaml` contents,
  private keys, connection strings, user-data, or unredacted logs/provider
  payloads in examples, issues, or evidence links.
- PP.5/PP.6 (#974/#975) and owner-directed Early Access (#1241) material is
  conditioned guidance only where accepted and evidenced; #944 remains the sole
  documentation-system authority.

## Authority, profile, and evidence links

- [Product profiles](../../../compatibility/product-profiles.yaml) and
  [product-profile claims](../../specs/SPEC-0024-product-profiles-and-claims.md)
- [Current state and claim records](../../status/current-state.yaml)
- [Early Access profile and acceptance](../../specs/SPEC-0052-early-access-profile-and-acceptance.md)
- [Early Access roadmap traceability](../../roadmap/early-access-traceability.md)
- [ADR-0191](../../adr/ADR-0191-owner-directed-early-access-adoption-and-installation-trust.md)
  and [ADR-0196](../../adr/ADR-0196-owner-directed-ea-security-review-gate-removal.md)
- [Normative source ownership](../../NORMATIVE_SOURCES.md)
- [Repository agent contract](../../../AGENTS.md)
- [Repository documentation map](../../README.md)
- [Early Access operator guide](../../operator/EARLY_ACCESS.md)
- [Installer](../../INSTALLER.md),
  [installation and health](../../operator/INSTALLATION_AND_HEALTH.md), and
  [diagnostics and capacity](../../operator/DIAGNOSTICS_AND_CAPACITY.md)
- [PP.5 planned host maintenance](../../operations/pp5-host-maintenance.md)
- [Compatibility profiles and manifests](../../compatibility/README.md)
- [Human concepts and architecture journey](../../concepts/README.md) — optional
  orientation, never independent authority

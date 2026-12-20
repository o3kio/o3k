# Use O3K: Tenant / cloud user + API / Terraform / OpenStack compatibility user

!!! info "Page metadata"
    - title: Use O3K — Tenant and compatibility journey
    - canonical_path: docs/documentation/journeys/use-o3k.md
    - authority: explanatory
    - lifecycle: current
    - claim_scope: current
    - audience: tenant, api-terraform-openstack-compatibility-user
    - type: guide
    - domain: governance, compatibility, deployment
    - service: cloud-kernel
    - related_adrs: ADR-0163, ADR-0175, ADR-0182, ADR-0191, ADR-0196
    - related_specs: SPEC-0022, SPEC-0023, SPEC-0024, SPEC-0032, SPEC-0039, SPEC-0052
    - related_contracts: contracts/iac-openstack-profile-v1.yaml, contracts/execution-boundaries.md
    - profile: selected per task; governed claims remain compatibility/product-profiles.yaml and docs/status/current-state.yaml

!!! warning "Profile, lifecycle, and evidence scope"
    - **Current qualification candidate — `o3k-early-access-v1`** (parent
      `o3k-small-edge-v1`): maturity `accepted-contract-evidence-pending`,
      evidence state `not-run`. `v0.4.1-rc.2` is a qualification-only
      candidate; customer deployment is prohibited until the exact-artifact
      SPEC-0052 gate, protected review/CI, and owner release GO pass. There is
      no current supported public release. Use only operations advertised by
      that selected installation and profile.
    - **Historical TestLab / `v0.2.0` / `o3k-demo-v1` material:** the
      `v0.2.0-alpha.2` prerelease is superseded and test-use-only. The
      `v0.4.0-rc.5` `o3k-demo-v1` single-host fresh-install campaign is
      historical evidence, not a current Early Access claim. Historical
      `get.o3k.io`/Debian 12 instructions are labeled history only.
    - **Small-edge profile — `o3k-small-edge-v1`:** frozen contract (PP.0)
      and hardening target; the 1–20 hypervisor target envelope is unproven
      and is not a support claim. Early Access initially targets one to three
      hypervisors with one active controller and local-host enrollment only.
    - **Bounded IaC profile — `p13-iac-compatibility-v1`:** verified only for
      the declared operation/resource and provider-attribute subsets in
      [the IaC compatibility contract](../../../contracts/iac-openstack-profile-v1.yaml);
      it is not a general OpenStack or Terraform compatibility claim.
    - **Evidence posture:** evidence is profile-scoped; one profile does not
      prove another. Governed profile and claim truth live in
      [compatibility/product-profiles.yaml](../../../compatibility/product-profiles.yaml)
      and [docs/status/current-state.yaml](../../status/current-state.yaml);
      this page explains and links, and does not copy mutable claims.

!!! note "Task-oriented tenant and compatibility journey"
    This is the published "Use O3K" entry for tenant / cloud user and
    API / Terraform / OpenStack compatibility readers. It routes each task to
    the owning compatibility manifest, profile, runbook, or contract instead
    of restating them. If this page and an owning ADR, SPEC, contract,
    compatibility matrix, profile registry, or status record differ, the
    owning source prevails. Contract-review questions use the
    [Review authority journey](review.md) and
    [contract governance](../../contracts/README.md); optional orientation is
    in the [concepts and architecture journey](../../concepts/README.md).

## Persona and outcome

Tenant / cloud user and API / Terraform / OpenStack compatibility user.
Starting from the published docs home, authenticate with private client
credentials, check the service catalog and the profile's advertised
compatibility scope, run a public-API, Terraform/OpenTofu, or OpenStack
workflow only for advertised operations, operate and clean up every owned
resource, and stop at the documented unsupported boundaries. Return to the
[repository documentation map](../../README.md) or the
[documentation site home](../site-home.md) for another route.

## 1. Authenticate without exposing credentials

- Select the profile and lifecycle first using the scope banner above, the
  [product profiles](../../../compatibility/product-profiles.yaml), the
  [current state](../../status/current-state.yaml), and the
  [Early Access operator guide](../../operator/EARLY_ACCESS.md) when using the
  `o3k-early-access-v1` qualification candidate.
- For the current Early Access profile, installation creates private
  root-readable client files such as `/etc/o3k/admin-openrc` and
  `/etc/o3k/clouds.yaml` (mode `0600`). Source one only in the shell that needs
  it. Never paste credential-file contents, passwords, tokens, private keys,
  database URLs, or user-data into examples, tickets, logs, issues, or
  evidence links.
- Verify token acquisition with the selected client configuration, then use
  only the project/user scope intended for the workflow. Do not copy trust or
  credential files to another host; installation-local trust is bound to the
  installation identity.
- Historical TestLab examples in the
  [CirrOS walkthrough](../../cirros-walkthrough.md) and
  [installer guide](../../INSTALLER.md) assume their clearly labeled
  historical profile and are not a current credential or support path.

## 2. Check the catalog and advertised compatibility profile

Before calling an operation, verify it is advertised for the selected profile:

- Read the [compatibility profiles and manifests](../../compatibility/README.md),
  including the [compatibility matrix](../../compatibility/matrix.yaml),
  the [capability inventory](../../compatibility/capability-inventory.md), and
  the [compatibility target manifest](../../../compatibility/openstack-targets.yaml).
- Apply the compatibility status vocabulary: only `verified` entries are
  presentable as supported compatibility; `planned` and `implemented` are not
  support claims, `unsupported` is outside the profile, and `superseded`
  entries point to their replacement. The matrix and capability inventory are
  inventories/projections; the claimed scope remains profile- and
  evidence-scoped in the governed records.
- Confirm the running deployment advertises the same compatibility profile and
  operations through its service catalog/API discovery. A matching document,
  binary, or route does not by itself make an unadvertised operation part of
  the profile.
- For OpenStack-style clients on installations using the shared-port catalog
  (including the current Early Access profile), use the documented client
  endpoint overrides in the
  [installer guide](../../INSTALLER.md#shared-port-catalog-and-client-endpoint-overrides);
  the installation-generated client configuration already pins the versioned
  image and network service roots. Do not treat a client override as a second
  endpoint authority.

## 3. Use the public API, Terraform/OpenTofu, or OpenStack workflow

Use the narrowest interface supported by the selected profile and operation:

- **Native/public API:** use the native O3K CLI/API and only the lifecycle
  operations advertised by the active installation. The
  [Early Access operator guide](../../operator/EARLY_ACCESS.md#first-vm-networking-and-storage)
  gives the bounded first-VM, networking, storage, and cleanup sequence; keep
  initial workloads disposable until the profile's acceptance gate passes.
- **OpenStack-compatible public API:** use the selected compatible baseline
  and the compatibility matrix/target manifest above. The
  [CirrOS walkthrough](../../cirros-walkthrough.md) remains a public-API
  reference with explicit historical/qualification scope; verify the
  operations are advertised by the selected Early Access installation before
  running any sequence, and use an image you independently obtained and
  verified. Do not infer support for unadvertised endpoints, microversions, or
  broader service parity.
- **Terraform/OpenTofu compatibility:** the bounded
  `p13-iac-compatibility-v1` profile uses the unmodified upstream OpenStack
  provider only for the resources and attribute subsets in
  [the IaC profile contract](../../../contracts/iac-openstack-profile-v1.yaml)
  and [SPEC-0032](../../specs/SPEC-0032-openstack-terraform-opentofu-compatibility-profile-v1.md).
  Do not extend the contract in a plan, module, or guide; unsupported
  resources and attributes require an accepted profile change and evidence.
- **Selected external-hosted service profiles:** `openstack-service-testbed`
  keeps the external service's own database, message bus, processes, backend,
  migrations, and operations. Hosting or observing its endpoint does not mean
  O3K implements it; consult [SPEC-0023](../../specs/SPEC-0023-external-cinder-service-under-test.md)
  and the profile record rather than assuming native service parity.

## 4. Operate and clean up resources

- Observe canonical resource and operation state through the public APIs.
  Record operation IDs/request IDs and bounded, redacted observations; do not
  retry a destructive or duplicating mutation solely because a request timed
  out. Treat timeout as unknown outcome and inspect state first.
- Delete workloads and owned resources through the public API/CLI, then verify
  that network ports, storage attachments, and owned resources are removed.
  Cleanup must preserve foreign state and operator workload data.
- On `o3k-early-access-v1`, deleting a server that still has an attached native
  volume in `in_use` state is rejected by the recorded profile-scoped
  `server-delete-while-volume-attached` Nova v2.1 deviation. Detach the volume
  first, then delete the server; do not bypass the conflict by deleting
  foreign or backend state.
- Collect only redacted diagnostics. Never publish environment files, tokens,
  private keys, database URLs, guest user-data, unredacted provider payloads,
  or raw logs in examples or evidence links.
- Historical or qualification artifacts are not a current support claim; do
  not present a `v0.2.0`/TestLab or `v0.4.1-rc.2` result as a current supported
  release.

## 5. Unsupported and out-of-scope boundaries

- No supported public release exists; customer deployment remains prohibited
  until the exact-artifact SPEC-0052 section 8 acceptance gate, protected
  review/CI, and owner release GO pass. `v0.4.1-rc.2` is a qualification-only
  candidate.
- No blanket OpenStack parity, broad microversion range, unadvertised
  operations, native Cinder implementation, or arbitrary external-cloud
  support is claimed. External Cinder remains external under its selected
  profile; `p13-iac-compatibility-v1` is bounded to its frozen contract.
- No HA, automatic evacuation, live migration, enterprise SLA, general
  disaster recovery, PostgreSQL restore or restore activation, Kubernetes HA,
  multi-region/cells/sharding, arbitrary host count, or proven 1–20
  hypervisor support is claimed. Approximately 50 MB remains an unmeasured
  footprint target, not a guarantee; E2D-18 remains `PARTIAL` in the governed
  claim record; no exact-candidate guest/real-host evidence is claimed here.
- Historical TestLab/`v0.2.0`/Debian 12/`get.o3k.io` procedures are not current
  Early Access commands or a current support path.
- PP.6 ([#975](https://github.com/o3kio/o3k/issues/975)) and owner-directed
  Early Access ([#1241](https://github.com/o3kio/o3k/issues/1241)) material is
  conditioned guidance only where accepted and evidenced; #944 remains the
  sole documentation-system authority.

## Authority, profile, compatibility, and evidence links

- [Compatibility profiles and manifests](../../compatibility/README.md)
- [Compatibility target manifest](../../../compatibility/openstack-targets.yaml)
- [IaC compatibility contract](../../../contracts/iac-openstack-profile-v1.yaml)
- [Contract governance](../../contracts/README.md) and
  [repository public contracts](../../../contracts/)
- [OpenStack compatibility baseline and evidence gates](../../specs/SPEC-0022-service-api-baseline-and-evidence-gates.md)
- [OpenStack ecosystem and IaC compatibility boundary](../../specs/SPEC-0032-openstack-terraform-opentofu-compatibility-profile-v1.md)
- [External Cinder service-under-test profile](../../specs/SPEC-0023-external-cinder-service-under-test.md)
- [Product profiles](../../../compatibility/product-profiles.yaml) and
  [product-profile claims](../../specs/SPEC-0024-product-profiles-and-claims.md)
- [Current state and claim records](../../status/current-state.yaml)
- [Early Access profile and acceptance](../../specs/SPEC-0052-early-access-profile-and-acceptance.md)
- [Early Access roadmap traceability](../../roadmap/early-access-traceability.md)
- [Early Access operator guide](../../operator/EARLY_ACCESS.md)
- [CirrOS public-API walkthrough](../../cirros-walkthrough.md)
- [Review authority journey](review.md) — Reviewer/contracts compatibility and
  contract-review fallback
- [Concepts and architecture journey](../../concepts/README.md) — optional
  orientation, not independent authority
- [Normative source ownership](../../NORMATIVE_SOURCES.md)
- [Repository agent contract](../../../AGENTS.md)
- [Repository documentation map](../../README.md)

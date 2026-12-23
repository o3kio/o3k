# Early Access operator guide

!!! warning "Profile, lifecycle, and evidence scope"
    - **Current qualification candidate — `o3k-early-access-v1`** (parent
      `o3k-small-edge-v1`): maturity `accepted-contract-evidence-pending`,
      evidence state `not-run`. `v0.4.1-rc.2` is qualification-only; customer
      deployment is prohibited until the exact-artifact
      [SPEC-0052](../specs/SPEC-0052-early-access-profile-and-acceptance.md)
      gate, protected review/CI, and owner release GO pass. There is no
      current supported public release.
    - **Small-edge target:** `o3k-small-edge-v1` is a frozen contract and
      hardening target; its 1–20 hypervisor envelope is unproven and is not a
      support claim. Early Access initially targets one to three hypervisors
      with one active controller and local-host enrollment only.
    - **Governed claim sources:** [product
      profiles](../../compatibility/product-profiles.yaml) and
      [current state](../status/current-state.yaml). Compatibility claims
      follow the selected [compatibility profiles and
      manifests](../compatibility/README.md), including the [compatibility
      target manifest](../../compatibility/openstack-targets.yaml); this guide
      explains the profile-scoped flow and does not replace governed records.

This guide is for isolated qualification and, after the release gate, the
bounded O3K Early Access profile. The target is Ubuntu 24.04 LTS x86_64, one
active controller, PostgreSQL 16, KVM/libvirt, and one to three hypervisors.
The profile is for development, test, and selected replaceable non-critical
semi-production workloads. It does not claim HA, automatic evacuation, live
migration, enterprise SLA, general disaster recovery, or full production
certification.

## Release status and installation

`v0.4.1-rc.N` is qualification-only. Do not use it for customer workloads.
The current host must be fresh: the installer refuses existing O3K state,
recovery state, PostgreSQL clusters, and ambiguous service identities. Keep
the existing v0.4.0/C1 qualification environment separate.

After an authenticated candidate is published, the exact-artifact command is:

```sh
curl -fsSL https://github.com/o3kio/o3k/releases/download/v0.4.1-rc.2/install.sh | sudo sh -
```

Before installing, operators who want to verify the release separately can
download the signed digest manifest, Sigstore bundle, provenance, installer,
and archive, then verify the manifest's GitHub Actions identity and the
downloaded payload hashes. For a release tag, set `TAG` to its exact tag (for
example, `v0.4.1-rc.2`). Run this block with Bash:

```bash
set -euo pipefail
TAG=v0.4.1-rc.2
BASE="https://github.com/o3kio/o3k/releases/download/$TAG"
mkdir -m 700 "o3k-$TAG-verify"
cd "o3k-$TAG-verify"
for asset in release-digests.txt release-digests.sigstore.json provenance.json install.sh "o3k-${TAG#v}-linux-x86_64.tar.gz"; do
  curl -fsSLO "$BASE/$asset"
done
cosign verify-blob \
  --bundle release-digests.sigstore.json \
  --certificate-identity "https://github.com/o3kio/o3k/.github/workflows/release.yml@refs/tags/$TAG" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  release-digests.txt
for asset in install.sh "o3k-${TAG#v}-linux-x86_64.tar.gz" provenance.json; do
  awk -v name="$asset" '$2 == name { print; found = 1 } END { if (!found) exit 1 }' release-digests.txt \
    | sha256sum --check --strict -
done
```

This verifies the signed digest manifest and the installer, archive, and
provenance bytes against it. The installer repeats the release authentication,
profile selection, safe archive, SBOM, and executable-integrity checks before
it runs any bundled application code. Treat a verification error as a hard
failure and do not run the installer.

The wrapper authenticates the release before extracting or executing bundled
files, then invokes canonical initialization and authenticated host join. It
does not compile O3K on the target. The signed manifest explicitly selects
`o3k-early-access-v1` / `early-access-v1` / `installation-local`; missing or
ambiguous selection fails closed. A rerun on the same installation preserves
its identity and credentials. Storage controller credentials are not silently
rotated on a rerun: changing the bootstrap agent TLS source requires an
explicit rotation procedure. A no-storage selection omits storage-only payload,
configuration, credentials, and ledger rows. Do not copy trust or identity
files to another host.

## Hardware and prerequisites

- Ubuntu 24.04 LTS, x86_64, run the installer as root.
- KVM must be available and readable/writable by the installer.
- At least 1 GiB free on `/var` is required by the preflight check.
- Allow additional CPU, memory, and disk for the O3K controller, PostgreSQL,
  compute agent, guest images, and intended VM workloads. The profile does not
  define a validated fixed hardware SKU or capacity promise.
- Do not provide a host with an existing PostgreSQL cluster for automatic
  provisioning. The installer provisions PostgreSQL 16 only on a fresh host
  and refuses foreign or ambiguous database state.

## Database and readiness

The EA installer provisions PostgreSQL 16, creates the least-privilege `o3k`
role and database, applies migrations, and configures the local Unix-socket
connection. Verify PostgreSQL and service health after installation:

```sh
sudo pg_lsclusters
sudo -u postgres psql -d postgres -c 'SELECT version();'
sudo systemctl is-active postgresql o3kd o3k-compute
curl -fsS http://127.0.0.1:18080/readyz
curl -fsS http://127.0.0.1:9100/readyz
sudo -u o3k o3k doctor
```

Run offline diagnostics as the `o3k` service account, as shown, rather than
as root. On the Early Access PostgreSQL profile the local socket uses peer
authentication for role `o3k`, so an unqualified `sudo o3k doctor` fails the
database check; the installer's doctor gate uses the same service-account
handoff and refuses to fall back to root.

Readiness includes canonical controller and compute-agent state, not only
process liveness. If installation fails, use the reported failing stage and
the redacted checks below; retry only after understanding whether the failed
transaction left owned state that the installer can safely resume.

### Pre-release 0057 migration checksum repair

A disposable qualification host that applied the unpublished `b8059d26`
revision recorded a legacy SHA-384 checksum for migration 0057 and will fail
SQLx checksum validation until that exact ledger row is repaired. The
v0.4.1-rc.2 release notes contain the exact legacy and current checksums and
the guarded PostgreSQL and SQLite procedures:
[Pre-release 0057 migration checksum repair](../releases/v0.4.1-rc.2.md#pre-release-0057-migration-checksum-repair).
Use that procedure only for the exact legacy row; stop for any other checksum,
failed row, or version 58 state. Version 0058 is the idempotent convergence
migration applied after 0057 is accepted.

## Initial cloud and compute hosts

The first host is initialized by `o3k init` and enrolls its local compute
agent through authenticated `o3k join`. To add a host, use the supported host
enrollment workflow and verify the host appears as a canonical BuildingBlock
with fresh Placement inventory before scheduling workloads. Do not copy the
controller's installation-local trust material to compute hosts. Use the
administrator credentials and CLI configuration created by the installer;
keep them root-readable and out of logs and support reports.

The accepted profile targets one to three hypervisors, but the currently
supported installer enrolls only the compute agent local to the installed
host. Remote enrollment remains disabled and unadvertised. ADR-0194 records an
accepted owner decision for authenticated remote enrollment, but acceptance
does not activate it: activation requires protected integration, required CI,
and installed qualification. The following remote join command is a future
interface sketch, not a supported current procedure; do not use it to claim
that another host is enrolled. The owner-directed RC2 qualification topology is
three domains total: one active controller plus two distinct compute
hypervisors. SPEC-0052 §8 check 6 proves placement across both compute
hypervisors, and check 11 proves identity join/drain/remove/re-enroll on one of
those existing compute domains; it does not claim a third VM or physical-host
replacement. Both gates remain blocked until the ADR-0194 activation and
installed qualification requirements pass. After activation and qualification,
the operator procedure must use a host-specific identity and mTLS certificate,
a single-use join grant in a root-owned mode-0600 `O3K_ENROLLMENT_TOKEN_FILE`
(never `--token`, which exposes it in process arguments), and the observed
VCPU, memory-MB, and disk-GB inventory. The planned command shape is:

```sh
sudo env \
  O3K_API_URL=https://controller.example/o3k/v1 \
  O3K_ENROLLMENT_TOKEN_FILE=/run/o3k/join-token \
  /usr/local/bin/o3k join \
    --agent-id compute-02 \
    --agent-epoch <current-agent-epoch> \
    --certificate /etc/o3k/tls/agent.pem \
    --vcpus <observed-vcpus> \
    --memory-mb <observed-memory-mb> \
    --disk-gb <configured-disk-gb>
sudo rm -f /run/o3k/join-token
```

The enrollment grant must be in a root-owned mode-0600 file; do not use the
`--token` option because process arguments can be visible to other local
users. Confirm the resulting BuildingBlock and fresh Placement inventory
through the control plane before it receives workloads. The installer only
automates the first local host; it does not copy installation-local trust to
new hosts.

## First VM, networking, and storage

Use the native O3K CLI/API and the operations already advertised by the
installation. Create a project and network, select an available image/flavor,
create a VM, and verify its state and console before treating the workload as
usable. Keep the first workload disposable until the SPEC-0052 acceptance
campaign is complete. Use only the documented networking and storage
capabilities shown by the active service catalog and product profile; do not
infer support for unadvertised OpenStack operations, advanced fabric behavior,
or external storage backends. A concrete public-API smoke sequence is in the
[CirrOS TestLab walkthrough](../cirros-walkthrough.md); use an image that you
have independently obtained and verified, and check that the operations are
advertised by the Early Access deployment before running that sequence.

For a lifecycle check, observe create, boot, connectivity, stop/start/reboot,
delete, and canonical cleanup. Verify that network ports, storage attachments,
and owned resources are removed after deletion. Guest disks and external
storage payloads are not protected by controller database procedures.

## Diagnostics and troubleshooting

Start with read-only observations:

```sh
sudo -u o3k o3k doctor --json > doctor.json
sudo systemctl status --no-pager o3kd o3k-compute
sudo journalctl -u o3kd -u o3k-compute --since '15 minutes ago' --no-pager
```

Review output for secrets before sharing. Never share environment files,
tokens, private keys, database URLs, guest user-data, or unredacted provider
payloads. Do not retry a mutating operation solely because a request timed
out; inspect canonical operation/resource state first. For unresolved defects,
open an issue with O3K version, source SHA, artifact digest, host count, and
redacted diagnostics. Maintainer support is best-effort during Early Access;
there is no enterprise SLA.

## Security notes and residual risk

### Storage executor device access

The Early Access installer starts the native storage executor as root with
`CAP_SYS_ADMIN` under systemd `DevicePolicy=closed`. Its device-policy
drop-in (`/etc/systemd/system/o3k-storage.service.d/lvm-devices.conf`) allows
the exact configured physical-volume node, the configured thin pool's exact
data/metadata mapper nodes, `/dev/mapper/control`, and the systemd device
class `block-device-mapper` (`DeviceAllow=block-device-mapper rw`). The class
grant is broader than the configured VG. It is currently required because
tenant `o3k-v-*` thin-LV mapper nodes are created after the unit starts and
systemd `DeviceAllow` has no `/dev` path wildcard. This is an accepted
residual risk in this candidate, not a narrowed per-device grant.

The compensating control is at the storage executor RPC/provider surface:
inspect and mutation operations validate the live PV/VG/thin-pool identity,
membership, scope tags, installation/site/namespace binding, installed scope
projection, and per-resource ownership marker before issuing an LVM command.
Foreign, conflicting, another-project, forged-marker, and mismatched-scope
requests fail closed before mutation. Scripted-runner tests in
`crates/o3k-storage/src/lib.rs` cover these ownership rejections, and the create
and delete regression tests
(`create_volume_rejects_foreign_scope_without_lvcreate`,
`forged_marker_delete_never_issues_lvremove`) additionally assert that no
`lvcreate` or `lvremove` command is issued on the rejected path.

The grant is not a containment boundary against a compromised executor
process itself. Because the unit runs as root with `CAP_SYS_ADMIN` and allows
the `block-device-mapper` class, a compromised executor process could open or
operate on foreign device-mapper nodes directly, bypassing RPC validation.
The systemd device policy confines other services and processes, not
malicious code already running under this executor identity. Hardening
direction remains narrowing per-device grants as `o3k-v-*` mapper nodes appear
or moving the executor to a non-root LVM-matched capability set; neither is
implemented or claimed here.

## Workload data and clean rebuild

Protect guest disks and external storage with their own backend procedures
before onboarding any workload. O3K Early Access does not provide general
disaster recovery or restore controller state into an activated cloud. A clean
rebuild creates a new installation identity and does not restore workloads.

Before a destructive rebuild:

1. Stop admitting workloads and record resource IDs and external data mappings.
2. Back up guest disks and external storage using their supported procedures.
3. Verify those backups independently and retain access to required images,
   networks, and credentials.
4. If an interrupted EA installation has native-storage transaction state that
   cannot resume, use the separate root-only operator action
   `packaging/o3k-storage-disposable-rebuild.sh --payload FILE` from the
   extracted release bundle only on a disposable host/disk whose complete
   transaction ownership can be proved. It requires a root-owned mode-0600
   typed JSON payload file with exact fields `operation`
   (`o3k-disposable-rebuild-v1`), canonical `config_root`, `device` (`path`,
   `dev_t`, `sysfs_path`, `identity_kind` of `ID_SERIAL` or `ID_WWN`, and
   `identity_value`), 64-hex `transaction_id`, native LVM `pv_uuid`, `vg_uuid`,
   and `pool_uuid`, `reason`, and unexpired `expiry_unix`. After fresh
   read-only proof it requires retyping the exact canonical JSON payload as
   confirmation, re-checks ownership and expiry under the exclusive lock, and
   writes `0600` exclusive no-replace `rebuild-audit-*.json` records (schema
   `o3k-disposable-rebuild-audit-v1`) with the payload digest, actor, timestamp,
   result and phase, transaction and device identity, object UUIDs, reason, and
   expiry. It removes only fully proven transaction-owned LVM objects, never
   erases a whole disk, and rejects foreign, ambiguous, mismatched, expired,
   wildcard, name-only, or force requests. The ordinary installer has no
   rebuild path. If ownership cannot be proved, preserve the device and prepare
   a clean disposable disk or host.
5. To abandon an installed O3K host, use the
   [installer's destructive purge procedure](../INSTALLER.md#uninstall-reset-purge)
   only after confirming the old O3K state is intentionally being abandoned.
   Then install on a genuinely clean host, initialize a new cloud, and
   reconcile external data only through supported O3K authority and lifecycle
   APIs.

Never delete foreign PostgreSQL clusters, networks, storage, or workload data
to make installation succeed. Missing, corrupt, copied, or mismatched local
trust blocks admission; it does not select another trust mode.

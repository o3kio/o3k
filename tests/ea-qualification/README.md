# O3K Early Access qualification substrate

This directory owns the repeatable one-, three-, and four-domain nested-KVM substrate
used by the EA qualification profile. It is deliberately separate from the PP.5 harness.
It verifies the pinned Ubuntu 24.04 cloud image, defines an isolated campaign
NAT network and directory storage pool, creates backed qcow2 overlays and
cloud-init seeds, then provisions the guests without building O3K source in
them. It injects a per-guest SSH host key before first boot and uses that
public key as a strict `known_hosts` pin.

```sh
cp tests/ea-qualification/ea-config.env.example tests/ea-qualification/ea-config.env
# Edit the campaign-owned names, UUIDs, paths, and pinned Ubuntu image digest.
bash tests/ea-qualification/ea-testlab.sh inventory
bash tests/ea-qualification/ea-testlab.sh provision 1
bash tests/ea-qualification/ea-testlab.sh ssh a 'hostnamectl --static'
bash tests/ea-qualification/ea-testlab.sh cleanup
```

Use `provision 1` for the single-host campaign, `provision 3` for the owner-
directed RC2 topology (one controller and two distinct compute domains), or
`provision 4` for an optional one-controller, three-compute expansion. The
four-domain mode only provisions disposable Ubuntu guests; it does not assert
that the expanded topology is accepted or that O3K compute enrollment is
qualified. Cleanup uses the host count and role map persisted in the ownership
record, so it remains exact even if the shell configuration changes after
provisioning. The NoCloud seed contains root-level `user-data` and
`meta-data` files, preserves the injected per-guest SSH host key, and must pass
strict host-key authentication plus an in-guest nested-KVM check before it
records a host as ready.

When campaign authorization must bind domain identities before provisioning,
set `EA_DOMAIN_UUID_A`, `EA_DOMAIN_UUID_B`, and `EA_DOMAIN_UUID_C` in the
private campaign config to the approved canonical UUIDs. The configured host
set must be complete, syntactically valid, distinct, and unclaimed by libvirt;
an incomplete, duplicate, or already-defined UUID is rejected before campaign
resource mutation. The exact configured UUIDs are then persisted in the
ownership record and passed to `virt-install`. If no domain UUID is configured,
legacy disposable test runs continue to generate UUIDs with `uuidgen`.

Provisioning preserves the TestLab's 35 GiB RAM and disk reserves. Admission
also budgets 1 GiB of host/controller overhead per domain and verifies Linux
commit headroom before mutation. For a 24 GiB data disk, the one-domain plan
requires 44 GiB `MemAvailable`, 9 GiB commit headroom, and 80 GiB disk free;
the simultaneous RC2 three-domain plan requires 58 GiB `MemAvailable`, 23 GiB
commit headroom, and 168 GiB disk free. Disk totals include each 20 GiB root
overlay, each standalone data disk, a 1 GiB growth cushion, and the 35 GiB
reserve. The host measurements are rechecked after artifact building and before
installation; passing the disk budget does not replace live growth monitoring.

The default plan is controller-capable host A (4 vCPU/8 GiB) and compute hosts
B/C (4 vCPU/6 GiB), each with a 20 GiB sparse overlay under the campaign pool
plus a dedicated standalone `*-lvm.qcow2` data disk (default `EA_LVM_DISK_GIB`
= 20 GiB, no backing file) attached as a second virtio disk. In the guest the
cloud image stays on `/dev/vda` and the data disk appears as `/dev/vdb`. Each
data disk receives a deterministic 20-character hexadecimal serial derived
from the campaign run ID and host letter, within virtio's 20-byte limit.
The network and pool UUIDs, disk image checksum, private SSH client key, and
guest host-key pins are campaign-specific. `cleanup` first verifies the marker,
network/pool UUIDs, each domain UUID, and the exact disk/LVM-data-disk/seed
paths before it removes guest domains and their campaign files. It keeps the
campaign pool, network, and inventory evidence for inspection and repeat
provisioning.

The data disk is blank raw capacity for the EA installer's LVM thin pool. The
guest executor first proves that the domain UUID and `/dev/vdb` mapping match
the campaign ownership record, verifies the artifact admission, and checks
that the device is a blank whole disk with a stable identity. It then passes
the device and derived VG/pool names to the installer. Only the authenticated
installer creates the PV, VG, and thin pool under its durable storage
transaction. Existing VG adoption is unsupported.

After provisioning, qualify the authenticated release artifact through its
public installer and Sigstore checks. The `ssh` action pins every connection;
never disable host-key checking or put credentials on the remote command line.

For three-domain/two-compute evidence collection, first load the supported operator
credentials in the current shell. Set the exact source, tree, package digest,
API endpoint, network and pool identities for the admitted development
artifact; the runner refuses missing or mismatched bindings. Then run:

```sh
export EA_SOURCE_SHA=REPLACE_WITH_40_HEX_SOURCE_COMMIT
export EA_TREE_ID=REPLACE_WITH_40_HEX_SOURCE_TREE
export EA_ARTIFACT_FILE=/absolute/path/to/admitted-development-package.tar.gz
export EA_ARTIFACT_SHA256=REPLACE_WITH_64_HEX_PACKAGE_DIGEST
export EA_API_HEALTH_URL=https://REPLACE_WITH_CONFIGURED_API_ENDPOINT/health
export EA_EXPECTED_PROVIDERS=REPLACE_WITH_PROVIDER_UUID_B,REPLACE_WITH_PROVIDER_UUID_C
# Use the exact provider names from the authenticated Placement inventory.
export EA_EXPECTED_HOSTS=REPLACE_WITH_PROVIDER_HOST_B,REPLACE_WITH_PROVIDER_HOST_C
# Set only if Placement reports an additional root provider.
# export EA_PLACEMENT_ROOT_PROVIDER_ID=REPLACE_WITH_ROOT_PROVIDER_UUID
export EA_NETWORK=REPLACE_WITH_CAMPAIGN_NETWORK_NAME
export EA_NETWORK_UUID=REPLACE_WITH_CAMPAIGN_NETWORK_UUID
export EA_POOL=REPLACE_WITH_CAMPAIGN_POOL_NAME
export EA_POOL_UUID=REPLACE_WITH_CAMPAIGN_POOL_UUID
export EA_POOL_ROOT=/replace/with/campaign/pool/root
export EA_STORAGE_LOCALITY_PROBE="$PWD/tests/ea-qualification/probes/storage-locality.sh"
export EA_STORAGE_LOCALITY_PROBE_SHA256="$(sha256sum "$EA_STORAGE_LOCALITY_PROBE" | cut -d' ' -f1)"
export EA_GUEST_NETWORK_PROBE="$PWD/tests/ea-qualification/probes/guest-network.sh"
export EA_GUEST_NETWORK_PROBE_SHA256="$(sha256sum "$EA_GUEST_NETWORK_PROBE" | cut -d' ' -f1)"
EA_EVIDENCE_DIR=/absolute/new/evidence/path \
bash tests/ea-qualification/ea-three-host-campaign.sh evidence
```

The read-only qualification collector requires the two RC2 compute provider
IDs and two distinct enabled/up `nova-compute` services, matching the accepted
one-controller/two-compute topology. It records raw canonical Placement
inventories and API observations for both expected providers; an extra root
provider is allowed only when its canonical ID is explicitly supplied through
`EA_PLACEMENT_ROOT_PROVIDER_ID`; other provider identities fail closed.
Both the read-only collector and campaign evidence runner require
`EA_EXPECTED_HOSTS`, containing the two distinct canonical provider names.
They cross-check each expected name against Placement and an enabled/up
`nova-compute` service before recording evidence.
The lifecycle mode also requires `EA_ALLOW_MUTATION=1`, a unique
`EA_CAMPAIGN_PREFIX=o3k-ea-3h-*`, explicit image/flavor/network inputs, and a
source-bound `EA_WORKLOAD_SCRIPT` plus `EA_WORKLOAD_SCRIPT_SHA256`.
The single-host workload helper likewise requires an explicit `EA_FLAVOR`; the
Early Access profile does not seed the TestLab bootstrap flavors, so create the
campaign flavor through the public tenant-admin API first. It invokes
the existing tenant/volume workload under a separate evidence directory.
Cross-host guest east-west connectivity and native volume provider locality
are explicitly recorded as `NOT_RUN` until a workload and supported evidence
source cover those assertions. The harness does not claim unsupported HA,
evacuation, migration, DR, or shared-storage behavior. See
`THREE-HOST-PLAN.md` for scope and host-gated scenarios.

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

Use `provision 1` for the single-host campaign, `provision 3` for a three-domain
exploratory substrate, or `provision 4` for one controller and three distinct
compute domains. The four-domain mode only provisions disposable Ubuntu guests;
it does not assert that the pending deployment-topology proposal is accepted or
that O3K compute enrollment is qualified. Cleanup uses the host count and role
map persisted in the ownership record, so it remains exact even if the shell
configuration changes after provisioning. The NoCloud seed contains root-level `user-data` and
`meta-data` files, preserves the injected per-guest SSH host key, and must pass
strict host-key authentication plus an in-guest nested-KVM check before it
records a host as ready.

The default plan is controller-capable host A (4 vCPU/8 GiB) and compute hosts
B/C (4 vCPU/6 GiB), each with a 20 GiB sparse overlay under the campaign pool
plus a dedicated standalone `*-lvm.qcow2` data disk (default `EA_LVM_DISK_GIB`
= 20 GiB, no backing file) attached as a second virtio disk. In the guest the
cloud image stays on `/dev/vda` and the data disk appears as `/dev/vdb`.
The network and pool UUIDs, disk image checksum, private SSH client key, and
guest host-key pins are campaign-specific. `cleanup` first verifies the marker,
network/pool UUIDs, each domain UUID, and the exact disk/LVM-data-disk/seed
paths before it removes guest domains and their campaign files. It keeps the
campaign pool, network, and inventory evidence for inspection and repeat
provisioning.

The data disk is raw capacity for the EA installer's LVM thin pool: creating
the in-guest volume group and thin pool on `/dev/vdb` (for the
`O3K_LVM_VOLUME_GROUP`/`O3K_LVM_THIN_POOL` installer inputs) is an
operator/campaign step run over the pinned `ssh` action. The harness
intentionally does not run `pvcreate`/`vgcreate` inside guests itself.

After provisioning, qualify the authenticated release artifact through its
public installer and Sigstore checks. The `ssh` action pins every connection;
never disable host-key checking or put credentials on the remote command line.

For three-host evidence collection, use the read-only campaign runner after
three canonical provider IDs are known:

```sh
EA_EVIDENCE_DIR=/absolute/new/path \
EA_EXPECTED_PROVIDERS=provider-a,provider-b,provider-c \
bash tests/ea-qualification/ea-three-host-campaign.sh evidence
```

The runner records raw Placement inventories and API observations. Resource
creation is disabled unless `EA_ALLOW_MUTATION=1`, a unique
`EA_CAMPAIGN_PREFIX=o3k-ea-3h-*`, and explicit image/flavor/network inputs are
provided. It does not claim unsupported HA, evacuation, migration, DR, or
shared-storage behavior. See `THREE-HOST-PLAN.md` for scope and host-gated
scenarios.

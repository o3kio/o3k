# O3K Early Access qualification substrate

This directory owns the repeatable one- and three-host nested-KVM substrate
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

Use `provision 1` for the single-host campaign and `provision 3` for the
three-host substrate. The NoCloud seed contains root-level `user-data` and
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

For a provisioned three-host deployment, collect direct Placement evidence with
the read-only qualification command:

```sh
EA_EVIDENCE_DIR=/var/tmp/o3k-ea-three-host-$(date +%s) \
EA_EXPECTED_PROVIDERS=provider-a,provider-b,provider-c \
bash tests/ea-qualification/ea-three-host-qualification.sh all
```

The provider IDs must be the canonical IDs reported by the authenticated control
plane. The command records endpoint discovery, enabled/up compute services, the
direct Placement provider list, and separate inventory and usage JSON responses
for each expected provider. This follows the official osc-placement command
contract: `resource provider inventory list <uuid>` reports inventory fields
such as total, reserved and allocation ratio, while
`resource provider usage show <uuid>` reports per-class usage
([osc-placement CLI documentation](https://docs.openstack.org/osc-placement/latest/cli/index.html)).
It accepts additional provider rows (for example a Placement root provider) but
requires each expected provider exactly once. Inventory validation requires the
configured resource classes (`VCPU,MEMORY_MB,DISK_GB` by default) and positive
totals. Usage must be present, numeric and nonnegative for every required class;
the harness joins usage to inventory by resource class and rejects usage above
the corresponding total. Missing usage is treated as unknown and fails closed;
the harness never fabricates zero usage or infers Placement from the hypervisor
view. Restart, outage, drain/replacement,
networking, storage, and negative-security scenarios require separate approved
campaign actions with raw API evidence.

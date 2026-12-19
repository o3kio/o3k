# Real-libvirt testing

The default CI profile is intentionally fake-provider only. A real-libvirt
run must be explicit:

```sh
O3K_TESTLAB_ARTIFACT_DIR=target/testlab-artifacts \
  bash tests/testlab-libvirt.sh
```

The runner checks `virsh`, `qemu-img`, `ip`, `/dev/kvm`, and `qemu:///system`,
then invokes the public OpenStack CLI lifecycle workflow against the already
installed libvirt profile. If a
prerequisite is unavailable it writes `libvirt-result.json` with
`"status": "skipped"` and exits successfully; this is not reported as
coverage or a pass. Missing CLI credentials or endpoint access is also
explicitly skipped. A trusted Linux runner with libvirt/QEMU/KVM, bridge/TAP
permissions, an installed/configured o3k libvirt profile, and a small CirrOS
image is required for the full lifecycle harness. Artifacts must be reviewed
for redaction before upload.

## Guest CPU and q35 machine ABI gate (issue #1358)

`scripts/real-libvirt-guest-abi-gate.sh` is the strict protected real-host
gate for ADR-0197. It never skips: missing `virsh`, `qemu-img`, `genisoimage`,
SSH tools, `/dev/kvm`, `qemu:///system`, versioned `pc-q35-*` capabilities, or
explicit `host-model` domain-capability support is a failure. It owns only the
exact run-scoped domain, overlay, seed ISO, and state path derived from
`O3K_LIBVIRT_ABI_RUN_ID` and `O3K_LIBVIRT_ABI_IMAGE_KIND`.

The gate:

1. selects the newest host-supported versioned `pc-q35-*` machine type (or a
   pinned `O3K_LIBVIRT_ABI_MACHINE_TYPE` when present) and queries domain
   capabilities for that machine plus `--virttype kvm`;
2. defines a domain with explicit `<cpu mode="host-model" />`, the versioned
   q35 machine type, `virtio-rng` on `/dev/urandom`, a read-only `cidata`
   config-drive ISO, a serial file log, and console;
3. verifies the defined/running domain returned by
   `virsh -c qemu:///system dumpxml` contains those exact ABI devices and
   markers;
4. boots the guest, waits for strict SSH host-key plus authentication, and
   requires `/proc/cpuinfo` to expose the host-model feature subset selected
   from the host CPU flags;
5. requires the run-scoped config-drive marker in the guest and a marker
   written to `/dev/ttyS0` in the host serial log;
6. writes a redacted JSON result with `artifact_type: "libvirt-guest-abi"`,
   exact booleans for each check, observed CPU model/flags (no credentials or
   SSH material), and cleanup status; exact cleanup is also callable
   separately with the `cleanup` subcommand.

Exact CirrOS invocation on a libvirt/QEMU/KVM host (the protected workflow
`.github/workflows/real-host-validation.yml` runs this after preparing the
pinned P13.4 CirrOS image and ephemeral key, under `sudo -n`):

```sh
O3K_LIBVIRT_ABI_RUN_ID="${GITHUB_RUN_ID:-local-abi-run}" \
O3K_LIBVIRT_ABI_IMAGE_KIND=cirros \
O3K_LIBVIRT_ABI_IMAGE_PATH=/absolute/path/to/cirros-0.6.3-x86_64-disk.img \
O3K_LIBVIRT_ABI_SSH_PRIVATE_KEY=/absolute/path/to/ephemeral.key \
O3K_LIBVIRT_ABI_SSH_USER=cirros \
O3K_LIBVIRT_ABI_STATE_BASE=/var/lib/o3k-libvirt-abi-testlab \
O3K_LIBVIRT_ABI_ARTIFACT_DIR=target/libvirt-abi-guest-artifacts \
  bash scripts/real-libvirt-guest-abi-gate.sh
```

For an Ubuntu cloud image use `O3K_LIBVIRT_ABI_IMAGE_KIND=ubuntu` and
`O3K_LIBVIRT_ABI_SSH_USER=ubuntu` with a matching cloud-init-capable cloud
image and ephemeral key. The script emits `cloud-config` user-data for that
branch; CirrOS receives its required executable `#!/bin/sh` user-data script
because CirrOS 0.6.3 does not parse cloud-config YAML.

Cleanup is exact and idempotent (same run identity and image kind):

```sh
O3K_LIBVIRT_ABI_RUN_ID="${GITHUB_RUN_ID:-local-abi-run}" \
O3K_LIBVIRT_ABI_IMAGE_KIND=cirros \
O3K_LIBVIRT_ABI_STATE_BASE=/var/lib/o3k-libvirt-abi-testlab \
O3K_LIBVIRT_ABI_ARTIFACT_DIR=target/libvirt-abi-guest-artifacts \
  bash scripts/real-libvirt-guest-abi-gate.sh cleanup
```

The protected workflow uploads only
`target/libvirt-abi-guest-artifacts/libvirt-abi-cirros-result.json`; it does
not upload guest disks, SSH keys, serial logs, or full guest `/proc/cpuinfo`
files. The mock-command self-tests are:

```sh
bash tests/real-libvirt-guest-abi-guards.sh
bash tests/real-libvirt-guest-abi-selftest.sh
```

Those self-tests exercise the gate logic with fake `virsh`/SSH commands and
are **not real-host evidence**. Real-host q35/CPU/config-drive/console
execution remains `NOT_RUN` until run on a qualified protected host (Wave 3);
do not report a self-test pass as guest-boot evidence. This work makes no live
migration, NUMA pinning, hugepages, or PCI/GPU passthrough claim.

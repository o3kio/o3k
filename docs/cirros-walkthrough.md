# CirrOS TestLab walkthrough

!!! warning "Profile, lifecycle, and evidence scope"
    - **Historical TestLab origin:** these public-API steps were originally
      written for the libvirt TestLab and `v0.2.0`/`o3k-demo-v1` material; the
      `v0.2.0-alpha.2` prerelease is superseded and test-use-only, and the
      historical `get.o3k.io` one-line installer was superseded. It is not a
      current Early Access installation command or support path.
    - **Current qualification candidate — `o3k-early-access-v1`** (parent
      `o3k-small-edge-v1`): maturity
      `accepted-contract-evidence-pending`, evidence state `not-run`.
      `v0.4.1-rc.2` is a qualification-only candidate; customer deployment is
      prohibited until the exact-artifact SPEC-0052 gate, protected
      review/CI, and owner release GO pass. There is no current supported
      public release.
    - **Use boundary:** keep the sequence as a public-API reference only for
      the selected profile and only after checking that the running
      deployment's catalog/profile advertises those operations. See the
      [Early Access operator guide](operator/EARLY_ACCESS.md),
      [SPEC-0052](specs/SPEC-0052-early-access-profile-and-acceptance.md),
      [product profiles](../compatibility/product-profiles.yaml),
      [current state](status/current-state.yaml), and
      [compatibility profiles and manifests](compatibility/README.md).

> The historical one-line installer (`curl -sfL https://get.o3k.io | sudo sh -`,
> see [docs/INSTALLER.md](INSTALLER.md)) automated this walkthrough via
> `packaging/bootstrap-testlab.sh` and left the same public-API resources
> behind. That installer path is historical/superseded for current Early Access
> installation. The steps below remain a manual public-API reference for a
> selected profile whose advertised compatibility scope includes the
> operations.

After a real libvirt installation for the selected profile and its release
gate, configure a private client configuration (for example from the
installation-generated `clouds.yaml`, never by copying its contents into
notes or logs), replace any placeholder credentials only in that private
file, and run the public-API workflow only for operations advertised by the
selected deployment. Do not publish credentials, tokens, `admin-openrc` or
`clouds.yaml` contents, or unredacted logs:

```sh
openstack token issue
openstack image create cirros --file cirros.qcow2 --disk-format qcow2 --container-format bare
openstack network create testlab-network
openstack subnet create --network testlab-network --subnet-range 192.0.2.0/24 testlab-subnet
openstack flavor create test.small --ram 512 --disk 10 --vcpus 1
openstack server create --image cirros --flavor test.small --network testlab-network cirros-1
openstack console log show cirros-1
```

Use only an image you independently obtained and verified. On the
`o3k-early-access-v1` profile, check the advertised operations and current
compatibility profile first; do not infer support for unadvertised endpoints,
microversions, or broader OpenStack parity. Use `openstack server show`, `stop`,
`start`, `reboot`, and `delete` to finish the lifecycle. Record operation IDs
and the cleanup report; verify owned network ports, storage attachments, and
resources are removed, preserve foreign state, and do not publish credentials,
tokens, or unredacted logs.

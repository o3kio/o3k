# Proposal: EA four-domain qualification topology

Status: **PENDING protected review and acceptance**

This proposal records the maintainer-requested qualification topology without
changing the advertised EA profile or claiming qualification evidence.

## Role placement

The campaign uses four disposable Ubuntu 24.04 guests on one campaign-owned
libvirt network and storage pool:

* `controller`: the sole active O3K controller and PostgreSQL 16 authority;
* `compute-a`, `compute-b`, `compute-c`: three distinct authenticated KVM/
  libvirt execution hosts.

The controller is not a compute provider. Each compute guest receives a unique
installation identity, agent identity, TLS identity, provider UUID, and agent
epoch. Enrollment is performed only through the controller's authenticated
join path. Placement provider identity is owned by the control plane and is
never generated or adopted by an execution guest.

## Evidence and cleanup

The campaign must retain controller/API/TLS and PostgreSQL readiness, one
canonical provider per compute identity, per-provider and aggregate capacity,
agent readiness, storage locality, and cross-host guest-network observations.
Ownership records must name all four domains, their UUIDs, disks, seed media,
network UUID, and pool UUID before any libvirt mutation. Cleanup may remove
only resources listed in that record and must refuse mismatched identities.

This proposal does not add HA, evacuation, migration, shared storage, DR, or
release-acceptance claims. Four-domain execution remains NOT_RUN until this
role contract, the installer placement path, and protected review are accepted.

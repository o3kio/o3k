# #1268 operator-directed rebuild contract proposal

Status: **PROPOSED — not accepted, not implemented, and not executable evidence**

This proposal is submitted for independent governance review. It does not
authorize deletion, adoption, or retagging of any host state.

An operator-directed rebuild would require a distinct authenticated transaction
and audit record, bound to the exact installer artifact, installation identity,
and installation-local authority. Admission must prove the affected paths and
native LVM objects are O3K-owned by that identity; foreign PostgreSQL databases,
schemas, roles, LVM volume groups, thin pools, volumes, identities, and operator
data must be preserved byte-for-byte. The deletion set must be an explicit,
versioned allow-list of O3K-owned paths and objects, with no arbitrary existing
state adoption. The transaction must record the actor, scope, artifact digest,
installation identity, ownership proof, deletion set, reason, and outcome.

Until this proposal is accepted through the existing ADR/SPEC governance path,
payload and identity interruption boundaries remain fail-closed only. No driver
or installer may execute a rebuild or claim recovery support for them.

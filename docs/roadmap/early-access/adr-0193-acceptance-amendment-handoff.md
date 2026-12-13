# ADR-0193 acceptance amendment handoff

Status: Proposed
Baseline: protected `main` `940c12d7`
Scope: EA installer-managed native storage only

Historical handoff: its review-gate proposal is superseded by accepted ADR-0193
as amended by ADR-0196. Preserve this document as historical evidence; it does
not add an active independent-review prerequisite or replace SPEC-0052 checks.

This handoff converts the owner direction into a bounded normative amendment
for the then-required independent architecture and security review. It did not
authorize implementation, disk mutation, destructive rebuild, or RC2
qualification.

## Proposed normative wording

The EA installer may initialize exactly one operator-selected dedicated blank
whole disk. The operator must supply the canonical device path and the expected
VG and thin-pool names. Automatic discovery, arbitrary adoption, retagging,
forced overwrite, and foreign-storage cleanup are unsupported.

Admission and every continuation must resolve the path to one opened block
device and bind all of: `dev_t`, canonical sysfs device path, non-empty unique
udev `ID_SERIAL` or `ID_WWN`, and the durable installation transaction ID. A
missing, duplicate, malformed, or changed stable identifier, path replacement,
partition or child device, mount, holder, swap use, recognized signature,
existing PV, or ambiguous inspection is a hard failure before mutation. A
command error, timeout, malformed output, or unknown result is never equivalent
to “blank”.

The installer creates one root-owned mode-`0700` storage directory and opens a
regular root-owned mode-`0600` transaction lock without following symlinks.
Missing, replaced, non-regular, permission-invalid, or user-writable lock
parents fail closed. The installer acquires that lock and repeats the complete
identity and blank-state admission after the lock and immediately before each
LVM mutation. The lock serializes O3K installers only; it is not a claim to
fence unrelated privileged writers. Any changed identity or newly observed
foreign state aborts before the next mutation.

Before the first mutation, the installer durably writes a mode-`0600`
transaction containing artifact digest, installation identity, canonical device
binding, stable identifier, expected names, phase, and unique attempt ID. Each
phase (`disk-selected`, `pv-created`, `vg-created`, `pool-created`, `owned`)
records the native LVM UUID and exact operation intent before the next phase.
Continuation requires an exact match of transaction, device, stable identity,
artifact, installation, names, UUIDs, object types, and sole-membership
relationships. LVM tags are corroborating evidence only and never establish
ownership by themselves.

Every LVM command is non-force. A failed command, lost response, timeout, or
failed post-mutation inspection is an unknown outcome. Recovery first performs
read-only inspection and may continue only when one uniquely identified object
matches the complete transaction, device, UUID, type, name, tag, and prior
membership constraints. Otherwise recovery remains blocked for operator-led
disposable rebuild; it must not retry a possibly completed mutation or clean up.

Foreign, conflicting, partial, duplicated, unreadable, malformed, or untagged
state is preserved byte-for-byte and state-for-state. The installer never
deletes, retags, adopts, overwrites, or wipes such state. A destructive rebuild
is a separate explicit operator action, outside ordinary retry, and requires
typed confirmation of the canonical device plus complete proof of transaction
ownership for every object. If ownership cannot be proven, the device is
preserved and a separately prepared blank disposable disk is required.

## Acceptance evidence required

The implementation PR must add executable tests at the command boundary using a
stateful fake capable of partial side effects and unknown outcomes. Required
negative cases are:

1. Missing, empty, duplicate, malformed, or changed serial/WWN; symlink/path
   replacement; same-path replacement; and `dev_t`/sysfs mismatch.
2. Concurrent O3K installers; an external writer changing state between
   preflight and mutation; and the immediate recheck proving no later write.
3. Partition, signature, mount, swap, holder, existing PV/VG/LV, extra PV/LV,
   duplicate object, forged or missing tag, malformed output, and inspection
   failure, with foreign state unchanged.
4. Process termination and lost response before and after each PV/VG/pool
   mutation and each durable phase write; exact continuation only for uniquely
   observed transaction-owned state.
5. Wrong UUID/name/type, stale phase, changed artifact or installation, and
   ambiguous membership, all fail closed without a second mutation.
6. Destructive rebuild requires typed device confirmation and complete ownership;
   foreign or ambiguous objects are never deleted, retagged, adopted, or
   overwritten. Assert no force option is issued.

Real-host evidence must repeat the interruption/restart and foreign-state
   preservation matrix on the exact EA disposable device. Historical or
   simulated results cannot satisfy this current-candidate gate.

## Remaining protected decisions

The concrete lock, durability, output grammar, UUID, and disposable-rebuild
boundaries are proposed normatively in ADR-0193 §3.2 and mirrored in
SPEC-0052; they are no longer unspecified gaps. Remaining decisions are:

- independent architecture disposition of the complete §3.2 contract;
- independent security disposition of foreign-state, crash-recovery, and
  destructive-boundary controls;
- confirmation that the negative-test matrix is mapped to SPEC-0052 checks 3,
  14, and 16 and the final exact-candidate evidence manifest.

Empty GitHub approvals and successful CI do not satisfy these decisions.

## Required files and symbols

- `docs/adr/ADR-0193-proposed-ea-installer-managed-native-storage.md`: apply
  the reviewed wording and change status only after protected acceptance.
- `docs/specs/SPEC-0052-early-access-profile-and-acceptance.md`: map checks 3,
  14, and 16 to the executable matrix and exact candidate evidence.
- `contracts/installer-v1.yaml`: publish only the accepted installer storage
  inputs, phase/diagnostic states, and destructive-rebuild boundary.
- `packaging/ea-storage-admission.sh` and
  `packaging/installer-transaction.sh`: implement admission, locking,
  transaction durability, identity rechecks, and fail-closed recovery.
- `tests/ea-qualification/`: add stateful command-boundary negatives and the
  current-candidate real-host interruption/foreign-preservation harness.
- `docs/evidence/` (campaign manifest): record candidate SHA, artifact digest,
  device identity, test inputs, and preserved foreign-state hashes.

## Non-goals

No remote enrollment, arbitrary storage adoption, C1/non-EA storage mutation,
new token-revocation architecture, release publication, or owner release GO is
included in this amendment.

# ADR-0193 — EA installer-managed native-storage transaction

Affected-services: installer, storage, operations, governance

Status: Proposed — owner-approved direction; independent architecture/security review pending
Date: 2026-12-03
Human decision: O3K project owner, explicit decision supplied 2026-12-03
Amends: ADR-0191, ADR-0169, SPEC-0052, SPEC-0027
Related: ADR-0165, ADR-0167, ADR-0191, SPEC-0027, SPEC-0052

## Context

The Early Access installer currently accepts an operator-prepared VG and thin
pool, while the qualification helper also creates those LVM objects before
calling an installer path that expects a blank disk. The split ownership is
contradictory and prevents the authenticated installer from proving one
transaction across storage publication and installation identity.

The project owner has approved installer-managed initialization of one
explicitly selected dedicated blank whole disk for fresh EA installations.
That approval selects the intended direction; this proposal records the
security contract for focused independent review before it becomes accepted
normative behavior. Arbitrary pre-existing VG adoption remains unsupported.

## Decision

### 1. Scope and authority

Only the authenticated `o3k-early-access-v1` installer may initialize native
LVM storage through this contract. The operator or campaign explicitly selects
one dedicated blank whole disk as `O3K_STORAGE_DEVICE` and supplies the
expected VG and thin-pool names. The installer remains the sole authority
that publishes the PV, VG, thin pool, installation ownership markers, and
provider-scope tags. No automatic disk selection, whole-disk discovery,
arbitrary VG adoption, or alternate installer mode is introduced.

This decision does not change the O3K Storage domain/provider authority in
ADR-0169/SPEC-0027, the EA profile in ADR-0191/SPEC-0052, the C1 profile, or
the supported host topology. Non-EA and C1 installations do not inspect or
mutate this EA-only raw-device path.

### 2. Admission and stable device identity

Before writing transaction state and again immediately before PV creation,
the installer must prove that the selected target is one canonical whole disk
with no partitions/children, mount, recognized signature, existing PV, or
ambiguous state. Every inspection command must succeed with an explicitly
understood “no match” result; failed commands, malformed output, duplicate
matches, and unsupported states are not proof that the disk is blank.

The transaction binds the authenticated artifact digest, canonical
installation identity, canonical whole-disk path, stable udev `ID_SERIAL` or
`ID_WWN`, expected VG/pool names, current phase, and the native LVM PV, VG,
and thin-pool UUIDs. A reusable path or major/minor number alone is not stable
identity. The path and stable identifier must both match on every continuation.

### 3. Durable transaction and continuation

The root-owned mode-`0600` transaction is durably published before the first
LVM mutation. Its phases are `disk-selected`, `pv-created`, `vg-created`,
`pool-created`, and `owned`. Each phase records the corresponding identifier
before the next mutation is permitted. UUID values use the native LVM CLI
format: seven base-62 groups (`6-4-4-4-4-4-6`) with the LVM alphabet
`0-9a-zA-Z!#`; RFC-4122 UUID syntax is not accepted for LVM identifiers.

Continuation requires an exact match of artifact, installation, canonical
device, stable device identifier, VG/pool names, current transaction phase,
and every persisted/on-disk UUID. The selected PV must be the sole PV in the
expected fresh VG. The expected logical volume must be the sole thin pool in
that VG, with the expected name, native UUID, and thin-pool type. Foreign,
conflicting, incomplete, unreadable, malformed, or ambiguous state is rejected
before any further mutation.

LVM mutations must not use force options to overwrite existing state. A
failed mutation or failed post-mutation inspection has an unknown outcome and
must stop; it must not be interpreted as a blank/absent object or trigger
automatic cleanup. No installer recovery path deletes, retags, adopts, or
overwrites foreign storage. State that cannot be proven exact requires the
documented clean disposable rebuild boundary after preserving external data.

## Threat analysis and qualification traceability

This section makes the proposed contract's security review surface explicit.
It does not change the proposal's authority or make it normative.

| Threat / asset at risk | Contract boundary and required disposition | Required negative evidence | Current campaign evidence |
|---|---|---|---|
| A stale path, replaced disk, or misleading device name targets an operator's unrelated data disk | Bind the explicitly selected canonical whole disk and its stable serial/WWN; recheck both before mutation and continuation. Ambiguous identity fails closed. | Path/serial swap, duplicate serial, changed device mapping, partition/child, mount or signature; prove zero writes to the foreign disk. | Not complete on current candidate. Exact installed read-only state on 716aae26 confirms /dev/vdb and its serial, but does not falsify all replacement/ambiguity cases. |
| A foreign PV/VG/thin pool spoofs expected names or public tags | Names and tags are not proof of O3K ownership. Require the exact transaction-bound installation/device/PV/VG/pool identities; never adopt or delete foreign objects. | Forged tags and each installation, project, resource, volume, PV, VG and pool mismatch; byte and metadata comparison before/after. | Candidate 716aae26 real-LVM foreign archive evidence/1267-716aae26-real-lvm-foreign.tar.gz, SHA-256 caff8fdb8522b687ab1b713db9ebc9787e96d22e861e290a3a0328cbf5a38c8b: forged-tag, wrong-volume, wrong-project and conflicting cases passed with zero foreign mutations and unchanged canary. Remaining PV/VG/thin-pool identity and ambiguity cases remain open. |
| Failed or malformed inspection is misread as “blank” | Only explicitly understood command outcomes may establish absence; errors, malformed output, duplicates and unknown states reject before mutation. | Inject command failures, truncated output, duplicate matches and malformed/native UUID values; assert no LVM mutation. | Focused local admission regressions exist; the full installed real-LVM falsification matrix is not complete for 716aae26. |
| Crash or lost response leaves LVM mutation outcome unknown | Persist the root-owned transaction before mutation, record each identifier before the next phase, inspect by exact identity, and stop on unknown outcomes. No force or automatic cleanup. | Interrupt before/after each PV/VG/pool publication and transaction write; verify exact continuation or fail-closed behavior and preserve foreign state. | Seven-boundary #1268 evidence is from 64a99576, not 716aae26; it cannot satisfy current-candidate evidence. |
| Installer cleanup destroys operator or foreign workload data | The installer owns only its selected blank disk and its exact transaction. No recovery path may delete, retag, adopt, or overwrite foreign storage. | Preseed unrelated PV/VG/pool and data canary; trigger every failure/cleanup path; compare bytes and metadata. | Four foreign-state cases passed on 716aae26; full cleanup and recovery matrix remains partial. |

The supported operation remains fresh EA initialization of one explicitly
selected dedicated blank disk by the authenticated EA installer. Arbitrary VG
adoption, disk discovery, C1/non-EA storage mutation, forced overwrite and
automatic cleanup remain unsupported.

Before this proposal can become normative, independent reviewers must resolve
whether the stated recheck and transaction-locking boundaries close device
replacement/concurrent-installer races, and whether the evidence is sufficient
for every PV/VG/thin-pool identity and unknown-outcome case. No such resolution
or acceptance is asserted here. Traceability is to #1267, #1268, SPEC-0052
checks 3, 14 and 16, and the source-bound campaign evidence identified above.

### 4. Qualification and release gates

The qualification helper authenticates the exact development artifact,
verifies that the guest domain and attached blank data disk match the
campaign-owned UUID/path record, and passes the selected device to the
installer. It does not invoke `pvcreate`, `vgcreate`, or `lvcreate`.

The implementation requires focused storage-admission and transaction
regression tests, real-host fresh installation and interruption evidence,
foreign-state preservation checks, protected review, required CI, and focused
independent technical/security review. This ADR alone does not establish a
release claim, accept SPEC-0052 checks, authorize RC2 publication, or permit
arbitrary existing-storage adoption.

## Consequences

- The installer and qualification harness have one LVM mutation authority.
- Fresh-install qualification can bind raw-disk admission to an authenticated
  installation transaction.
- Failed inspection and unknown outcomes become explicit fail-closed states.
- Existing operator-prepared VG installs are not silently adopted; a clean
  disposable target is required for fresh initialization.
- Independent security review and executable real-host evidence remain
  mandatory before the profile contract or RC2 claim is treated as accepted.

## Non-goals

- Automatic disk selection or partitioning.
- Adoption, retagging, migration, or cleanup of pre-existing LVM state.
- Changes to the storage executor, storage API, C1, or non-EA installation.
- RC2 publication, promotion, or claims beyond SPEC-0052.

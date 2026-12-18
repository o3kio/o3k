# ADR-0193 — EA installer-managed native-storage transaction

Affected-services: installer, storage, operations, governance

Status: Accepted — owner decision, activation requires protected integration, required CI and SPEC-0052 evidence (independent-review prerequisite removed by ADR-0196)
Owner acceptance: 2026-12-12, direct project-owner instruction for #1241 against main `360c133b87a8432449bf3e5161ff2970fc65d51d`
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
The owner accepted this design on 2026-12-12. Its operational authority
requires protected integration, required CI, and the installed acceptance
evidence in SPEC-0052. Arbitrary pre-existing VG adoption remains unsupported.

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

The installer must resolve the operator-supplied path to one opened block
device and bind the resolved `dev_t`, canonical sysfs device path, and stable
identifier to the transaction. A missing, empty, duplicated, or changing
`ID_SERIAL`/`ID_WWN`, or a path that resolves to a different device, is an
admission failure. The installer must repeat the identity and whole-disk
checks after acquiring its exclusive transaction lock and immediately before
each mutation. The lock prevents concurrent O3K installers from racing; it
does not claim to fence an unrelated privileged LVM writer. Any newly observed
foreign or changed state therefore stops the transaction before another write.

### 3. Durable transaction and continuation

All transaction, intent, phase, and audit records reside under the dedicated
root-only `<config>/storage/.transaction` directory; the sibling storage
directory remains the location for the non-secret provider projection. The
root-owned mode-`0600` transaction is durably published before the first LVM
mutation. Its phases are `disk-selected`, `pv-created`, `vg-created`,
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

The transaction lock is installation-scoped, root-owned, and held from the
first admission recheck through the corresponding LVM command and post-command
observation. Lock acquisition is bounded and fail-closed; a stale lock is
never broken automatically. The transaction file, its parent directory, and
each intent/phase record must be flushed to stable storage before the installer
can issue the next external mutation. A second O3K installer receives a
retryable busy result and must not inspect or mutate through the first
installer's transaction. This lock does not fence an unrelated privileged LVM
writer, so the immediate identity/state recheck remains mandatory.

LVM mutations must not use force options to overwrite existing state. The
`--yes` prompt-suppression option is distinct from the forbidden force options
`--force`/`-f`: `--yes` only suppresses noninteractive confirmation prompts and
is not authorization to overwrite, adopt, or remove unproven state, while
`--force`/`-f` remain forbidden on every creation, tagging, and removal
command. A failed mutation or failed post-mutation inspection has an unknown
outcome and must stop; it must not be interpreted as a blank/absent object or
trigger automatic cleanup. No installer recovery path deletes, retags, adopts,
or overwrites foreign storage. State that cannot be proven exact requires the
documented clean disposable rebuild boundary after preserving external data.

## Threat analysis and qualification traceability

This section makes the proposed contract's security review surface explicit.
It does not change the decision's authority or make it normative.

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

Before activation, implementation and installed acceptance evidence must
resolve whether the stated recheck and transaction-locking boundaries close
device replacement/concurrent-installer races, and cover every PV/VG/thin-pool
identity and unknown-outcome case. Any unresolved critical data-integrity or
ownership issue remains NO-GO. This change removes a separate independent
security-review prerequisite; it does not waive protected review, tests, or
source-bound evidence. Traceability is to #1267, #1268, SPEC-0052 checks 3, 14
and 16, and the source-bound campaign evidence identified above.

Each transaction has an unpredictable transaction ID. PV, VG, and thin-pool
creation attach that ID and the canonical installation identity as LVM tags
in the creation operation when the LVM command supports it. Tags are
corroborating evidence only: continuation also requires the durable root-owned
transaction, exact device binding, native UUIDs, expected object types and
names, and exact sole-membership relationships. A tag by itself never grants
ownership or permission to adopt an object.

Before each external mutation, the installer durably records an intent with a
unique attempt ID and the exact operation, target identity, and expected
transaction phase. After a crash or unknown command result, recovery first
performs read-only inspection. It may record an observed PV/VG/pool UUID and
continue only when exactly one object proves the matching transaction tag,
target binding, expected type/name, and all prior UUID/membership constraints.
An absent, partial, duplicated, conflicting, unreadable, or untagged result
remains blocked for operator-directed clean disposable rebuild; recovery never
reissues a possibly completed mutation or performs cleanup automatically.

The installer must scan relevant block-device and LVM state read-only before
admission and continuation. A selected device that has a partition, mount,
swap use, holder, recognized signature, existing PV, or ambiguous inspection
is rejected. The expected VG must have exactly the selected PV, and the
expected thin pool must be the sole thin pool in that VG. Unexpected PVs,
LVs, tags, names, UUIDs, memberships, command errors, or malformed output
reject continuation without changing any object. The implementation must not
attempt foreign-storage cleanup.

Destructive rebuild is a separate, explicit operator action, outside ordinary
installer retry. It may destroy only objects whose complete transaction
ownership is proven by the durable transaction, stable device identity, exact
LVM UUIDs and matching tags, and only after the operator confirms the exact
canonical device identity. It must not erase a disk, PV, VG, or LV whose
ownership is absent or ambiguous. If the owned objects cannot be proved, the
operator must preserve the device and use a separately prepared disposable
blank disk; no force option or general-purpose wipe path is authorized.

The rebuild confirmation records the canonical path, `dev_t`, sysfs identity,
stable serial/WWN, transaction ID, and every object UUID in the audit event.
The command set is limited to the proven transaction-owned objects; a whole
disk wipe, wildcard, name-only selection, or force flag is invalid. The normal
installer has no path to invoke this action.

### 3.1 Provider scope handoff

Native LVM execution runs in a dedicated standalone root-owned
`o3k-storage.service` executor. `o3kd` remains the `o3k:o3k` control-plane
service and is configured with `native_lvm_provider: None`; it never opens the
root-only ownership secret, installation trust anchor, or transaction records.
The storage executor receives its bounded configuration through the root-owned
installation configuration handoff and mounts only the directories and device
nodes it needs. No privilege or group-membership expansion of `o3kd` is
authorized, and no new network, environment-variable, command-line, or
secret-delivery channel is introduced.

The installation authority is a root-owned Ed25519 installation identity. The
trust anchor `/etc/o3k/installation-local.key` contains the raw 32-byte
Ed25519 public key (`root:root`, mode `0644`, regular non-symlink file with
link count 1, exact length 32) and is non-secret. During fresh provisioning the
installer-generated signing seed exists only in process memory, is used to sign
the identity, and is discarded; it is never written to disk. The identity file
`/etc/o3k/installation-identity.json` (`root:root`, mode `0644`, regular
non-symlink file with link count 1, at most 16 KiB) is a canonical envelope
`{payload, verification_key, signature}` where `payload` has exactly the 14
fields `format`, `profile`, `authority`, `backend`, `installation_id`,
`site_id`, `release_version`, `release_artifact_sha256`, `data_root`,
`config_root`, `data_root_device`, `data_root_inode`, `config_root_device`,
and `config_root_inode`, with no unknown or duplicate keys at any nesting level.
`verification_key` must be canonical lowercase hex matching the raw trust
anchor byte for byte, and `signature` must be canonical lowercase hex Ed25519
over the JCS-canonicalized payload. Identifiers and digests use their strict
canonical spelling. The identity and trust anchor are validated by the same
strict schema and posture rules in Rust and shell admission/provisioning code.

After the durable `owned` phase, the installer atomically publishes one
`o3k-storage-scope-v1` record through the existing root-owned installation
configuration handoff. The record contains the transaction ID, authenticated
installation/site identity, release artifact digest, canonical device binding
(`dev_t`, sysfs path, stable serial/WWN), PV/VG/thin-pool native UUIDs, the
expected VG/pool names and types, sole-PV/sole-thin-pool membership, and the
already accepted O3K scope/ownership markers. The projection is root-owned,
group `o3k`, mode `0640`, atomically replaced, and flushed before the storage
executor or any provider operation may use it. The ownership key, transaction
records, credential material, and other secret-bearing files remain separate
root-only records (`root:root`, mode `0600` or stricter transaction directory
`0700`) and are never group-readable. This is a local configuration record
derived from the authenticated installation handoff, not a new authority
channel.

The containing configuration directory and its parents must be root-owned and
not group/world-writable, with only the `o3k` traversal/read permission needed
for this projection. Every read of the identity, trust anchor, ownership key,
scope projection, transaction record, and attempt record uses directory-relative
descriptors opened without following symlinks, with the complete parent chain
opened as directories and validated before use. The reader bounds the read
size, checks the post-open file posture and link count, holds the parent
directory descriptor against path swaps, and performs pre-read, post-read, and
path-snapshot comparisons of device/inode, owner, group, mode, size, link
count, and timestamps. Any replacement, hard link, symlink, parent swap, or
TOCTOU discrepancy fails closed before use.

The ownership key file is exactly 64 lowercase hexadecimal characters with no
newline or surrounding whitespace (`root:root`, mode `0600`, regular
non-symlink file with link count 1). Transaction, intent, attempt, and audit
records are root-owned, mode `0600`, under the root-only `.transaction`
directory. The projection contains no credential, ownership key, or other
secret.

The provider reads the scope record only at startup and on every
restart/reconnect. It verifies identity, trust anchor, ownership, mode, schema,
artifact and installation identity, and recomputes the existing marker binding
with the already configured ownership secret. Before every inspect or mutation
it performs read-only `pvs`, `vgs`, and `lvs` checks and requires exactly one
matching device, PV, VG, and thin-pool UUID with the recorded names, types, and
sole-membership relations. It also rejects a device used by swap (from
`/proc/swaps`) and parses udev identity records strictly with exact, unique
`E:ID_SERIAL=` / `E:ID_WWN=` lines and bounding. The VG carries exactly the expected
`o3k_storage_<installation-bound digest>`, `o3k_tx_<transaction ID>`, and
`o3k_inst_<installation digest>` tags; the thin pool carries exactly the
expected `o3k_pool_<installation-bound digest>`, `o3k_tx_<transaction ID>`, and
`o3k_inst_<installation digest>` tags. Duplicate, missing, or extra tags on
either object fail closed. The record and live observations must agree; tags
remain corroborating evidence, never authority by themselves.

Failure categories are fixed: a missing or unreadable scope record, or an I/O
failure reading it, is `Unavailable`; an unsafe parent chain, symlink,
non-regular file, hard link, wrong owner/group/mode/size, malformed JSON or
schema, invalid UUID/name/type/membership, marker or tag mismatch, pre/post/path
snapshot inconsistency, swap use, holder, or device binding mismatch is
`ForeignResource`; and invalid provider configuration is
`InvalidConfiguration`. The provider does not recreate, repair, adopt, retag,
delete, or overwrite a scope record or LVM object.

Acceptance must include an installed-account regression that reads and
validates the projection as `o3k`, rejects root-only or malformed projections,
rejects symlink replacement, writable parent directories, hard links, file
replacement or size changes during bounded reads, and confirms that credentials
and ownership keys remain inaccessible. The test must prove that startup,
admission, inspection, and mutation require no privilege expansion, and that
the root storage executor starts and repeatedly validates the same projection
with identical failure categories.

### 3.2 Implementation and evidence requirements

The installer uses one stable root-owned lock file at
`<config>/storage/.transaction/o3k-storage-transaction.lock` and acquires a
non-blocking advisory exclusive `flock` on it. The dedicated transaction
directory is root-owned, mode `0700`, and the lock is a regular root-owned
mode-`0600` file opened without following symlinks. The parent
`<config>/storage` directory that contains the non-secret provider projection
remains root-owned and traversable/readable by `o3k`; the provider is never
placed inside `.transaction`. During the first authenticated fresh initialization
only, create `.transaction` with a directory-relative no-symlink operation,
root ownership, and mode `0700`, then flush its parent directory before creating
the lock; an existing `.transaction` with any other type, owner, or mode fails
closed. Create the lock atomically with root-only `O_CREAT|O_EXCL` after
validating the parent, then `fsync` the lock and containing directory
before admitting transaction state or any external mutation; once a
transaction or ownership record exists, a
missing, replaced, non-regular, or permission-invalid lock path fails closed.
The installer must not create or follow a lock through a user-writable parent.
Each parent component is opened as a directory without following symlinks and
checked for root ownership and non-group/world-writable mode before the lock is
opened; the held directory descriptor prevents a path swap during acquisition.
The lock is held from the post-lock admission recheck through every LVM
command, ownership-tag mutation, and post-command read-only observation. A
second installer returns `busy` without inspection or mutation. The kernel
releases the advisory lock on process exit or reboot; no stale-lock deletion or
break procedure exists. Every caller releases the lock on normal completion,
error, trap, and signal paths, without masking the original failure. Persistent
transaction state remains authoritative: after reacquiring the lock, recovery
must observe the recorded phase and live LVM state before any continuation. An
unknown outcome never authorizes a destructive action or blind retry.

The durable transaction header is `o3k-storage-transaction-v2`. Its phases are
strictly ordered `disk-selected|pv-created|vg-created|pool-created|owned`.
Before each external mutation, write one durable intent
(`o3k-storage-intent-v1`) containing exactly `transaction_id`, `attempt_id`,
`seq`, `operation`, `target`, and `phase` to an exclusive no-follow file in the
same directory, `fsync` the file, atomically rename it, then `fsync` the
directory. Only after that boundary may the LVM command run. After the command,
perform read-only observation and write one `o3k-storage-attempt-v1` record
containing exactly `transaction_id`, `attempt_id`, `seq`, `phase` plus exactly
one of `pv_uuid`, `vg_uuid`, `pool_uuid`, or `observed`, using an exclusive
no-follow file and `fsync` of file and directory, and only then release the
lock. Records must use the strict canonical line-oriented header and exact
field grammar (header line followed by unique `key=value` fields) with no
extra or missing fields, canonical values, unique attempt IDs and monotonic
sequences, no unexpected files in the transaction directory, and phase
progression consistent with the intent/record chain. A recovery record with a phase regression,
duplicate attempt ID or sequence, mismatched transaction identity, malformed
field, or unexpected file blocks continuation. A lost response remains unknown
until this observation proves one exact transaction-owned result. Retrying
`o3k_storage_transaction_own` when the durable phase is already `owned` is
idempotent: it re-verifies the owned state and creates no new attempt, intent,
record, or LVM mutation.

Ownership-tag mutation is never performed inline by `install.sh`. A locked
durable transaction helper writes the intent, performs an immediate live
identity/binding recheck inside the lock, applies `vgchange --addtag` /
`lvchange --addtag` for the exact recorded markers, performs read-only
post-observation, and writes the observation record before returning. The
helper has deterministic interruption points before the intent, after the
intent and before the mutation, after the mutation and before the observation
record, and after the record; interruption at any point leaves durable state
whose recovery observes the live tags/UUIDs before continuation or fails
closed. Environment and configuration publications are atomic and ordered only
after durable ordering permits them: ownership tags and the durable
observation record precede scope/config publication, and publication precedes
service start. Publication uses exclusive no-follow temporary files in the same
directory, `fsync` of file and directory, and atomic rename.

Durable teardown of a proven `owned` transaction and bounded rollback of a
partially provisioned disposable LVM profile use the same transaction
authority as installation; qualification/profile helpers never execute an
unjournaled `vgchange -an`, `vgremove`, or `pvremove`. Every teardown
external mutation is preceded by a durable exclusive intent naming the exact
operation, target, and current phase, followed by an exact read-only
post-state observation and a matching durable attempt record; teardown
attempts remain in the current transaction phase and never advance or regress
phase. Before recording `vg-deactivated`, the helper verifies the exact
observation-only `lvs lv_name,lv_active` JSON report for the expected sole
thin-pool LV (or the exact empty LV set for a VG-only partial shape), rejects
missing, extra, duplicated, unexpected, or foreign rows and activation values,
and requires the real inactive value (verified locally on LVM 2.03.16: JSON
`lv_active` is `active` when active and the empty string when inactive, while a
metadata-only `--readonly` scan reports `unknown`) rather than trusting command
exit status alone. A retry
reuses a pending intent for an interrupted operation, observes the live
activation state first, records the existing observation without reissuing
`vgchange` when the exact inactive state is already present, and reissues
under the same intent only when the mutation is still active; otherwise it
continues only from a durably observed post-state, so partial removal such as a
removed VG with an unassigned PV remaining converges cleanly without stranding
or reissuing an already observed removal. A partial
provisioning transaction reconciles an unpersisted PV/VG/pool creation only
when exact live transaction tags/UUIDs and the matching creation intent prove
the object; foreign, untagged, duplicated, malformed, or unproven state fails
closed with zero mutations. The transaction lock is held through teardown and
through safe detach/removal of transaction state, the lock path, and the
transaction directory so the lock file cannot be replaced while cleanup is in
progress.

The only accepted "empty" LVM outputs are a successful (`exit 0`) report with
zero non-whitespace bytes for optional absence queries, or a successful report
containing exactly one record whose fields match the requested object. For
`findmnt`, exit 1 with empty output means no mount; every other non-zero exit
fails closed. For `blkid --probe`, exit 2 with empty output means no signature;
every other result fails closed. `pvs`, `vgs`, and `lvs` errors, timeouts,
multiple rows, extra fields, malformed JSON, duplicate keys, or non-empty
unexpected output are unknown/ambiguous and stop before mutation. Udev
identity metadata is parsed with the same strict, duplicate-rejecting,
field-exact rules and bounded size; malformed or ambiguous records fail closed.

Native LVM UUIDs must match exactly
`^[A-Za-z0-9!#]{6}(-[A-Za-z0-9!#]{4}){5}-[A-Za-z0-9!#]{6}$`; RFC-4122 UUIDs,
whitespace, case normalization, and alternate separators are invalid. Reports
must prove one selected PV, one VG containing only that PV, and one expected LV
whose type is thin-pool; all recorded UUIDs, names, and memberships must match.
The unclaimed selected device check, performed before transaction admission
and again immediately before the first PV mutation, must require a canonical
non-symlink whole block device with matching `dev_t`, sysfs path, and stable
serial/WWN and reject swap use (from `/proc/swaps`), any holder (from the sysfs
holders directory), partitions, mounts, recognized signatures, pre-existing
PVs, and malformed or duplicate inspection output. Transaction continuation
re-proves canonical device binding and rejects swap use; once the owned thin
pool exists, its own device-mapper holders are expected, while any unexpected
LVM object, membership, identity, or durability inconsistency fails closed
before mutation.

Disposable rebuild is not an installer retry mode or an environment-variable
switch. It requires a typed, root-only operator action containing the literal
operation `o3k-disposable-rebuild-v1`, canonical path, `dev_t`, sysfs identity,
serial/WWN, transaction ID, every object UUID, reason, and expiry. The action
is accepted only after a fresh read-only proof of complete ownership and a
second explicit confirmation of the same typed payload. After confirmation and
before the first destructive command, the action re-proves complete ownership
and revalidates the payload expiry while the exclusive lock is held; expiry
that elapses during confirmation or waiting fails closed with a terminal
failed audit record and zero destructive mutations. Audit records are written
to distinct append-safe exclusive no-follow files and contain the payload
digest, actor, per-record timestamp, transaction/object identity, and result;
each record recomputes its timestamp, epoch, and sequence rather than reusing
a process-start timestamp. Each record is written as a `0600` exclusive
no-follow temporary file named `.o3k-rebuild-audit-tmp-<hex>` in the held
root-only transaction directory with file `fsync`, published to its final
`rebuild-audit-*.json` name by an atomic no-replace rename
(`renameat2(RENAME_NOREPLACE)`, failing closed if unavailable) that consumes
the temporary name, followed by directory `fsync`, and the directory chain is
revalidated; an interrupted write leaves only the ignored temporary file or a
complete single-link final record, never a truncated or multiply-linked final
record. Cleanup and failure decisions derive from validated durable final
audit records rather than in-memory flags: `started` with no terminal outcome
closes with exactly one failed/interrupted record, while durable `completed`,
`failed`, or `interrupted` outcomes never receive another terminal record. If
the terminal failed/interrupted write is interrupted before publication,
cleanup retries it; if publication still fails, the action exits fatally with
status 2. Once the `started` record is written, any explicit failure,
`INT`/`TERM`/`HUP` signal, or shell `set -e` failure appends exactly one
terminal failed/interrupted record (or leaves the already recorded single
terminal failure) and never a false `completed` record; any audit-write
failure is fatal and fails the action closed, including on cleanup paths. Any
mismatch, expiry, ambiguity, foreign object, wildcard/name-only target, or
force flag rejects; ordinary install/retry code has no call path to this
action.

### 4. Qualification and release gates

The qualification helper authenticates the exact development artifact,
verifies that the guest domain and attached blank data disk match the
campaign-owned UUID/path record, and passes the selected device to the
installer. It does not invoke `pvcreate`, `vgcreate`, or `lvcreate`.

The implementation requires focused storage-admission and transaction
regression tests, real-host fresh installation and interruption evidence,
foreign-state preservation checks, protected review, and required CI. A
separate independent technical/security review is not an activation
prerequisite under ADR-0196. This ADR alone does not establish a release claim,
accept SPEC-0052 checks, authorize RC2 publication, or permit arbitrary
existing-storage adoption.

The minimum executable negative-test matrix is:

1. Missing, empty, duplicate, or changed serial/WWN; symlink/path replacement;
   replacement at the same `/dev` path; and `dev_t`/sysfs mismatch all fail
   before mutation.
2. Concurrent O3K installers serialize; an external writer that changes the
   target between preflight and mutation is detected by the immediate
   recheck, and no subsequent mutation occurs.
3. Existing partition, signature, mount, swap, holder, PV, foreign VG/LV,
   multiple PVs, unexpected LV, duplicate object, malformed inspection output,
   and inspection command failure are preserved byte-for-byte/state-for-state
   and rejected.
4. Inject process termination and unknown command outcome before and after
   every PV/VG/thin-pool mutation and every durable phase write. Recovery may
   continue only from an exact, uniquely observed transaction-owned state;
   otherwise it remains blocked without reissuing a mutation or cleaning up.
5. Wrong/missing transaction tags, wrong UUID/name/type, extra PV/LV, changed
   artifact or installation identity, and stale phase fail closed.
6. Destructive rebuild requires exact typed device confirmation and exact
   transaction ownership; foreign or ambiguous objects are never deleted,
   retagged, adopted, or overwritten. Assert that no LVM command uses a force
   option.

The tests must exercise the command boundary with a stateful fake that can
represent partial side effects and unknown outcomes; a mock that simply
repeats the expected implementation result is not sufficient. Real-host
qualification must additionally demonstrate crash/restart continuation and
foreign-storage preservation on the selected disposable test device.

## Consequences

- The installer and qualification harness have one LVM mutation authority.
- Fresh-install qualification can bind raw-disk admission to an authenticated
  installation transaction.
- Failed inspection and unknown outcomes become explicit fail-closed states.
- Existing operator-prepared VG installs are not silently adopted; a clean
  disposable target is required for fresh initialization.
- Executable real-host evidence remains mandatory before the profile contract
  or RC2 claim is treated as accepted. ADR-0196 removes the separate
  independent-security-review prerequisite.

## Non-goals

- Automatic disk selection or partitioning.
- Adoption, retagging, migration, or cleanup of pre-existing LVM state.
- Changes to the storage executor, storage API, C1, or non-EA installation.
- RC2 publication, promotion, or claims beyond SPEC-0052.

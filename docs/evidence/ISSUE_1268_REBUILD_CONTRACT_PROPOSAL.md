# #1268 operator-directed rebuild contract proposal

Status: **ACCEPTED through ADR-0193 and ADR-0196; separate operator action
implemented in `packaging/o3k-storage-disposable-rebuild.sh`; current-candidate
Ubuntu 24.04 hosted guest acceptance evidence is NOT_RUN and #1268 remains
open**

This document records the original #1268 rebuild proposal and its disposition.
The proposal was not invented as a new authority: its destructive-rebuild
requirements were accepted and tightened in
[`ADR-0193`](../adr/ADR-0193-proposed-ea-installer-managed-native-storage.md)
§3 (including the disposable-rebuild boundary in §3.2), with ADR-0196
removing the separate independent-review prerequisite while keeping protected
integration, required CI, and SPEC-0052 executable evidence as activation
gates.

The ordinary Early Access installer still has no destructive cleanup or
rebuild path. Destructive rebuild is a separate, root-only operator action
implemented by `packaging/o3k-storage-disposable-rebuild.sh --payload FILE`
with the literal operation `o3k-disposable-rebuild-v1`. It accepts only a
root-owned mode-0600 typed JSON payload with exact fields: `operation`,
canonical `config_root`, `device` (`path`, `dev_t`, `sysfs_path`,
`identity_kind` of `ID_SERIAL` or `ID_WWN`, and `identity_value`), 64-hex
`transaction_id`, native LVM `pv_uuid`, `vg_uuid`, and `pool_uuid`, `reason`,
and `expiry_unix`. It requires a fresh read-only proof of complete transaction
ownership from the durable transaction and scope projection plus live LVM
observation, followed by retyping the exact canonical JSON payload as
confirmation, then re-proves ownership and expiry under the exclusive
transaction lock before any destructive command. It writes `0600` exclusive
no-replace `rebuild-audit-*.json` records (schema
`o3k-disposable-rebuild-audit-v1`) containing the payload digest, actor,
timestamp, result and phase, transaction ID, device identity, all object UUIDs,
reason, and expiry.

The action destroys only fully proven transaction-owned LVM objects and rejects
foreign, ambiguous, mismatched, expired, wildcard, name-only, and force-style
requests. It never erases a whole disk and never deletes foreign PostgreSQL
databases, roles, LVM state, installation identity, or operator workload data.

Until executable Ubuntu 24.04 guest evidence is recorded for the exact current
candidate, payload and identity interruption boundaries remain fail-closed
only. Historical guest evidence `64a99576` is not current-candidate evidence,
and no guest PASS or general recovery claim may be reported from it.

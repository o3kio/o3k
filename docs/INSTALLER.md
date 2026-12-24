# O3K installer and packaging guide

!!! warning "Profile, lifecycle, and evidence scope"
    - **Current qualification candidate — `o3k-early-access-v1`** (parent
      `o3k-small-edge-v1`): maturity `accepted-contract-evidence-pending`,
      evidence state `not-run`. `v0.4.1-rc.2` is qualification-only; customer
      deployment is prohibited until the exact-artifact SPEC-0052 gate,
      protected review/CI, and owner release GO pass. There is no current
      supported public release.
    - **Historical TestLab / `v0.2.0` / `o3k-demo-v1` scope:** the
      `v0.2.0-alpha.2` prerelease is superseded and test-use-only; `v0.4.0`
      remains immutable and test-use-only; historical TestLab `get.o3k.io`
      and Debian 12 material is retained only as labeled history. The PP.2
      `o3k-demo-v1` fresh-host evidence on `v0.4.0-rc.5` is historical, not a
      current Early Access claim.
    - **Small-edge target:** `o3k-small-edge-v1` is a frozen contract and
      hardening target; its 1–20 hypervisor envelope is unproven and is not a
      support claim. Early Access initially targets one to three hypervisors
      with one active controller and local-host enrollment only.
    - **Governed claim sources:** [product
      profiles](../compatibility/product-profiles.yaml) and
      [current state](status/current-state.yaml). This guide is explanatory
      and does not amend installer behavior or support claims.

> **Release status:** The current gated installation path is the owner-directed
> Early Access profile under ADR-0191 (as amended by ADR-0196) and SPEC-0052.
> There is no current supported public release and no Early Access (`v0.4.1`)
> release. `v0.4.1-rc.N` candidates are qualification-only and must only be
> installed in an isolated qualification environment; customer deployment
> remains prohibited until exact-artifact acceptance and owner GO. The legacy
> `v0.2.0-alpha.2` public GitHub prerelease is superseded, test-use-only, and
> not a current support claim; `v0.4.0` remains immutable and test-use-only.
> For the current Early Access installation flow, exact-artifact command
> (usable only after an authenticated candidate is published), and operator
> procedures, see the [Early Access operator guide](operator/EARLY_ACCESS.md)
> and [SPEC-0052](specs/SPEC-0052-early-access-profile-and-acceptance.md).
> Do not use the TestLab/C1 installer or the historical alpha installer below
> as a substitute for the Early Access profile.
>
> The profile and claim truth remain
> [`compatibility/product-profiles.yaml`](../compatibility/product-profiles.yaml)
> and [`docs/status/current-state.yaml`](status/current-state.yaml). This is
> explanatory guide material and does not amend installer behavior or support
> claims.
>
> Sections below retained from the TestLab/v0.4.0 one-line installer are
> historical/test-use context unless they explicitly describe an Early Access
> contract. When this document and the Early Access operator guide differ for
> installation, the Early Access guide and SPEC-0052 govern.
>
> **Guided navigation — labeled historical sections retained in place to
> preserve links:**
> [historical TestLab alpha installer](#historical-testlab-alpha-installer-superseded-not-current),
> [historical alpha supported platforms](#historical-alpha-supported-platforms-superseded),
> [historical alpha wrapper behavior](#historical-alpha-wrapper-behavior-superseded),
> [pinned versions and overrides](#pinned-versions-and-overrides),
> [historical alpha verification chain](#historical-alpha-verification-chain-superseded-for-current-early-access),
> [running it again (historical TestLab alpha idempotency)](#running-it-again-historical-testlab-alpha-idempotency),
> [troubleshooting (historical TestLab alpha installer)](#troubleshooting-historical-testlab-alpha-installer),
> and [historical alpha not claimed](#historical-alpha-not-claimed).
> DOCS.6 reviewed these sections and retained them in place with historical
> labels to preserve existing anchors and links; no installer behavior or link
> target was changed.

## Historical TestLab alpha installer (superseded; not current)

> **Historical only — superseded.** The `get.o3k.io` /
> `v0.2.0-alpha.2` libvirt TestLab alpha instructions formerly in this section
> are not a current installer or support path. They are retained as historical
> context and must not be used as current installation instructions. The
> historical alpha convenience redirect `get.o3k.io` resolved to
> `https://github.com/o3kio/o3k/releases/download/v0.2.0-alpha.2/install.sh`;
> no runnable alpha install command is promoted here. The future stable URL
> `https://github.com/o3kio/o3k/releases/latest/download/install.sh` is not an
> alpha source and must not be used before a stable release exists.

The `install.sh` asset is the byte-identical export of
[`packaging/get-o3k.sh`](../packaging/get-o3k.sh), the single auditable
installer source in the repository. It is a small, auditable wrapper script
that downloads the certified release bundle from GitHub Releases, verifies
it, and drives the same packaging scripts a manual install uses — it is a
thin orchestrator, not a second implementation of installation, TLS,
accounts, or state ownership.

### Historical alpha supported platforms (superseded)

The historical `v0.2.0-alpha.2` libvirt TestLab alpha supported:

- Ubuntu 24.04 (noble) x86_64
- Debian 12 (bookworm) x86_64
- libvirt TestLab alpha profile (KVM execution)

Those historical alpha claims are not a current support statement. The
current Early Access objective selects Ubuntu 24.04 LTS x86_64, PostgreSQL
16, KVM/libvirt, one active controller, and one to three hypervisors under
SPEC-0052; see the [Early Access operator guide](operator/EARLY_ACCESS.md).
ARM, RHEL/Fedora, other releases, and other profiles are not supported.

## Historical alpha wrapper behavior (superseded)

The following describes the historical TestLab alpha wrapper behavior and is
not the current Early Access installation authority. The current Early Access
artifact verification, installation, and operator flow is in
[`operator/EARLY_ACCESS.md`](operator/EARLY_ACCESS.md) and SPEC-0052.

1. refuses non-Linux, non-x86_64, non-Ubuntu-24.04/Debian-12 hosts, and
   non-root runs;
2. creates a private `mktemp -d` temp dir with trap cleanup — nothing is
   executed from unverified content;
3. resolves the version from the pin baked into the installer
   (`O3K_INSTALLER_VERSION=v0.4.0` in the packaging source); precedence is the `O3K_VERSION`
   env override (dev/test only) > an optional endpoint-injected
   `O3K_PINNED_VERSION` first line > the baked pin. The installer never
   consults a channel service and never falls back to `main`/`latest`;
4. downloads `release-digests.txt`, its Sigstore bundle, and `provenance.json`
   before any archive or host mutation;
5. verifies the exact protected GitHub workflow/tag identity, OIDC issuer,
   pinned Fulcio chain, signed digest, and Rekor transparency proof using the
   embedded system-OpenSSL/Python consumer verifier;
6. apt-installs the certified dependency set (the only place the wrapper may
   install packages) and enables `libvirtd`;
7. downloads `o3k-<version>-linux-x86_64.tar.gz` and obtains its expected
   digest from the authenticated manifest. The separately published `.sha256`
   is checked only as convenience integrity data;
8. extracts safely (rejects absolute paths, `..` components, entries not
   under `./`, and any non-regular entry — symlinks, devices, fifos, and
   sockets — detected from the archive listing);
9. cross-checks extracted `manifest.json` against authenticated provenance,
   then runs the bundled `packaging/verify-release-bundle.sh`, then
   `packaging/preflight.sh --profile libvirt` — preflight failure aborts;
10. bootstraps mTLS identities only when the complete TLS set is absent —
   valid existing identities are never regenerated, and a partial set fails
   closed;
11. runs the bundled `packaging/install.sh --profile libvirt --noninteractive`
    with the verified binaries — the same layout and fences as a manual
    certified-bundle install;
12. waits for `o3kd` health (`127.0.0.1:18080/healthz`);
13. runs the canonical P15.6 bootstrap as orchestration only
    (`contracts/installer-v1.yaml` — the installer never fabricates
    topology, Placement providers, BuildingBlocks, CloudProfile state, agent
    identity, or readiness): canonical `o3k init`, executed as the `o3k`
    service account and authenticated by `O3K_BOOTSTRAP_SECRET` from
    `/etc/o3k/o3kd.env`, creates the CloudProfile and a one-time enrollment
    grant; authenticated `o3k join` then presents this host's mTLS agent
    certificate and creates exactly one local BuildingBlock with Placement
    inventory. The enrollment token is written to a root-owned 0600
    temporary file, parsed, and destroyed immediately — it is never printed;
14. starts `o3k-compute.service` and waits for the compute agent
    (`127.0.0.1:9100/readyz`), then canonical control-plane readiness
    (`127.0.0.1:18080/readyz`), then gates on `o3k doctor` reporting a
    healthy installation before any workload is created;
15. runs the bundled `packaging/bootstrap-testlab.sh`, which first verifies
    the canonical bootstrap state (read-only: bootstrap phase `ready` plus a
    ready BuildingBlock — it fails closed otherwise) and then uses **public
    OpenStack APIs only** to converge the bounded demo workload (CirrOS
    image, network, subnet, port, flavor, keypair, `test-vm`, console boot
    marker);
16. prints the cloud identity, BuildingBlock id, endpoint URLs, credential
    paths, and next commands — never secrets.

The TestLab bootstrap replaces the manual steps of
[`docs/cirros-walkthrough.md`](cirros-walkthrough.md) but produces the same
public-API resources.

## Pinned versions and overrides

Every published installer is pinned to its own release version (the baked
`O3K_INSTALLER_VERSION` constant in `packaging/get-o3k.sh`). The packaging
source is pinned to `v0.4.0`, a historical test-use-only release for the
owner-authorized disposable test case. It carries the lab-origin C1 authority
and is not a current support claim, production release, PP.5/PP.6/PP.7
certification, or authority for persistent workloads. Early Access publication
uses an exact authenticated `v0.4.1` release artifact. The installer never
asks any endpoint which version to install.

Version resolution precedence:

1. `O3K_VERSION` environment variable (explicit dev/test override, highest
   precedence). Historical test-use examples passed it to the superseded
   `get.o3k.io` wrapper; that path is not the current Early Access
   installation procedure (see [`operator/EARLY_ACCESS.md`](operator/EARLY_ACCESS.md)).

2. an optional `O3K_PINNED_VERSION="<version>"` first line, kept for the
   optional Worker's `/v<version>` endpoint paths
   ([`packaging/get-o3k-worker/`](../packaging/get-o3k-worker/README.md));
3. the baked `O3K_INSTALLER_VERSION` release pin.

There is no channel fetch and no fallback to `main`/`latest`: a version can
only resolve to an exact published release version.

## Historical alpha verification chain (superseded for current Early Access)

For the historical alpha/TestLab installer, exactly this chain was verified
before anything from the archive ran. The current Early Access artifact
verification flow is specified by SPEC-0052 and
[`operator/EARLY_ACCESS.md`](operator/EARLY_ACCESS.md).

- the tagged GitHub Release asset over HTTPS (production URLs are pinned to
  HTTPS; HTTP is permitted only through the documented `O3K_RELEASE_BASE`
  dev/test override);
- the published SHA-256 of the tarball, checked **before** extraction;
- the bundle's own `SHA256SUMS` (exactly the regular bundle files) and the
  glibc baseline via the bundled `verify-release-bundle.sh`;
- the SSH-signed release tag was the authenticity anchor of the historical
  published release (v0.2.0-alpha.1 model: ssh-ed25519 signature on the tag).

The checksums are integrity checks, not an authenticity signature; see
[`docs/RELEASE.md`](RELEASE.md) for the signing position.

`packaging/channels.yaml` and the optional Worker remain for future
channel/version functionality only; they are **not** part of the trusted
installation path. The production `get.o3k.io` behavior is a Cloudflare
Redirect Rule (see
[`packaging/get-o3k-worker/cloudflare-redirect.md`](../packaging/get-o3k-worker/cloudflare-redirect.md));
release archives are served by GitHub Releases, not proxied through any
Cloudflare service.

## Credentials

After a successful install:

```text
/etc/o3k/admin-openrc    # mode 0600, ledger-owned
/etc/o3k/clouds.yaml     # mode 0600, ledger-owned
```

Use them exactly like any OpenStack client configuration:

```sh
source /etc/o3k/admin-openrc
openstack server list
openstack console log show test-vm
```

The admin password is generated by `packaging/install.sh` (the single source
of truth) and is never printed by the installer. The canonical bootstrap
secret (`O3K_BOOTSTRAP_SECRET` in `/etc/o3k/o3kd.env`) is generated by
`scripts/generate-passwords.sh` at install time, preserved verbatim on every
regeneration, and never printed. The TestLab keypair private
key is `/etc/o3k/testlab-key.pem` (mode 0600, ledger-owned).

## Shared-port catalog and client endpoint overrides

The native control plane serves the compatibility APIs on one shared port
(`http://127.0.0.1:18080`), and its service catalog advertises the image and
network services at that **bare catalog root**. The bare root responds with
the identity version document, so python-openstackclient version discovery
for image/network receives the identity document and aborts with *"The image
service for :RegionOne exists but does not have any supported versions"* —
the recorded v0.4.0-rc.1 fresh-host defect, reproduced on both Ubuntu 24.04
and Debian 12.

For that reason both client configurations pin the versioned service roots
explicitly instead of relying on catalog discovery:

- the generated `/etc/o3k/clouds.yaml` (mode 0600, written by
  `packaging/install.sh`) sets `image_endpoint_override:
  http://127.0.0.1:18080/v2` and `network_endpoint_override:
  http://127.0.0.1:18080/v2.0`;
- `packaging/bootstrap-testlab.sh` writes the same overrides into its own
  temporary 0600 `clouds.yaml` (`OS_CLIENT_CONFIG_FILE`), so every
  `openstack` invocation it makes uses one consistent client configuration;
- the protected canonical bootstrap
  ([`scripts/bootstrap-disposable-testlab.sh`](../scripts/bootstrap-disposable-testlab.sh))
  carries the same overrides.

This is a client-workaround for the shared-port catalog shape, not a second
endpoint authority: the advertised service roots remain the canonical
catalog URLs.

## Running it again (historical TestLab alpha idempotency)

A second run converges instead of creating duplicates. The historical TestLab
alpha installer printed this marker sequence on both a fresh install and a
re-run (modulo apt/curl progress noise, and `created` instead of `already
present` on the per-resource lines of a first install):

```text
O3K v<version> already installed              # re-runs only
✓ O3K v<version> verified
✓ KVM available
✓ TLS identities preserved                    # fresh install: ✓ mTLS identities ready
✓ o3kd installed
✓ o3k-compute installed
✓ control plane ready
✓ canonical bootstrap initialized (CloudProfile + enrollment grant)
✓ canonical authenticated join complete (BuildingBlock <id>)
✓ compute agent ready
✓ control plane ready (canonical readiness)
✓ o3k doctor healthy
✓ canonical bootstrap state verified (phase ready, BuildingBlock ready)
✓ image cirros-0.6.3 already present
✓ flavor testlab-flavor already present (512 MB / 10 GB / 1 vCPU)
✓ network testlab-network already present
✓ subnet testlab-subnet already present (192.0.2.0/29)
✓ port testlab-port already present (192.0.2.2)
✓ keypair testlab-keypair already present
✓ server test-vm already present
✓ server test-vm ACTIVE with fixed IP 192.0.2.2 and config-drive
✓ console boot marker verified (cirros|login:)
TestLab resources already present
TestLab ready — try: openstack server list ; openstack console log show test-vm
```

The old `✓ compute agent connected` marker no longer exists: the compute
agent now starts only after the canonical authenticated join, and readiness
is reported by `✓ compute agent ready` plus `✓ control plane ready
(canonical readiness)` and the `✓ o3k doctor healthy` gate. The previously
recorded verbatim second-run output (from the passing Ubuntu 24.04 campaign
in
`target/real-host-workflow-artifacts/asr-022-cd15263/one-line-ubuntu-passed/rerun-output.txt`)
predates the canonical bootstrap and shows that older marker set; a
fresh-host campaign recording of the canonical output is pending under
PP.2 (#971), so treat the block above as the expected marker sequence of
the historical TestLab alpha installer, not verbatim current Early Access
evidence.

After the TestLab bootstrap the installer prints a final summary:

```text
O3K is ready.

Cloud: single-node demo (o3k-demo-v1)
BuildingBlock: <id>
Endpoints:
  identity/image/network/compute/placement: http://127.0.0.1:18080
  native API: http://127.0.0.1:18080/o3k/v1
Credentials:
  /etc/o3k/admin-openrc
  /etc/o3k/clouds.yaml

Try:

  source /etc/o3k/admin-openrc
  openstack server list
  openstack console log show test-vm
  sudo o3k doctor
```

The transcript's `sudo o3k doctor` suggestion predates the accepted D8 exclusive
store guard. Use the offline service-account diagnostics procedure in the
upgrade troubleshooting section below for the current packaging source and
Early Access guide.

On Debian 12 the flavor line reads `✓ flavor testlab-flavor already present
(in use; spec verified when it was created)` instead, because its
python-openstackclient 6.0.0 cannot enumerate flavors; everything else is
identical.

No new admin password, TLS identities, users, services, networks, images, or
`test-vm` are created on re-run.

## Upgrade and rollback

The upgrade state machine and CLI are implemented and covered by the `o3k`
unit tests and the process-level contract `tests/upgrade-process.sh`, which
also runs in CI, but this repository does not yet contain the required exact
published-artifact, fresh-host, or interrupted real-host acceptance evidence.
Accordingly, `o3k upgrade` and `o3k rollback` are engineering interfaces under
validation, not a certified production upgrade or rollback procedure. Do not
use them as evidence for PostgreSQL recovery, fresh-host restore, HA, arbitrary
downgrade, or tenant VM/storage disaster recovery. Until the applicable
release-gate evidence is accepted, use a clean supported installation of the
current gated Early Access profile only after its release gate is accepted, on
a separate fresh supported host, and preserve the existing installation for
review. See [`operator/EARLY_ACCESS.md`](operator/EARLY_ACCESS.md).

The `o3k` operator CLI owns upgrades; the one-line installer never upgrades an
existing installation (see the fence below). After the first install, every
journey runs from the installed binary:

```sh
sudo o3k version                       # binary version + installed release version
sudo o3k upgrade --check               # read-only preflight verdict, no download
sudo o3k upgrade [--to vX.Y.Z] [--yes] [--json]
sudo o3k rollback [--yes] [--json]
```

`upgrade` resolves the target release (explicit `--to`, or the newest published
release in the same channel family) through the official GitHub Release
assets, verifies the published SHA-256 and the bundle's own `SHA256SUMS`
before anything is extracted, then runs the phase machine: preflight → backup
→ stop `o3k-compute` then `o3kd` → atomic binary replacement → start `o3kd`
then `o3k-compute` (the embedded migrator applies any pending migrations) →
doctor → commit. `upgrade --check` mutates nothing and downloads nothing.

Backups live under `/var/lib/o3k/backups/<backup-id>/` (directory 0700,
files 0600): the pre-upgrade SQLite snapshot (crash-consistent `VACUUM INTO`,
never a raw copy of a live WAL database), a copy of `/etc/o3k` configuration
(credentials and TLS are copied verbatim, never regenerated, never printed),
the installed release manifest/SHA256SUMS/ownership ledger, and `backup.json`
recording versions, binary hashes, the schema version, and the
migration-compatibility decision. Retention keeps the **last 2 backups** plus
the rollback-chain record `/var/lib/o3k/backups/backup-chain.json`; `rollback`
always selects the immediately previous successful upgrade snapshot from the
chain and only ever trusts O3K-created, hash-verified records.

Downgrade policy: `upgrade --to <older>` is refused explicitly, never silent.
Upgrades from a release older than the target's declared
`upgrade_from.min_version` fail closed with "unsupported upgrade path;
reinstall required". Migration compatibility is declared by the release
itself (`schema_version` in the bundle manifest, computed from
`crates/o3k-store/migrations/`): when the schema version is unchanged, rollback
is binaries-only (the backup stays as a safety net); when migrations ran,
rollback restores the pre-upgrade database snapshot together with the old
binary set. No migration is reversible, so a schema-changing rollback is
always a restore, never a down-migration.

Early Access installation records an atomic `.o3k-install-transaction` marker
before payload and configuration mutation. If an install is interrupted before
`.o3k-installed` is published, a retry may resume only when the marker's
prefix, authenticated artifact digest, profile, authority, and selected
native-storage VG/thin-pool (including an explicit no-storage selection) match
exactly. If the aborted install instead needs explicit removal rather than
resume, see the fenced pre-manifest recovery path under
[Uninstall, reset, purge](#uninstall-reset-purge); it requires the transaction
helper next to the recovery script and does not turn the marker into a general
ownership manifest. A completed install's `.o3k-installed` ownership rows must
match the exact file set derived from that same artifact and profile before the
installer can replace a file. Every installer-managed file publication stages a
same-directory temporary named `<final>.tmp-<nonce>` with final permissions
before renaming it into place. This per-file replacement covers the install transaction marker,
installed-file manifest, release manifest and config ledger, installation
identity/key, storage ownership key, storage environment, storage controller
client credentials, storage scope projection, storage transaction and attempt
records, daemon/compute/network environment files, doctor profile,
compute-client CA bundle, and the systemd `lvm-devices.conf` drop-in. It is not
a single multi-file transaction. Publication boundaries validate the target
and the existing parent path components before staging and recheck them
immediately before the final rename, rejecting unsafe parents (symlinked or
non-directory) and unsafe target posture (symlinked, non-regular,
foreign-owned, multiply-linked, or group-/world-writable targets) without
overwriting them. The shell publication helpers check each existing
parent path component's current attributes (non-symlink directory, trusted
owner, and not group-/world-writable except for a trusted sticky directory
owned by root or the invoking account) and revalidate the target snapshot and
posture; they do not maintain a descriptor-relative device/inode identity for
the parent chain, and sticky-directory tolerance is their explicit exception.
Staged-temporary posture is independently checked after writing by the
descriptor-relative Python publication helpers (`o3k_upsert_env_setting` and
the storage-admission helper), the transaction marker writers,
`o3k_publish_verified_rename`, `scripts/generate-passwords.sh`, and the
doctor-profile stager; the remaining shell staging paths recheck parent and
target boundaries but do not independently assert staged-temporary posture.
The descriptor-relative storage helpers traverse the full parent chain through
directory descriptors with `O_NOFOLLOW`, compare the complete
device/inode/owner/group/mode chain on reopen, validate the staged temporary's
regular single-link owner/mode posture, and permit a sticky group-/world-writable
parent only under the isolated `O3K_TRANSACTION_TESTING=1` test seam. All
publication helpers reject symlinked, non-regular, foreign-owned,
multiply-linked, or group-/world-writable targets without overwriting them.
Foreign-content rejection is separate and applies where the publication
contract requires exact authenticated or recorded bytes, including installer
ownership-ledger/admission validation and byte-comparing publication helpers.
Intentional setting updaters (`o3k_upsert_env_setting`,
`scripts/generate-passwords.sh`, and the storage-epoch helper) update existing
safe-owned targets while preserving unrelated lines. The Rust installation
identity publisher validates its opened `/etc/o3k` directory descriptor,
stages with `O_NOFOLLOW`/`O_EXCL`, uses a no-replace rename for absent targets,
and verifies the published inode. Ancestors above the validated installation
roots remain host-root-owned system directories rather than package-controlled
state.
Before any fresh,
interrupted-resume, or completed-existing admission branch mutates state, the
read-only admission rejects an orphan `<final>.tmp-*` for every one of those
targets, as well as exact recognized legacy helper temporary forms in their
target locations (`.o3k-tmp-<24hex>`, `.o3k-replace-<24hex>`,
`.o3k-scope-tmp-<24hex>`, and the former Rust UUID, `mktemp`, config-env,
password-generator, and epoch helper names). Malformed or unrelated similarly
named files are not treated as O3K publication state, and transaction-directory
readers continue to reject any unexpected entry. An orphan publication temporary
fails closed and requires the documented clean rebuild. Malformed, altered, or
mismatched markers fail closed; the installer never treats a partial footprint
as a fresh target or removes foreign state. The marker is retained after
`.o3k-installed` publication until service activation, readiness,
ownership-ledger publication, and the completion boundary finish; this makes an
interruption in any later phase an exact-transaction retry rather than an
ambiguous completed install.

When the operator selects no native storage, the installer omits storage-only
payload files, systemd/LVM drop-in and epoch helper installation, storage
configuration, storage credential publication, storage ownership keys/scope
projection, and storage-only configuration-ledger rows. Fresh and completed
no-storage admissions validate the common installation identity,
configuration ownership ledger, and common configuration files (plus the
bootstrap TLS tree for the libvirt profile) without requiring or invoking
native-storage admission; storage-enabled installs add
the exact storage scope, credentials, and storage admission checks. The
published storage controller client credentials are byte-for-byte copies of the
current bootstrap `tls/agent.pem` and `tls/agent-key.pem`. If either TLS source
changes after installation, a retry fails closed as a credential rotation;
rotation is not an ordinary retry and requires an explicit rotation procedure
rather than silently overwriting the recorded credentials.

The supported Early Access installer states are deliberately explicit:

* A fresh install requires no existing O3K footprint, no transaction marker,
  and an empty O3K data root. It creates a new installation identity and
  transaction marker before publishing payload.
* An interrupted install may continue only when the durable marker, artifact
  digest, profile, authority, installation paths, and every published object
  match the same transaction. Unknown or partially owned objects fail closed.
  In particular, if payload publication has created `release-manifest.json`
  before `.o3k-installed`, continuation requires a valid transaction marker
  and a manifest matching the exact authenticated artifact, profile, and
  installation authority. A missing or unsafe ownership ledger is never
  treated as proof of completion.
* A completed install may be invoked again only with the exact installed
  artifact and valid installation-local identity, common configuration
  ownership ledger, and bootstrap TLS/configuration files. Storage-enabled
  installations additionally require their exact storage scope, ownership key,
  and storage client credentials. The invocation converges idempotently; it
  does not adopt state by name.
* Admission is read-only: foreign, ambiguous, malformed, unreadable, corrupt,
  or mismatched state is rejected before any host mutation. Publication
  boundaries re-check target and existing parent path-component safety before
  replacing a file, within the exact shell-attribute and descriptor-relative
  boundary guarantees described above; the Rust installation-identity
  publisher uses its opened directory descriptor and no-replace rename for
  absent targets. There is no numeric `EA_EXISTING` operator mode and no
  implicit existing-state adoption.
* Destructive rebuild is a separate, explicit root-only operator action
  (`packaging/o3k-storage-disposable-rebuild.sh --payload FILE` with literal
  operation `o3k-disposable-rebuild-v1`), outside ordinary installer retry and
  with no call path from `install.sh`. It accepts only a root-owned mode-0600
  typed JSON payload with exact fields: `operation`, canonical `config_root`,
  `device` (`path`, `dev_t`, `sysfs_path`, `identity_kind` of `ID_SERIAL` or
  `ID_WWN`, and `identity_value`), 64-hex `transaction_id`, native LVM
  `pv_uuid`, `vg_uuid`, and `pool_uuid`, `reason`, and `expiry_unix`. After a
  fresh read-only proof of complete transaction ownership it requires retyping
  the exact canonical JSON payload as confirmation, then re-proves ownership
  and expiry under the exclusive transaction lock before any destructive
  command. It writes `0600` exclusive no-replace `rebuild-audit-*.json`
  records (schema `o3k-disposable-rebuild-audit-v1`) containing the payload
  digest, actor, timestamp, result and phase, transaction and device identity,
  object UUIDs, reason, and expiry. It destroys only fully proven
  transaction-owned LVM objects with exact `lvremove`, `vgremove`, and
  `pvremove` targets, never erases a whole disk, rejects foreign/ambiguous/
  mismatched/expired/wildcard/name-only/force requests, and never deletes
  foreign PostgreSQL state, installation identity, or operator workload data.
  It is not controller-state restore.

The publication boundaries are therefore either exact-transaction continuation
(payload, identity, ownership, storage, manifest, activation, and completion)
or fail-closed rejection with the documented clean-rebuild procedure. During
installation, a transaction marker is removed only at the final completion
boundary; the pre-manifest uninstall recovery path removes it only after
validating the complete marker and removing the marker-recorded paths.

Failure recovery: a failure in any phase aborts with no mutation before the
backup exists, restores the old binaries on a partial switch, or restores the
pre-upgrade database plus binaries after a migration failure. One automatic
rollback attempt runs per invocation; if the rollback itself fails, an
explicit `FAILED_UPGRADE` state records the backup id and prints the exact
next command. In `FAILED_UPGRADE`, `sudo o3k upgrade` refuses to start and
instructs you to run `sudo o3k rollback` first and then re-run
`sudo o3k upgrade`. Offline `sudo -u o3k o3k doctor` provides read-only
post-upgrade diagnostics; the release checks (`release.binary_set_consistent`,
`release.backup_available`, `release.upgrade_state`) report mixed-version
installs, a missing backup on an otherwise healthy install, and interrupted
upgrade state.

Troubleshooting boundary: store diagnostics require an approved offline
maintenance window with `o3kd` stopped and no other store opener. Run
`sudo -u o3k o3k doctor --json` as the canonical service account and retain its
output with the release and upgrade state files for diagnosis (an unqualified
root `o3k doctor` fails PostgreSQL peer authentication on the EA profile). If
SQLx rejects migration 0057 with a checksum mismatch on a disposable
pre-release qualification host, use only the exact guarded ledger repair in the
[v0.4.1-rc.2 release notes](releases/v0.4.1-rc.2.md#pre-release-0057-migration-checksum-repair);
do not hand-edit the ledger for any other mismatch. The CLI requires
the existing exclusive lifetime lock; root, missing lock state, contention or
recovery quarantine produces a bounded denial report before probes. Offline
service/API checks may fail because the daemon is stopped. Do not require an
overall healthy report as a condition for recovery, or restart a quarantined
controller to satisfy these checks. A warning or unhealthy result is not proof that an
upgrade or rollback completed; inspect the reported phase and follow the exact
recovery command printed by the CLI. If the state is `FAILED_UPGRADE`, do not
delete the upgrade state file (`/var/lib/o3k/.o3k-upgrade-state.json`) or the
backups under `/var/lib/o3k/backups/`; run the printed `sudo o3k rollback`,
inspect offline diagnostics as above, then re-run `sudo o3k upgrade` when its
preconditions permit. A `doctor` report only
describes the current local installation; it does not prove external provider
state or guest/storage recovery.

## Backup and recovery boundary

The current protected source implements authenticated backup artifact creation
and verification for SQLite and PostgreSQL backends. This installer guide and
the published artifact evidence cover the bounded SQLite/TestLab profile;
PostgreSQL backup support does not provide a supported PostgreSQL restore or
production recovery profile. The operator commands are:

```sh
sudo o3k backup create --destination ABSOLUTE_DIRECTORY --operation-id UUID
sudo o3k backup verify --artifact ABSOLUTE_FILE
```

Run them only against O3K-owned paths and retain the bounded JSON result with
the exact installed release identity and backend. Verification is a maintenance
operation; it does not restore a database, start a controller, or prove
fresh-host recovery. The artifact campaign in
[`docs/evidence/ISSUE_1084_ARTIFACT_EVIDENCE.md`](evidence/ISSUE_1084_ARTIFACT_EVIDENCE.md)
is source-bound SQLite/TestLab evidence and is not PostgreSQL or production
recovery evidence.

`o3k restore preflight` is a non-mutating validation surface. `o3k restore
resume`, target restoration, and controller activation are not implemented or
supported by this installer profile. Do not improvise a restore by copying live database
files, editing recovery markers, deleting `restore.json`, starting restored
binaries directly, or reusing an artifact on a non-empty target. PostgreSQL
restore, fresh-host recovery, HA, and workload disaster recovery remain outside
the supported installer profile until their exact contract and real-process
evidence gates pass.

Historical one-line installer fence (`get.o3k.io` alpha path, not a current
Early Access command) never auto-upgrades an existing install. On a host with
an installed release, the installer compares the resolved target version
against
`/usr/local/share/o3k/release-manifest.json` **before any mutation**:

- same version → the normal idempotent convergence run;
- installed version newer → exit 1 with
  `installed vX is newer than requested vY; refusing implicit downgrade`
  (nothing downloaded, nothing mutated);
- installed version older → the verified release bundle (tarball + published
  `.sha256` + `install.sh`) is downloaded into `/var/lib/o3k/upgrade-download/`
  (mode 0700; a previous interrupted delegation is re-verified and reused,
  a tampered one fails closed) and the installer prints the exact next
  command — `sudo /var/lib/o3k/upgrade-download/o3k-<target>/bin/o3k upgrade`
  — then exits 0. Nothing is extracted or executed by the installer itself;
  extraction is the upgrade engine's job. After the first upgrade, the
  installed `o3k` binary provides `sudo o3k upgrade` for all future
  journeys.

## Uninstall, reset, purge

Uninstall preserves state by default:

```sh
sudo /usr/local/share/o3k/uninstall.sh
```

Reset preserves credentials and removes only contents of marked O3K-owned
data/log directories:

```sh
sudo /usr/local/share/o3k/reset.sh --yes
```

Purge destroys state and requires both flags:

```sh
sudo /usr/local/share/o3k/uninstall.sh --purge --yes
```

Purge fails closed unless every precondition holds: valid ownership
manifests (or a valid transaction marker for the pre-manifest recovery path
below), no O3K-owned live libvirt domain, no O3K-owned network link, no
O3K DHCP process, no unclassified foreign state, and digest-verified
configuration files. Foreign files and foreign state are always preserved.

### Pre-manifest abort recovery

If an Early Access installation aborted after recording the complete derived
installer path set in `.o3k-install-transaction` but before publishing
`.o3k-installed`, the normal manifest-only refusal remains in force unless the
operator explicitly invokes recovery from an extracted authenticated release
bundle (or repository tree) where `packaging/installer-transaction.sh` and
`packaging/config-env.sh` are adjacent to `packaging/uninstall.sh`:

```sh
sudo bash /path/to/extracted-o3k-bundle/packaging/uninstall.sh
```

Run recovery only from a trusted, root-owned extracted release bundle or
repository tree. Both adjacent helper files must exist as regular non-symlink
files and are trusted inputs from that bundle/tree; the recovery script does not
independently authenticate them. The installed `/usr/local/share/o3k/uninstall.sh`
copy has no adjacent helpers and fails closed for pre-manifest recovery rather
than reimplementing the marker schema or allow-list. Recovery requires a
root-owned (`0:0`), regular, non-symlink, mode `0600` `.o3k-install-transaction`
marker with the exact schema, prefix, `o3k-early-access-v1` profile and
`installation-local` authority, 64-hex artifact digest syntax, consistent
storage VG/thin-pool selection, and the complete ordered path set derived by
`packaging/installer-transaction.sh` from the artifact, profile, and storage
selection. Metadata-only, partial, duplicate, reordered, corrupt, malformed,
wrong-owner, wrong-mode, unreadable, symlink, or non-regular markers, and
markers containing any foreign or ambiguous path entry, fail closed with no
deletion. Every marker-recorded target and every existing parent component is
validated before any removal; symlink components/targets, non-directory
parents, and non-regular targets fail closed and preserve all state.

When `.o3k-installed` exists, the existing manifest-based uninstall path is
used unchanged, even if a transaction marker is also present. A validated
pre-manifest recovery removes only the marker-recorded prefix payload paths
(and, for the default system installation layout only, marker-recorded system
paths under the fences below) and then the transaction marker itself. It
preserves unlisted files, configuration, data, and logs by default, and it does
not remove Araf demo material because that material is outside transaction
marker path authority.
For the default system installation layout (`/usr/local`, `/var/lib/o3k`,
`/etc/o3k`, `/var/log/o3k`) only, marker-recorded system units are removed only
when byte-identical to the recorded installed unit; the storage LVM drop-in is
removed only as a regular non-symlink file; the storage epoch helper requires
root-owned mode `0755`; the sudoers rule requires root-owned mode `0440` and the
exact expected rule; and the polkit rule remains purge-only under its existing
content-comparison fence. Custom-prefix or non-system pre-manifest runs never
touch host system paths. Purge retains the existing owned-root,
live-domain/network/DHCP, configuration-ledger digest, TLS, and exact
storage-transaction filename rules.

The marker records path authority, not file content digests: a same-path
regular-file replacement inside the validated installer path set is removed
as path-owned state, while unlisted, unsafe, or unverified state is
preserved. Purge does not gain configuration digest authority from the
marker. If pre-manifest purge rejects unverified configuration, that
unverified configuration remains preserved and requires explicit operator
cleanup. Earlier purge steps may already have stopped/disabled marker-allowed
O3K services and, for the default system installation layout only, removed the
marker-allowed storage epoch helper and sudoers rule under their existing
ownership/mode/content fences; empty owned data/log roots may also already
have been removed. Custom-prefix or non-system runs do not touch host system
paths. The recorded prefix payload and transaction marker remain because
configuration verification precedes payload/marker removal. Remove any
remaining unverified or foreign state manually only after confirming it is
intentionally abandoned.

## Troubleshooting (historical TestLab alpha installer)

This table documents the historical TestLab alpha installer; for the current
gated Early Access installation and diagnostics, use
[`operator/EARLY_ACCESS.md`](operator/EARLY_ACCESS.md).

| Symptom | Cause and fix |
|---|---|
| `unsupported kernel/architecture/distribution` | Historical alpha: Ubuntu 24.04 or Debian 12 x86_64 only. The current Early Access profile selects Ubuntu 24.04 LTS x86_64 only under SPEC-0052; other systems are refused by design. |
| `preflight failed (--profile libvirt ...)` | The host does not meet the certified TestLab requirements — usually missing `/dev/kvm` (enable nested KVM or run on a KVM-capable VM), missing libvirt, or insufficient disk. The wrapper aborts; nothing is installed. |
| `download failed: ...` | GitHub Releases was unreachable, or the release asset is missing (404). Check network/proxy access to `get.o3k.io` and `github.com`; retry converges. |
| `published SHA-256 verification failed` | The downloaded archive does not match the published checksum. The installer refuses to extract or execute anything — verify your proxy/network is not tampering, then retry. |
| `release archive is not a readable gzip tarball` / unsafe entry message | The download was truncated or the archive shape is invalid. Nothing is extracted; retry. |
| `release bundle verification failed` | The bundled `verify-release-bundle.sh` rejected the archive. Do not bypass it. |
| `partial TLS identity set under /etc/o3k/tls` | Some but not all of the 7 TLS files exist. The installer refuses to regenerate valid identities; complete the set manually or remove the partial set deliberately. Never use `--force`. |
| `installation failed; the host holds recoverable O3K-owned state` | The bundled installer failed (for example a foreign populated install path). The host holds O3K-owned recoverable state; re-running the installer converges safely. |
| `TestLab bootstrap failed` | The public-API bootstrap failed after a successful install — inspect `openstack` CLI output; re-running is safe and idempotent. |
| SQLx reports migration 0057 was previously applied but modified | Only a disposable pre-release qualification host from unpublished `b8059d26` can have this legacy checksum. Follow the exact guarded repair in the [v0.4.1-rc.2 release notes](releases/v0.4.1-rc.2.md#pre-release-0057-migration-checksum-repair); stop for any other mismatch instead of editing the ledger. |

Test coverage for these paths lives in
[`tests/installer-negative.sh`](../tests/installer-negative.sh) and
[`tests/packaging-safety.sh`](../tests/packaging-safety.sh).

## Historical alpha not claimed

The historical **alpha TestLab installer** did not claim:

- production readiness or a supported production topology;
- HA of any kind (including Kubernetes HA);
- PostgreSQL persistence;
- full OpenStack service parity or API breadth beyond the accepted
  compatibility profiles;
- native Cinder/volume service;
- advanced networking, VM internet egress, or host-wide NAT;
- ARM, RHEL/Fedora, Ubuntu 26.04, or any platform beyond the two historical
  alpha platforms;
- anything on hosts that fail the certified preflight.

Historical alpha framing applied to the installer itself as much as to
`v0.2.0-alpha.2`: the real-VM campaigns (fresh Ubuntu 24.04 and Debian 12
installs, reboot recovery, re-run, uninstall/reinstall/purge) and the live
`get.o3k.io` publication were release-gated evidence steps recorded in
[`docs/archive/plan/alpha-2-release.md`](archive/plan/alpha-2-release.md) (the release-model
changes) and [`docs/archive/plan/one-line-installer.md`](archive/plan/one-line-installer.md)
(the original one-line installer milestone record). Current release status
is the gated Early Access objective in
[`operator/EARLY_ACCESS.md`](operator/EARLY_ACCESS.md).
### Installer-managed fresh native storage

The owner accepted ADR-0193 on 2026-12-12. As amended by ADR-0196, activation
requires protected integration, required CI, and SPEC-0052 acceptance evidence;
a separate independent architecture/security review is not an EA prerequisite.
Release qualification requires installed evidence. The installer receives one
explicit dedicated blank whole disk through `O3K_STORAGE_DEVICE`, verifies it
is the exact campaign-owned guest disk, and is the only component that creates
the PV, VG, and thin pool. Arbitrary pre-existing VG adoption remains
unsupported. It rejects partitions, mounts, signatures, existing PV metadata,
and any device not owned by the campaign. Every inspection command must
succeed with a known result; a failed command is not evidence that the disk is
blank. Before `pvcreate`, it durably writes a root-owned `0600` transaction
record under the dedicated root-only mode-`0700`
`<config>/storage/.transaction` directory, bound to an exclusive,
installation-scoped, non-blocking advisory lock at
`<config>/storage/.transaction/o3k-storage-transaction.lock` (a second
installer receives a retryable busy result; no stale-lock break exists). The
record contains the authenticated artifact digest, canonical installation ID,
an unpredictable transaction ID, canonical disk path and stable udev identity
(`ID_SERIAL` or `ID_WWN`), derived VG/pool names, and phase `disk-selected`.
Before each LVM mutation the installer durably records a unique attempt ID,
the exact operation and target, and the expected phase; after the command it
records the observed native UUID and a strictly monotonic phase.

```
o3k-storage-transaction-v2
artifact_sha256=<authenticated artifact digest>
installation_id=<canonical installation ID>
transaction_id=<unpredictable transaction ID>
device=<canonical whole-disk path>
device_identity=<stable device identity>
vg=<derived VG>
pool=<derived thin pool>
phase=disk-selected
```

The canonical device path and stable identity are both required on resume.
The transaction records the native LVM PV, VG, and thin-pool UUIDs before
allowing the next mutation. LVM CLI identifiers use seven base-62 groups
(`6-4-4-4-4-4-6`, alphabet `0-9a-zA-Z!#`), not RFC-4122 syntax. The fresh VG
must contain only the selected PV and its sole LV must be the expected thin
pool. Exact artifact, installation, transaction, device, stable identity,
names, phase, UUIDs, membership, and the corroborating transaction tags
(`o3k_tx_<transaction ID>`, `o3k_inst_<installation digest>`, attached in the
`vgcreate`/`lvcreate` creation operations) are required to continue. Failed
inspection, failed mutation, or unknown mutation outcome fails closed without
cleanup. No force option may overwrite existing state. A clean disposable
rebuild is the only recovery path for state that cannot be proven exact;
foreign storage is never adopted, retagged, overwritten, or deleted.

The executor service's device policy allows the exact configured PV and
thin-pool mapper nodes plus the systemd `block-device-mapper` class for
tenant mapper nodes created after startup. That class grant is broader than
the configured VG; the RPC/provider-surface ownership checks are the
compensating control, and the accepted residual risk is documented in
[the Early Access security notes](operator/EARLY_ACCESS.md#security-notes-and-residual-risk).

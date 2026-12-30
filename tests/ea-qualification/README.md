# O3K Early Access qualification substrate

This directory owns the repeatable one-, three-, and four-domain nested-KVM substrate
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

Use `provision 1` for the single-host campaign, `provision 3` for the owner-
directed RC2 topology (one controller and two distinct compute domains), or
`provision 4` for an optional one-controller, three-compute expansion. The
four-domain mode only provisions disposable Ubuntu guests; it does not assert
that the expanded topology is accepted or that O3K compute enrollment is
qualified. Cleanup uses the host count and role map persisted in the ownership
record, so it remains exact even if the shell configuration changes after
provisioning. The NoCloud seed contains root-level `user-data` and
`meta-data` files, preserves the injected per-guest SSH host key, and must pass
strict host-key authentication plus an in-guest nested-KVM check before it
records a host as ready.

When campaign authorization must bind domain identities before provisioning,
set `EA_DOMAIN_UUID_A`, `EA_DOMAIN_UUID_B`, and `EA_DOMAIN_UUID_C` in the
private campaign config to the approved canonical UUIDs. The configured host
set must be complete, syntactically valid, distinct, and unclaimed by libvirt;
an incomplete, duplicate, or already-defined UUID is rejected before campaign
resource mutation. The exact configured UUIDs are then persisted in the
ownership record and passed to `virt-install`. If no domain UUID is configured,
legacy disposable test runs continue to generate UUIDs with `uuidgen`.

Provisioning preserves the TestLab's 35 GiB RAM and disk reserves. Admission
also budgets 1 GiB of host/controller overhead per domain and verifies Linux
commit headroom before mutation. For a 24 GiB data disk, the one-domain plan
requires 44 GiB `MemAvailable`, 9 GiB commit headroom, and 80 GiB disk free;
the simultaneous RC2 three-domain plan requires 58 GiB `MemAvailable`, 23 GiB
commit headroom, and 168 GiB disk free. Disk totals include each 20 GiB root
overlay, each standalone data disk, a 1 GiB growth cushion, and the 35 GiB
reserve. The host measurements are rechecked after artifact building and before
installation; passing the disk budget does not replace live growth monitoring.

The default plan is controller-capable host A (4 vCPU/8 GiB) and compute hosts
B/C (4 vCPU/6 GiB), each with a 20 GiB sparse overlay under the campaign pool
plus a dedicated standalone `*-lvm.qcow2` data disk (default `EA_LVM_DISK_GIB`
= 20 GiB, no backing file) attached as a second virtio disk. In the guest the
cloud image stays on `/dev/vda` and the data disk appears as `/dev/vdb`. Each
data disk receives a deterministic 20-character hexadecimal serial derived
from the campaign run ID and host letter, within virtio's 20-byte limit.
The network and pool UUIDs, disk image checksum, private SSH client key, and
guest host-key pins are campaign-specific. `cleanup` first verifies the marker,
network/pool UUIDs, each domain UUID, and the exact disk/LVM-data-disk/seed
paths before it removes guest domains and their campaign files. It keeps the
campaign pool, network, and inventory evidence for inspection and repeat
provisioning.

The data disk is blank raw capacity for the EA installer's LVM thin pool. The
guest executor first proves that the domain UUID and `/dev/vdb` mapping match
the campaign ownership record, verifies the artifact admission, and checks
that the device is a blank whole disk with a stable identity. It then passes
the device and derived VG/pool names to the installer. Only the authenticated
installer creates the PV, VG, and thin pool under its durable storage
transaction. Existing VG adoption is unsupported.

After provisioning, qualify the authenticated release artifact through its
public installer and Sigstore checks. The `ssh` action pins every connection;
never disable host-key checking or put credentials on the remote command line.

For three-domain/two-compute evidence collection, first load the supported operator
credentials in the current shell. Set the exact source, tree, package digest,
API endpoint, network and pool identities for the admitted development
artifact; the runner refuses missing or mismatched bindings. Then run:

```sh
export EA_SOURCE_SHA=REPLACE_WITH_40_HEX_SOURCE_COMMIT
export EA_TREE_ID=REPLACE_WITH_40_HEX_SOURCE_TREE
export EA_ARTIFACT_FILE=/absolute/path/to/admitted-development-package.tar.gz
export EA_ARTIFACT_SHA256=REPLACE_WITH_64_HEX_PACKAGE_DIGEST
export EA_API_HEALTH_URL=https://REPLACE_WITH_CONFIGURED_API_ENDPOINT/health
export EA_EXPECTED_PROVIDERS=REPLACE_WITH_PROVIDER_UUID_B,REPLACE_WITH_PROVIDER_UUID_C
# Use the exact provider names from the authenticated Placement inventory.
export EA_EXPECTED_HOSTS=REPLACE_WITH_PROVIDER_HOST_B,REPLACE_WITH_PROVIDER_HOST_C
# Set only if Placement reports an additional root provider.
# export EA_PLACEMENT_ROOT_PROVIDER_ID=REPLACE_WITH_ROOT_PROVIDER_UUID
export EA_NETWORK=REPLACE_WITH_CAMPAIGN_NETWORK_NAME
export EA_NETWORK_UUID=REPLACE_WITH_CAMPAIGN_NETWORK_UUID
export EA_POOL=REPLACE_WITH_CAMPAIGN_POOL_NAME
export EA_POOL_UUID=REPLACE_WITH_CAMPAIGN_POOL_UUID
export EA_POOL_ROOT=/replace/with/campaign/pool/root
export EA_STORAGE_LOCALITY_PROBE="$PWD/tests/ea-qualification/probes/storage-locality.sh"
export EA_STORAGE_LOCALITY_PROBE_SHA256="$(sha256sum "$EA_STORAGE_LOCALITY_PROBE" | cut -d' ' -f1)"
export EA_GUEST_NETWORK_PROBE="$PWD/tests/ea-qualification/probes/guest-network.sh"
export EA_GUEST_NETWORK_PROBE_SHA256="$(sha256sum "$EA_GUEST_NETWORK_PROBE" | cut -d' ' -f1)"
EA_EVIDENCE_DIR=/absolute/new/evidence/path \
bash tests/ea-qualification/ea-three-host-campaign.sh evidence
```

The read-only qualification collector requires the two RC2 compute provider
IDs and two distinct enabled/up `nova-compute` services, matching the accepted
one-controller/two-compute topology. It records raw canonical Placement
inventories and API observations for both expected providers; an extra root
provider is allowed only when its canonical ID is explicitly supplied through
`EA_PLACEMENT_ROOT_PROVIDER_ID`; other provider identities fail closed.
Both the read-only collector and campaign evidence runner require
`EA_EXPECTED_HOSTS`, containing the two distinct canonical provider names.
They cross-check each expected name against Placement and an enabled/up
`nova-compute` service before recording evidence.
The lifecycle mode also requires `EA_ALLOW_MUTATION=1`, a unique
`EA_CAMPAIGN_PREFIX=o3k-ea-3h-*`, explicit image/flavor/network inputs, and a
source-bound `EA_WORKLOAD_SCRIPT` plus `EA_WORKLOAD_SCRIPT_SHA256`.
The single-host workload helper likewise requires an explicit `EA_FLAVOR`; the
Early Access profile does not seed the TestLab bootstrap flavors, so create the
campaign flavor through the public tenant-admin API first. It invokes
the existing tenant/volume workload under a separate evidence directory.
Cross-host guest east-west connectivity and native volume provider locality
are explicitly recorded as `NOT_RUN` until a workload and supported evidence
source cover those assertions. The harness does not claim unsupported HA,
evacuation, migration, DR, or shared-storage behavior. See
`THREE-HOST-PLAN.md` for scope and host-gated scenarios.

### ADR-0194 remote multi-guest bundle installation (issue #1432)

`ea-remote-campaign-install.sh` orchestrates a digest-pinned release bundle across
the campaign controller guest `a` and remote compute guests `b` and `c` (or `d` as
an explicitly opted-in supplemental fourth compute). It uses `ea-testlab.sh ssh
<letter> ...` with its pinned `known_hosts` and `StrictHostKeyChecking=yes`
transport by default (`EA_TESTLAB_BIN` allows dependency injection in tests). It
does not run on the campaign controller host itself as a guest target and never
qualifies SPEC-0052 by itself.

**Native storage and SPEC-0052 checks 5 and 8:** by default this orchestrator
leaves controller native storage disabled, which means SPEC-0052 checks 5 and 8
cannot be executed or passed. `install` prints a prominent stderr warning in that
mode (`WARNING: native storage is disabled; SPEC-0052 checks 5 and 8 cannot be
executed or passed`), and both plan and evidence JSON record
`controller_storage_enabled: false` and `spec_0052_storage_checks_ready: false`
(never fabricating storage readiness). To fail closed unless native controller
storage is explicitly selected, pass `--require-spec-storage` (or
`EA_REQUIRE_SPEC_STORAGE=1`) together with all three of
`EA_CONTROLLER_STORAGE_DEVICE=/dev/vdb`, `EA_CONTROLLER_STORAGE_VG`, and
`EA_CONTROLLER_STORAGE_POOL` — `preflight` and `install` reject missing or partial
values before any SSH or directory creation. Run
`bash tests/ea-qualification/ea-remote-campaign-install.sh --help` for full flags.

`preflight` is local-only and non-mutating: it validates digests, topology, URL
and port rules, management CIDR and bind IP, distinct agent IDs, required
ownership-record binding, and `EA_EVIDENCE_DIR` freshness, and
prints a redacted plan JSON to stdout without creating the evidence directory or
contacting SSH. The ownership record `$EA_POOL_ROOT/.ea-owned` is REQUIRED (for
both `preflight` and `install`): it must be a regular non-symlink file containing
every requested `host_<letter>` with the expected role and a recorded domain name
exactly equal to `${EA_DOMAIN_PREFIX}<letter>`, so a domain-prefix typo fails
before controller installation. `EA_DOMAIN_PREFIX` must match
`^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$`. Remote path inputs (`EA_TLS_SERVER_CERT`,
`EA_TLS_SERVER_KEY`, `EA_TLS_CLIENT_CA`, `EA_COMPUTE_CONTROL_CA_REMOTE`) must match
strict `^/[A-Za-z0-9._/-]+$` with no dot segments, doubled slashes, or trailing
slash — spaces, quotes, and shell metacharacters are rejected locally with zero
SSH calls. Remote command arguments are additionally `%q`-quoted and passed as
`bash -s --` positional parameters into quoted (`<<'EOF'`) heredoc bodies. If `EA_LOCAL_SERVER_CERT_FILE` is supplied (a local copy of the
listener server certificate), `preflight` also checks its SAN with
`openssl x509 -checkhost` / `-checkip`.

`install` runs `preflight` and additionally requires `EA_ALLOW_MUTATION=1`
(matching `ea-three-host-campaign.sh`) before any SSH contact. A typical run:

```sh
export EA_CONFIG_FILE="$PWD/tests/ea-qualification/ea-config.env"
export EA_BUNDLE_ARCHIVE=/absolute/path/o3k-bundle.tar.gz
export EA_BUNDLE_SHA256=REPLACE_WITH_64_HEX_BUNDLE_SHA256
export EA_INSTALLER_SHA256=REPLACE_WITH_64_HEX_PACKAGING_INSTALL_SH_SHA256
export EA_CONTROLLER_ENDPOINT=https://10.253.240.10:9443
export EA_COMPUTE_CONTROL_ENDPOINT=https://10.253.240.10:50051
export EA_MANAGEMENT_CIDR=10.253.240.0/24
export EA_CONTROLLER_BIND_IP=10.253.240.10
# Absolute paths on controller guest a (non-symlink, non-empty PEM; cert/key
# pair checked, readable by the o3kd service user for runtime):
export EA_TLS_SERVER_CERT=/etc/o3k/remote-tls/server.pem
export EA_TLS_SERVER_KEY=/etc/o3k/remote-tls/server-key.pem
export EA_TLS_CLIENT_CA=/etc/o3k/remote-tls/client-ca.pem
# Local PEM of the CA that pins the HTTPS listener server cert (never the gRPC CA):
export EA_CONTROLLER_CA_FILE=/absolute/path/https-listener-ca.pem
export EA_LOCAL_SERVER_CERT_FILE=/absolute/path/listener-server-cert.pem # optional
export EA_EVIDENCE_DIR=/absolute/new/evidence/path                        # must not exist
bash tests/ea-qualification/ea-remote-campaign-install.sh preflight
EA_ALLOW_MUTATION=1 bash tests/ea-qualification/ea-remote-campaign-install.sh install
```

The HTTPS bootstrap URL and gRPC control URL must be canonical `https://host:port`
URLs (no userinfo, path, query, fragment, or trailing-dot host) with distinct
explicit ports. `EA_COMPUTE_CONTROL_ENDPOINT` must use `EA_CONTROLLER_BIND_IP` as
its IP-literal host, and `O3K_COMPUTE_CONTROL_ADDR` is built from that bind IP and
the gRPC port. `EA_MANAGEMENT_CIDR` must be a non-loopback network containing the
controller bind IP; optional `EA_COMPUTE_SOURCE_IPS` asserts declared compute
source addresses fall inside it. `EA_COMPUTE_SOURCE_IPS` is **consistency-only
(not a firewall/ACL)**: values are operator-declared consistency inputs (no
offline DHCP lease cross-check is claimed), and the orchestrator never configures
firewall rules. Plan and evidence JSON emit the explicit
`compute_source_ips_policy: "consistency-only (not a firewall/ACL)"` label and a
`firewall_action_item` for the operator: manually restrict inbound TCP
`bootstrap_port` (from the HTTPS listener / 9443) and TCP `gRPC_port` (from
`O3K_COMPUTE_CONTROL_ADDR` / control endpoint, e.g. 50051) to the management
subnet and compute guest IPs. Before running the controller installer, `install`
verifies over pinned SSH that the controller TLS files are non-symlink PEM files,
the server key matches the certificate, the client CA is valid PEM, and
`openssl x509 -checkhost`/`-checkip` confirms the server certificate SAN covers
the bootstrap endpoint host (`openssl x509` exits 0 on SAN mismatch, so the
verdict text itself is checked). Listener TLS paths are operator-supplied files
already staged on controller `a`; o3kd runs as `User=o3k`, so the operator must
also ensure its key/certificate permissions permit o3kd to read them.

Each guest receives the bundle archive over SSH stdin (mode `0600`), verifies the
archive SHA-256 and safe tar member layout, runs `verify-release-bundle.sh` (both
`--integrity-only` and full verification), and checks the `packaging/install.sh`
SHA-256 pin and Early Access manifest identity before invoking `install.sh`.
Controller installation uses `--role controller --profile libvirt
--installation-security-profile early-access-v1 --noninteractive
--defer-compute-start`, bootstraps `/etc/o3k/tls` with `bootstrap-certs.sh`, and
enables `O3K_EA_REMOTE_ENROLLMENT=1`, the HTTPS listener TLS variables, explicit
`O3K_REMOTE_ENROLLMENT_MANAGEMENT_CIDRS`, and `O3K_EA_REMOTE_COMPUTE=1` plus
`O3K_COMPUTE_CONTROL_ADDR` (default listener address `<bind-IP>:<bootstrap-port>`).
Default install prefix is `/usr/local` (`/usr/local/bin/o3k` for credential minting).

Blank-disk checks preserve the campaign contract: compute `/dev/vdb` ownership and
standalone-disk mapping are checked on the campaign host with
`verify-campaign-storage-device.sh` (overridable only as `EA_STORAGE_VERIFIER` for
mock tests), and each compute guest runs `o3k_check_raw_storage_device /dev/vdb`
from bundle `ea-storage-admission.sh`. The orchestrator always invokes that host
verifier with `LIBVIRT_DEFAULT_URI=qemu:///system` so its bare `virsh` calls reach
the system libvirt daemon (matching `ea-testlab.sh`) rather than the calling
user's `qemu:///session`; the invoking user therefore needs system libvirt
access (for example `libvirt` group membership or appropriate `sudo` setup).
`install.sh` compute role never enables LVM storage (`STORAGE_ENABLED` is
controller-only in `install.sh`), so compute `O3K_LVM_*` variables are unset and
the compute disk is not initialized by this orchestrator. Controller storage is
likewise off unless `EA_CONTROLLER_STORAGE_DEVICE=/dev/vdb`,
`EA_CONTROLLER_STORAGE_VG`, and `EA_CONTROLLER_STORAGE_POOL` are all explicitly
supplied. When controller storage is enabled, its host ownership verifier check
for `a` runs BEFORE controller archive staging and controller `install.sh`, so a
failed disk-ownership check aborts with partial evidence (`failed_letter: "a"`)
before controller installer mutation.

Token lifecycle and CA separation on computes:

- For each compute letter, `install` mints a dedicated credential ON controller
  `a` with `sudo -n /usr/local/bin/o3k enrollment-credential create --agent-id ...`
  (sourcing `O3K_BOOTSTRAP_SECRET` from `/etc/o3k/o3kd.env` inside the remote root
  shell, never placing it in argv) into a mode-`0600` file under root-only
  `/var/lib/o3k/.campaign-remote/`. Optional `EA_AGENT_EPOCH_B` / `_C` / `_D`
  values are passed identically to both minting and compute `install.sh`; by
  default epoch binding is omitted and `install.sh` generates/persists it.
- The token is piped straight from `ssh a sudo cat` into `ssh <letter> sudo
  install -m 0600 /dev/stdin ...` under `set -o pipefail`. Token bytes exist only
  in SSH/pipe memory on the orchestrator: never local files, never argv, and
  never logged or traced. Compute copies are verified mode `0600` and non-empty.
- The controller HTTPS listener CA is staged on each compute as mode `0444` for
  `--controller-ca`, while the controller gRPC server CA (`/etc/o3k/tls/ca.pem`,
  fetched in memory over SSH and PEM-validated) is staged separately for
  `--compute-control-ca`. Compute `install.sh` is invoked with `--role compute
  --profile libvirt --noninteractive --release-artifact-sha256`, both distinct
  endpoints, `--compute-server-name` (default `o3k-control-plane`), and the token
  file. `--installation-security-profile early-access-v1` is a controller
  installation-local provisioning flag and is not passed to compute.
- `enroll-remote` erases each compute's credential file after a completed join.
  After all compute targets finish (and from the `EXIT` trap on failure), the
  controller source token files are removed with `shred -u` (falling back to
  `rm -f`).

Evidence is written to fresh mode-`0700` `EA_EVIDENCE_DIR` in
`remote-campaign-install.json` (mode `0600` under default `umask 077`). It records
`bundle_sha256`, `installer_sha256`, the `a`/`b`/`c` domain mapping (with any
supplemental `d` recorded separately under `supplemental_fourth` and never in the
three-domain gate map), per-compute `agent_id`, endpoint pair, certificate
fingerprint, and `provider_id` read from each compute's completed
`/var/lib/o3k/remote-enrollment/result.json` (never fabricated). When both
compute `provider_id` values are present on a completed run, `EA_EXPECTED_PROVIDERS`
is populated in `expected`; `EA_EXPECTED_HOSTS` is deliberately `null` with a note
because it must be the canonical Placement/compute-service provider names from
`openstack compute service list` / Placement inventory, not a guessed `agent_id`.
`EA_EXPECTED_PROVIDERS` and `EA_EXPECTED_HOSTS` then feed
`ea-three-host-qualification.sh` once operator OpenStack credentials and API
endpoints are set (its RC2 gate still requires exactly two compute providers, so a
four-host lab cannot be presented to the SPEC-0052 two-compute gate).

On failure after evidence-directory creation, the trap removes local temp files
and controller minted credentials and writes `status: "partial"` with
`failed_letter` (`"a"` for controller TLS precheck, staging, or controller install
failures; the compute letter for compute failures — never `"unknown"`) and
`qualified: false`. Both plan and evidence JSON include
`controller_storage_enabled`, `spec_0052_storage_checks_ready`,
`compute_source_ips_policy` (`consistency-only (not a firewall/ACL)`), and the
manual `firewall_action_item`. This script produces installation evidence only:
`qualified` and `spec_0052_qualified` are always `false`. Results are development
evidence until run on disposable guests with an authenticated release-candidate
bundle and followed by the full three-domain qualification collector and campaign
runner. Run unit coverage with
`bash tests/ea-qualification/test-remote-campaign-install.sh`.

## Successor candidate acceptance matrices (three-domain SPEC-0052 gate)

`build-candidate-acceptance-matrix.py` (Python stdlib only) creates and verifies
successor candidate acceptance records for the three-domain SPEC-0052 §8 gate
(one controller plus two distinct compute hypervisors). It never modifies or
overwrites `acceptance-matrix.json` (RC1) or `acceptance-matrix-rc2.json` (RC2),
never weakens `test-acceptance-matrix-rc2.py`, and writes a brand-new file via
atomic no-replace publication: bytes are written and `fsync`ed to a temporary
file in the destination directory, mode is set to `0644` (not world-writable),
and `os.link(tmp, out)` atomically creates `out` only if it does not already
exist (`FileExistsError` is a clean refusal; temporary files are always
unlinked). Four-domain supplemental records (`advertised_claim: false`) are out
of scope and must never be mixed with the three-domain gate.

Generated records are **schema-identical** to RC2: exact `RECORD_KEYS`, exact
seven `candidate_identity` keys, exact check item keys
`{id, requirement, status, evidence}`, exact three-domain topology, and exact
byte-identical `evidence_policy` copied from RC2 (its non-promotion text is fixed;
`verify` requires `evidence_policy == RC2's value` and `--evidence-policy-note`
does not exist). All 16 check `id`/`requirement` pairs are copied from RC2 and
cross-checked against SPEC-0052 §8 headings on `verify`.

- **BOUND vs authenticated:** `generate` binds operator-supplied digests with
  `candidate_identity.status` and `candidate_identity_status` set to `BOUND` and
  `candidate_identity.authenticated: false`. `BOUND` means digests are recorded,
  not that release signatures were verified. Digests are operator-supplied
  unless `--verify-local-git` is passed, which requires `<tag>^{commit}` and
  `<tag>^{tree}` to equal `--source-sha` and `--tree-sha`. Tags `v0.4.0*` (all
  `v0.4.0` prereleases and `v0.4.0` itself), `v0.4.1-rc.1`, and `v0.4.1-rc.2` are
  refused. Tags and hex digests use full-string lowercase matching (trailing
  newlines are rejected) and all-zero digests are refused.
- **Exact `candidate_identity.note` grammar:** the string must be exactly
  `tree_sha=<40 lowercase hex>; manifest_sha256=<64 lowercase hex>` with an
  optional suffix `; candidate_bundle_signature_sha256=<64 lowercase hex>` and
  nothing else (parsed by anchored fullmatch plus canonical string rebuild, so
  prefixes, suffixes, reordering, or duplicate fields are rejected). Tree and
  manifest digests are validated as non-zero hex.

Evidence items have exact shape
`{"path": "<relative POSIX path>", "sha256": "<64 lowercase hex>"}` and every
entry is validated on every non-`NOT_RUN` check (`NOT_RUN` checks must have
`evidence: []`). `..` traversal, `.` segments, absolute paths, backslashes,
NULs, symlinks, and any reference to RC1/RC2 matrix filenames, sha256 digests,
or JSON files shaped like acceptance matrices (`checks` +
`candidate_identity`) are rejected — including renamed or copied historical
matrices. With `--evidence-root`, each referenced file is re-hashed; without it,
only format/consistency rules that do not need file bytes are checked.

### Status mapping and evidence-root requirement

| Top-level `status` | Required check combination | Flags required |
| --- | --- | --- |
| `NOT_RUN` | all 16 checks `NOT_RUN` | auth=false, owner_go=false |
| `FAIL` | at least one check `FAIL` | auth=false, owner_go=false |
| `BLOCKED` | no `FAIL`, not all `NOT_RUN`, and at least one `BLOCKED`/`NOT_RUN` | auth=false, owner_go=false |
| `PASS` | all 16 checks `PASS` (bidirectional: all 16 `PASS` also forces top `PASS`) | auth=true; owner_go optional |

`authenticated_release_acceptance_passed: true` is accepted only when top-level
`status` is `PASS` and all 16 checks (including check 1 release authentication
with evidence) are `PASS`. `--evidence-root` is **required** (hard failure)
whenever any check is `PASS`, top-level status is `PASS`, or the auth or owner
flag is `true`. Without `--evidence-root`, `verify` can only succeed on matrices
with zero `PASS` checks, no `PASS` claims, and both flags false, and prints a
structural-only scope note to stderr.

### Owner-GO record schema

`owner_go_recorded: true` additionally requires `status == "PASS"`,
`authenticated_release_acceptance_passed == true`, and CLI flags
`--owner-go-record PATH --owner-go-sha256 HEX64`. `PATH` must be a regular,
non-symlink, non-empty file located inside the resolved `--evidence-root`, its
sha256 must equal `--owner-go-sha256` (and not the empty-file digest), and its
bytes must parse as a JSON object with **exactly** these five keys and values
bound to the matrix:

```json
{
  "decision": "GO",
  "tag": "<candidate tag>",
  "source_sha": "<bound 40-hex source_sha>",
  "artifact_sha256": "<bound 64-hex artifact_sha256>",
  "manifest_sha256": "<bound 64-hex manifest_sha256>"
}
```

`decision` must be the string `"GO"`; `tag`, `source_sha`, `artifact_sha256`, and
`manifest_sha256` must exactly equal the matrix's bound tag, identity
`source_sha`, identity `artifact_sha256`, and the `manifest_sha256` parsed from
`candidate_identity.note`.

### Verification boundary

```sh
# Campaign-time generation (NOT_RUN starter; parent directory must exist):
python3 tests/ea-qualification/build-candidate-acceptance-matrix.py generate \
  --output /absolute/path/to/campaign/acceptance-matrix-rc3.json \
  --tag v0.4.1-rc.3 \
  --source-sha <40-lowercase-hex-commit> \
  --tree-sha <40-lowercase-hex-tree> \
  --artifact-sha256 <64-lowercase-hex> \
  --installer-sha256 <64-lowercase-hex> \
  --manifest-sha256 <64-lowercase-hex> \
  --verify-local-git

# Verify structure, state consistency, binding, and re-hash evidence files:
python3 tests/ea-qualification/build-candidate-acceptance-matrix.py verify \
  --matrix /absolute/path/to/campaign/acceptance-matrix-rc3.json \
  --expect-tag v0.4.1-rc.3 \
  --evidence-root /absolute/path/to/campaign
```

`verify` verifies schema, state-machine consistency, candidate binding, and
file digest presence/consistency — it **cannot** prove an external test's
assertion truth by itself. Final release GO still requires campaign evidence
review, protected CI, and owner GO.

Do not commit a static `acceptance-matrix-rc3.json` before a real campaign and
candidate digests exist, and never commit a matrix marked `PASS` without real,
hashed evidence artifacts. Fresh campaign starters belong in the campaign
evidence directory (or an explicitly reviewed candidate-bound commit).

## Candidate IaC witness (issue #1437)

`run-candidate-iac-witness.sh` (`preflight` / `run`) binds a P13.7 real-host
OpenTofu IaC run to exact candidate identity digests and exact release-bundle
binary bytes. Independent verification of a produced witness (also tested in
`test-candidate-iac-witness.sh`) is:

```sh
python3 scripts/validate_iac_candidate_witness.py /abs/evidence-dir/candidate-iac-witness.json --bundle-dir /abs/extracted-bundle
```

Validator exit `0` proves schema, byte-to-pin bundle/manifest consistency
(re-hashing `manifest.json`, `packaging/get-o3k.sh`, the three binaries, and
`SHA256SUMS` itself when `--bundle-dir` is given), inner evidence hash binding,
and `validate_p13_7_evidence.py` subprocess PASS. It does **not** prove
external release authenticity: candidate `artifact_sha256` and `manifest_sha256`
pins **MUST** come from externally authenticated signed `release-digests.txt`
or protected release metadata, never from inside the same untrusted local
bundle being tested. By default validator exit is `2` on any `result=FAIL`
record (use `--allow-failed-record` only for forensic inspection of a
consistent, tamper-checked FAIL record).

Key semantics and honesty boundaries:

- **Bundle checks and signatures:** `release_bundle.bundle_verifier_full_mode:
  true` means `packaging/verify-release-bundle.sh` `full` mode passed — that is
  layout, `SHA256SUMS`, executable, A10/fault-injection string, and glibc floor
  checks only, not signature verification.
  `release_bundle.release_signature_verified` is always `false`.
- **Mandatory manifest chain:** `manifest.json` must exist and satisfy
  `sha256(manifest.json) == manifest_sha256` (plus its `SHA256SUMS` entry),
  `source_commit == source_sha`, `source_tree == tree_sha`, `version` = tag
  without its single leading `v`, `installer_sha256 == installer_sha256`, and
  `sha256(packaging/get-o3k.sh) == installer_sha256`. When
  `release_artifact_sha256` is present in `manifest.json` it must equal
  `artifact_sha256`; `run` additionally requires that key present
  (`release_bundle.artifact_pin_in_manifest: true`) while `preflight` can
  report a dev manifest with `artifact_pin_in_manifest: false`. Inner evidence
  `tested_runtime_head_sha` is echoed from `P13_7_TESTED_RUNTIME_HEAD` by the
  harness (`tested_runtime_head_is_self_reported: true`); the real link is the
  manifest + `SHA256SUMS` + direct binary hashes.
- **Binary mapping and posture:** `bin/o3kd`, `bin/o3k-network`,
  `bin/o3k-compute` are passed via `O3K_P13_O3KD`, `O3K_P13_NETWORK_BIN`,
  `O3K_P13_COMPUTE_BIN` (never `target/debug`) and hashed pre/post run.
  `runtime_posture` is `p13-harness-spawned-daemons-from-verified-bundle-binaries`:
  the harness spawns its own root daemons, disposable PostgreSQL DB, LVM pool,
  and network namespaces on test ports (no separate `o3k-storage` daemon, not
  systemd EA services), so `not_spec_0052_evidence` is `true`. Harness logs are
  redacted of PostgreSQL URI passwords and `password=`/`token=` values before
  being saved as `harness-stdout.log` / `harness-stderr.log` and bound in
  `evidence_files`.
- **Engines:** OpenTofu 1.12.6 with unmodified provider 3.4.0 is the only engine
  P13.7 executes. `engines.terraform` is **always** `"NOT_RUN"` with reason
  `"P13.7 harness executes OpenTofu 1.12.6 only"`; hand-supplied Terraform
  evidence flags are removed and rejected. Any Terraform compatibility claim
  requires separate future harness evidence.
- **Contract scope metadata (not a parity claim):** scope fields
  `contract_non_unverified_resources`, `contract_provider_unverified_resources`,
  and `provider_evidence_tiers` are derived directly from
  `contracts/iac-openstack-profile-v1.yaml` (`provider_evidence`), with
  `scope_source: "contracts/iac-openstack-profile-v1.yaml provider_evidence"`.
  The 9 non-unverified entries span three distinct tiers, never one flat
  "verified" label: 2 data sources with `provider-verified`, 5 managed
  resources with bounded `provider-lifecycle-verified (bounded P13.2A/B/C/D
  subset)` (grouped under `provider-lifecycle-verified (bounded P13.2 subset)`
  in `provider_evidence_tiers`), and 2 volume resources with
  `bounded-provider-lifecycle-verified`. The other 5 network resources carry
  `provider-unverified` (`route_evidence: missing`) in the contract **even
  though the P13.7 OpenTofu graph exercises them**; this contract-vs-P13.7
  discrepancy is a contract-metadata follow-up for owner/evidence review (the
  contract YAML is intentionally unchanged here).
- **Execution gate:** candidate IaC witness status is `NOT_RUN` until executed
  on a real root KVM host against a real release bundle with externally pinned
  signed digests. Mock contract tests run in `tests/packaging-safety.sh`.

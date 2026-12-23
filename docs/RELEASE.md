# Release verification

## Early Access release policy

The owner-directed target is `v0.4.1 — Early Access`, governed by
[ADR-0191](adr/ADR-0191-owner-directed-early-access-adoption-and-installation-trust.md)
and [SPEC-0052](specs/SPEC-0052-early-access-profile-and-acceptance.md). The
merged runtime and installer implement installation-local EA trust.
`v0.4.1-rc.N` artifacts are qualification-only prereleases, not advertised
customer releases. The final artifact is not publishable until all SPEC-0052
§8 checks pass against that exact artifact and the owner records GO through
the protected release process. ADR-0196 removes the separate independent
security-review prerequisite for this EA profile; it does not waive protected
review, technical security checks, exact-artifact evidence, or owner GO.

The protected workflow selects the authenticated
`early-access-v1` / `installation-local` tuple for EA candidate and final tags
without requiring the historical C1 signing key. The historical C1 release
path and immutable v0.4.0 remain unchanged. The command in SPEC-0052 is a
target URL only until final acceptance and owner GO. RC installation is
restricted to isolated qualification hosts and is not customer deployment
authorization. The `v0.4.1` tag workflow creates a signed draft release first.
Qualify those exact draft assets and record the archive digest in the owner GO
marker. The protected `Promote qualified O3K Early Access release` workflow
then verifies the staged signature, provenance, digest, owner evidence, and
`ea-final-go` label before publishing the existing draft assets. Promotion
does not rebuild or replace them.

### Release-gate scope boundary

`packaging/release-gate.sh` remains the historical `v0.2.0-alpha.1`
libvirt-alpha candidate evidence and approval gate. It consumes exact candidate
E2E, clean Ubuntu/Debian install, recovery, benchmark, human-review,
documentation-verification, and candidate-evidence-manifest artifacts and
rejects missing, malformed, stale, reused, or mismatched candidate evidence.
It is not the Early Access qualification or promotion gate: it is not wired
into the `v0.4.1-rc.N` or `v0.4.1` release workflow and is not required before
publishing an Early Access qualification candidate or staging the final draft.
The historical libvirt-alpha release-gate wiring is not claimed to be
complete.

For the Early Access path, `v0.4.1-rc.N` tags publish immutable
qualification-only prereleases, and qualification evidence is collected
against those published immutable rc artifacts. The `v0.4.1` tag workflow
stages a signed draft release; final publication is gated by the protected
`promote-ea-release.yml` workflow and `packaging/promote-ea-release.sh`, which
verify the staged signature/provenance, archive digest, owner GO marker,
`ea-final-go` label, owner-authored evidence comment, and exact draft asset
snapshot per ADR-0191 and SPEC-0052 before publishing the existing draft
without rebuilding it.

Claim/profile/version/manifest drift remains fail-closed in
`packaging/make-release.sh` plus `scripts/validate-profile-state.py` before
build, and same-commit release documentation verification plus bundle and
signature self-verification still precede publication. Those pre-publication
checks validate the staged artifact and governed claims; they are distinct from
exact-artifact qualification evidence, which is collected against the published
immutable rc or staged draft assets and recorded before promotion.

Release bundles are built by `packaging/make-release.sh [version] [profile]`.
The bundle contains `o3kd`, optionally `o3k-compute` for the libvirt profile,
an SPDX 2.3 SBOM, a manifest, and `SHA256SUMS`. The SBOM
and manifest record the source commit and workflow name; local path sources are
represented as `NOASSERTION` so private filesystem paths are not published.

## Release documentation verification

The protected release workflow runs the repository documentation checks on a
clean checkout at the release source commit and records the declared result
before building or publishing artifacts. After the tag/source-identity check,
it installs the pinned hashed site requirements into an isolated environment
and runs:

```bash
"$venv/bin/python" scripts/docs/verify-release-docs.py \
  --python "$venv/bin/python" \
  --source-commit "$RELEASE_SHA" \
  --output target/release-documentation-verification.json
```

`verify-release-docs.py` resolves the checkout `HEAD`, requires any supplied
`--source-commit` to match that exact commit (the release workflow always
supplies `RELEASE_SHA`; a malformed or different value fails closed), requires
`git status --porcelain` to be empty before and after the checks, and fails if
`HEAD` changes while they run. The output path must be outside the checkout or
an ignored, untracked file under `target/`, must be free of symlink components,
and is replaced atomically. The helper reuses the existing checks:
`scripts/docs/generate-exports.py --check`,
`scripts/check-markdown-links.py --root <root>`,
`scripts/docs/check-site.py --self-test`, and `bash tests/docs-site.sh`. It
writes a deterministic JSON record with
`artifact_type: "release-documentation-verification"`, `schema_version: 1`, the
declared `source_commit`, fixed check statuses, `status` (`passed` only when
all four checks pass), and `site_deployed: false`. No timestamp, host path, or
console output is recorded. The record is local release evidence; it is not
uploaded as a new release asset, and this step neither deploys nor claims a
published documentation site.

`packaging/release-gate.sh` requires this record through `--documentation`
(see [Release evidence schema](release-evidence-schema.md)). Missing,
malformed, failed, reused, or source-commit-mismatched documentation
verification blocks gate readiness, and the compact `documentation` record is
bound into `release-evidence.json` for the declared source commit. The gate
validates the record's declared type/schema/status/source-commit/check fields;
it does not rerun the documentation checks or authenticate the record's origin.
The record therefore reports the verification helper's result at that commit;
it does not by itself prove documentation consistency, a deployed site,
release qualification, or support.

## Build baseline

Release binaries are built on the **Debian 12 (bookworm, glibc 2.36) baseline**
so the same artifacts execute on both advertised targets: Ubuntu 24.04 and
Debian 12. A binary built on a newer baseline (for example Ubuntu 24.04's
glibc 2.39) requires `GLIBC_2.38`/`GLIBC_2.39` symbols (`__isoc23_sscanf`,
`pidfd_getpid`, `pidfd_spawnp`) and fails at exec on Debian 12 with
`version 'GLIBC_2.38' not found` (see
`target/real-host-workflow-artifacts/clean-debian/defect-5-glibc-abi.md`).

```bash
bash scripts/build-release-binaries-debian12.sh        # builds in a disposable bookworm rootfs
O3K_RELEASE_BINARIES_DIR=target/release-debian12 \
  packaging/make-release.sh 0.2.0-alpha.2 libvirt
```

The script installs the `rust-toolchain.toml` toolchain with rustup inside the
rootfs, builds `o3kd` and `o3k-compute-bin --features libvirt` with
`cargo build --release --locked`, and records sha256, a glibc-floor proof, and
build provenance in the output directory. `make-release.sh` runs
`packaging/check-glibc-baseline.sh` on the binaries it packages, and
`packaging/verify-release-bundle.sh` re-checks the glibc floor on the finished
bundle, so a binary above the 2.36 baseline blocks the release with a message
naming the offending version and the fix. The check is runnable standalone:
`bash packaging/check-glibc-baseline.sh bin/o3kd`.

Build and verify a candidate locally:

```bash
SOURCE_DATE_EPOCH=$(git show -s --format=%ct HEAD) packaging/make-release.sh 0.2.0-alpha.2 fake
cd dist/o3k-0.2.0-alpha.2
sha256sum --check SHA256SUMS
python3 -m json.tool sbom.spdx.json >/dev/null
# Also checks that SHA256SUMS covers exactly every regular bundle file.
bash packaging/verify-release-bundle.sh .
```

`verify-release-bundle.sh` fails closed on a checksum mismatch, an unlisted or
missing regular file, duplicate or escaping checksum paths, and symlinks in the
bundle. `packaging/make-release.sh` runs this verification after creating the
manifest and checksum file; it does not authenticate the bundle or replace
artifact signing.

## Release manifest

`make-release.sh` writes `dist/o3k-<version>/manifest.json` with these fields:

- `version` — the release version (no `v` prefix);
- `profile` — `fake` or `libvirt`;
- `source_commit`, `source_tree`, `workflow` — build provenance. `source_tree`
  binds the exact Git tree to source-bound development admission statements;
  consumers that authorize installation must compare both source identities
  against the signed statement before making host changes;
- `installer_sha256`, `installer_asset` — the `install.sh` release asset
  record (see below);
- `schema_version` — the maximum numeric migration prefix under
  `crates/o3k-store/migrations/` at build time (e.g. `0017_placement.sql` →
  `"17"`). Computed by `make-release.sh`; a build fails closed when the
  migration directory is empty or any file name lacks a numeric prefix. This
  is the single migration authority: the upgrade engine compares the
  installed schema version against this value without embedding any
  migration SQL;
- `upgrade_from.min_version` — the oldest installed release this build
  supports upgrading from. Taken verbatim from the `O3K_UPGRADE_FROM_MIN_VERSION`
  environment variable (with or without a leading `v`); it is deliberately
  **not** hardcoded, so a release build fails with an explicit instruction
  when the operator has not named the previous published release:

  ```bash
  O3K_UPGRADE_FROM_MIN_VERSION=v0.3.0-alpha.1 \
    packaging/make-release.sh 0.4.0-rc.5 libvirt
  ```

- `installation_security_profile`, `installation_authority` — present only
  for Early Access, identifying `early-access-v1` and `installation-local`.
- `installation_policy_format`, `installation_policy_path`,
  `installation_policy_authority` — the C1 installation-policy authority
  block (SPEC-0050 section 7.2, issue #1225). Present only when the build
  sets `O3K_C1_INSTALLATION_POLICY_ENABLED=1` together with
  `O3K_C1_INSTALLATION_POLICY_KEY_ID` and
  `O3K_C1_INSTALLATION_POLICY_PUBLIC_KEY` (64 lowercase hex chars); the
  builder validates both and fails closed on a missing or malformed value.
  Only **public** key material enters the build: the signing key stays in
  offline custody and never touches CI or the repository. The protected
  historical C1 releases source the public key from variables on the
  approval-gated `release` environment. EA releases explicitly disable C1 and
  use installation-local trust. A C1-bearing
  release can only be installed through the offline signing ceremony (see
  `docs/operator/C1_OFFLINE_SIGNING_CEREMONY.md`); the packaged-path
  startup guard denies service startup until authenticated policy, state,
  and trust documents are provisioned.

The fields are backward-compatible additions: `verify-release-bundle.sh`
accepts bundles with or without them, and older bundle readers ignore unknown
fields.

## install.sh release asset

The one-line installer is a first-class GitHub Release asset named exactly
`install.sh`, exported byte-for-byte from the single installer source
`packaging/get-o3k.sh` (mode 0755) by `packaging/make-release.sh`. Two drift
gates make a second edited copy impossible to miss:

- `make-release.sh` runs `cmp packaging/get-o3k.sh dist/install.sh` right
  after the export and aborts on any mismatch, then records the SHA-256 in
  the bundle manifest as `installer_sha256` (with
  `installer_asset: "install.sh"`);
- `packaging/make-release-archive.sh` re-checks that `dist/install.sh` is
  byte-identical to `packaging/get-o3k.sh` before archiving (aborts on
  drift) and prints its SHA-256.

`install.sh` sits next to the bundle directory in `dist/` — it is a release
asset, not a bundle file, so it is deliberately absent from the bundle
`SHA256SUMS`. The published GitHub Release assets are exactly:
`install.sh`, `o3k-<version>-linux-x86_64.tar.gz`, its `.sha256`, and the
provenance material below (`release-digests.txt`, `provenance.json`, and the
Sigstore bundle). The bundle itself — `o3kd`, `o3k`,
`o3k-compute`, `o3k-network` (libvirt profile), `SHA256SUMS`,
`sbom.spdx.json`, `manifest.json`, packaging, docs, and examples — travels
inside the tarball and is integrity-verified after extraction.

The project does not claim SLSA compliance. Historical releases through the
v1 contract carry Ed25519 provenance generated by
`packaging/make-provenance.sh`: `release-digests.txt`, `release-digests.sig`,
`provenance.json`, and `release-verify.pub`. The historical public key is
permanently retained at `packaging/trust/o3k-release-ed25519-legacy.pub` and
remains independently verifiable:

```bash
openssl pkeyutl -verify -pubin -inkey release-verify.pub -rawin \
  -in release-digests.txt -sigfile release-digests.sig
```

Releases governed by `contracts/release-bundle-v2.yaml` (starting with
`v0.4.0-rc.9`) use the one canonical protected workflow
`.github/workflows/release.yml`. It runs from an exact protected release tag,
requires the `release` Environment approval, and uses GitHub OIDC with no
long-lived signing key. The workflow signs the release-level digest manifest
with the pinned Cosign release and publishes the Sigstore bundle:

```bash
cosign verify-blob \
  --bundle release-digests.sigstore.json \
  --certificate-identity \
  'https://github.com/o3kio/o3k/.github/workflows/release.yml@refs/tags/v0.4.0-rc.9' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  release-digests.txt
```

The verifier requires the exact repository, workflow path, release tag,
issuer, and transparency proof. It rejects another repository, workflow,
branch, issuer, modified digest manifest, or missing bundle. A release must not be described as signed merely because it contains checksums: checksums are integrity, not authenticity, and an artifact is never signed merely because it contains checksums. The application/browser OIDC authority (Keycloak in the PP.4 TestLab) is separate from GitHub's release-workload OIDC.

The public installer performs this verification before downloading or
extracting the archive. Its embedded consumer verifier uses the supported
Ubuntu/Debian OpenSSL and Python runtimes plus pinned Fulcio and Rekor trust
material; it never downloads Cosign or executes archive content to obtain a
verifier. Only after the signed `release-digests.txt` is accepted does it read
the archive digest. The `.sha256` asset remains convenience integrity data,
not the v2 authenticity root. `provenance.json` is generated before the
digest manifest and is included in that signed manifest, avoiding a circular
self-digest.

The historical libvirt-alpha candidate gate requires
`packaging/release-gate.sh` (see the scope boundary above) to report
`status: ready` from real E2E, recovery, clean Ubuntu/Debian installation,
and benchmark artifacts. The invocation must supply `--source-commit`,
`--candidate-evidence-manifest`, `--human-review`, and `--documentation`; the
manifest must be generated for the exact candidate and bind every machine
artifact to the candidate binaries and bundle. The human review is checked
with `validate-human-review.sh --require-approved` and its `reviewed_commit`
must match the source commit. The documentation record must report
`status: passed` with all required checks passed and the same `source_commit`
and `site_deployed: false`; missing, failed, reused, or mismatched evidence
blocks the gate. This check records declared documentation/review results; it
does not create or authenticate a human review, rerun or authenticate the
documentation checks, or deploy a documentation site.

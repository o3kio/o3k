#!/usr/bin/env bash
# make-release.sh — build the verified release bundle (dist/o3k-<version>/) and
# export the one-line installer as the dist/install.sh GitHub Release asset.
#
# Usage: packaging/make-release.sh [VERSION] [PROFILE=fake]
# Early Access: O3K_INSTALLATION_SECURITY_PROFILE=early-access-v1 \
#   O3K_PRODUCT_PROFILE_ID=o3k-early-access-v1 packaging/make-release.sh 0.4.1-rc.2 libvirt
#
# Release asset contract for the GitHub Release (see docs/RELEASE.md):
#   dist/install.sh                            byte-identical export of
#                                              packaging/get-o3k.sh (0755,
#                                              drift-gated by cmp, SHA-256
#                                              recorded in the bundle
#                                              manifest.json installer_sha256)
#   dist/o3k-<version>-linux-x86_64.tar.gz     produced by
#   dist/o3k-<version>-linux-x86_64.tar.gz.sha256
#                                              packaging/make-release-archive.sh
#   plus o3kd, o3k-compute, SHA256SUMS, sbom.spdx.json, and manifest.json
#   from the bundle and the baseline build. The manifest declares
#   schema_version (max migration prefix from crates/o3k-store/migrations/)
#   and upgrade_from.min_version (from O3K_UPGRADE_FROM_MIN_VERSION; the
#   release operator must name the previous published release explicitly).
set -Eeuo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="${1:-$(sed -n 's/^version = "\([^"]*\)"/\1/p' "$ROOT_DIR/Cargo.toml" | head -1)}"
PROFILE="${2:-fake}"
INSTALLATION_SECURITY_PROFILE="${O3K_INSTALLATION_SECURITY_PROFILE:-}"
VERSION_RE='^[0-9]+(\.[0-9]+){1,2}(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$'
if [[ ! "$VERSION" =~ $VERSION_RE ]]; then
  echo "version must be a numeric release version with an optional prerelease suffix" >&2
  exit 2
fi
[[ "$PROFILE" == fake || "$PROFILE" == libvirt ]] || { echo "profile must be fake or libvirt" >&2; exit 2; }
if [[ -n "$(git -C "$ROOT_DIR" status --porcelain --untracked-files=all)" ]]; then
  echo "release source tree must be clean before packaging" >&2
  exit 2
fi
# Release generation fails closed on claim/profile drift using the same #433
# validator that runs in CI, before any build or output mutation.
python3 "$ROOT_DIR/scripts/validate-profile-state.py" --root "$ROOT_DIR"
# schema_version: the maximum numeric migration prefix under
# crates/o3k-store/migrations/ at build time (e.g. 0017_placement.sql -> 17).
# This is the single migration authority: the release declares the schema
# version its embedded migrator converges to, so the upgrade engine can verify
# a post-start migration without embedding any migration SQL. Fail the build
# when the directory is empty or any file name lacks a numeric prefix.
MIGRATIONS_DIR="$ROOT_DIR/crates/o3k-store/migrations"
SCHEMA_VERSION=""
MIGRATION_COUNT=0
for migration in "$MIGRATIONS_DIR"/*.sql; do
  [[ -f "$migration" ]] || continue
  MIGRATION_COUNT=$((MIGRATION_COUNT + 1))
  base="${migration##*/}"
  case "$base" in
    [0-9]*_*.sql) prefix="${base%%_*}" ;;
    *) echo "release migration file name has no numeric prefix: $base" >&2; exit 1 ;;
  esac
  case "$prefix" in
    ''|*[!0-9]*) echo "release migration prefix is not numeric: $base" >&2; exit 1 ;;
  esac
  if [[ -z "$SCHEMA_VERSION" || "$((10#$prefix))" -gt "$SCHEMA_VERSION" ]]; then
    SCHEMA_VERSION="$((10#$prefix))"
  fi
done
[[ "$MIGRATION_COUNT" -gt 0 ]] || { echo "release migration directory is empty: $MIGRATIONS_DIR" >&2; exit 1; }
# upgrade_from.min_version: the oldest installed release this build supports
# upgrading from. It is deliberately NOT hardcoded — the release operator must
# name the previous published release explicitly (see docs/RELEASE.md).
UPGRADE_FROM_MIN_VERSION="${O3K_UPGRADE_FROM_MIN_VERSION:-}"
if [[ -z "$UPGRADE_FROM_MIN_VERSION" ]]; then
  echo "O3K_UPGRADE_FROM_MIN_VERSION is unset: set it to the previous published release version" >&2
  echo "  e.g. O3K_UPGRADE_FROM_MIN_VERSION=v0.3.0-alpha.1 packaging/make-release.sh 0.4.0-rc.3 libvirt" >&2
  exit 1
fi
UPGRADE_FROM_VERSION_NO_V="${UPGRADE_FROM_MIN_VERSION#v}"
[[ "$UPGRADE_FROM_VERSION_NO_V" =~ $VERSION_RE ]] \
  || { echo "upgrade_from.min_version must be a published release version: $UPGRADE_FROM_MIN_VERSION" >&2; exit 2; }
# The one-line installer is intentionally pinned to its own immutable release.
# Fail before building anything when a version-bump commit forgot to update the
# baked pin; otherwise a published asset can silently fetch a different
# release (as the first keyless candidate demonstrated).
INSTALLER_PIN="$(sed -n 's/^O3K_INSTALLER_VERSION="\(v[^\"]*\)"$/\1/p' "$ROOT_DIR/packaging/get-o3k.sh")"
[[ "$INSTALLER_PIN" == "v$VERSION" ]] || {
  echo "packaging/get-o3k.sh is pinned to $INSTALLER_PIN, expected v$VERSION" >&2
  echo "update O3K_INSTALLER_VERSION in the release source before packaging" >&2
  exit 2
}
DIST_ROOT="${O3K_RELEASE_DIST_DIR:-$ROOT_DIR/dist}"
if [[ -L "$DIST_ROOT" || ( -e "$DIST_ROOT" && ! -d "$DIST_ROOT" ) ]]; then
  echo "release dist root must be a real directory, not a symlink or special file" >&2
  exit 2
fi
mkdir -p -- "$DIST_ROOT"
OUT_DIR="$DIST_ROOT/o3k-$VERSION"

# Release binaries must execute on every advertised target (Ubuntu 24.04 and
# Debian 12). They are built on the Debian 12 (bookworm, glibc 2.36) baseline
# with scripts/build-release-binaries-debian12.sh and handed in through
# O3K_RELEASE_BINARIES_DIR; building on a newer baseline (e.g. Ubuntu 24.04)
# produces binaries that fail at exec on Debian 12 and is rejected here by the
# glibc floor check.
BINARIES_DIR="${O3K_RELEASE_BINARIES_DIR:-}"
if [[ -n "$BINARIES_DIR" ]]; then
  [[ -f "$BINARIES_DIR/o3kd" ]] || { echo "baseline binary is missing: $BINARIES_DIR/o3kd" >&2; exit 2; }
  bash "$ROOT_DIR/packaging/check-glibc-baseline.sh" "$BINARIES_DIR/o3kd"
  [[ -f "$BINARIES_DIR/o3k" ]] || { echo "baseline binary is missing: $BINARIES_DIR/o3k" >&2; exit 2; }
  bash "$ROOT_DIR/packaging/check-glibc-baseline.sh" "$BINARIES_DIR/o3k"
  if [[ "$PROFILE" == libvirt ]]; then
    [[ -f "$BINARIES_DIR/o3k-compute" ]] || { echo "baseline binary is missing: $BINARIES_DIR/o3k-compute" >&2; exit 2; }
    bash "$ROOT_DIR/packaging/check-glibc-baseline.sh" "$BINARIES_DIR/o3k-compute"
    # The network execution agent ships in every libvirt-profile bundle for
    # the o3k-small-edge-v1 boundary (PP.1 resolution of the PP.0 gap).
    [[ -f "$BINARIES_DIR/o3k-network" ]] || { echo "baseline binary is missing: $BINARIES_DIR/o3k-network" >&2; exit 2; }
    bash "$ROOT_DIR/packaging/check-glibc-baseline.sh" "$BINARIES_DIR/o3k-network"
    [[ -f "$BINARIES_DIR/o3k-enrollment-issuer" ]] || { echo "baseline binary is missing: $BINARIES_DIR/o3k-enrollment-issuer" >&2; exit 2; }
    bash "$ROOT_DIR/packaging/check-glibc-baseline.sh" "$BINARIES_DIR/o3k-enrollment-issuer"
    if [[ "${O3K_PRODUCT_PROFILE_ID:-}" == "o3k-early-access-v1" ]]; then
      [[ -f "$BINARIES_DIR/o3k-storage" ]] || { echo "EA baseline binary is missing: $BINARIES_DIR/o3k-storage" >&2; exit 2; }
      bash "$ROOT_DIR/packaging/check-glibc-baseline.sh" "$BINARIES_DIR/o3k-storage"
      [[ -f "$BINARIES_DIR/o3k-enrollment-issuer" ]] || { echo "EA baseline binary is missing: $BINARIES_DIR/o3k-enrollment-issuer" >&2; exit 2; }
      bash "$ROOT_DIR/packaging/check-glibc-baseline.sh" "$BINARIES_DIR/o3k-enrollment-issuer"
    fi
  fi
else
  cargo build --release --manifest-path "$ROOT_DIR/Cargo.toml" --bin o3kd
  bash "$ROOT_DIR/packaging/check-glibc-baseline.sh" "$ROOT_DIR/target/release/o3kd"
  cargo build --release --manifest-path "$ROOT_DIR/Cargo.toml" --bin o3k
  bash "$ROOT_DIR/packaging/check-glibc-baseline.sh" "$ROOT_DIR/target/release/o3k"
  if [[ "$PROFILE" == libvirt ]]; then
    cargo build --release --manifest-path "$ROOT_DIR/Cargo.toml" --features libvirt --bin o3k-compute-bin
    bash "$ROOT_DIR/packaging/check-glibc-baseline.sh" "$ROOT_DIR/target/release/o3k-compute-bin"
    cargo build --release --manifest-path "$ROOT_DIR/Cargo.toml" --bin o3k-network-bin
    bash "$ROOT_DIR/packaging/check-glibc-baseline.sh" "$ROOT_DIR/target/release/o3k-network-bin"
  fi
fi
rm -rf -- "$OUT_DIR"
mkdir -p "$OUT_DIR/bin" "$OUT_DIR/packaging" "$OUT_DIR/scripts" "$OUT_DIR/contracts" "$OUT_DIR/docs" "$OUT_DIR/examples"
if [[ -n "$BINARIES_DIR" ]]; then
  install -m 0755 "$BINARIES_DIR/o3kd" "$OUT_DIR/bin/o3kd"
  install -m 0755 "$BINARIES_DIR/o3k" "$OUT_DIR/bin/o3k"
  if [[ "$PROFILE" == libvirt ]]; then
    install -m 0755 "$BINARIES_DIR/o3k-compute" "$OUT_DIR/bin/o3k-compute"
    install -m 0755 "$BINARIES_DIR/o3k-network" "$OUT_DIR/bin/o3k-network"
    install -m 0755 "$BINARIES_DIR/o3k-enrollment-issuer" "$OUT_DIR/bin/o3k-enrollment-issuer"
    if [[ "${O3K_PRODUCT_PROFILE_ID:-}" == "o3k-early-access-v1" ]]; then install -m 0755 "$BINARIES_DIR/o3k-storage" "$OUT_DIR/bin/o3k-storage"; fi
    if [[ "${O3K_PRODUCT_PROFILE_ID:-}" == "o3k-early-access-v1" ]]; then install -m 0755 "$BINARIES_DIR/o3k-enrollment-issuer" "$OUT_DIR/bin/o3k-enrollment-issuer"; fi
  fi
else
  install -m 0755 "$ROOT_DIR/target/release/o3kd" "$OUT_DIR/bin/o3kd"
  install -m 0755 "$ROOT_DIR/target/release/o3k" "$OUT_DIR/bin/o3k"
  if [[ "$PROFILE" == libvirt ]]; then
    install -m 0755 "$ROOT_DIR/target/release/o3k-compute-bin" "$OUT_DIR/bin/o3k-compute"
    install -m 0755 "$ROOT_DIR/target/release/o3k-network-bin" "$OUT_DIR/bin/o3k-network"
    if [[ "${O3K_PRODUCT_PROFILE_ID:-}" == "o3k-early-access-v1" ]]; then
      cargo build --release --manifest-path "$ROOT_DIR/Cargo.toml" --bin o3k-storage-bin
      bash "$ROOT_DIR/packaging/check-glibc-baseline.sh" "$ROOT_DIR/target/release/o3k-storage-bin"
      install -m 0755 "$ROOT_DIR/target/release/o3k-storage-bin" "$OUT_DIR/bin/o3k-storage"
    fi
    if [[ "${O3K_PRODUCT_PROFILE_ID:-}" == "o3k-early-access-v1" ]]; then cargo build --release --manifest-path "$ROOT_DIR/Cargo.toml" --bin o3k-enrollment-issuer; install -m 0755 "$ROOT_DIR/target/release/o3k-enrollment-issuer" "$OUT_DIR/bin/o3k-enrollment-issuer"; fi
  fi
fi
# The release artifact must never contain debug-only A10.1 publication
# commands or O3K_TEST_* fault-injection hooks, including when prebuilt binaries
# are supplied by the release job.
release_binaries=()
while IFS= read -r -d '' binary; do
  release_binaries+=("$binary")
done < <(find "$OUT_DIR/bin" -maxdepth 1 -type f -perm /111 -print0 | sort -z)
bash "$ROOT_DIR/packaging/check-a10-publisher-disabled.sh" "$OUT_DIR/bin/o3k" "${release_binaries[@]}"
bash "$ROOT_DIR/packaging/check-fault-injection-disabled.sh" "${release_binaries[@]}"
# get-o3k.sh and channels.yaml ship in the bundle so a pinned/self-hosted
# release is self-describing (the wrapper and its advisory channel table
# travel with the artifacts they download; the wrapper itself never consults
cp "$ROOT_DIR/packaging/installer-transaction.sh" "$ROOT_DIR/packaging/o3k-storage-disposable-rebuild.sh" "$OUT_DIR/packaging/"
# the channel table).
cp "$ROOT_DIR/packaging/o3kd.service" "$ROOT_DIR/packaging/o3k-storage.service" "$ROOT_DIR/packaging/o3k-enrollment-issuer@.service" "$ROOT_DIR/packaging/o3k-enrollment-issuer.socket" "$ROOT_DIR/packaging/install.sh" "$ROOT_DIR/packaging/ea-storage-admission.sh" "$ROOT_DIR/packaging/remote-compute-enrollment.sh" "$ROOT_DIR/packaging/reset.sh" "$ROOT_DIR/packaging/uninstall.sh" "$ROOT_DIR/packaging/diagnose.sh" "$ROOT_DIR/packaging/preflight.sh" "$ROOT_DIR/packaging/ea-preflight.sh" "$ROOT_DIR/packaging/bootstrap-certs.sh" "$ROOT_DIR/packaging/bootstrap-testlab.sh" "$ROOT_DIR/packaging/get-o3k.sh" "$ROOT_DIR/packaging/o3k-araf-demo.sh" "$ROOT_DIR/packaging/channels.yaml" "$ROOT_DIR/packaging/release-gate.sh" "$ROOT_DIR/packaging/validate-human-review.sh" "$ROOT_DIR/packaging/scan-release-evidence.sh" "$ROOT_DIR/packaging/generate-candidate-evidence-manifest.py" "$ROOT_DIR/packaging/verify-release-bundle.sh" "$ROOT_DIR/packaging/check-a10-publisher-disabled.sh" "$ROOT_DIR/packaging/check-fault-injection-disabled.sh" "$ROOT_DIR/packaging/check-glibc-baseline.sh" "$ROOT_DIR/packaging/config-env.sh" "$ROOT_DIR/packaging/o3k-compute.service" "$ROOT_DIR/packaging/o3k-network.service" "$ROOT_DIR/packaging/50-o3k-libvirt.rules" "$ROOT_DIR/packaging/backup-trust.example.json" "$OUT_DIR/packaging/"
cp -r "$ROOT_DIR/packaging/araf-demo" "$OUT_DIR/packaging/araf-demo"
cp "$ROOT_DIR/packaging/o3k-sync-storage-epoch" "$ROOT_DIR/packaging/o3k-sync-storage-epoch.sudoers" "$OUT_DIR/packaging/"
cp "$ROOT_DIR/scripts/generate-passwords.sh" "$OUT_DIR/scripts/"
cp "$ROOT_DIR/scripts/validate-release-e2e-evidence.py" "$OUT_DIR/scripts/"
cp "$ROOT_DIR/contracts/release-e2e-evidence.schema.json" "$OUT_DIR/contracts/"
cp "$ROOT_DIR/docs/cirros-walkthrough.md" "$ROOT_DIR/docs/release-evidence-schema.md" "$ROOT_DIR/docs/human-review-schema.md" "$OUT_DIR/docs/"
# Release notes are version-parametric: copy docs/releases/v$VERSION.md when
# that release note exists (older bundles simply carry no release note).
if [[ -f "$ROOT_DIR/docs/releases/v$VERSION.md" ]]; then
  cp "$ROOT_DIR/docs/releases/v$VERSION.md" "$OUT_DIR/docs/"
fi
cp "$ROOT_DIR/examples/clouds.yaml" "$ROOT_DIR/examples/o3kd.env.example" "$OUT_DIR/examples/"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$ROOT_DIR" show -s --format=%ct HEAD)}" \
  "$ROOT_DIR/packaging/make-sbom.sh" "$OUT_DIR/sbom.spdx.json"
# install.sh release asset: export the single installer source byte-for-byte
# NEXT TO the bundle dir (it is a release asset, not a bundle file, so it is
# deliberately absent from the bundle SHA256SUMS). The cmp gate makes drift
# between the published asset and the reviewed source impossible to miss.
INSTALL_SH="$DIST_ROOT/install.sh"
cp "$ROOT_DIR/packaging/get-o3k.sh" "$INSTALL_SH"
chmod 0755 "$INSTALL_SH"
cmp -- "$ROOT_DIR/packaging/get-o3k.sh" "$INSTALL_SH" \
  || { echo "install.sh release asset drifted from packaging/get-o3k.sh after copy" >&2; exit 1; }
INSTALLER_SHA256="$(sha256sum "$INSTALL_SH" | awk '{print $1}')"
COMMIT="$(git -C "$ROOT_DIR" rev-parse HEAD)"
SOURCE_TREE="$(git -C "$ROOT_DIR" rev-parse 'HEAD^{tree}')"
WORKFLOW="${GITHUB_WORKFLOW:-local}"
# Product profile recorded for exact-release consumers. Both frozen profiles
# share the same release bundle; the release operator names the deployed
# profile explicitly (default: the public single-host demo profile).
PROFILE_ID="${O3K_PRODUCT_PROFILE_ID:-o3k-demo-v1}"
case "$PROFILE_ID" in
  o3k-demo-v1|o3k-small-edge-v1|o3k-early-access-v1) ;;
  *)
    echo "O3K_PRODUCT_PROFILE_ID must be o3k-demo-v1, o3k-small-edge-v1, or o3k-early-access-v1: $PROFILE_ID" >&2
    exit 2
    ;;
esac
# release_artifact_sha256 is the SHA-256 of the published release tarball.
# The tarball is produced AFTER this manifest (it contains the manifest and the
# manifest is covered by SHA256SUMS), so a tarball cannot carry its own digest.
# The authoritative digest is the published .sha256 written by
# make-release-archive.sh; get-o3k.sh passes that verified value to install.sh,
# which persists it into the installed release manifest. A builder that
# assembles a bundle outside the archive step may declare the digest here via
# O3K_RELEASE_ARTIFACT_SHA256 (checked against the .sha256 when both exist) or
# O3K_RELEASE_ARTIFACT_TARBALL (the digest is computed from that tarball).
RELEASE_ARTIFACT_SHA256="${O3K_RELEASE_ARTIFACT_SHA256:-}"
C1_INSTALLATION_POLICY_ENABLED="${O3K_C1_INSTALLATION_POLICY_ENABLED:-0}"
C1_POLICY_KEY_ID="${O3K_C1_INSTALLATION_POLICY_KEY_ID:-}"
C1_POLICY_PUBLIC_KEY="${O3K_C1_INSTALLATION_POLICY_PUBLIC_KEY:-}"
C1_POLICY_PATH="/etc/o3k/installation-policy.json"
C1_POLICY_FORMAT="o3k-installation-policy-v1"
if [[ "$C1_INSTALLATION_POLICY_ENABLED" != 0 && "$C1_INSTALLATION_POLICY_ENABLED" != 1 ]]; then
  echo "O3K_C1_INSTALLATION_POLICY_ENABLED must be 0 or 1" >&2; exit 2
fi
EA_MANIFEST_FIELDS=
if [[ "$INSTALLATION_SECURITY_PROFILE" == early-access-v1 ]]; then
  [[ "$VERSION" =~ ^0\.4\.1-rc\.[1-9][0-9]*$ || "$VERSION" == 0.4.1 ]] \
    && [[ "$PROFILE" == libvirt \
    && "$PROFILE_ID" == o3k-early-access-v1 \
    && "$C1_INSTALLATION_POLICY_ENABLED" == 0 ]] || {
    echo "Early Access release requires v0.4.1 or v0.4.1-rc.N, libvirt and the EA product profile, with C1 disabled" >&2
    exit 2
  }
  EA_MANIFEST_FIELDS=',"installation_security_profile":"early-access-v1","installation_authority":"installation-local"'
elif [[ -n "$INSTALLATION_SECURITY_PROFILE" ]]; then
  echo "unsupported O3K_INSTALLATION_SECURITY_PROFILE: $INSTALLATION_SECURITY_PROFILE" >&2
  exit 2
elif [[ "$PROFILE_ID" == o3k-early-access-v1 ]]; then
  echo "o3k-early-access-v1 requires O3K_INSTALLATION_SECURITY_PROFILE=early-access-v1" >&2
  exit 2
fi
if [[ "$C1_INSTALLATION_POLICY_ENABLED" == 1 ]]; then
  [[ "$C1_POLICY_KEY_ID" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ ]] || { echo "invalid C1 policy key id" >&2; exit 2; }
  [[ "$C1_POLICY_PUBLIC_KEY" =~ ^[0-9a-f]{64}$ ]] || { echo "invalid C1 policy public key" >&2; exit 2; }
fi
if [[ -z "$RELEASE_ARTIFACT_SHA256" && -n "${O3K_RELEASE_ARTIFACT_TARBALL:-}" ]]; then
  [[ -f "$O3K_RELEASE_ARTIFACT_TARBALL" ]] \
    || { echo "release artifact tarball is missing: $O3K_RELEASE_ARTIFACT_TARBALL" >&2; exit 2; }
  RELEASE_ARTIFACT_SHA256="$(sha256sum "$O3K_RELEASE_ARTIFACT_TARBALL" | awk '{print $1}')"
fi
C1_MANIFEST_FIELDS=
if [[ "$C1_INSTALLATION_POLICY_ENABLED" == 1 ]]; then
  C1_MANIFEST_FIELDS=",\"installation_policy_format\":\"$C1_POLICY_FORMAT\",\"installation_policy_path\":\"$C1_POLICY_PATH\",\"installation_policy_authority\":{\"key_id\":\"$C1_POLICY_KEY_ID\",\"ed25519_public_key\":\"$C1_POLICY_PUBLIC_KEY\"}"
fi
if [[ -n "$RELEASE_ARTIFACT_SHA256" ]]; then
  [[ "$RELEASE_ARTIFACT_SHA256" =~ ^[0-9a-f]{64}$ ]] \
    || { echo "release_artifact_sha256 must be 64 lowercase hex characters" >&2; exit 2; }
  if [[ -f "$DIST_ROOT/o3k-$VERSION-linux-x86_64.tar.gz.sha256" ]]; then
    PUBLISHED_DIGEST="$(awk 'NR==1{print $1}' "$DIST_ROOT/o3k-$VERSION-linux-x86_64.tar.gz.sha256")"
    [[ "$PUBLISHED_DIGEST" == "$RELEASE_ARTIFACT_SHA256" ]] \
      || { echo "declared release_artifact_sha256 disagrees with the published .sha256" >&2; exit 1; }
  fi
fi
# The manifest is written BEFORE SHA256SUMS so the final bundle verification
# covers the installer record too. schema_version is the max migration prefix
# computed above; upgrade_from.min_version is the operator-declared fence.
if [[ -n "$RELEASE_ARTIFACT_SHA256" ]]; then
  printf '{"version":"%s","profile":"%s","profile_id":"%s","source_commit":"%s","source_tree":"%s","workflow":"%s","installer_sha256":"%s","installer_asset":"install.sh","release_artifact_sha256":"%s","schema_version":"%s","upgrade_from":{"min_version":"%s"}%s%s}\n' \
    "$VERSION" "$PROFILE" "$PROFILE_ID" "$COMMIT" "$SOURCE_TREE" "$WORKFLOW" "$INSTALLER_SHA256" \
    "$RELEASE_ARTIFACT_SHA256" "$SCHEMA_VERSION" "$UPGRADE_FROM_MIN_VERSION" "$C1_MANIFEST_FIELDS" "$EA_MANIFEST_FIELDS" >"$OUT_DIR/manifest.json"
else
  printf '{"version":"%s","profile":"%s","profile_id":"%s","source_commit":"%s","source_tree":"%s","workflow":"%s","installer_sha256":"%s","installer_asset":"install.sh","schema_version":"%s","upgrade_from":{"min_version":"%s"}%s%s}\n' \
    "$VERSION" "$PROFILE" "$PROFILE_ID" "$COMMIT" "$SOURCE_TREE" "$WORKFLOW" "$INSTALLER_SHA256" \
    "$SCHEMA_VERSION" "$UPGRADE_FROM_MIN_VERSION" "$C1_MANIFEST_FIELDS" "$EA_MANIFEST_FIELDS" >"$OUT_DIR/manifest.json"
fi
(cd "$OUT_DIR" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
bash "$ROOT_DIR/packaging/verify-release-bundle.sh" "$OUT_DIR"
echo "release prepared at $OUT_DIR"
echo "install.sh release asset: $INSTALL_SH (sha256 $INSTALLER_SHA256)"

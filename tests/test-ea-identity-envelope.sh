#!/usr/bin/env bash
# Strict EA installation identity/trust-anchor schema parity and negative
# tests for the shell admission loader (ADR-0193 §3.1).
set -Eeuo pipefail
if [[ "$(id -u)" != 0 ]]; then
  command -v sudo >/dev/null || { echo "this test requires root or sudo" >&2; exit 2; }
  exec sudo -n bash "$0" "$@"
fi
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT/packaging/ea-storage-admission.sh"

WORK="$(mktemp -d -p /run o3k-identity-envelope.XXXXXX)"
cleanup() { rm -rf -- "$WORK"; }
trap cleanup EXIT
chmod 0700 "$WORK"
CONFIG="$WORK/etc/o3k"
ARTIFACT="$(printf '%064d' 1 | tr '0' 'a')"
INSTALL_ID=018f1f6d-7b7a-7cc2-9c1a-529c02c89a43
SITE_ID=018f1f6d-7b7a-7cc2-9c1a-529c02c89a44
IDENTITY="$CONFIG/installation-identity.json"
ANCHOR="$CONFIG/installation-local.key"

reset_config() {
  rm -rf -- "$CONFIG"
  mkdir -p "$CONFIG"
  chmod 0755 "$CONFIG"
  python3 "$ROOT/tests/ea_fixture.py" write-identity \
    "$CONFIG" "$INSTALL_ID" "$SITE_ID" "$ARTIFACT"
}

expect_accept() {
  local label="$1"
  local output
  output="$(o3k_storage_identity_values "$IDENTITY")" || {
    echo "identity fixture rejected unexpectedly: $label" >&2
    exit 1
  }
  [[ "$output" == "$INSTALL_ID"$'\n'"$SITE_ID"$'\n'"$ARTIFACT" ]] || {
    echo "identity fixture values mismatch for $label: $output" >&2
    exit 1
  }
  echo "identity accepted: $label"
}

expect_reject() {
  local label="$1"
  if o3k_storage_identity_values "$IDENTITY" >/dev/null 2>&1; then
    echo "identity fixture accepted unexpectedly: $label" >&2
    exit 1
  fi
  echo "identity rejected: $label"
}

signed_payload_mutation() {
  local mode="$1"
  python3 - "$IDENTITY" "$WORK/payload.json" "$mode" <<'PY'
import json, sys
path, out, mode = sys.argv[1:4]
envelope = json.load(open(path, encoding="utf-8"))
payload = dict(envelope["payload"])
if mode == "unknown-payload-field":
    payload["extra"] = True
elif mode == "missing-payload-field":
    payload.pop("backend")
elif mode == "wrong-format":
    payload["format"] = "o3k-installation-identity-v2"
elif mode == "wrong-profile":
    payload["profile"] = "other"
elif mode == "wrong-authority":
    payload["authority"] = "external"
elif mode == "wrong-backend":
    payload["backend"] = "sqlite"
elif mode == "uppercase-installation-id":
    payload["installation_id"] = payload["installation_id"].upper()
elif mode == "noncanonical-site-id":
    payload["site_id"] = payload["site_id"].replace("-", "")[:24]
elif mode == "uppercase-artifact":
    payload["release_artifact_sha256"] = payload["release_artifact_sha256"].upper()
elif mode == "short-artifact":
    payload["release_artifact_sha256"] = "a" * 63
elif mode == "empty-release-version":
    payload["release_version"] = ""
elif mode == "unsafe-release-version":
    payload["release_version"] = "bad value"
elif mode == "relative-data-root":
    payload["data_root"] = "var/lib/o3k"
elif mode == "trailing-config-root":
    payload["config_root"] = payload["config_root"] + "/"
elif mode == "dotdot-config-root":
    payload["config_root"] = "/etc/o3k/../o3k"
elif mode == "negative-inode":
    payload["data_root_inode"] = -1
elif mode == "string-device":
    payload["config_root_device"] = str(payload["config_root_device"])
else:
    raise SystemExit(f"unknown payload mutation {mode}")
json.dump(payload, open(out, "w", encoding="utf-8"), sort_keys=True, separators=(",", ":"))
PY
}

# Positive: canonical signed envelope and raw 32-byte trust anchor.
reset_config
expect_accept valid-signed-envelope

# Legacy/top-level envelope shape is rejected.
reset_config
python3 - "$IDENTITY" <<'PY'
import json, sys
path = sys.argv[1]
value = json.load(open(path, encoding="utf-8"))
legacy = dict(value["payload"])
legacy["verification_key"] = value["verification_key"]
legacy["signature"] = value["signature"]
json.dump(legacy, open(path, "w", encoding="utf-8"), sort_keys=True, separators=(",", ":"))
PY
expect_reject legacy-top-level-envelope

# Envelope shape, duplicate keys, and raw mutation.
reset_config
python3 - "$IDENTITY" <<'PY'
import json, sys
path = sys.argv[1]
value = json.load(open(path, encoding="utf-8"))
value["extra"] = True
open(path, "w", encoding="utf-8").write(json.dumps(value, sort_keys=True, separators=(",", ":")))
PY
expect_reject extra-top-level-field

reset_config
python3 - "$IDENTITY" <<'PY'
import json, sys
path = sys.argv[1]
value = json.load(open(path, encoding="utf-8"))
del value["payload"]
open(path, "w", encoding="utf-8").write(json.dumps(value, sort_keys=True, separators=(",", ":")))
PY
expect_reject missing-payload

reset_config
python3 - "$IDENTITY" <<'PY'
import json, sys
path = sys.argv[1]
value = json.load(open(path, encoding="utf-8"))
text = json.dumps(value, sort_keys=True, separators=(",", ":"))
text = text.replace('"payload":', '"payload":' + json.dumps(value["payload"], sort_keys=True, separators=(",", ":")) + ',"payload":', 1)
open(path, "w", encoding="utf-8").write(text)
PY
expect_reject duplicate-top-level-key

reset_config
python3 - "$IDENTITY" <<'PY'
import json, sys
path = sys.argv[1]
value = json.load(open(path, encoding="utf-8"))
text = json.dumps(value, sort_keys=True, separators=(",", ":"))
text = text.replace('"format":', '"format":"o3k-installation-identity-v1","format":', 1)
open(path, "w", encoding="utf-8").write(text)
PY
expect_reject duplicate-nested-key

reset_config
python3 - "$IDENTITY" <<'PY'
import json, sys
path = sys.argv[1]
value = json.load(open(path, encoding="utf-8"))
value["payload"]["site_id"] = "018f1f6d-7b7a-7cc2-9c1a-529c02c89a99"
open(path, "w", encoding="utf-8").write(json.dumps(value, sort_keys=True, separators=(",", ":")))
PY
expect_reject modified-payload-signature-mismatch

# Schema mutations signed with a fresh valid trust anchor must still fail.
for mode in unknown-payload-field missing-payload-field wrong-format \
    wrong-profile wrong-authority wrong-backend uppercase-installation-id \
    noncanonical-site-id uppercase-artifact short-artifact empty-release-version \
    unsafe-release-version relative-data-root trailing-config-root dotdot-config-root \
    negative-inode string-device; do
  reset_config
  signed_payload_mutation "$mode"
  python3 "$ROOT/tests/ea_fixture.py" write-payload "$CONFIG" "$WORK/payload.json"
  expect_reject "signed-$mode"
done

# Embedded verification key must match the trust anchor and be canonical hex.
reset_config
python3 - "$IDENTITY" <<'PY'
import json, sys
path = sys.argv[1]
value = json.load(open(path, encoding="utf-8"))
key = value["verification_key"]
value["verification_key"] = ("0" if key[0] != "0" else "1") + key[1:]
open(path, "w", encoding="utf-8").write(json.dumps(value, sort_keys=True, separators=(",", ":")))
PY
expect_reject verification-key-anchor-mismatch

reset_config
python3 - "$IDENTITY" <<'PY'
import json, sys
path = sys.argv[1]
value = json.load(open(path, encoding="utf-8"))
value["verification_key"] = value["verification_key"].upper()
open(path, "w", encoding="utf-8").write(json.dumps(value, sort_keys=True, separators=(",", ":")))
PY
expect_reject uppercase-verification-key

reset_config
python3 - "$IDENTITY" <<'PY'
import json, sys
path = sys.argv[1]
value = json.load(open(path, encoding="utf-8"))
value["signature"] = value["signature"].upper()
open(path, "w", encoding="utf-8").write(json.dumps(value, sort_keys=True, separators=(",", ":")))
PY
expect_reject uppercase-signature

reset_config
python3 - "$IDENTITY" <<'PY'
import json, sys
path = sys.argv[1]
value = json.load(open(path, encoding="utf-8"))
value["signature"] = value["signature"][:-2]
open(path, "w", encoding="utf-8").write(json.dumps(value, sort_keys=True, separators=(",", ":")))
PY
expect_reject short-signature

# Trust-anchor size, type, and posture.
reset_config
rm -f -- "$ANCHOR"
expect_reject missing-trust-anchor

reset_config
printf '%031d' 0 >"$ANCHOR"
chmod 0644 "$ANCHOR"
expect_reject short-trust-anchor

reset_config
printf '%032d\n' 0 >"$ANCHOR"
chmod 0644 "$ANCHOR"
expect_reject newline-trust-anchor

reset_config
chmod 0600 "$ANCHOR"
expect_reject wrong-mode-trust-anchor
chmod 0644 "$ANCHOR"

reset_config
mv "$ANCHOR" "$WORK/anchor-real"
ln -s "$WORK/anchor-real" "$ANCHOR"
expect_reject symlink-trust-anchor
rm -f -- "$ANCHOR"
mv "$WORK/anchor-real" "$ANCHOR"

reset_config
if [[ -e "$WORK/anchor-hardlink" ]]; then rm -f -- "$WORK/anchor-hardlink"; fi
ln "$ANCHOR" "$WORK/anchor-hardlink"
expect_reject hardlinked-trust-anchor
rm -f -- "$WORK/anchor-hardlink"

reset_config
chown 65534:65534 "$ANCHOR"
expect_reject wrong-owner-trust-anchor
chown 0:0 "$ANCHOR"

# Identity file size, type, and posture.
reset_config
chmod 0600 "$IDENTITY"
expect_reject wrong-mode-identity
chmod 0644 "$IDENTITY"

reset_config
printf ' ' >>"$IDENTITY"
# Padded valid JSON still exceeds the bounded 16 KiB identity limit.
python3 - "$IDENTITY" <<'PY'
import sys
path = sys.argv[1]
with open(path, "ab") as handle:
    handle.write(b" " * (17 * 1024))
PY
expect_reject oversized-identity
chmod 0644 "$IDENTITY"

reset_config
printf '{' >"$IDENTITY"
chmod 0644 "$IDENTITY"
expect_reject undersized-identity

reset_config
mv "$IDENTITY" "$WORK/identity-real"
ln -s "$WORK/identity-real" "$IDENTITY"
expect_reject symlink-identity
rm -f -- "$IDENTITY"
mv "$WORK/identity-real" "$IDENTITY"

reset_config
if [[ -e "$WORK/identity-hardlink" ]]; then rm -f -- "$WORK/identity-hardlink"; fi
ln "$IDENTITY" "$WORK/identity-hardlink"
expect_reject hardlinked-identity
rm -f -- "$WORK/identity-hardlink"

reset_config
chown 65534:65534 "$IDENTITY"
expect_reject wrong-owner-identity
chown 0:0 "$IDENTITY"

# Parent chain posture and symlink handling.
reset_config
chmod 0775 "$CONFIG"
expect_reject group-writable-parent
chmod 0755 "$CONFIG"

reset_config
ln -s "$CONFIG" "$WORK/config-link"
if o3k_storage_identity_values "$WORK/config-link/installation-identity.json" >/dev/null 2>&1; then
  echo "symlink parent was accepted" >&2
  exit 1
fi
echo "identity rejected: symlink-parent"
rm -f -- "$WORK/config-link"

echo "EA identity envelope strict schema parity: PASS"

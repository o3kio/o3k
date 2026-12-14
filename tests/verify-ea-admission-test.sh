#!/usr/bin/env bash
set -Eeuo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
archive="$tmp/a.tar.gz"; mkdir "$tmp/o"; printf '{"source_commit":"%s","source_tree":"%s"}\n' "$(printf a%.0s {1..40})" "$(printf b%.0s {1..40})" >"$tmp/o/manifest.json"; mkdir "$tmp/o/packaging"; printf y >"$tmp/o/packaging/install.sh"
tar -czf "$archive" -C "$tmp" ./o
openssl genpkey -algorithm Ed25519 -out "$tmp/key" >/dev/null 2>&1
openssl pkey -in "$tmp/key" -pubout -out "$tmp/pub" >/dev/null 2>&1
python3 - "$archive" "$tmp/statement" "$tmp/sig" "$tmp/key" <<'PY'
import hashlib,json,subprocess,sys
a,sig,key=sys.argv[1],sys.argv[3],sys.argv[4]
import tarfile
with tarfile.open(a) as t:
 m=t.extractfile('./o/manifest.json').read(); i=t.extractfile('./o/packaging/install.sh').read()
d={'source_sha':'a'*40,'tree_id':'b'*40,'archive_sha256':hashlib.sha256(open(a,'rb').read()).hexdigest(),'bundle_manifest_sha256':hashlib.sha256(m).hexdigest(),'installer_sha256':hashlib.sha256(i).hexdigest(),'release_acceptance':False}
open(sys.argv[2],'w').write(json.dumps(d,separators=(',',':')))
subprocess.run(['openssl','pkeyutl','-sign','-rawin','-inkey',key,'-in',sys.argv[2],'-out',sig],check=True)
PY
chmod 700 "$root/tests/verify-ea-admission.py"
"$root/tests/verify-ea-admission.py" "$archive" "$(printf a%.0s {1..40})" "$(printf b%.0s {1..40})" "$tmp/statement" "$tmp/sig" "$tmp/pub"
sed -i 's/"release_acceptance":false/"release_acceptance":true/' "$tmp/statement"
if "$root/tests/verify-ea-admission.py" "$archive" "$(printf a%.0s {1..40})" "$(printf b%.0s {1..40})" "$tmp/statement" "$tmp/sig" "$tmp/pub"; then exit 1; fi
echo 'EA admission verifier: PASS'

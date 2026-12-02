#!/usr/bin/env bash
set -Eeuo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
bash -n "$here/dev-package-guest-install.sh"
grep -Fq 'StrictHostKeyChecking=yes' "$here/dev-package-guest-install.sh"
grep -Fq 'HostKeyAlias=' "$here/dev-package-guest-install.sh"
grep -Fq "awk '!/^#/ && NF >= 3 {print \$2, \$3; exit}'" "$here/ea-testlab.sh"
grep -Fq -- '--installation-security-profile early-access-v1' "$here/dev-package-guest-install.sh"
grep -Fq -- '--release-artifact-sha256 "$expected"' "$here/dev-package-guest-install.sh"
grep -Fq 'expected_installer' "$here/dev-package-guest-install.sh"
verify_line=$(grep -nF 'verify-release-bundle.sh" "$bundle" || die' "$here/dev-package-guest-install.sh" | cut -d: -f1)
pvcreate_line=$(grep -nF 'pvcreate --yes --force' "$here/dev-package-guest-install.sh" | cut -d: -f1)
[[ -n "$verify_line" && -n "$pvcreate_line" && "$verify_line" -lt "$pvcreate_line" ]]
grep -Fq 'bash "$bundle/packaging/bootstrap-certs.sh" --output-dir /etc/o3k/tls' "$here/dev-package-guest-install.sh"
if grep -Fq 'mkdir -p /etc/o3k/tls' "$here/dev-package-guest-install.sh"; then
  echo 'certificate bootstrap must claim the /etc/o3k parent before creating tls' >&2
  exit 1
fi
grep -Fq 'sudo cat /var/tmp/o3k-ea-guest-install.log' "$here/dev-package-guest-install.sh"
grep -Fq 'successful guest install did not yield persistent evidence' "$here/dev-package-guest-install.sh"
grep -Fq 'runuser -u o3k' "$here/dev-package-guest-install.sh"
if grep -Fq 'exec bash "$bundle/packaging/install.sh"' "$here/dev-package-guest-install.sh"; then
  echo 'guest executor must not execute the installer on the verifier host' >&2
  exit 1
fi
if grep -Fq 'packaging/install.sh" --profile' "$here/dev-package-guest-install.sh"; then
  echo 'unexpected unquoted local installer execution' >&2
  exit 1
fi
python3 - <<'PY'
import json
def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate statement key')
        result[key] = value
    return result
assert json.loads('{"archive_sha256":"a"}', object_pairs_hook=unique)['archive_sha256'] == 'a'
try:
    json.loads('{"archive_sha256":"a","archive_sha256":"b"}', object_pairs_hook=unique)
except ValueError:
    pass
else:
    raise SystemExit('duplicate statement was accepted')
PY
echo 'dev-package-guest-install: PASS (static safety contract)'

#!/usr/bin/env bash
set -Eeuo pipefail
root="$(mktemp -d)"; trap 'rm -rf "$root"' EXIT
digest="$(printf x | sha256sum | awk '{print $1}')"
printf 'first_status=0\nfault_injection=disabled\n' >"$root/status"
printf '%s\n' "$digest" >"$root/artifact.sha256"
cp "$root/artifact.sha256" "$root/guest-artifact.sha256"
printf 'foreign\n' >"$root/foreign-before.txt"; cp "$root/foreign-before.txt" "$root/foreign-after.txt"
cat >"$root/state-after-install.txt" <<'EOF'
absent /usr/local/share/o3k/.o3k-install-transaction
present /usr/local/share/o3k/.o3k-installed
api_readiness_status=0
migration_status=0
storage_scope_begin
migration_rows_begin
1|init|abc|t
migration_rows_end
EOF
cp "$root/artifact.sha256" "$root/local"; cp "$root/artifact.sha256" "$root/guest"
python3 - "$root/clean-snapshot.json" "$digest" <<'PY'
import hashlib,json,sys
rows=['1|init|abc|t']
json.dump({'artifact_sha256':sys.argv[2],'new_transaction':True,'foreign_resources_unchanged':True,'migration_digest_sha256':hashlib.sha256('\n'.join(rows).encode()).hexdigest()},open(sys.argv[1],'w'))
PY
python3 tests/validate-clean-install-evidence.py "$root" "$digest" "$root/foreign-before.txt" "$root/local" "$root/guest"
printf 'changed\n' >"$root/foreign-after.txt"
if python3 tests/validate-clean-install-evidence.py "$root" "$digest" "$root/foreign-before.txt" "$root/local" "$root/guest"; then exit 1; fi
echo 'clean-install evidence validator tests: PASS'

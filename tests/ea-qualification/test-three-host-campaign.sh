#!/usr/bin/env bash
set -Eeuo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
script="$root/tests/ea-qualification/ea-three-host-campaign.sh"
[[ -x "$script" ]] || chmod +x "$script"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin"
cat >"$tmp/bin/openstack" <<'EOF'
#!/usr/bin/env bash
set -Eeuo pipefail
case "$*" in
  "endpoint list -f json") echo '[{"Service":"compute"}]' ;;
  "compute service list -f json") echo '[{"State":"up","Status":"enabled"},{"State":"up","Status":"enabled"},{"State":"up","Status":"enabled"}]' ;;
  "resource provider list --sort-column name -f json") echo '[{"uuid":"p1","generation":1},{"uuid":"p2","generation":2},{"uuid":"p3","generation":3}]' ;;
  resource\ provider\ inventory\ list\ p1\ -f\ json|resource\ provider\ inventory\ list\ p2\ -f\ json|resource\ provider\ inventory\ list\ p3\ -f\ json) echo '[{"resource_class":"VCPU","total":4},{"resource_class":"MEMORY_MB","total":1024},{"resource_class":"DISK_GB","total":20}]' ;;
  resource\ provider\ usage\ show\ p1\ -f\ json|resource\ provider\ usage\ show\ p2\ -f\ json|resource\ provider\ usage\ show\ p3\ -f\ json)
    case "${EA_FAKE_MODE:-success}" in
      missing-usage) echo '[{"resource_class":"VCPU","usage":1}]' ;;
      legacy-used) echo '[{"resource_class":"VCPU","used":1},{"resource_class":"MEMORY_MB","used":0},{"resource_class":"DISK_GB","used":2}]' ;;
      malformed-usage) echo 'not-json' ;;
      over-usage) echo '[{"resource_class":"VCPU","usage":9},{"resource_class":"MEMORY_MB","usage":0},{"resource_class":"DISK_GB","usage":2}]' ;;
      *) echo '[{"resource_class":"VCPU","usage":1},{"resource_class":"MEMORY_MB","usage":0},{"resource_class":"DISK_GB","usage":2}]' ;;
    esac ;;
  "server list --long -f json"|"network list -f json"|"volume list -f json"|"compute service list -f json") echo '[]' ;;
  "server list -f json")
    if [[ "${EA_FAKE_COLLISION:-0}" == 1 ]]; then echo '[{"Name":"o3k-ea-3h-test-server-1"}]';
    elif [[ "${EA_FAKE_MODE:-}" == cleanup-foreign-race && -e "${EA_FAKE_STATE:?}" ]]; then
      if [[ -e "${EA_FAKE_STATE}.deleted" ]]; then echo '[{"id":"foreign-2","name":"o3k-ea-3h-test-server-foreign"}]';
      else echo '[{"id":"server-1","name":"o3k-ea-3h-test-server-1"},{"id":"foreign-2","name":"o3k-ea-3h-test-server-foreign"}]'; fi
    elif [[ "${EA_FAKE_MODE:-}" == cleanup-list-fail ]]; then
      n=$(($(cat "${EA_FAKE_STATE:?}" 2>/dev/null || echo 0) + 1)); echo "$n" >"$EA_FAKE_STATE"
      (( n > 1 )) && { echo 'forbidden' >&2; exit 7; }
      echo '[]'
    else echo '[]'; fi ;;
  server\ create\ --wait\ *) [[ "${EA_FAKE_MODE:-}" == cleanup-foreign-race ]] && : >"${EA_FAKE_STATE:?}"; echo '{"id":"server-1","name":"o3k-ea-3h-test-server-1"}' ;;
  server\ show\ *) echo '{}' ;;
  resource\ provider\ allocation\ show\ *) echo '{}' ;;
  server\ delete\ *) [[ "${EA_FAKE_MODE:-}" == cleanup-delete-fail ]] && exit 8; [[ "${EA_FAKE_MODE:-}" == cleanup-foreign-race ]] && : >"${EA_FAKE_STATE}.deleted"; printf '%s\n' "$3" >>"${EA_FAKE_DELETES:?}"; echo '{}' ;;
  *) echo "unexpected command: $*" >&2; exit 3 ;;
esac
EOF
chmod +x "$tmp/bin/openstack"
printf 'development artifact\n' >"$tmp/artifact"
artifact_sha=$(sha256sum "$tmp/artifact" | awk '{print $1}')
source_sha=$(git -C "$root" rev-parse HEAD)
tree_id=$(git -C "$root" rev-parse "$source_sha^{tree}")
common=(PATH="$tmp/bin:$PATH" EA_SOURCE_SHA="$source_sha" EA_TREE_ID="$tree_id" EA_ARTIFACT_SHA256="$artifact_sha" EA_ARTIFACT_FILE="$tmp/artifact" EA_EXPECTED_PROVIDERS=p1,p2,p3)
env "${common[@]}" EA_EVIDENCE_DIR="$tmp/evidence" "$script" evidence
for mode in missing-usage legacy-used malformed-usage over-usage; do
  if env "${common[@]}" EA_FAKE_MODE="$mode" EA_EVIDENCE_DIR="$tmp/evidence-$mode" "$script" evidence; then
    echo "usage mode unexpectedly passed: $mode" >&2; exit 1
  fi
done
if env "${common[@]}" EA_EVIDENCE_DIR="$tmp/blocked" EA_CAMPAIGN_PREFIX=o3k-ea-3h-test "$script" lifecycle; then echo 'lifecycle unexpectedly allowed' >&2; exit 1; fi
if env "${common[@]}" EA_FAKE_COLLISION=1 EA_ALLOW_MUTATION=1 EA_EVIDENCE_DIR="$tmp/collision" EA_CAMPAIGN_PREFIX=o3k-ea-3h-test EA_IMAGE=image EA_FLAVOR=flavor EA_NETWORK=network "$script" lifecycle; then echo 'prefix collision unexpectedly allowed' >&2; exit 1; fi
for mode in cleanup-list-fail cleanup-delete-fail; do
  if env "${common[@]}" EA_FAKE_MODE="$mode" EA_FAKE_STATE="$tmp/$mode-state" EA_ALLOW_MUTATION=1 EA_EVIDENCE_DIR="$tmp/$mode" EA_CAMPAIGN_PREFIX=o3k-ea-3h-test EA_IMAGE=image EA_FLAVOR=flavor EA_NETWORK=network "$script" lifecycle; then
    echo "cleanup failure unexpectedly passed: $mode" >&2; exit 1
  fi
done
if env "${common[@]}" EA_FAKE_MODE=cleanup-foreign-race EA_FAKE_STATE="$tmp/foreign-race-state" EA_FAKE_DELETES="$tmp/foreign-race-deletes" EA_ALLOW_MUTATION=1 EA_EVIDENCE_DIR="$tmp/foreign-race" EA_CAMPAIGN_PREFIX=o3k-ea-3h-test EA_IMAGE=image EA_FLAVOR=flavor EA_NETWORK=network "$script" lifecycle; then
  echo 'cleanup accepted a concurrent foreign campaign-prefix server' >&2; exit 1
fi
[[ "$(cat "$tmp/foreign-race-deletes")" == server-1 ]] || { echo 'cleanup deleted a server outside this invocation' >&2; exit 1; }
echo 'three-host campaign tests: PASS'

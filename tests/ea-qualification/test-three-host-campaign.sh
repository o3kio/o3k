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
  resource\ provider\ inventory\ list\ p1\ -f\ json|resource\ provider\ inventory\ list\ p2\ -f\ json|resource\ provider\ inventory\ list\ p3\ -f\ json) echo '[{"resource_class":"VCPU","total":4,"used":1},{"resource_class":"MEMORY_MB","total":1024,"used":0},{"resource_class":"DISK_GB","total":20,"used":2}]' ;;
  "server list --long -f json"|"network list -f json"|"volume list -f json"|"compute service list -f json") echo '[]' ;;
  *) echo "unexpected command: $*" >&2; exit 3 ;;
esac
EOF
chmod +x "$tmp/bin/openstack"
PATH="$tmp/bin:$PATH" EA_EVIDENCE_DIR="$tmp/evidence" EA_EXPECTED_PROVIDERS=p1,p2,p3 "$script" evidence
if PATH="$tmp/bin:$PATH" EA_EVIDENCE_DIR="$tmp/blocked" EA_EXPECTED_PROVIDERS=p1,p2,p3 "$script" lifecycle; then echo 'lifecycle unexpectedly allowed' >&2; exit 1; fi
echo 'three-host campaign tests: PASS'

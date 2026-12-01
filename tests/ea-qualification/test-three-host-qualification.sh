#!/usr/bin/env bash
set -Eeuo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
script="$root/tests/ea-qualification/ea-three-host-qualification.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin"
cat >"$tmp/bin/openstack" <<'FAKE'
#!/usr/bin/env bash
set -Eeuo pipefail
case "$*" in
  "endpoint list -f json") printf '[{"Service":"placement"}]\n' ;;
  "compute service list -f json") printf '[{"State":"up","Status":"enabled"},{"State":"up","Status":"enabled"},{"State":"up","Status":"enabled"}]\n' ;;
  "resource provider list --sort-column name -f json") printf '[{"uuid":"provider-a","generation":1},{"uuid":"provider-b","generation":2},{"uuid":"provider-c","generation":3}]\n' ;;
  resource\ provider\ inventory\ list\ provider-a\ -f\ json|resource\ provider\ inventory\ list\ provider-b\ -f\ json|resource\ provider\ inventory\ list\ provider-c\ -f\ json)
    case "${EA_FAKE_MODE:-success}" in
      missing-class) printf '[{"resource_class":"VCPU","capacity":4,"used":1}]\n' ;;
      zero) printf '[{"resource_class":"VCPU","capacity":0,"used":0},{"resource_class":"MEMORY_MB","capacity":1,"used":0},{"resource_class":"DISK_GB","capacity":1,"used":0}]\n' ;;
      over) printf '[{"resource_class":"VCPU","capacity":4,"used":5},{"resource_class":"MEMORY_MB","capacity":1,"used":0},{"resource_class":"DISK_GB","capacity":1,"used":0}]\n' ;;
      invalid) printf '[{"resource_class":"VCPU","capacity":"bad","used":0},{"resource_class":"MEMORY_MB","capacity":1,"used":0},{"resource_class":"DISK_GB","capacity":1,"used":0}]\n' ;;
      command-failure) exit 7 ;;
      *) printf '[{"resource_class":"VCPU","capacity":4,"used":1},{"resource_class":"MEMORY_MB","capacity":1024,"used":100},{"resource_class":"DISK_GB","capacity":20,"used":2}]\n' ;;
    esac ;;
  *) echo "unexpected fake openstack arguments: $*" >&2; exit 99 ;;
esac
FAKE
chmod +x "$tmp/bin/openstack"
run() {
  local mode="$1"
  local dir="$tmp/evidence-$mode"
  if [[ "$mode" == success ]]; then
    PATH="$tmp/bin:$PATH" EA_EVIDENCE_DIR="$dir" EA_EXPECTED_PROVIDERS=provider-a,provider-b,provider-c \
      "$script" all
  elif PATH="$tmp/bin:$PATH" EA_FAKE_MODE="$mode" EA_EVIDENCE_DIR="$dir" EA_EXPECTED_PROVIDERS=provider-a,provider-b,provider-c \
      "$script" all; then
    echo "mode unexpectedly passed: $mode" >&2; return 1
  fi
}
run success
for mode in missing-class zero over invalid command-failure; do run "$mode"; done
echo 'three-host qualification dynamic tests passed'

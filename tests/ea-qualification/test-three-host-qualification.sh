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
  "compute service list -f json")
    case "${EA_FAKE_MODE:-success}" in
      duplicate-host) printf '[{"Binary":"nova-compute","Host":"compute-a","State":"up","Status":"enabled"},{"Binary":"nova-compute","Host":"compute-a","State":"up","Status":"enabled"},{"Binary":"nova-scheduler","Host":"controller","State":"up","Status":"enabled"}]\n' ;;
      missing-compute) printf '[{"Binary":"nova-compute","Host":"compute-a","State":"up","Status":"enabled"},{"Binary":"nova-scheduler","Host":"controller","State":"up","Status":"enabled"},{"Binary":"nova-conductor","Host":"controller","State":"up","Status":"enabled"}]\n' ;;
      extra-compute) printf '[{"Binary":"nova-compute","Host":"compute-a","State":"up","Status":"enabled"},{"Binary":"nova-compute","Host":"compute-b","State":"up","Status":"enabled"},{"Binary":"nova-compute","Host":"compute-c","State":"up","Status":"enabled"},{"Binary":"nova-scheduler","Host":"controller","State":"up","Status":"enabled"}]\n' ;;
      *) printf '[{"Binary":"nova-compute","Host":"compute-a","State":"up","Status":"enabled"},{"Binary":"nova-compute","Host":"compute-b","State":"up","Status":"enabled"},{"Binary":"nova-scheduler","Host":"controller","State":"up","Status":"enabled"},{"Binary":"nova-conductor","Host":"controller","State":"up","Status":"enabled"}]\n' ;;
    esac ;;
  "resource provider list --sort-column name -f json")
    case "${EA_FAKE_MODE:-success}" in
      missing-generation) printf '[{"uuid":"provider-a","name":"compute-a"},{"uuid":"provider-b","name":"compute-b","generation":2}]\n' ;;
      duplicate-provider) printf '[{"uuid":"provider-a","name":"compute-a","generation":1},{"uuid":"provider-a","name":"compute-b","generation":2}]\n' ;;
      partial-provider) printf '[{"uuid":"provider-a","name":"compute-a","generation":1}]\n' ;;
      mapping-mismatch) printf '[{"uuid":"provider-a","name":"compute-a","generation":1},{"uuid":"provider-b","name":"wrong-host","generation":2},{"uuid":"root-provider","name":"root","generation":3}]\n' ;;
      extra-provider) printf '[{"uuid":"provider-a","name":"compute-a","generation":1},{"uuid":"provider-b","name":"compute-b","generation":2},{"uuid":"root-provider","name":"root","generation":3},{"uuid":"foreign-provider","name":"foreign","generation":4}]\n' ;;
      malformed-json) printf '{not-json}\n' ;;
      *) printf '[{"uuid":"provider-a","name":"compute-a","generation":1},{"uuid":"provider-b","name":"compute-b","generation":2},{"uuid":"root-provider","name":"root","generation":3}]\n' ;;
    esac ;;
  resource\ provider\ inventory\ list\ provider-a\ -f\ json|resource\ provider\ inventory\ list\ provider-b\ -f\ json)
    case "${EA_FAKE_MODE:-success}" in
      missing-class) printf '[{"resource_class":"VCPU","total":4,"reserved":0,"allocation_ratio":1}]\n' ;;
      zero) printf '[{"resource_class":"VCPU","total":0,"reserved":0,"allocation_ratio":1},{"resource_class":"MEMORY_MB","total":1,"reserved":0,"allocation_ratio":1},{"resource_class":"DISK_GB","total":1,"reserved":0,"allocation_ratio":1}]\n' ;;
      invalid) printf '[{"resource_class":"VCPU","total":"bad","reserved":0,"allocation_ratio":1},{"resource_class":"MEMORY_MB","total":1,"reserved":0,"allocation_ratio":1},{"resource_class":"DISK_GB","total":1,"reserved":0,"allocation_ratio":1}]\n' ;;
      command-failure) exit 7 ;;
      *) printf '[{"resource_class":"VCPU","total":4,"reserved":0,"allocation_ratio":1},{"resource_class":"MEMORY_MB","total":1024,"reserved":0,"allocation_ratio":1},{"resource_class":"DISK_GB","total":20,"reserved":0,"allocation_ratio":1}]\n' ;;
    esac ;;
  resource\ provider\ usage\ show\ provider-a\ -f\ json|resource\ provider\ usage\ show\ provider-b\ -f\ json)
    case "${EA_FAKE_MODE:-success}" in
      missing-usage) printf '[]\n' ;;
      usage-missing-class) printf '[{"resource_class":"VCPU","usage":1}]\n' ;;
      usage-over) printf '[{"resource_class":"VCPU","usage":5},{"resource_class":"MEMORY_MB","usage":1},{"resource_class":"DISK_GB","usage":1}]\n' ;;
      usage-invalid) printf '[{"resource_class":"VCPU","usage":"bad"},{"resource_class":"MEMORY_MB","usage":1},{"resource_class":"DISK_GB","usage":1}]\n' ;;
      command-failure) exit 7 ;;
      *) printf '[{"resource_class":"VCPU","usage":1},{"resource_class":"MEMORY_MB","usage":100},{"resource_class":"DISK_GB","usage":2}]\n' ;;
    esac ;;
  *) echo "unexpected fake openstack arguments: $*" >&2; exit 99 ;;
esac
FAKE
chmod +x "$tmp/bin/openstack"
run() {
  local mode="$1"
  local dir="$tmp/evidence-$mode"
  if [[ "$mode" == success ]]; then
    PATH="$tmp/bin:$PATH" EA_EVIDENCE_DIR="$dir" EA_EXPECTED_PROVIDERS=provider-a,provider-b EA_EXPECTED_HOSTS=compute-a,compute-b EA_PLACEMENT_ROOT_PROVIDER_ID=root-provider \
      "$script" all
  elif PATH="$tmp/bin:$PATH" EA_FAKE_MODE="$mode" EA_EVIDENCE_DIR="$dir" EA_EXPECTED_PROVIDERS=provider-a,provider-b EA_EXPECTED_HOSTS=compute-a,compute-b EA_PLACEMENT_ROOT_PROVIDER_ID=root-provider \
      "$script" all; then
    echo "mode unexpectedly passed: $mode" >&2; return 1
  fi
}
run success
for mode in missing-class missing-usage usage-missing-class zero usage-over usage-invalid invalid command-failure missing-generation duplicate-provider partial-provider malformed-json duplicate-host missing-compute extra-compute extra-provider; do run "$mode"; done
if env -u EA_PLACEMENT_ROOT_PROVIDER_ID PATH="$tmp/bin:$PATH" EA_EVIDENCE_DIR="$tmp/evidence-unconfigured-root" EA_EXPECTED_PROVIDERS=provider-a,provider-b EA_EXPECTED_HOSTS=compute-a,compute-b "$script" all >"$tmp/unconfigured-root.stdout" 2>"$tmp/unconfigured-root.stderr"; then
  echo 'unconfigured additional Placement provider unexpectedly passed' >&2; exit 1
fi
grep -Fq 'Placement inventory must contain exactly the expected two compute providers' "$tmp/unconfigured-root.stderr" || exit 1
if PATH="$tmp/bin:$PATH" EA_EVIDENCE_DIR="$tmp/evidence-mapping-mismatch" EA_EXPECTED_PROVIDERS=provider-a,provider-b EA_EXPECTED_HOSTS=compute-a,compute-b EA_PLACEMENT_ROOT_PROVIDER_ID=root-provider EA_FAKE_MODE=mapping-mismatch "$script" all >"$tmp/mapping-mismatch.stdout" 2>"$tmp/mapping-mismatch.stderr"; then
  echo 'provider-to-host mapping mismatch unexpectedly passed' >&2; exit 1
fi
grep -Fq 'expected provider-to-host mapping is not one-to-one' "$tmp/mapping-mismatch.stderr" || exit 1
if PATH="$tmp/bin:$PATH" EA_EVIDENCE_DIR="$tmp/evidence-no-host-binding" EA_EXPECTED_PROVIDERS=provider-a,provider-b EA_PLACEMENT_ROOT_PROVIDER_ID=root-provider "$script" all >"$tmp/no-host-binding.stdout" 2>"$tmp/no-host-binding.stderr"; then
  echo 'missing provider-to-host binding unexpectedly passed' >&2; exit 1
fi
grep -Fq 'EA_EXPECTED_HOSTS must bind exactly two canonical compute hosts' "$tmp/no-host-binding.stderr" || exit 1
if PATH="$tmp/bin:$PATH" EA_EVIDENCE_DIR="$tmp/evidence-one-provider" EA_EXPECTED_PROVIDERS=provider-a EA_EXPECTED_HOSTS=compute-a,compute-b EA_PLACEMENT_ROOT_PROVIDER_ID=root-provider "$script" preflight; then
  echo 'one-provider RC2 topology unexpectedly passed' >&2; exit 1
fi
if PATH="$tmp/bin:$PATH" EA_EVIDENCE_DIR="$tmp/evidence-three-providers" EA_EXPECTED_PROVIDERS=provider-a,provider-b,provider-c EA_EXPECTED_HOSTS=compute-a,compute-b EA_PLACEMENT_ROOT_PROVIDER_ID=root-provider "$script" preflight; then
  echo 'three-provider topology unexpectedly passed for RC2' >&2; exit 1
fi
echo 'three-host qualification dynamic tests passed'

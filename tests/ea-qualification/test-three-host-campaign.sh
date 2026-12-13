#!/usr/bin/env bash
set -Eeuo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
script="$root/tests/ea-qualification/ea-three-host-campaign.sh"
[[ -x "$script" ]] || chmod +x "$script"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin"
mkdir "$tmp/campaign"
cat >"$tmp/bin/openstack" <<'EOF'
#!/usr/bin/env bash
set -Eeuo pipefail
case "$*" in
  "token issue -f value -c id") echo 'sensitive-test-token' ;;
  "endpoint list -f json") echo '[{"Service":"compute"}]' ;;
  "compute service list -f json")
    case "${EA_FAKE_MODE:-}" in
      missing-compute) echo '[{"Binary":"nova-compute","Host":"host-1","State":"up","Status":"enabled"},{"Binary":"nova-scheduler","Host":"controller","State":"up","Status":"enabled"},{"Binary":"nova-conductor","Host":"controller","State":"up","Status":"enabled"}]' ;;
      extra-compute) echo '[{"Binary":"nova-compute","Host":"host-1","State":"up","Status":"enabled"},{"Binary":"nova-compute","Host":"host-2","State":"up","Status":"enabled"},{"Binary":"nova-compute","Host":"host-3","State":"up","Status":"enabled"},{"Binary":"nova-scheduler","Host":"controller","State":"up","Status":"enabled"}]' ;;
      *) echo '[{"Binary":"nova-compute","Host":"host-1","State":"up","Status":"enabled"},{"Binary":"nova-compute","Host":"host-2","State":"up","Status":"enabled"},{"Binary":"nova-scheduler","Host":"controller","State":"up","Status":"enabled"},{"Binary":"nova-conductor","Host":"controller","State":"up","Status":"enabled"}]' ;;
    esac ;;
  "resource provider list --sort-column name -f json")
    if [[ "${EA_FAKE_MODE:-}" == extra-provider ]]; then
      echo '[{"uuid":"11111111-1111-1111-1111-111111111111","name":"host-1","generation":1},{"uuid":"22222222-2222-2222-2222-222222222222","name":"host-2","generation":2},{"uuid":"33333333-3333-3333-3333-333333333333","name":"host-3","generation":3}]'
    else
      echo '[{"uuid":"11111111-1111-1111-1111-111111111111","name":"host-1","generation":1},{"uuid":"22222222-2222-2222-2222-222222222222","name":"host-2","generation":2}]'
    fi ;;
  "resource provider stats show -f json") echo '{"vcpus":8,"memory_mb":2048,"disk_gb":40}' ;;
  resource\ provider\ inventory\ list\ *\ -f\ json) echo '[{"resource_class":"VCPU","total":4},{"resource_class":"MEMORY_MB","total":1024},{"resource_class":"DISK_GB","total":20}]' ;;
  resource\ provider\ usage\ show\ *\ -f\ json)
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
cat >"$tmp/bin/sudo" <<'EOF'
#!/usr/bin/env bash
if [[ "$*" == *'systemctl is-active'* ]]; then exit 0; fi
if [[ "$*" == *'psql -Atqc'* ]]; then echo 160004; exit 0; fi
exec "$@"
EOF
chmod +x "$tmp/bin/sudo"
cat >"$tmp/bin/curl" <<'EOF'
#!/usr/bin/env bash
echo '{"status":"ok"}'
EOF
chmod +x "$tmp/bin/curl"
cat >"$tmp/bin/virsh" <<'EOF'
#!/usr/bin/env bash
case "$1 $2" in
  'net-uuid campaign-net') echo 11111111-1111-1111-1111-111111111111 ;;
  'net-info campaign-net') exit 0 ;;
  'net-list --active') echo campaign-net ;;
  'pool-uuid campaign-pool') echo 22222222-2222-2222-2222-222222222222 ;;
  'pool-info campaign-pool') exit 0 ;;
  'pool-list --name') echo campaign-pool ;;
  'pool-dumpxml campaign-pool') echo "<pool><target><path>${FAKE_POOL_ROOT}</path></target></pool>" ;;
  *) exit 1 ;;
esac
EOF
chmod 700 "$tmp/bin/virsh"
storage_probe="$root/tests/ea-qualification/probes/storage-locality.sh"
network_probe="$root/tests/ea-qualification/probes/guest-network.sh"
storage_probe_original_mode=$(stat -c '%a' "$storage_probe")
network_probe_original_mode=$(stat -c '%a' "$network_probe")
trap 'chmod "$storage_probe_original_mode" "$storage_probe"; chmod "$network_probe_original_mode" "$network_probe"; rm -rf "$tmp"' EXIT
chmod 700 "$storage_probe" "$network_probe"
storage_probe_mode=700
storage_probe_sha=$(sha256sum "$storage_probe" | awk '{print $1}')
network_probe_sha=$(sha256sum "$network_probe" | awk '{print $1}')
mkdir "$tmp/epochs"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$tmp/epoch-key" >/dev/null 2>&1
openssl pkey -in "$tmp/epoch-key" -pubout -out "$tmp/epoch-pub" >/dev/null 2>&1
source_sha=$(git -C "$root" rev-parse HEAD)
for provider in 11111111-1111-1111-1111-111111111111 22222222-2222-2222-2222-222222222222; do printf '{"provider_id":"%s","agent_id":"compute-agent","agent_epoch":"epoch-1","source_sha":"%s","observed_at":"2026-12-01T00:00:00Z"}\n' "$provider" "$source_sha" >"$tmp/epochs/$provider"; chmod 600 "$tmp/epochs/$provider"; openssl dgst -sha256 -sign "$tmp/epoch-key" -out "$tmp/epochs/$provider.sig" "$tmp/epochs/$provider"; done
printf 'development artifact\n' >"$tmp/artifact"
artifact_sha=$(sha256sum "$tmp/artifact" | awk '{print $1}')
tree_id=$(git -C "$root" rev-parse "$source_sha^{tree}")
printf 'test CA\n' >"$tmp/ca.pem"
ca_sha=$(sha256sum "$tmp/ca.pem" | awk '{print $1}')
common=(PATH="$tmp/bin:$PATH" FAKE_POOL_ROOT="$tmp/campaign" EA_ADMISSION_VERIFIED=1 EA_RUNNER_ROLE=controller EA_API_CA_FILE="$tmp/ca.pem" EA_API_CA_SHA256="$ca_sha" EA_SOURCE_SHA="$source_sha" EA_TREE_ID="$tree_id" EA_ARTIFACT_SHA256="$artifact_sha" EA_ARTIFACT_FILE="$tmp/artifact" EA_EXPECTED_PROVIDERS=11111111-1111-1111-1111-111111111111,22222222-2222-2222-2222-222222222222 EA_EXPECTED_HOSTS=host-1,host-2 EA_COMPUTE_EPOCHS_DIR="$tmp/epochs" EA_EPOCH_PUBLIC_KEY="$tmp/epoch-pub" EA_API_HEALTH_URL=https://controller.example/health EA_NETWORK=campaign-net EA_NETWORK_UUID=11111111-1111-1111-1111-111111111111 EA_POOL=campaign-pool EA_POOL_UUID=22222222-2222-2222-2222-222222222222 EA_POOL_ROOT="$tmp/campaign" EA_STORAGE_LOCALITY_PROBE="$storage_probe" EA_GUEST_NETWORK_PROBE="$network_probe" EA_STORAGE_LOCALITY_PROBE_SHA256="$storage_probe_sha" EA_GUEST_NETWORK_PROBE_SHA256="$network_probe_sha")
common_without_hosts=()
for setting in "${common[@]}"; do [[ "$setting" == EA_EXPECTED_HOSTS=* ]] || common_without_hosts+=("$setting"); done
if env "${common_without_hosts[@]}" EA_EVIDENCE_DIR="$tmp/missing-host-binding" "$script" evidence 2>"$tmp/missing-host-binding.stderr"; then
  echo 'evidence without the expected compute host binding was accepted' >&2; exit 1
fi
grep -Fq 'EA_EXPECTED_HOSTS must bind the two expected compute providers' "$tmp/missing-host-binding.stderr" || {
  echo 'missing compute host binding was not rejected explicitly' >&2; exit 1;
}
[[ ! -e "$tmp/missing-host-binding" ]] || { echo 'missing host binding created an evidence directory' >&2; exit 1; }
if env "${common[@]}" EA_EXPECTED_HOSTS=host-1,host-1 EA_EVIDENCE_DIR="$tmp/duplicate-host-binding" "$script" evidence 2>"$tmp/duplicate-host-binding.stderr"; then
  echo 'duplicate expected compute host binding was accepted' >&2; exit 1
fi
grep -Fq 'expected compute hosts must be distinct' "$tmp/duplicate-host-binding.stderr" || exit 1
if env "${common[@]}" EA_EVIDENCE_DIR="$tmp/evidence" "$script" evidence; then
  echo 'epoch-gated evidence unexpectedly passed' >&2
  exit 1
fi
[[ "$(jq -c . "$tmp/evidence/authentication.json")" == '{"authenticated":true,"token_recorded":false}' ]] || {
  echo 'authentication evidence was not reduced to a non-secret marker' >&2; exit 1;
}
if grep -Fq 'sensitive-test-token' "$tmp/evidence/authentication.json"; then
  echo 'authentication token was persisted in evidence' >&2; exit 1
fi
[[ -s "$tmp/evidence/server-list.json" && -s "$tmp/evidence/network-list.json" && -s "$tmp/evidence/volume-list.json" ]] || {
  echo 'partial evidence did not retain workload observations' >&2
  exit 1
}
[[ "$(jq -r .status "$tmp/evidence/compute-agent-epochs.json")" == NOT_RUN ]] || exit 1
[[ "$(jq -r .status "$tmp/evidence/qualification-status.json")" == NOT_RUN ]] || exit 1
if env "${common[@]}" EA_FAKE_MODE=extra-provider EA_EVIDENCE_DIR="$tmp/extra-provider" "$script" evidence; then
  echo 'unexpected extra provider was accepted' >&2
  exit 1
fi
if env "${common[@]}" EA_EXPECTED_PROVIDERS=11111111-1111-1111-1111-111111111111,22222222-2222-2222-2222-222222222222,33333333-3333-3333-3333-333333333333 EA_EVIDENCE_DIR="$tmp/three-provider-topology" "$script" evidence; then
  echo 'three-compute topology was accepted for the owner-directed three-domain profile' >&2
  exit 1
fi
if env "${common[@]}" EA_EXPECTED_HOSTS=host-1,wrong-host EA_EVIDENCE_DIR="$tmp/mapping-mismatch" "$script" evidence >"$tmp/mapping-mismatch.stdout" 2>"$tmp/mapping-mismatch.stderr"; then
  echo 'provider-to-host mapping mismatch was accepted' >&2
  exit 1
fi
grep -Fq 'expected provider-to-host mapping is not one-to-one' "$tmp/mapping-mismatch.stderr" || {
  echo 'two-host provider mapping was not checked' >&2; exit 1;
}
if env "${common[@]}" EA_EXPECTED_HOSTS=host-1,host-2 EA_EVIDENCE_DIR="$tmp/mapping-valid" "$script" evidence >"$tmp/mapping-valid.stdout" 2>"$tmp/mapping-valid.stderr"; then
  echo 'epoch-gated evidence unexpectedly passed with a valid host mapping' >&2
  exit 1
fi
! grep -Fq 'expected provider-to-host mapping is not one-to-one' "$tmp/mapping-valid.stderr" || {
  echo 'valid two-host provider mapping was rejected' >&2; exit 1;
}
grep -Fq 'authenticated agent epoch qualification is NOT_RUN' "$tmp/mapping-valid.stderr" || {
  echo 'valid two-host mapping did not advance to the signed epoch gate' >&2; exit 1;
}
if env "${common[@]}" EA_EXPECTED_HOSTS=host-1,host-2,host-3 EA_EVIDENCE_DIR="$tmp/three-host-mapping" "$script" evidence; then
  echo 'three-compute mapping was accepted for the owner-directed three-domain profile' >&2
  exit 1
fi
chmod g+w "$storage_probe"
if env "${common[@]}" EA_EVIDENCE_DIR="$tmp/untrusted-probe" "$script" evidence 2>"$tmp/untrusted-probe.stderr"; then
  echo 'group-writable topology probe was accepted' >&2; exit 1
fi
chmod "$storage_probe_mode" "$storage_probe"
grep -Fq 'not a trusted, owner-controlled, digest-bound regular file' "$tmp/untrusted-probe.stderr" || {
  echo 'untrusted topology probe failure was not classified' >&2; exit 1;
}
for mode in missing-usage legacy-used malformed-usage over-usage; do
  if env "${common[@]}" EA_FAKE_MODE="$mode" EA_EVIDENCE_DIR="$tmp/evidence-$mode" "$script" evidence; then
    echo "usage mode unexpectedly passed: $mode" >&2; exit 1
  fi
done
for mode in missing-compute extra-compute; do
  if env "${common[@]}" EA_FAKE_MODE="$mode" EA_EVIDENCE_DIR="$tmp/compute-service-$mode" "$script" evidence 2>"$tmp/compute-service-$mode.stderr"; then
    echo "unexpected nova-compute service inventory passed: $mode" >&2; exit 1
  fi
  grep -Fq 'exactly two enabled/up nova-compute services' "$tmp/compute-service-$mode.stderr" || exit 1
done
if env "${common[@]}" EA_EVIDENCE_DIR="$tmp/blocked" EA_CAMPAIGN_PREFIX=o3k-ea-3h-test "$script" lifecycle; then echo 'lifecycle unexpectedly allowed' >&2; exit 1; fi
if env "${common[@]}" EA_FAKE_COLLISION=1 EA_ALLOW_MUTATION=1 EA_EVIDENCE_DIR="$tmp/collision" EA_CAMPAIGN_PREFIX=o3k-ea-3h-test EA_IMAGE=image EA_FLAVOR=flavor EA_NETWORK=campaign-net "$script" lifecycle; then echo 'prefix collision unexpectedly allowed' >&2; exit 1; fi
for mode in cleanup-list-fail cleanup-delete-fail; do
  if env "${common[@]}" EA_FAKE_MODE="$mode" EA_FAKE_STATE="$tmp/$mode-state" EA_ALLOW_MUTATION=1 EA_EVIDENCE_DIR="$tmp/$mode" EA_CAMPAIGN_PREFIX=o3k-ea-3h-test EA_IMAGE=image EA_FLAVOR=flavor EA_NETWORK=campaign-net "$script" lifecycle; then
    echo "cleanup failure unexpectedly passed: $mode" >&2; exit 1
  fi
done
if env "${common[@]}" EA_FAKE_MODE=cleanup-foreign-race EA_FAKE_STATE="$tmp/foreign-race-state" EA_FAKE_DELETES="$tmp/foreign-race-deletes" EA_ALLOW_MUTATION=1 EA_EVIDENCE_DIR="$tmp/foreign-race" EA_CAMPAIGN_PREFIX=o3k-ea-3h-test EA_IMAGE=image EA_FLAVOR=flavor EA_NETWORK=campaign-net "$script" lifecycle; then
  echo 'cleanup accepted a concurrent foreign campaign-prefix server' >&2; exit 1
fi
[[ "$(cat "$tmp/foreign-race-deletes")" == server-1 ]] || { echo 'cleanup deleted a server outside this invocation' >&2; exit 1; }
grep -Fq 'EA_WORKLOAD_SCRIPT' "$script"
grep -Fq 'EA_WORKLOAD_SCRIPT_SHA256' "$script"
grep -Fq 'tenant-workload' "$script"
grep -Fq 'EA_ALLOW_MUTATION=1' "$script"
grep -Fq 'cross-host-guest-connectivity.json' "$script"
grep -Fq 'native-volume-locality.json' "$script"
echo 'three-domain campaign tests: PASS'

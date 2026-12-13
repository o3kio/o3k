#!/usr/bin/env bash
# Bounded three-domain EA campaign runner: one controller and two computes.
#
# The default mode is read-only and records source-bound API observations.  The
# lifecycle scenarios require an explicit EA_ALLOW_MUTATION=1 and a unique
# EA_CAMPAIGN_PREFIX; they never run implicitly during qualification preflight.
set -Eeuo pipefail

usage() { echo "usage: $0 preflight|evidence|lifecycle" >&2; exit 2; }
[[ $# -eq 1 ]] || usage
command -v openstack >/dev/null || { echo 'openstack CLI is required' >&2; exit 1; }
command -v jq >/dev/null || { echo 'jq is required' >&2; exit 1; }
: "${EA_SOURCE_SHA:?EA_SOURCE_SHA must bind evidence to a source revision}"
: "${EA_TREE_ID:?EA_TREE_ID must bind evidence to a source tree}"
: "${EA_ARTIFACT_SHA256:?EA_ARTIFACT_SHA256 must bind evidence to the development artifact}"
[[ "$EA_SOURCE_SHA" =~ ^[0-9a-f]{40}$ && "$EA_TREE_ID" =~ ^[0-9a-f]{40}$ && "$EA_ARTIFACT_SHA256" =~ ^[0-9a-f]{64}$ ]] || { echo 'invalid source/tree/artifact binding' >&2; exit 2; }
: "${EA_ARTIFACT_FILE:?EA_ARTIFACT_FILE must identify the admitted package}"
[[ -f "$EA_ARTIFACT_FILE" && ! -L "$EA_ARTIFACT_FILE" && "$(sha256sum "$EA_ARTIFACT_FILE" | awk '{print $1}')" == "$EA_ARTIFACT_SHA256" ]] || { echo 'artifact digest does not match admitted package' >&2; exit 2; }
: "${EA_ADMISSION_VERIFIED:?EA_ADMISSION_VERIFIED=1 is required after signed manifest source binding verification}"
[[ "$EA_ADMISSION_VERIFIED" == 1 ]] || { echo 'signed manifest source binding has not been verified externally' >&2; exit 2; }
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
git -C "$repo_root" cat-file -e "$EA_SOURCE_SHA^{commit}" 2>/dev/null || { echo 'source revision is not present locally' >&2; exit 2; }
[[ "$(git -C "$repo_root" rev-parse "$EA_SOURCE_SHA^{tree}")" == "$EA_TREE_ID" ]] || { echo 'source tree does not match source revision' >&2; exit 2; }
: "${EA_EVIDENCE_DIR:?EA_EVIDENCE_DIR must be an unused absolute directory}"
: "${EA_EXPECTED_PROVIDERS:?EA_EXPECTED_PROVIDERS must list exactly two canonical provider IDs}"
: "${EA_EXPECTED_HOSTS:?EA_EXPECTED_HOSTS must bind the two expected compute providers to canonical compute host names}"
[[ "$EA_EVIDENCE_DIR" = /* && ! -e "$EA_EVIDENCE_DIR" && ! -L "$EA_EVIDENCE_DIR" ]] || { echo 'evidence directory must be unused' >&2; exit 2; }
IFS=',' read -r -a expected_hosts <<<"$EA_EXPECTED_HOSTS"
[[ "${#expected_hosts[@]}" -eq 2 ]] || { echo 'EA_EXPECTED_HOSTS must list exactly two compute hosts' >&2; exit 2; }
for host in "${expected_hosts[@]}"; do [[ "$host" =~ ^[A-Za-z0-9_.:-]+$ ]] || { echo 'invalid expected compute host' >&2; exit 2; }; done
[[ "${expected_hosts[0]}" != "${expected_hosts[1]}" ]] || { echo 'expected compute hosts must be distinct' >&2; exit 2; }
mkdir -m 700 -- "$EA_EVIDENCE_DIR"
jq -n --arg source "$EA_SOURCE_SHA" --arg tree "$EA_TREE_ID" --arg digest "$EA_ARTIFACT_SHA256" --arg file "$EA_ARTIFACT_FILE" '{source_sha:$source,tree_id:$tree,artifact_sha256:$digest,artifact_file:$file,artifact_digest_verified:true,signed_manifest_source_binding_verified:true,admission_verification_mode:"external_signed_manifest",release_acceptance:false}' >"$EA_EVIDENCE_DIR/campaign-binding.json"
printf '%s\n' '{"status":"NOT_RUN","reason":"contract-backed authenticated agent readiness collector is not implemented"}' >"$EA_EVIDENCE_DIR/compute-agent-epochs.json"
IFS=',' read -r -a providers <<<"$EA_EXPECTED_PROVIDERS"
[[ ${#providers[@]} -eq 2 ]] || { echo 'exactly two compute providers are required for the three-domain EA profile' >&2; exit 2; }
for p in "${providers[@]}"; do [[ "$p" =~ ^[A-Za-z0-9._:-]+$ ]] || { echo 'invalid provider ID' >&2; exit 2; }; done
[[ "${providers[0]}" != "${providers[1]}" ]] || { echo 'provider IDs must be distinct' >&2; exit 2; }
# A Placement root provider is optional and may be present in the API result.
# If present, its identity must be explicitly supplied; arbitrary additional
# providers are rejected so a three-domain campaign cannot silently qualify a
# larger or different topology.
placement_root_id="${EA_PLACEMENT_ROOT_PROVIDER_ID:-}"
if [[ -n "$placement_root_id" && ! "$placement_root_id" =~ ^[A-Za-z0-9._:-]+$ ]]; then
  echo 'invalid Placement root provider ID' >&2; exit 2
fi
required_classes="${EA_REQUIRED_RESOURCE_CLASSES:-VCPU,MEMORY_MB,DISK_GB}"
IFS=',' read -r -a required <<<"$required_classes"
for class in "${required[@]}"; do [[ "$class" =~ ^[A-Za-z0-9_:-]+$ ]] || { echo 'invalid required resource class' >&2; exit 2; }; done

run_os() { local out=$1; shift; openstack "$@" >"$EA_EVIDENCE_DIR/$out"; }
json_array() { jq -e 'type == "array"' "$EA_EVIDENCE_DIR/$1" >/dev/null; }
trusted_probe() {
  local path=$1 expected_sha=$2 owner mode
  [[ -f "$path" && ! -L "$path" && -x "$path" ]] || return 1
  owner=$(stat -c '%u' -- "$path") || return 1
  mode=$(stat -c '%a' -- "$path") || return 1
  [[ "$owner" == "$(id -u)" && "$mode" =~ ^[0-7]{3,4}$ ]] || return 1
  (( (8#$mode & 8#022) == 0 )) || return 1
  [[ "$(sha256sum "$path" | awk '{print $1}')" == "$expected_sha" ]]
}

preflight() {
  [[ "${EA_RUNNER_ROLE:-}" == controller ]] || { echo 'preflight must run on active controller (EA_RUNNER_ROLE=controller)' >&2; return 2; }
  : "${EA_API_HEALTH_URL:?EA_API_HEALTH_URL must identify the configured TLS API health endpoint}"
  : "${EA_API_CA_FILE:?EA_API_CA_FILE must identify the installation-local CA bundle}"
  : "${EA_API_CA_SHA256:?EA_API_CA_SHA256 must bind the configured CA bundle}"
  [[ "$EA_API_CA_SHA256" =~ ^[0-9a-fA-F]{64}$ ]] || { echo 'invalid configured API CA digest' >&2; return 1; }
  [[ -f "$EA_API_CA_FILE" && ! -L "$EA_API_CA_FILE" ]] || { echo 'configured API CA bundle is missing or symlinked' >&2; return 1; }
  api_ca_sha256=$(sha256sum "$EA_API_CA_FILE" | awk '{print $1}')
  [[ "$api_ca_sha256" == "${EA_API_CA_SHA256,,}" ]] || { echo 'configured API CA bundle digest mismatch' >&2; return 1; }
  printf '%s\n' "$api_ca_sha256" >"$EA_EVIDENCE_DIR/api-ca-sha256.txt"
  curl --fail --silent --show-error --proto '=https' --tlsv1.2 --cacert "$EA_API_CA_FILE" "$EA_API_HEALTH_URL" >"$EA_EVIDENCE_DIR/api-health.json" || { echo 'TLS API health probe failed' >&2; return 1; }
  if openstack token issue -f value -c id >/dev/null 2>&1; then
    printf '%s\n' '{"authenticated":true,"token_recorded":false}' >"$EA_EVIDENCE_DIR/authentication.json"
  else
    echo 'authenticated API preflight failed' >&2
    return 1
  fi
  run_os endpoint-list.json endpoint list -f json
  run_os compute-services.json compute service list -f json
  run_os providers.json resource provider list --sort-column name -f json
  run_os placement-stats.json resource provider stats show -f json
  json_array endpoint-list.json; json_array compute-services.json; json_array providers.json
  jq -e 'type == "object" and ((.vcpus // .VCPUs // .total_vcpus) | tonumber >= 0)' "$EA_EVIDENCE_DIR/placement-stats.json" >/dev/null || { echo 'canonical aggregate Placement stats are missing or malformed' >&2; return 1; }
  jq -e '((.memory_mb // .MEMORY_MB // .total_memory_mb) | tonumber >= 0) and ((.disk_gb // .DISK_GB // .total_disk_gb) | tonumber >= 0)' "$EA_EVIDENCE_DIR/placement-stats.json" >/dev/null || { echo 'canonical aggregate memory/disk stats are missing or malformed' >&2; return 1; }
  jq -e 'map(select((.Binary // .binary // "") == "nova-compute" and ((.State // .state // "" | ascii_downcase) == "up") and ((.Status // .status // "") | ascii_downcase) == "enabled")) | length == 2' "$EA_EVIDENCE_DIR/compute-services.json" >/dev/null || { echo 'RC2 requires exactly two enabled/up nova-compute services' >&2; return 1; }
  jq -e 'map(select((.Binary // .binary // "") == "nova-compute" and ((.State // .state // "" | ascii_downcase) == "up") and ((.Status // .status // "") | ascii_downcase) == "enabled") | (.Host // .host // .hostname // .Hostname)) as $hosts | ($hosts | length == 2) and ($hosts | all(.[]; . != null and (. | tostring | length > 0))) and ($hosts | unique | length == 2)' "$EA_EVIDENCE_DIR/compute-services.json" >/dev/null || { echo 'RC2 requires exactly two distinct enabled/up nova-compute hosts' >&2; return 1; }
  local expected_json
  expected_json=$(printf '%s\n' "${providers[@]}" | jq -R . | jq -s .)
  jq -e --argjson expected "$expected_json" --arg root "$placement_root_id" '
    (map(.uuid // .UUID // .id // .ID) | map(tostring)) as $ids |
    all($ids[]; test("^[0-9a-fA-F-]{36}$")) and (($ids | unique | length) == ($ids | length)) and
    all($expected[]; . as $wanted | ([ $ids[] | select(. == $wanted) ] | length == 1)) and
    (if $root == "" then ($ids | length == 2) else (($ids | length == 3) and ([ $ids[] | select(. == $root) ] | length == 1)) end)
  ' "$EA_EVIDENCE_DIR/providers.json" >/dev/null || { echo 'provider inventory does not contain exactly two expected compute providers plus the explicitly configured Placement root' >&2; return 1; }
  if ((${#expected_hosts[@]} == 2)); then
    local host_json
    host_json=$(printf '%s\n' "${expected_hosts[@]}" | jq -R . | jq -s .)
    jq -e --argjson expected "$expected_json" --argjson hosts "$host_json" --arg root "$placement_root_id" '
      [ .[] | select((.uuid // .UUID // .id // .ID | tostring) as $id | ($expected | index($id)) != null) |
        {id: ((.uuid // .UUID // .id // .ID) | tostring), host: (.name // .Name // .host // .Host // "")} ] as $rows |
      ($rows | length == 2) and
      ($rows | map(.id) | unique | length == 2) and
      ($rows | map(.host)) as $names |
      ($names | all(. != "")) and (($names | unique | length) == 2) and
      (all($expected[]; . as $id | ([ $rows[] | select(.id == $id) ] | length == 1))) and
      (all($hosts[]; . as $host | ([ $rows[] | select(.host == $host) ] | length == 1)))
    ' "$EA_EVIDENCE_DIR/providers.json" >/dev/null || { echo 'expected provider-to-host mapping is not one-to-one' >&2; return 1; }
  fi
  jq -e --slurpfile services "$EA_EVIDENCE_DIR/compute-services.json" 'all(.[]; (.name // .Name) as $n | any($services[0][]; ((.Binary // .binary // "") == "nova-compute") and ((.Host // .host // "") == $n) and ((.State // .state // "" | ascii_downcase) == "up") and (((.Status // .status // "") | ascii_downcase) == "enabled")))' "$EA_EVIDENCE_DIR/providers.json" >/dev/null || { echo 'canonical providers are not all enabled/up nova-compute hosts' >&2; return 1; }
  jq -e 'all(.[]; ((.generation // .Generation) != null) and (((.generation // .Generation) | tonumber) >= 0))' "$EA_EVIDENCE_DIR/providers.json" >/dev/null || { echo 'provider generation is missing or invalid' >&2; return 1; }
  sudo -n systemctl is-active --quiet postgresql.service || { echo 'PostgreSQL service is not active' >&2; return 1; }
  sudo -n -u postgres psql -Atqc 'show server_version_num' >"$EA_EVIDENCE_DIR/postgresql-version.txt" || { echo 'PostgreSQL version probe failed' >&2; return 1; }
  grep -Eq '^160[0-9]{3}$' "$EA_EVIDENCE_DIR/postgresql-version.txt" || { echo 'three-domain campaign requires PostgreSQL 16' >&2; return 1; }
  : "${EA_STORAGE_LOCALITY_PROBE:?EA_STORAGE_LOCALITY_PROBE must be executable}"
  : "${EA_GUEST_NETWORK_PROBE:?EA_GUEST_NETWORK_PROBE must be executable}"
  : "${EA_STORAGE_LOCALITY_PROBE_SHA256:?EA_STORAGE_LOCALITY_PROBE_SHA256 must bind the locality probe}"
  : "${EA_GUEST_NETWORK_PROBE_SHA256:?EA_GUEST_NETWORK_PROBE_SHA256 must bind the network probe}"
  : "${EA_NETWORK:?EA_NETWORK must identify the campaign network}"
  : "${EA_NETWORK_UUID:?EA_NETWORK_UUID must identify the campaign network}"
  : "${EA_POOL:?EA_POOL must identify the campaign pool}"
  : "${EA_POOL_UUID:?EA_POOL_UUID must identify the campaign pool}"
  : "${EA_POOL_ROOT:?EA_POOL_ROOT must identify the campaign storage root}"
[[ "$(realpath -m "$EA_STORAGE_LOCALITY_PROBE")" == "$repo_root/tests/ea-qualification/probes/storage-locality.sh" ]] || { echo 'storage probe must be the source-controlled qualification probe' >&2; return 1; }
[[ "$(realpath -m "$EA_GUEST_NETWORK_PROBE")" == "$repo_root/tests/ea-qualification/probes/guest-network.sh" ]] || { echo 'network probe must be the source-controlled qualification probe' >&2; return 1; }
  trusted_probe "$EA_STORAGE_LOCALITY_PROBE" "$EA_STORAGE_LOCALITY_PROBE_SHA256" || { echo 'storage locality probe is not a trusted, owner-controlled, digest-bound regular file' >&2; return 1; }
  trusted_probe "$EA_GUEST_NETWORK_PROBE" "$EA_GUEST_NETWORK_PROBE_SHA256" || { echo 'guest network probe is not a trusted, owner-controlled, digest-bound regular file' >&2; return 1; }
  "$EA_STORAGE_LOCALITY_PROBE" "$EA_POOL" "$EA_POOL_UUID" "$EA_POOL_ROOT" >"$EA_EVIDENCE_DIR/storage-locality.json" || { echo 'storage locality probe failed' >&2; return 1; }
  "$EA_GUEST_NETWORK_PROBE" "$EA_NETWORK" "$EA_NETWORK_UUID" >"$EA_EVIDENCE_DIR/guest-network-connectivity.json" || { echo 'guest network probe failed' >&2; return 1; }
  jq -e 'type == "object" and (.status == "verified")' "$EA_EVIDENCE_DIR/storage-locality.json" >/dev/null || { echo 'storage locality probe schema invalid' >&2; return 1; }
  jq -e 'type == "object" and (.status == "verified")' "$EA_EVIDENCE_DIR/guest-network-connectivity.json" >/dev/null || { echo 'guest network probe schema invalid' >&2; return 1; }
}

placement_evidence() {
  [[ -s "$EA_EVIDENCE_DIR/providers.json" ]] || run_os providers.json resource provider list --sort-column name -f json
  for p in "${providers[@]}"; do
    run_os "inventory-$p.json" resource provider inventory list "$p" -f json
    run_os "usage-$p.json" resource provider usage show "$p" -f json
    jq -e --argjson required "$(printf '%s\n' "${required[@]}" | jq -R . | jq -s .)" --slurpfile usage "$EA_EVIDENCE_DIR/usage-$p.json" '
      . as $inventory |
      type == "array" and length > 0 and
      (all($required[]; . as $wanted | any($inventory[]; ((.resource_class // .resource_class_name // .ResourceClass) == $wanted)))) and
      ($usage[0] // []) as $u |
      all($inventory[]; (.resource_class // .resource_class_name // .ResourceClass) as $class |
        (.total // .Total) as $raw_total |
        ($raw_total != null) and (($raw_total | tonumber) as $total |
          ($total > 0) and
        ([$u[] | select((.resource_class // .resource_class_name // .ResourceClass) == $class)] | length == 1) and
        ([$u[] | select((.resource_class // .resource_class_name // .ResourceClass) == $class)][0]) as $entry |
        ($entry.usage // $entry.Usage) as $used |
        ($used != null) and (($used | tonumber) >= 0) and (($used | tonumber) <= $total)))
    ' "$EA_EVIDENCE_DIR/inventory-$p.json" >/dev/null || { echo "invalid inventory/usage comparison for $p" >&2; return 1; }
  done
  for class in "${required[@]}"; do
    jq -s --arg class "$class" --argjson count "${#providers[@]}" 'map(.[] | select((.resource_class // .resource_class_name // .ResourceClass) == $class) | (.total // .Total | tonumber)) | length == $count and (add > 0)' "$EA_EVIDENCE_DIR"/inventory-*.json >/dev/null || { echo "aggregate Placement capacity is missing for $class" >&2; return 1; }
  done
  for pair in 'VCPU:vcpus:VCPUs:total_vcpus' 'MEMORY_MB:memory_mb:MEMORY_MB:total_memory_mb' 'DISK_GB:disk_gb:DISK_GB:total_disk_gb'; do
    IFS=: read -r class field upper total_field <<<"$pair"
    sum_capacity=$(jq -s --arg class "$class" 'map(.[] | select((.resource_class // .resource_class_name // .ResourceClass) == $class) | (.total // .Total | tonumber)) | add' "$EA_EVIDENCE_DIR"/inventory-*.json)
    aggregate_capacity=$(jq -r --arg a "$field" --arg b "$upper" --arg c "$total_field" '.[$a] // .[$b] // .[$c]' "$EA_EVIDENCE_DIR/placement-stats.json")
    [[ "$sum_capacity" == "$aggregate_capacity" ]] || { echo "provider $class capacity does not match canonical aggregate Placement stats" >&2; return 1; }
  done
  jq -s 'map(.[] | {total:((.total // .Total)|tonumber),reserved:((.reserved // .Reserved // 0)|tonumber),used:((.used // .Used // 0)|tonumber)}) | all(.[]; .reserved >= 0 and .used >= 0 and (.reserved + .used <= .total))' "$EA_EVIDENCE_DIR"/inventory-*.json >/dev/null || { echo 'Placement reserved/allocated capacity is inconsistent' >&2; return 1; }
  run_os server-list.json server list --long -f json
  run_os network-list.json network list -f json
  run_os volume-list.json volume list -f json
  run_os compute-services-final.json compute service list -f json
  printf '%s\n' '{"status":"NOT_RUN","reason":"contract-backed authenticated agent readiness collector is not implemented"}' >"$EA_EVIDENCE_DIR/compute-agent-epochs.json"
  printf '%s\n' '{"status":"NOT_RUN","reason":"authenticated agent epoch collector unavailable; placement and workload observations are retained"}' >"$EA_EVIDENCE_DIR/qualification-status.json"
  echo 'authenticated agent epoch qualification is NOT_RUN; placement and workload observations retained' >&2
  return 1
}

lifecycle() {
  [[ "${EA_ALLOW_MUTATION:-0}" == 1 ]] || { echo 'lifecycle requires EA_ALLOW_MUTATION=1' >&2; return 2; }
  local prefix=${EA_CAMPAIGN_PREFIX:-}
  cleanup_prefix=$prefix
  [[ "$prefix" =~ ^o3k-ea-3h-[a-z0-9-]{1,24}$ ]] || { echo 'EA_CAMPAIGN_PREFIX must be a unique o3k-ea-3h-* value' >&2; return 2; }
  : "${EA_IMAGE:?EA_IMAGE is required for lifecycle mode}"; : "${EA_FLAVOR:?EA_FLAVOR is required for lifecycle mode}"; : "${EA_NETWORK:?EA_NETWORK is required for lifecycle mode}"
  local existing
  existing=$(openstack server list -f json)
  jq -e 'type == "array"' <<<"$existing" >/dev/null || { echo 'unable to establish clean server inventory' >&2; return 1; }
  jq -e --arg prefix "$prefix-" 'any(.[]; ((.Name // .name // "") | startswith($prefix))) | not' <<<"$existing" >/dev/null || { echo 'campaign prefix already exists in server inventory' >&2; return 1; }
  created=()
  cleanup() {
    local id remaining
    for id in "${created[@]}"; do
      openstack server delete "$id" >/dev/null 2>&1 || { echo "unable to delete campaign server $id" >&2; return 1; }
    done
    for _ in {1..30}; do
      remaining=$(openstack server list -f json) || { echo 'unable to verify campaign server absence' >&2; return 1; }
      jq -e 'type == "array"' <<<"$remaining" >/dev/null || { echo 'invalid server inventory during absence verification' >&2; return 1; }
      local created_remaining=0 foreign_prefix_remaining=0
      for id in "${created[@]}"; do
        if jq -e --arg id "$id" 'any(.[]; ((.ID // .id // "") | tostring) == $id)' <<<"$remaining" >/dev/null; then
          created_remaining=1
        fi
      done
      if jq -e --arg prefix "$cleanup_prefix-" --argjson owned "$(printf '%s\n' "${created[@]}" | jq -R . | jq -s .)" '
        any(.[]; ((.Name // .name // "") | startswith($prefix)) and
          ((.ID // .id // "") | tostring as $id | ($owned | index($id)) == null))
      ' <<<"$remaining" >/dev/null; then
        foreign_prefix_remaining=1
      fi
      if (( created_remaining == 0 )); then
        if (( foreign_prefix_remaining == 1 )); then
          echo 'unknown server appeared in the campaign namespace; preserved it and refusing to claim clean completion' >&2
          return 1
        fi
        return 0
      fi
      sleep 2
    done
    echo 'campaign cleanup did not confirm invocation-owned server absence' >&2
    return 1
  }
  trap 'rc=$?; cleanup || rc=$?; exit "$rc"' EXIT
  local n id allocation
  for n in 1 2 3; do
    run_os "$prefix-server-$n-create.json" server create --wait --image "$EA_IMAGE" --flavor "$EA_FLAVOR" --network "$EA_NETWORK" "$prefix-server-$n" -f json
    id=$(jq -er '.id' "$EA_EVIDENCE_DIR/$prefix-server-$n-create.json")
    [[ -n "$id" && ! " ${created[*]} " == *" $id "* ]] || { echo 'create returned a missing or duplicate server ID' >&2; return 1; }
    created+=("$id")
    openstack server show "$id" -f json >"$EA_EVIDENCE_DIR/$prefix-server-$n-active.json"
    jq -e 'type == "object" and ((.id // .ID // "") | tostring | length > 0)' \
      "$EA_EVIDENCE_DIR/$prefix-server-$n-active.json" >/dev/null || {
      echo "invalid active-server evidence for server $id" >&2
      return 1
    }
    openstack resource provider allocation show "$id" -f json >"$EA_EVIDENCE_DIR/$prefix-server-$n-allocation.json"
    jq -e 'type == "object" and (to_entries | length > 0)' "$EA_EVIDENCE_DIR/$prefix-server-$n-allocation.json" >/dev/null || { echo "invalid allocation evidence for server $id" >&2; return 1; }
  done
  local expected_json
  expected_json=$(printf '%s\n' "${providers[@]}" | jq -R . | jq -s .)
  jq -s --argjson expected "$expected_json" '
    [ .[] | [ .. | objects | (.resource_provider_uuid // .provider_uuid // empty) ] ] as $per_server |
    ([$per_server[] | map(select(. != "")) | unique | length] | all(. == 1)) and
    ([ $per_server[] | .[] ] | unique) as $seen |
    all($expected[]; . as $wanted | ([ $seen[] | select(. == $wanted) ] | length > 0))
  ' "$EA_EVIDENCE_DIR/$prefix-server-1-allocation.json" "$EA_EVIDENCE_DIR/$prefix-server-2-allocation.json" "$EA_EVIDENCE_DIR/$prefix-server-3-allocation.json" >/dev/null || {
    echo 'three-domain lifecycle did not produce allocation evidence for both expected compute providers' >&2
    return 1
  }
  jq -n --arg reason 'cross-host guest east-west probe is not implemented by the bounded workload harness; the workload VM is intentionally separate from the three allocation-probed servers' \
    '{status:"NOT_RUN",reason:$reason,release_acceptance:false}' >"$EA_EVIDENCE_DIR/cross-host-guest-connectivity.json"
  jq -n --arg reason 'native volume lifecycle is exercised, but provider-local volume placement evidence is not exposed by the current API contract' \
    '{status:"NOT_RUN",reason:$reason,release_acceptance:false}' >"$EA_EVIDENCE_DIR/native-volume-locality.json"
  run_tenant_workload
  printf '%s\n' "${created[@]}" >"$EA_EVIDENCE_DIR/$prefix-server-ids.txt"
  placement_evidence
}

run_tenant_workload() {
  : "${EA_WORKLOAD_SCRIPT:?EA_WORKLOAD_SCRIPT must identify the source-bound tenant/volume workload harness}"
  : "${EA_WORKLOAD_SCRIPT_SHA256:?EA_WORKLOAD_SCRIPT_SHA256 must bind the workload harness}"
  [[ -f "$EA_WORKLOAD_SCRIPT" && ! -L "$EA_WORKLOAD_SCRIPT" && -x "$EA_WORKLOAD_SCRIPT" ]] || {
    echo 'tenant workload harness must be an executable regular file' >&2; return 2;
  }
  [[ "$(realpath -m "$EA_WORKLOAD_SCRIPT")" == "$repo_root/tests/ea-qualification/ea-workload.sh" ]] || {
    echo 'tenant workload harness must be the source-controlled EA workload harness' >&2; return 2;
  }
  [[ "$(sha256sum "$EA_WORKLOAD_SCRIPT" | awk '{print $1}')" == "$EA_WORKLOAD_SCRIPT_SHA256" ]] || {
    echo 'tenant workload harness digest does not match the admitted source' >&2; return 2;
  }
  local workload_dir="$EA_EVIDENCE_DIR/tenant-workload"
  [[ ! -e "$workload_dir" && ! -L "$workload_dir" ]] || {
    echo 'tenant workload evidence directory already exists' >&2; return 2;
  }
  mkdir -m 700 -- "$workload_dir"
  EA_ALLOW_MUTATION=1 EA_WORKLOAD_PREFIX="${cleanup_prefix}-workload" EA_EVIDENCE_DIR="$workload_dir" \
    "$EA_WORKLOAD_SCRIPT" run
}

case "$1" in
  preflight) preflight || exit $? ;;
  evidence) preflight || exit $?; placement_evidence || exit $? ;;
  lifecycle) preflight || exit $?; lifecycle || exit $? ;;
  *) usage ;;
esac
printf '%s\n' "three-domain campaign $1 evidence: $EA_EVIDENCE_DIR"

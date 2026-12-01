#!/usr/bin/env bash
# Bounded three-host EA campaign runner.
#
# The default mode is read-only and records source-bound API observations.  The
# lifecycle scenarios require an explicit EA_ALLOW_MUTATION=1 and a unique
# EA_CAMPAIGN_PREFIX; they never run implicitly during qualification preflight.
set -Eeuo pipefail

usage() { echo "usage: $0 preflight|evidence|lifecycle" >&2; exit 2; }
[[ $# -eq 1 ]] || usage
command -v openstack >/dev/null || { echo 'openstack CLI is required' >&2; exit 1; }
command -v jq >/dev/null || { echo 'jq is required' >&2; exit 1; }
: "${EA_EVIDENCE_DIR:?EA_EVIDENCE_DIR must be an unused absolute directory}"
: "${EA_EXPECTED_PROVIDERS:?EA_EXPECTED_PROVIDERS must list exactly three canonical provider IDs}"
[[ "$EA_EVIDENCE_DIR" = /* && ! -e "$EA_EVIDENCE_DIR" && ! -L "$EA_EVIDENCE_DIR" ]] || { echo 'evidence directory must be unused' >&2; exit 2; }
mkdir -m 700 -- "$EA_EVIDENCE_DIR"
IFS=',' read -r -a providers <<<"$EA_EXPECTED_PROVIDERS"
[[ ${#providers[@]} -eq 3 ]] || { echo 'exactly three providers are required' >&2; exit 2; }
for p in "${providers[@]}"; do [[ "$p" =~ ^[A-Za-z0-9._:-]+$ ]] || { echo 'invalid provider ID' >&2; exit 2; }; done
[[ "${providers[0]}" != "${providers[1]}" && "${providers[0]}" != "${providers[2]}" && "${providers[1]}" != "${providers[2]}" ]] || { echo 'provider IDs must be distinct' >&2; exit 2; }

run_os() { local out=$1; shift; openstack "$@" >"$EA_EVIDENCE_DIR/$out"; }
json_array() { jq -e 'type == "array"' "$EA_EVIDENCE_DIR/$1" >/dev/null; }

preflight() {
  run_os endpoint-list.json endpoint list -f json
  run_os compute-services.json compute service list -f json
  run_os providers.json resource provider list --sort-column name -f json
  json_array endpoint-list.json; json_array compute-services.json; json_array providers.json
  jq -e 'map(select((.State // .state // "" | ascii_downcase) == "up" and ((.Status // .status // "") | ascii_downcase) == "enabled")) | length >= 3' "$EA_EVIDENCE_DIR/compute-services.json" >/dev/null || { echo 'fewer than three enabled/up compute services' >&2; return 1; }
  local expected_json
  expected_json=$(printf '%s\n' "${providers[@]}" | jq -R . | jq -s .)
  jq -e --argjson expected "$expected_json" 'map(.uuid // .UUID // .id // .ID) as $ids | all($expected[]; . as $wanted | ([ $ids[] | select(. == $wanted) ] | length == 1))' "$EA_EVIDENCE_DIR/providers.json" >/dev/null || { echo 'expected providers not present exactly once' >&2; return 1; }
}

placement_evidence() {
  [[ -s "$EA_EVIDENCE_DIR/providers.json" ]] || run_os providers.json resource provider list --sort-column name -f json
  for p in "${providers[@]}"; do
    run_os "inventory-$p.json" resource provider inventory list "$p" -f json
    jq -e 'type == "array" and length > 0 and all(.[]; (.resource_class // .resource_class_name // .ResourceClass) != null and (.total // .Total) != null and ((.total // .Total | tonumber) > 0) and (.used // .Used) != null and ((.used // .Used | tonumber) >= 0) and ((.used // .Used | tonumber) <= (.total // .Total | tonumber)))' "$EA_EVIDENCE_DIR/inventory-$p.json" >/dev/null || { echo "invalid inventory for $p" >&2; return 1; }
  done
  run_os server-list.json server list --long -f json
  run_os network-list.json network list -f json
  run_os volume-list.json volume list -f json
  run_os compute-services-final.json compute service list -f json
}

lifecycle() {
  [[ "${EA_ALLOW_MUTATION:-0}" == 1 ]] || { echo 'lifecycle requires EA_ALLOW_MUTATION=1' >&2; return 2; }
  local prefix=${EA_CAMPAIGN_PREFIX:-}
  [[ "$prefix" =~ ^o3k-ea-3h-[a-z0-9-]{1,24}$ ]] || { echo 'EA_CAMPAIGN_PREFIX must be a unique o3k-ea-3h-* value' >&2; return 2; }
  : "${EA_IMAGE:?EA_IMAGE is required for lifecycle mode}"; : "${EA_FLAVOR:?EA_FLAVOR is required for lifecycle mode}"; : "${EA_NETWORK:?EA_NETWORK is required for lifecycle mode}"
  run_os "$prefix-server-create.json" server create --wait --image "$EA_IMAGE" --flavor "$EA_FLAVOR" --network "$EA_NETWORK" "$prefix-server" -f json
  local id; id=$(jq -er '.id' "$EA_EVIDENCE_DIR/$prefix-server-create.json")
  openstack server show "$id" -f json >"$EA_EVIDENCE_DIR/$prefix-server-active.json"
  openstack server delete "$id"
  printf '%s\n' "$id" >"$EA_EVIDENCE_DIR/$prefix-server-deleted.id"
  placement_evidence
}

case "$1" in
  preflight) preflight ;;
  evidence) preflight && placement_evidence ;;
  lifecycle) preflight; lifecycle ;;
  *) usage ;;
esac
printf '%s\n' "three-host campaign $1 evidence: $EA_EVIDENCE_DIR"

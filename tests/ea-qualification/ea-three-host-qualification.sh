#!/usr/bin/env bash
# Collects source-bound, read-only three-host qualification observations.
# It never provisions, mutates, restarts, drains, or deletes cloud resources.
set -Eeuo pipefail

usage() {
  echo "usage: $0 preflight|placement|all" >&2
  exit 2
}

[[ $# -eq 1 ]] || usage
command -v openstack >/dev/null || { echo "openstack CLI is required" >&2; exit 1; }
command -v jq >/dev/null || { echo "jq is required" >&2; exit 1; }

: "${EA_EVIDENCE_DIR:?EA_EVIDENCE_DIR must point to a new evidence directory}"
: "${EA_EXPECTED_PROVIDERS:?EA_EXPECTED_PROVIDERS must be a comma-separated list of canonical provider IDs}"
[[ "$EA_EVIDENCE_DIR" = /* && ! -L "$EA_EVIDENCE_DIR" && ! -e "$EA_EVIDENCE_DIR" ]] || {
  echo "evidence directory must be an unused absolute path" >&2; exit 2;
}
mkdir -m 700 -- "$EA_EVIDENCE_DIR"

IFS=',' read -r -a expected <<<"$EA_EXPECTED_PROVIDERS"
[[ "${#expected[@]}" -eq 3 ]] || { echo "exactly three expected providers are required" >&2; exit 2; }
for provider in "${expected[@]}"; do
  [[ "$provider" =~ ^[A-Za-z0-9._:-]+$ ]] || { echo "invalid provider identity" >&2; exit 2; }
done
expected_json="$(printf '%s\n' "${expected[@]}" | jq -R . | jq -s .)"
[[ "$(jq 'length' <<<"$expected_json")" -eq "$(jq 'unique | length' <<<"$expected_json")" ]] || {
  echo "expected provider identities must be distinct" >&2; exit 2;
}
required_classes="${EA_REQUIRED_RESOURCE_CLASSES:-VCPU,MEMORY_MB,DISK_GB}"
IFS=',' read -r -a required <<<"$required_classes"
for resource_class in "${required[@]}"; do
  [[ "$resource_class" =~ ^[A-Za-z0-9_:-]+$ ]] || { echo "invalid required resource class" >&2; exit 2; }
done
required_json="$(printf '%s\n' "${required[@]}" | jq -R . | jq -s .)"

run_openstack() {
  local output="$1"; shift
  # Never echo command arguments: auth material can be supplied by the normal
  # OpenStack cloud configuration and must not enter the evidence stream.
  openstack "$@" >"$EA_EVIDENCE_DIR/$output"
}

preflight() {
  run_openstack endpoint-list.json endpoint list -f json
  run_openstack compute-services.json compute service list -f json
  run_openstack providers.json resource provider list --sort-column name -f json
  jq -e 'length > 0' "$EA_EVIDENCE_DIR/endpoint-list.json" >/dev/null
  jq -e 'map(select((.State // .state // "" | ascii_downcase) == "up" and ((.Status // .status // "") | ascii_downcase) == "enabled")) | length >= 3' \
    "$EA_EVIDENCE_DIR/compute-services.json" >/dev/null || {
    echo "fewer than three enabled/up compute services" >&2; return 1;
  }
  jq -e 'map(select((.State // .state // "" | ascii_downcase) == "up" and ((.Status // .status // "") | ascii_downcase) == "enabled") | (.Host // .host // .hostname // .Hostname)) as $hosts | ($hosts | all(.[]; . != null and (. | tostring | length > 0))) and ($hosts | unique | length >= 3)' \
    "$EA_EVIDENCE_DIR/compute-services.json" >/dev/null || {
    echo "fewer than three distinct enabled/up compute hosts" >&2; return 1;
  }
}

placement() {
  [[ -s "$EA_EVIDENCE_DIR/providers.json" ]] || run_openstack providers.json resource provider list --sort-column name -f json
  jq -e --argjson ids "$expected_json" '
    (map(.uuid // .UUID // .id // .ID)) as $observed |
    ($ids | all(.[]; . as $wanted | ([$observed[] | select(. == $wanted)] | length) == 1))
  ' "$EA_EVIDENCE_DIR/providers.json" >/dev/null || {
    echo "Placement provider inventory is missing or duplicating an expected canonical ID" >&2; return 1;
  }
  jq -e 'all(.[]; ((.uuid // .UUID // .id // .ID) != null and ((.generation // .Generation) != null) and (((.generation // .Generation) | tonumber) >= 0)))' \
    "$EA_EVIDENCE_DIR/providers.json" >/dev/null || {
    echo "Placement provider inventory is missing an identity or generation" >&2; return 1;
  }
  for provider in "${expected[@]}"; do
    local inventory_file="inventory-${provider}.json"
    local usage_file="usage-${provider}.json"
    run_openstack "$inventory_file" resource provider inventory list "$provider" -f json
    run_openstack "$usage_file" resource provider usage show "$provider" -f json
    jq -e '
      (type == "array") and all(.[];
        ((.resource_class // .resource_class_name // .ResourceClass) != null) and
        ((try (.total // .Total | tonumber) catch null) != null) and
        ((try (.total // .Total | tonumber) catch 0) > 0) and
        ((try (.reserved // .Reserved | tonumber) catch 0) >= 0) and
        ((try (.allocation_ratio // .AllocationRatio | tonumber) catch 1) > 0))
    ' "$EA_EVIDENCE_DIR/$inventory_file" >/dev/null || {
      echo "invalid, zero, or malformed inventory for provider $provider" >&2; return 1;
    }
    for resource_class in "${required[@]}"; do
      jq -e --arg resource_class "$resource_class" 'any(.[]; ((.resource_class // .resource_class_name // .ResourceClass) == $resource_class))' \
        "$EA_EVIDENCE_DIR/$inventory_file" >/dev/null || {
        echo "provider $provider is missing required resource class $resource_class" >&2; return 1;
      }
    done
    jq -e --argjson required "$required_json" --slurpfile inventory "$EA_EVIDENCE_DIR/$inventory_file" '
      (type == "array") and
      ([.[] | {key: (.resource_class // .resource_class_name // .ResourceClass), value: (.usage // .Used // .Usage | tonumber)}] | from_entries) as $usage |
      ([$inventory[0][] | {key: (.resource_class // .resource_class_name // .ResourceClass), value: (.total // .Total | tonumber)}] | from_entries) as $totals |
      ($required | all(.[]; . as $wanted | ($usage[$wanted] != null))) and
      all(.[];
        ((.resource_class // .resource_class_name // .ResourceClass) as $class |
         ($usage[$class] != null) and ($usage[$class] >= 0) and
         ($totals[$class] != null) and ($usage[$class] <= $totals[$class])))
    ' "$EA_EVIDENCE_DIR/$usage_file" >/dev/null || {
      echo "missing, invalid, or over-capacity usage for provider $provider" >&2; return 1;
    }
  done
}

case "$1" in
  preflight) preflight ;;
  placement) placement ;;
  all)
    if ! preflight; then
      exit 1
    fi
    if ! placement; then
      exit 1
    fi
    ;;
  *) usage ;;
esac

printf '%s\n' "three-host read-only qualification observations captured in $EA_EVIDENCE_DIR"

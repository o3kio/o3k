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
}

placement() {
  [[ -s "$EA_EVIDENCE_DIR/providers.json" ]] || run_openstack providers.json resource provider list --sort-column name -f json
  jq -e --argjson ids "$expected_json" '
    (map(.uuid // .UUID // .id // .ID) | sort) as $observed |
    ($ids | sort) as $wanted |
    ($observed | length == 3 and . == $wanted)
  ' "$EA_EVIDENCE_DIR/providers.json" >/dev/null || {
    echo "Placement provider identity set does not equal the three expected canonical IDs" >&2; return 1;
  }
  jq -e 'all(.[]; ((.uuid // .UUID // .id // .ID) != null and ((.generation // .Generation) != null) and (((.generation // .Generation) | tonumber) >= 0)))' \
    "$EA_EVIDENCE_DIR/providers.json" >/dev/null || {
    echo "Placement provider inventory is missing an identity or generation" >&2; return 1;
  }
}

case "$1" in
  preflight) preflight ;;
  placement) placement ;;
  all) preflight && placement ;;
  *) usage ;;
esac

printf '%s\n' "three-host read-only qualification observations captured in $EA_EVIDENCE_DIR"

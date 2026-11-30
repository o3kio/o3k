#!/usr/bin/env bash
set -Eeuo pipefail

# Small, campaign-owned EA workload journey.  This intentionally composes the
# public OpenStack CLI and existing libvirt/LVM observers; it is not a test
# framework.  Run after ea-testlab.sh provision and an authenticated EA install.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT="${EA_EVIDENCE_DIR:-$ROOT_DIR/target/ea-workload-evidence}"
PREFIX="${EA_WORKLOAD_PREFIX:-o3k-ea-$(date -u +%Y%m%d%H%M%S)}"
[[ "$PREFIX" =~ ^[A-Za-z0-9_.-]{1,48}$ && "$PREFIX" != *..* ]] || {
  echo "invalid workload prefix" >&2; exit 2;
}
umask 077
mkdir -p "$OUT"

need() { command -v "$1" >/dev/null || { echo "missing command: $1" >&2; exit 2; }; }
need openstack; need sha256sum; need virsh; need jq; need curl
record() { printf '%s\n' "$*" >>"$OUT/events.log"; }
oid() { openstack "$1" show "$2" -f value -c id; }
cinder_api() {
  : "${O3K_CINDER_ENDPOINT:?set O3K_CINDER_ENDPOINT to Cinder v3 endpoint}"
  : "${OS_PROJECT_ID:?set OS_PROJECT_ID for the authenticated project}"
  local token cfg rc
  token="$(openstack token issue -f value -c id)"
  cfg="$(mktemp)"; chmod 0600 "$cfg"
  printf 'header = "X-Auth-Token: %s"\nheader = "Content-Type: application/json"\n' "$token" >"$cfg"
  curl --config "$cfg" --fail --silent --show-error "$@"; rc=$?
  rm -f -- "$cfg"; return "$rc"
}
wait_server() {
  local id="$1" want="$2" i status
  for i in $(seq 1 "${EA_WORKLOAD_WAIT_ATTEMPTS:-60}"); do
    status="$(openstack server show "$id" -f value -c status 2>/dev/null || true)"
    [[ "$status" == "$want" ]] && return 0
    [[ "$status" == ERROR ]] && return 1
    sleep 5
  done
  return 1
}

readiness() {
  # Never persist or print the bearer token; a successful exit is the auth proof.
  openstack token issue >/dev/null
  openstack compute service list -f json >"$OUT/compute-services.json" || true
  openstack volume service list -f json >"$OUT/storage-services.json" || true
  openstack hypervisor list -f json >"$OUT/placement.json" || true
  record readiness
}

run() {
  readiness
  local image_file="${EA_IMAGE_FILE:-}" image_sha="${EA_IMAGE_SHA256:-}"
  local flavor="${EA_FLAVOR:-testlab-flavor}"
  local network="${PREFIX}-network" server="${PREFIX}-server" image_id network_id server_id volume_id
  [[ -n "$image_file" && "$image_sha" =~ ^[0-9a-f]{64}$ && -f "$image_file" && ! -L "$image_file" ]] || {
    echo "set EA_IMAGE_FILE and its independently sourced EA_IMAGE_SHA256" >&2; exit 2;
  }
  [[ "$(sha256sum "$image_file" | awk '{print $1}')" == "$image_sha" ]] || {
    echo "workload image SHA-256 does not match the independently pinned digest" >&2; exit 1;
  }
  openstack image create "${PREFIX}-image" --file "$image_file" --disk-format qcow2 --container-format bare --private -f json >"$OUT/image-create.json"
  image_id="$(jq -r '.id' "$OUT/image-create.json")"
  openstack image show "$image_id" -f json >"$OUT/image.json"
  printf '%s\n' "$image_id" >"$OUT/image.id"
  printf '%s\n' "$image_sha" >"$OUT/image.sha256"
  openstack network create "$network" -f json >"$OUT/network-create.json"
  network_id="$(jq -r '.id' "$OUT/network-create.json")"
  printf '%s\n' "$network_id" >"$OUT/network.id"
  openstack subnet create --network "$network_id" --subnet-range "${EA_WORKLOAD_CIDR:-192.0.2.0/24}" "${PREFIX}-subnet" -f json >"$OUT/subnet-create.json"
  jq -e '.id | type == "string" and length > 0' "$OUT/subnet-create.json" >/dev/null
  jq -r '.id' "$OUT/subnet-create.json" >"$OUT/subnet.id"
  openstack server create --wait --image "$image_id" --flavor "$flavor" --network "$network_id" "$server" -f json >"$OUT/server-create.json"
  server_id="$(jq -r '.id' "$OUT/server-create.json")"
  printf '%s\n' "$server_id" >"$OUT/server.id"
  wait_server "$server_id" ACTIVE || { openstack server show "$server_id" -f json >"$OUT/server-error.json"; exit 1; }
  openstack server show "$server_id" -f json >"$OUT/server-active.json"
  openstack server stop "$server_id"
  wait_server "$server_id" SHUTOFF
  openstack server start "$server_id"
  wait_server "$server_id" ACTIVE
  openstack server reboot --hard "$server_id"
  wait_server "$server_id" ACTIVE

  local volume_json
  if volume_json="$(cinder_api -X POST -d "{\"volume\":{\"size\":${EA_VOLUME_GIB:-1},\"name\":\"$PREFIX-volume\"}}" "$O3K_CINDER_ENDPOINT/$OS_PROJECT_ID/volumes")"; then
    jq '{volume:{id:.volume.id,status:.volume.status,size:.volume.size,name:.volume.name}}' <<<"$volume_json" >"$OUT/volume-create.json"
    volume_id="$(jq -r '.volume.id' "$OUT/volume-create.json")"
    printf '%s\n' "$volume_id" >"$OUT/volume.id"
    cp "$OUT/volume-create.json" "$OUT/volume-created.json"
    if openstack server add volume "$server_id" "$volume_id"; then
      openstack server show "$server_id" -f json >"$OUT/server-attached.json"
      openstack server remove volume "$server_id" "$volume_id" || true
      cinder_api "$O3K_CINDER_ENDPOINT/$OS_PROJECT_ID/volumes/$volume_id" | jq '{volume:{id:.volume.id,status:.volume.status,size:.volume.size,name:.volume.name}}' >"$OUT/volume-detached.json"
    else
      record volume_attach_blocked
    fi
  else
    record native_volume_create_blocked
  fi
  if [[ "${EA_ATTACHMENT_RACE:-0}" == 1 && -n "${volume_id:-}" ]]; then
    openstack server add volume "$server_id" "$volume_id" >/dev/null 2>&1 || true
    if openstack server delete "$server_id" >"$OUT/delete-attached.out" 2>"$OUT/delete-attached.err"; then record delete_attached_accepted; else record delete_attached_rejected; fi
    openstack server show "$server_id" -f json >"$OUT/delete-attached-server.json" 2>/dev/null || true
  fi
  record "server=$server_id network=$network_id volume=${volume_id:-unsupported}"
}

cleanup() {
  local id
  if [[ -s "$OUT/server.id" && -s "$OUT/volume.id" ]]; then
    id="$(<"$OUT/server.id")"
    openstack server remove volume "$id" "$(<"$OUT/volume.id")" >/dev/null 2>&1 || true
  fi
  if [[ -s "$OUT/server.id" ]]; then openstack server delete "$(<"$OUT/server.id")" >/dev/null 2>&1 || true; fi
  if [[ -s "$OUT/volume.id" && -n "${O3K_CINDER_ENDPOINT:-}" && -n "${OS_PROJECT_ID:-}" ]]; then cinder_api -X DELETE "$O3K_CINDER_ENDPOINT/$OS_PROJECT_ID/volumes/$(<"$OUT/volume.id")" >/dev/null 2>&1 || true; fi
  if [[ -s "$OUT/subnet.id" ]]; then openstack subnet delete "$(<"$OUT/subnet.id")" >/dev/null 2>&1 || true; fi
  if [[ -s "$OUT/network.id" ]]; then openstack network delete "$(<"$OUT/network.id")" >/dev/null 2>&1 || true; fi
  if [[ -s "$OUT/image.id" ]]; then openstack image delete "$(<"$OUT/image.id")" >/dev/null 2>&1 || true; fi
  openstack server list --name "$PREFIX" -f json >"$OUT/cleanup-servers.json" || true
  openstack network list --name "$PREFIX" -f json >"$OUT/cleanup-networks.json" || true
  record cleanup
}

case "${1:-}" in readiness) readiness ;; run) run ;; cleanup) cleanup ;; *) echo "usage: $0 readiness|run|cleanup" >&2; exit 2 ;; esac

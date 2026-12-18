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
GUEST_USER="${EA_GUEST_USER:-}"
[[ -n "$GUEST_USER" ]] || {
  echo "set EA_GUEST_USER to the account provisioned by the digest-pinned workload image" >&2; exit 2;
}
[[ "$GUEST_USER" =~ ^[a-z_][a-z0-9_-]*[$]?$ ]] || {
  echo "invalid EA_GUEST_USER" >&2; exit 2;
}
umask 077
mkdir -p "$OUT"
IMAGE_CFG=""

need() { command -v "$1" >/dev/null || { echo "missing command: $1" >&2; exit 2; }; }
need openstack; need sha256sum; need virsh; need jq; need curl; need ssh
[[ -x /usr/bin/time ]] || { echo 'missing command: /usr/bin/time' >&2; exit 2; }
curl_measured() {
  local measurement="$1"
  shift
  /usr/bin/time -f 'max_rss_kib=%M' -o "$OUT/$measurement.time" curl "$@"
}
record() { printf '%s\n' "$*" >>"$OUT/events.log"; }
oid() { openstack "$1" show "$2" -f value -c id; }
native_api() {
  local token cfg rc
  token="$(openstack token issue -f value -c id)"
  cfg="$(mktemp)"; chmod 0600 "$cfg"
  printf 'header = "Authorization: Bearer %s"\nheader = "Content-Type: application/json"\n' "$token" >"$cfg"
  if curl --config "$cfg" --fail-with-body --silent --show-error "$@"; then rc=0; else rc=$?; fi
  rm -f -- "$cfg"
  unset token
  return "$rc"
}
compute_api() {
  local token cfg rc
  token="$(openstack token issue -f value -c id)"
  cfg="$(mktemp)"; chmod 0600 "$cfg"
  printf 'header = "X-Auth-Token: %s"\nheader = "Content-Type: application/json"\n' "$token" >"$cfg"
  if curl --config "$cfg" --fail-with-body --silent --show-error "$@"; then rc=0; else rc=$?; fi
  rm -f -- "$cfg"
  unset token
  return "$rc"
}
wait_native_state() {
  local collection="$1" id="$2" wanted="$3" out="$4" i state
  for i in $(seq 1 "${EA_WORKLOAD_WAIT_ATTEMPTS:-60}"); do
    if native_api "${O3K_NATIVE_API_URL:-http://127.0.0.1:18080/o3k/v1}/volume/$collection/$id" >"$out" 2>/dev/null; then
      state="$(jq -r '.status.state // empty' "$out")"
      [[ "$state" == "$wanted" ]] && return 0
      [[ "$state" == ERROR || "$state" == FAILED ]] && return 1
    fi
    sleep 2
  done
  return 1
}
wait_native_absent() {
  local collection="$1" id="$2" out="$3" i
  for i in $(seq 1 "${EA_WORKLOAD_WAIT_ATTEMPTS:-60}"); do
    if native_api "${O3K_NATIVE_API_URL:-http://127.0.0.1:18080/o3k/v1}/volume/$collection/$id" >"$out" 2>/dev/null; then
      sleep 2
      continue
    fi
    if jq -e '.code == "RESOURCE_NOT_FOUND"' "$out" >/dev/null 2>&1; then return 0; fi
    sleep 2
  done
  return 1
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
wait_server_absent() {
  local id="$1" out="$2" err="$3" i status
  for i in $(seq 1 "${EA_WORKLOAD_WAIT_ATTEMPTS:-60}"); do
    if openstack server show "$id" -f json >"$out" 2>"$err"; then
      status="$(jq -r '.status // empty' "$out")"
      [[ "$status" == DELETED ]] && return 0
    elif grep -Eqi '404|not found|no server' "$err"; then
      return 0
    fi
    sleep 2
  done
  return 1
}
wait_openstack_absent() {
  local resource="$1" id="$2" out="$3" err="$4" i
  printf '%s\n' pending >"$out.state"
  for i in $(seq 1 "${EA_WORKLOAD_WAIT_ATTEMPTS:-60}"); do
    if [[ "$resource" == security-group ]]; then
      if openstack security group show "$id" -f json >"$out" 2>"$err"; then sleep 2; elif grep -Eqi '404|not found|no such|no .* found|does not exist' "$err"; then printf '%s\n' verified_absent >"$out.state"; return 0; else sleep 2; fi
    elif [[ "$resource" == security-group-rule ]]; then
      if openstack security group rule show "$id" -f json >"$out" 2>"$err"; then sleep 2; elif grep -Eqi '404|not found|no such|no .* found|does not exist' "$err"; then printf '%s\n' verified_absent >"$out.state"; return 0; else sleep 2; fi
    elif openstack "$resource" show "$id" -f json >"$out" 2>"$err"; then
      sleep 2
    elif grep -Eqi '404|not found|no such|no .* found|does not exist' "$err"; then
      printf '%s\n' verified_absent >"$out.state"
      return 0
    else
      sleep 2
    fi
  done
  printf '%s\n' unknown >"$out.state"
  return 1
}
wait_compute_agent_lease() {
  local since="$1" log i
  for i in $(seq 1 "${EA_AGENT_RECONNECT_ATTEMPTS:-45}"); do
    log="$(sudo -n journalctl -u o3kd --since "$since" --no-pager -o cat 2>/dev/null || true)"
    if grep -Fq '"message":"acquired agent stream lease"' <<<"$log" \
      && grep -Fq '"agent_id":"compute-agent"' <<<"$log"; then
      printf '%s\n' 'agent_stream_lease=acquired' >"$OUT/compute-agent-reconnect.txt"
      return 0
    fi
    sleep 2
  done
  printf '%s\n' "$log" >"$OUT/compute-agent-reconnect.log"
  echo 'controller did not reacquire the compute agent stream lease' >&2
  return 1
}
guest_ip() {
  local server_id="$1" network_id="$2"
  [[ "$network_id" =~ ^[A-Za-z0-9-]+$ ]] || { echo 'invalid campaign network id' >&2; return 1; }
  openstack server show "$server_id" -f json | jq -er --arg network "$network_id" '
    (.addresses[$network] // error("campaign network is absent"))
    | map(if type == "string" then . else .addr? end)
    | map(select(type == "string" and test("^[0-9.]+$")))
    | if length == 1 then .[0] else error("campaign network must have exactly one IPv4 address") end'
}
guest_target() {
  local ip; ip="$(guest_ip "$1" "$2")"
  printf '%s@%s\n' "$GUEST_USER" "$ip"
}
pin_guest_host_key_from_console() {
  local server_id="$1" console_file key_file
  console_file="$OUT/console-hostkey.log"
  key_file="$OUT/console-hostkey.txt"
  openstack console log show --lines 500 "$server_id" >"$console_file" 2>"$OUT/console-hostkey.stderr" || return 1
  tr -d '\r' <"$console_file" | awk '
    /-----BEGIN SSH HOST KEY KEYS-----/ {inside=1; next}
    /-----END SSH HOST KEY KEYS-----/ {inside=0; next}
    inside && NF >= 2 && ($1 == "ssh-rsa" || $1 == "ecdsa-sha2-nistp256") {print}
  ' >"$key_file"
  [[ "$(awk '$1 == "ssh-rsa" {rsa++} $1 == "ecdsa-sha2-nistp256" {ecdsa++} END {print rsa+0, ecdsa+0}' "$key_file")" == '1 1' ]] || return 1
  [[ "$(wc -l <"$key_file")" == 2 ]] || return 1
  ssh-keygen -lf "$key_file" >"$OUT/console-hostkey-fingerprints.txt"
  awk -v alias="$EA_GUEST_HOST_KEY_ALIAS" '{print alias, $0}' "$key_file" >>"$EA_GUEST_KNOWN_HOSTS"
  record 'hostkey_pin_source=authenticated_openstack_server_console_log'
}
guest() {
  : "${EA_GUEST_SSH_KEY:?set EA_GUEST_SSH_KEY for guest verification}"
  : "${EA_GUEST_KNOWN_HOSTS:?set EA_GUEST_KNOWN_HOSTS with the pinned guest host key}"
  : "${EA_GUEST_HOST_KEY_ALIAS:?set the pinned guest SSH host-key alias}"
  local ip; ip="$(guest_ip "$1" "$EA_WORKLOAD_NETWORK_ID")"
  if ! ssh-keygen -F "$EA_GUEST_HOST_KEY_ALIAS" -f "$EA_GUEST_KNOWN_HOSTS" >/dev/null; then
    pin_guest_host_key_from_console "$1" || true
  fi
  if ! ssh-keygen -F "$EA_GUEST_HOST_KEY_ALIAS" -f "$EA_GUEST_KNOWN_HOSTS" >/dev/null; then
    [[ "${EA_DEV_ISOLATED_KEYSCAN:-0}" == 1 ]] || { echo "pinned guest host key is missing: $EA_GUEST_HOST_KEY_ALIAS" >&2; return 1; }
    local scan_file; scan_file="$(mktemp "$OUT/hostkey-scan.XXXXXX")"
    : >"$OUT/hostkey-scan.stderr"
    for _ in $(seq 1 "${EA_GUEST_SSH_WAIT_ATTEMPTS:-24}"); do
      if ssh-keyscan -T 5 -t ed25519,ecdsa,rsa "$ip" 2>>"$OUT/hostkey-scan.stderr" \
        | awk -v alias="$EA_GUEST_HOST_KEY_ALIAS" 'NF >= 3 && $1 !~ /^#/ {print alias, $2, $3}' >"$scan_file"; then :; fi
      [[ -s "$scan_file" ]] && break
      sleep 5
    done
    [[ -s "$scan_file" ]] || { rm -f -- "$scan_file"; echo 'guest SSH host key scan returned no keys' >&2; return 1; }
    cat "$scan_file" >>"$EA_GUEST_KNOWN_HOSTS"
    ssh-keygen -lf "$scan_file" >"$OUT/hostkey-scan-fingerprints.txt"
    rm -f -- "$scan_file"
    record 'hostkey_pin_source=first_observed_on_isolated_campaign_network (development_only)'
  fi
  # ACTIVE can precede the guest's network and SSH daemons.  Wait for the
  # transport to answer before running the guest command once; retrying the
  # command itself could repeat a mutating filesystem operation.
  local ready_log; ready_log="$OUT/guest-ssh-ready.txt"
  : >"$ready_log"
  local reachable=0
  for _ in $(seq 1 "${EA_GUEST_SSH_WAIT_ATTEMPTS:-24}"); do
    if ssh-keyscan -T 5 -t ed25519,ecdsa,rsa "$ip" 2>>"$ready_log" \
      | awk 'NF >= 3 && $1 !~ /^#/ {found=1} END {exit !found}'; then
      reachable=1
      break
    fi
    sleep 5
  done
  [[ "$reachable" == 1 ]] || { echo 'guest SSH transport did not become ready' >&2; return 1; }
  ssh -i "$EA_GUEST_SSH_KEY" -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$EA_GUEST_KNOWN_HOSTS" -o HostKeyAlias="$EA_GUEST_HOST_KEY_ALIAS" "$(guest_target "$1" "$EA_WORKLOAD_NETWORK_ID")" "${@:2}"
}

readiness() {
  # Never persist or print the bearer token; a successful exit is the auth proof.
  openstack token issue >/dev/null
  # This helper observes only a minimum single-host readiness predicate. It
  # deliberately does not claim canonical Placement or three-host coverage.
  record 'qualification_scope=exploratory-minimum-single-host'
  record 'placement_evidence=NOT_COLLECTED'
  record 'three_host_qualification=NOT_RUN'
  local native_base="${O3K_NATIVE_API_URL:-http://127.0.0.1:18080/o3k/v1}"
  local controller_root="${O3K_CONTROLLER_ENDPOINT:-${native_base%/o3k/v1}}"
  local compute_health_addr="${O3K_COMPUTE_HEALTH_ADDR:-}"
  if [[ -z "$compute_health_addr" && -r /etc/o3k/o3k-compute.env ]]; then
    compute_health_addr="$(awk -F= '$1 == "O3K_COMPUTE_HEALTH_ADDR" {sub(/^[^=]*=/, ""); gsub(/^"|"$/, ""); print; exit}' /etc/o3k/o3k-compute.env)"
  fi
  local compute_ready="${O3K_COMPUTE_HEALTH_URL:-http://${compute_health_addr:-127.0.0.1:9100}/readyz}"
  # healthz/readyz are public liveness probes. Keep curl's normal CA and
  # hostname validation for configured HTTPS endpoints; native discovery below
  # remains authenticated using the operator's current OpenStack token.
  curl --fail-with-body --silent --show-error "${controller_root%/}/healthz" >"$OUT/controller-healthz.json"
  curl --fail-with-body --silent --show-error "${controller_root%/}/readyz" >"$OUT/controller-readyz.json"
  curl --fail-with-body --silent --show-error "$compute_ready" >"$OUT/compute-readyz.json"
  jq -e 'type == "object" and (.status == "ok" or .status == "ready")' "$OUT/controller-healthz.json" >/dev/null
  jq -e '.status == "ready"' "$OUT/controller-readyz.json" >/dev/null
  jq -e '.status == "ready"' "$OUT/compute-readyz.json" >/dev/null
  # Never persist or print the bearer token; a successful authenticated native
  # request is the access proof. Provider identity and capacity are checked by
  # the installation qualification harness using canonical Placement evidence.
  openstack token issue >/dev/null
  native_api "$native_base/services" >"$OUT/services.json"
  native_api "$native_base/resource-types" >"$OUT/resource-types.json"
  jq -e '(.services | type == "array") and (.count | type == "number")' "$OUT/services.json" >/dev/null
  jq -e '(.resource_types | type == "array") and (.count | type == "number")' "$OUT/resource-types.json" >/dev/null
  record readiness
}

guest_write_script() {
  local device_q="$1"
  cat <<REMOTE_GUEST_WRITE
set -eu
root=\$(findmnt -no SOURCE /)
rootpk=\$(lsblk -no PKNAME "\$root" | tr -d ' ')
dev=$device_q
test "\$dev" != "/dev/\$rootpk"
rows=
for i in \$(seq 1 30); do
  rows=\$(lsblk -dn -o NAME,TYPE,SERIAL,SIZE | awk -v want="\${dev#/dev/}" '\$1==want && \$2=="disk" {print}')
  [ -n "\$rows" ] && [ "\$(printf '%s\n' "\$rows" | wc -l)" -eq 1 ] && break
  sleep 2
done
test "\$(printf '%s\n' "\$rows" | wc -l)" -eq 1
printf 'selected_device=%s\n' "\$dev"
lsblk -o NAME,TYPE,PKNAME,MOUNTPOINT,SERIAL,SIZE
echo "formatting=\$dev"
sudo mkfs.ext4 -F "\$dev"
echo filesystem_created
sudo mkdir -p /mnt/o3k-ea
sudo mount "\$dev" /mnt/o3k-ea
printf '%s\n' o3k-ea-data | sudo tee /mnt/o3k-ea/data
sudo sha256sum /mnt/o3k-ea/data
sync
sudo umount /mnt/o3k-ea
REMOTE_GUEST_WRITE
}

guest_reattach_script() {
  local device_q="$1"
  cat <<REMOTE_GUEST_REATTACH
set -eu
root=\$(findmnt -no SOURCE /)
rootpk=\$(lsblk -no PKNAME "\$root" | tr -d ' ')
dev=$device_q
test "\$dev" != "/dev/\$rootpk"
rows=
for i in \$(seq 1 30); do
  rows=\$(lsblk -dn -o NAME,TYPE,SERIAL,SIZE | awk -v want="\${dev#/dev/}" '\$1==want && \$2=="disk" {print}')
  [ -n "\$rows" ] && [ "\$(printf '%s\n' "\$rows" | wc -l)" -eq 1 ] && break
  sleep 2
done
test "\$(printf '%s\n' "\$rows" | wc -l)" -eq 1
sudo mkdir -p /mnt/o3k-ea
sudo mount "\$dev" /mnt/o3k-ea
sudo sha256sum /mnt/o3k-ea/data
sudo umount /mnt/o3k-ea
REMOTE_GUEST_REATTACH
}

run() {
  trap cleanup EXIT
  readiness
  local image_file="${EA_IMAGE_FILE:-}" image_sha="${EA_IMAGE_SHA256:-}"
  local flavor="${EA_FLAVOR:?set EA_FLAVOR to a flavor created through the public tenant-admin API for this campaign}"
  local network="${PREFIX}-network" server="${PREFIX}-server" security_group="${PREFIX}-ssh" image_id network_id server_id security_group_id volume_id attachment_id project_id
  local keypair="${PREFIX}-keypair"
  printf '%s\n' "$server" >"$OUT/server.name"
  EA_WORKLOAD_NETWORK_ID=""
  [[ -n "$image_file" && "$image_sha" =~ ^[0-9a-f]{64}$ && -f "$image_file" && ! -L "$image_file" ]] || {
    echo "set EA_IMAGE_FILE and its independently sourced EA_IMAGE_SHA256" >&2; exit 2;
  }
  : "${EA_GUEST_PUBLIC_KEY:?set EA_GUEST_PUBLIC_KEY to the workload SSH public key}"
  : "${EA_SSH_SOURCE_CIDR:?set EA_SSH_SOURCE_CIDR to the isolated campaign host CIDR allowed to reach guest SSH}"
  python3 -c 'import ipaddress,sys; n=ipaddress.ip_network(sys.argv[1], strict=True); assert n.version == 4 and n.prefixlen == 32' "$EA_SSH_SOURCE_CIDR" || {
    echo 'EA_SSH_SOURCE_CIDR must be one isolated IPv4 host (/32)' >&2; exit 2;
  }
  [[ -f "$EA_GUEST_PUBLIC_KEY" && ! -L "$EA_GUEST_PUBLIC_KEY" ]] || {
    echo 'workload public-key input must be a regular file' >&2; exit 2;
  }
  local user_data_args=()
  if [[ -n "${EA_GUEST_USER_DATA:-}" ]]; then
    [[ -f "$EA_GUEST_USER_DATA" && ! -L "$EA_GUEST_USER_DATA" ]] || { echo 'workload user-data input must be a regular file' >&2; exit 2; }
    user_data_args=(--user-data "$EA_GUEST_USER_DATA")
  fi
  [[ "$(sha256sum "$image_file" | awk '{print $1}')" == "$image_sha" ]] || {
    echo "workload image SHA-256 does not match the independently pinned digest" >&2; exit 1;
  }
  # Create metadata separately from the binary upload. The combined CLI
  # operation can submit an empty body before reporting an upload error, which
  # leaves the harness without an image ID to clean up. Persist the ID as soon
  # as metadata creation succeeds so the EXIT trap covers every created image.
  local image_endpoint="${O3K_IMAGE_ENDPOINT:-${OS_IMAGE_ENDPOINT:-http://127.0.0.1:18080/v2}}"
  image_endpoint="${image_endpoint%/}"
  local image_token image_metadata download_sha
  image_token="$(openstack token issue -f value -c id)"
  IMAGE_CFG="$(mktemp)"
  chmod 0600 "$IMAGE_CFG"
  # Keep the auth config free of Content-Type so each request sends exactly
  # the media type required by its endpoint. Curl retains config-file headers
  # when additional -H options are supplied; the upload must not inherit JSON.
  printf 'header = "X-Auth-Token: %s"\n' \
    "$image_token" >"$IMAGE_CFG"
  image_metadata="$(jq -cn --arg name "${PREFIX}-image" \
    '{name:$name,disk_format:"qcow2",container_format:"bare",visibility:"private"}')"
  if ! curl --config "$IMAGE_CFG" --fail-with-body --silent --show-error \
    -X POST "$image_endpoint/images" -H 'Content-Type: application/json' \
    --data "$image_metadata" >"$OUT/image-create.json"; then
    rm -f -- "$IMAGE_CFG"
    IMAGE_CFG=""
    unset image_token
    exit 1
  fi
  image_id="$(jq -er '.id | strings | select(length > 0)' "$OUT/image-create.json")"
  printf '%s\n' "$image_id" >"$OUT/image.id"
  printf '%s\n' "$image_sha" >"$OUT/image.sha256"
  if ! curl_measured image-upload --config "$IMAGE_CFG" --fail-with-body --silent --show-error \
    -H 'Content-Type: application/octet-stream' \
    --upload-file "$image_file" "$image_endpoint/images/$image_id/file" \
    >"$OUT/image-upload.json"; then
    rm -f -- "$IMAGE_CFG"
    IMAGE_CFG=""
    unset image_token
    exit 1
  fi
  if ! curl_measured image-download --config "$IMAGE_CFG" --fail-with-body --silent --show-error \
    -H 'Accept: application/octet-stream' \
    --output "$OUT/image-download.img" "$image_endpoint/images/$image_id/file" \
    >"$OUT/image-download.stdout"; then
    rm -f -- "$IMAGE_CFG"
    IMAGE_CFG=""
    unset image_token
    exit 1
  fi
  download_sha="$(sha256sum "$OUT/image-download.img" | awk '{print $1}')"
  printf '%s\n' "$download_sha" >"$OUT/image-download.sha256"
  [[ "$download_sha" == "$image_sha" ]] || {
    rm -f -- "$IMAGE_CFG"
    IMAGE_CFG=""
    unset image_token
    echo 'downloaded image checksum differs from uploaded source' >&2
    exit 1
  }
  rm -f -- "$IMAGE_CFG"
  IMAGE_CFG=""
  unset image_token
  openstack image show "$image_id" -f json >"$OUT/image.json"
  openstack keypair create --public-key "$EA_GUEST_PUBLIC_KEY" "$keypair" -f json >"$OUT/keypair-create.json"
  printf '%s\n' "$keypair" >"$OUT/keypair.name"
  openstack network create "$network" -f json >"$OUT/network-create.json"
  network_id="$(jq -r '.id' "$OUT/network-create.json")"
  EA_WORKLOAD_NETWORK_ID="$network"
  printf '%s\n' "$network_id" >"$OUT/network.id"
  openstack security group create "$security_group" --description 'O3K EA isolated workload SSH' -f json >"$OUT/security-group-create.json"
  security_group_id="$(jq -er '.id' "$OUT/security-group-create.json")"
  printf '%s\n' "$security_group_id" >"$OUT/security-group.id"
  openstack security group rule create --protocol tcp --dst-port 22 --remote-ip "$EA_SSH_SOURCE_CIDR" "$security_group_id" -f json >"$OUT/security-group-ssh-rule.json"
  jq -er '.id' "$OUT/security-group-ssh-rule.json" >"$OUT/security-group-rule.id"
  openstack subnet create --network "$network_id" --subnet-range "${EA_WORKLOAD_CIDR:-192.0.2.0/24}" "${PREFIX}-subnet" -f json >"$OUT/subnet-create.json"
  jq -e '.id | type == "string" and length > 0' "$OUT/subnet-create.json" >/dev/null
  jq -r '.id' "$OUT/subnet-create.json" >"$OUT/subnet.id"
  # Names are campaign-unique, but fail closed on a pre-existing exact match.
  # O3K does not model Nova metadata, so cleanup ownership for an unknown
  # create outcome is bound to this run's private image and project instead.
  project_id="$(openstack token issue -f value -c project_id)"
  openstack server list --name "$server" -f json >"$OUT/server-preflight.json"
  jq -e --arg name "$server" 'type == "array" and all(.[]; .Name != $name)' \
    "$OUT/server-preflight.json" >/dev/null || {
    echo "server name already exists in the workload project: $server" >&2
    exit 1
  }
  printf '%s\n' "$project_id" >"$OUT/project.id"
  printf '%s\n' "$image_id" >"$OUT/workload-image.id"
  # Capture the server ID from the create response before waiting for ACTIVE.
  # With --wait, the CLI can exit nonzero after the API created an ERROR
  # server, leaving the EXIT trap without an ID to clean up.
  openstack server create --image "$image_id" --flavor "$flavor" --network "$network_id" --security-group "$security_group_id" --key-name "$keypair" "${user_data_args[@]}" "$server" -f json >"$OUT/server-create.json"
  server_id="$(jq -er '.id | strings | select(length > 0)' "$OUT/server-create.json")"
  printf '%s\n' "$server_id" >"$OUT/server.id"
  wait_server "$server_id" ACTIVE || { openstack server show "$server_id" -f json >"$OUT/server-error.json"; exit 1; }
  openstack server show "$server_id" -f json >"$OUT/server-active.json"
  guest "$server_id" 'hostname; test -r /etc/os-release' >"$OUT/guest-connectivity.txt"

  local volume_json native_base compute_base project_id
  native_base="${O3K_NATIVE_API_URL:-http://127.0.0.1:18080/o3k/v1}"
  project_id="$(openstack token issue -f value -c project_id)"
  compute_base="${O3K_COMPUTE_ENDPOINT:-http://127.0.0.1:18080/v2.1/$project_id}"
  if volume_json="$(native_api -H "Idempotency-Key: $PREFIX-volume-create" -X POST -d "{\"api_version\":\"o3k.io/v1\",\"kind\":\"volume:volume\",\"spec\":{\"size_bytes\":$(( ${EA_VOLUME_GIB:-1} * 1073741824 )),\"volume_type\":\"lvm-thin\",\"name\":\"$PREFIX-volume\"}}" "$native_base/volume/volumes")"; then
    printf '%s\n' "$volume_json" >"$OUT/volume-create.json"
    volume_id="$(jq -er '.resource_id // .resource.metadata.id // .metadata.id' "$OUT/volume-create.json")"
    printf '%s\n' "$volume_id" >"$OUT/volume.id"
    cp "$OUT/volume-create.json" "$OUT/volume-created.json"
    wait_native_state volumes "$volume_id" available "$OUT/volume-available.json" || { record native_volume_not_available; exit 1; }
    if ! compute_api -X POST -d "{\"volumeAttachment\":{\"volumeId\":\"$volume_id\"}}" \
      "$compute_base/servers/$server_id/os-volume_attachments" \
      >"$OUT/volume-attach-response.json" 2>"$OUT/volume-attach.stderr"; then
      record volume_attach_failed
      exit 1
    fi
    attachment_id="$(jq -er '.volumeAttachment.attachment_id // .volumeAttachment.id' "$OUT/volume-attach-response.json")"
    attached_device="$(jq -er '.volumeAttachment.device // empty' "$OUT/volume-attach-response.json")"
    [[ "$attached_device" =~ ^/dev/[A-Za-z0-9._-]+$ ]] || { echo 'attachment did not provide an authoritative device' >&2; exit 1; }
    attached_device_q=$(printf '%q' "$attached_device")
    printf '%s\n' "$attachment_id" >"$OUT/attachment.id"
    compute_api "$compute_base/servers/$server_id/os-volume_attachments/$attachment_id" >"$OUT/attachment-attached.json" || { record native_attachment_not_attached; exit 1; }
    openstack server show "$server_id" -f json >"$OUT/server-attached.json"
    sudo virsh list --name >"$OUT/libvirt-domains-attached.txt"
    sudo virsh domblklist "$(sudo virsh list --name | head -n1)" >"$OUT/libvirt-blocks-attached.txt" 2>"$OUT/libvirt-blocks-attached.stderr" || true
    sudo virsh dumpxml "$(sudo virsh list --name | head -n1)" >"$OUT/libvirt-domain-attached.xml" 2>"$OUT/libvirt-domain-attached.stderr" || true
    sudo lvs -o vg_name,lv_name,lv_path,lv_attr,lv_tags >"$OUT/lvm-after-attach.txt" 2>"$OUT/lvm-after-attach.stderr" || true
    if ! guest "$server_id" "$(guest_write_script "$attached_device_q")" >"$OUT/guest-write.txt" 2>"$OUT/guest-write.stderr"; then
      record guest_volume_write_failed
      exit 1
    fi
    grep -E '^[0-9a-f]{64}  ' "$OUT/guest-write.txt" | awk '{print $1}' | tail -1 >"$OUT/guest-write.sha256"
    [[ "$(wc -c <"$OUT/guest-write.sha256")" == 65 ]] || { echo 'guest write checksum was not captured' >&2; exit 1; }
    if ! compute_api -X DELETE "$compute_base/servers/$server_id/os-volume_attachments/$attachment_id" \
      >"$OUT/volume-detach-response.json" 2>"$OUT/volume-detach.stderr"; then
      record volume_detach_failed
      exit 1
    fi
    wait_native_state volumes "$volume_id" available "$OUT/volume-detached.json" || { record native_volume_not_detached; exit 1; }
    sudo -n systemctl restart o3k-storage.service || { echo 'storage restart failed' >&2; exit 1; }
    local restart_marker; restart_marker="$(date --iso-8601=seconds)"
    sudo -n systemctl restart o3kd.service || { echo 'controller restart failed' >&2; exit 1; }
    sudo -n systemctl is-active --quiet o3k-storage.service || { echo 'storage did not recover' >&2; exit 1; }
    sudo -n systemctl is-active --quiet o3kd.service || { echo 'controller did not recover' >&2; exit 1; }
    wait_compute_agent_lease "$restart_marker" || { record compute_agent_reconnect_failed; exit 1; }
    sudo -n systemctl show o3k-storage.service --property=ActiveState,SubState,ActiveEnterTimestamp >"$OUT/storage-restart-status.txt"
    sudo -n systemctl show o3kd.service --property=ActiveState,SubState,ActiveEnterTimestamp >"$OUT/controller-restart-status.txt"
    if ! compute_api -X POST -d "{\"volumeAttachment\":{\"volumeId\":\"$volume_id\"}}" \
      "$compute_base/servers/$server_id/os-volume_attachments" \
      >"$OUT/volume-reattach-response.json" 2>"$OUT/volume-reattach.stderr"; then
      record volume_reattach_failed
      exit 1
    fi
    attachment_id="$(jq -er '.volumeAttachment.attachment_id // .volumeAttachment.id' "$OUT/volume-reattach-response.json")"
    attached_device="$(jq -er '.volumeAttachment.device // empty' "$OUT/volume-reattach-response.json")"
    [[ "$attached_device" =~ ^/dev/[A-Za-z0-9._-]+$ ]] || { echo 'reattachment did not provide an authoritative device' >&2; exit 1; }
    attached_device_q=$(printf '%q' "$attached_device")
    printf '%s\n' "$attachment_id" >"$OUT/attachment.id"
    compute_api "$compute_base/servers/$server_id/os-volume_attachments/$attachment_id" >"$OUT/attachment-reattached.json" || { record native_attachment_reattach_failed; exit 1; }
    if ! guest "$server_id" "$(guest_reattach_script "$attached_device_q")" >"$OUT/guest-reattach.txt" 2>"$OUT/guest-reattach.stderr"; then
      record guest_volume_reattach_failed
      exit 1
    fi
    grep -Fq "$(<"$OUT/guest-write.sha256")" "$OUT/guest-reattach.txt" || { echo 'guest checksum mismatch after reattach' >&2; exit 1; }
    openstack server stop "$server_id"
    wait_server "$server_id" SHUTOFF
    openstack server show "$server_id" -f json >"$OUT/server-stopped.json"
    openstack server start "$server_id"
    wait_server "$server_id" ACTIVE
    openstack server show "$server_id" -f json >"$OUT/server-started.json"
    openstack server reboot --hard "$server_id"
    wait_server "$server_id" ACTIVE
    openstack server show "$server_id" -f json >"$OUT/server-rebooted.json"
  else
    record native_volume_create_failed
    exit 1
  fi
  if [[ "${EA_DELETE_ATTACHED_VOLUME_CHECK:-${EA_ATTACHMENT_RACE:-0}}" == 1 && -n "${volume_id:-}" ]]; then
    # SPEC-0052 requires a deterministic conflict while the native volume is
    # still attached. Do not race a detach against delete: that can make the
    # request observe an already-detached server and fail to prove the guard.
    # Compare every state field exposed by these authenticated public APIs;
    # they do not expose internal attachment/server generations.
    openstack server show "$server_id" -f json >"$OUT/delete-attached-server-before.json"
    compute_api "$compute_base/servers/$server_id/os-volume_attachments/$attachment_id" \
      >"$OUT/delete-attached-attachment-before.json"
    native_api "$native_base/volume/volumes/$volume_id" >"$OUT/delete-attached-volume-before.json"
    if ! jq -e --arg id "$server_id" '.id == $id and .status == "ACTIVE"' \
      "$OUT/delete-attached-server-before.json" >/dev/null; then
      echo 'server must be ACTIVE before attached-volume deletion rejection check' >&2
      exit 1
    fi
    if ! jq -e --arg attachment "$attachment_id" --arg volume "$volume_id" --arg server "$server_id" \
      '.volumeAttachment.attachment_id == $attachment and .volumeAttachment.volumeId == $volume and .volumeAttachment.serverId == $server' \
      "$OUT/delete-attached-attachment-before.json" >/dev/null; then
      echo 'attachment identity does not match the live server and volume' >&2
      exit 1
    fi
    if ! jq -e --arg volume "$volume_id" '.metadata.id == $volume and .status.state == "in_use"' \
      "$OUT/delete-attached-volume-before.json" >/dev/null; then
      echo 'volume must be in-use before attached-volume deletion rejection check' >&2
      exit 1
    fi
    if openstack server delete "$server_id" >"$OUT/delete-attached.out" 2>"$OUT/delete-attached.err"; then
      record server_delete_with_live_attachment_accepted
      echo 'server deletion unexpectedly succeeded while a native volume was attached' >&2
      exit 1
    fi
    if ! grep -Eqi '409|conflict' "$OUT/delete-attached.out" "$OUT/delete-attached.err"; then
      record server_delete_with_live_attachment_non_conflict_failure
      echo 'server deletion failed without an explicit attachment conflict' >&2
      exit 1
    fi
    openstack server show "$server_id" -f json >"$OUT/delete-attached-server-after.json"
    compute_api "$compute_base/servers/$server_id/os-volume_attachments/$attachment_id" \
      >"$OUT/delete-attached-attachment-after.json"
    native_api "$native_base/volume/volumes/$volume_id" >"$OUT/delete-attached-volume-after.json"
    for phase in before after; do
      jq -S '{id,status,task_state:."OS-EXT-STS:task_state",power_state:."OS-EXT-STS:power_state"}' \
        "$OUT/delete-attached-server-$phase.json" >"$OUT/delete-attached-server-$phase.state.json"
      jq -S '.volumeAttachment' "$OUT/delete-attached-attachment-$phase.json" \
        >"$OUT/delete-attached-attachment-$phase.state.json"
      jq -S '{id:.metadata.id,status:.status.state,generation:.metadata.generation}' \
        "$OUT/delete-attached-volume-$phase.json" >"$OUT/delete-attached-volume-$phase.state.json"
    done
    cmp -s "$OUT/delete-attached-server-before.state.json" "$OUT/delete-attached-server-after.state.json" || {
      record server_changed_after_attached_delete_rejection
      echo 'server state changed after attached-volume deletion rejection' >&2
      exit 1
    }
    cmp -s "$OUT/delete-attached-attachment-before.state.json" "$OUT/delete-attached-attachment-after.state.json" || {
      record attachment_changed_after_server_delete_rejection
      echo 'attachment state changed after server deletion rejection' >&2
      exit 1
    }
    cmp -s "$OUT/delete-attached-volume-before.state.json" "$OUT/delete-attached-volume-after.state.json" || {
      record volume_changed_after_server_delete_rejection
      echo 'volume state changed after server deletion rejection' >&2
      exit 1
    }
    record server_delete_with_live_attachment_rejected_with_visible_state_unchanged
  fi
  record "server=$server_id network=$network_id volume=${volume_id:-unsupported}"
}

cleanup() {
  local id cleanup_failed=0 native_base project_id compute_base server_name server_list candidate candidate_file owned_candidate candidate_error candidate_seen reconcile_error
  local -a server_candidates=() owned_candidates=()
  if [[ -n "$IMAGE_CFG" ]]; then
    rm -f -- "$IMAGE_CFG"
    IMAGE_CFG=""
  fi
  native_base="${O3K_NATIVE_API_URL:-http://127.0.0.1:18080/o3k/v1}"
  project_id="$(openstack token issue -f value -c project_id 2>/dev/null || true)"
  compute_base="${O3K_COMPUTE_ENDPOINT:-http://127.0.0.1:18080/v2.1/$project_id}"
  if [[ -s "$OUT/attachment.id" ]]; then
    id="$(<"$OUT/attachment.id")"
    compute_api -X DELETE "$compute_base/servers/$(<"$OUT/server.id")/os-volume_attachments/$id" >"$OUT/cleanup-attachment-delete.json" 2>"$OUT/cleanup-attachment-delete.stderr" || true
    if [[ -s "$OUT/volume.id" ]] && ! wait_native_state volumes "$(<"$OUT/volume.id")" available "$OUT/cleanup-volume-available.json"; then
      cleanup_failed=1
    fi
  fi
  if [[ -s "$OUT/server.id" ]]; then
    id="$(<"$OUT/server.id")"
    openstack server show "$id" -f json >"$OUT/server-before-cleanup.json" 2>/dev/null || true
    openstack console log show --lines 100 "$id" >"$OUT/console-log-before-cleanup.txt" 2>/dev/null || true
    openstack server delete "$id" >/dev/null 2>&1 || true
    wait_server_absent "$id" "$OUT/cleanup-server-final.json" "$OUT/cleanup-server-final.stderr" || cleanup_failed=1
  elif [[ -s "$OUT/server.name" && -s "$OUT/project.id" && -s "$OUT/workload-image.id" ]]; then
    # A transport failure can leave create's outcome unknown before the CLI
    # returns its ID. O3K's Nova metadata projection is intentionally empty,
    # so prove ownership through the exact preflighted name, scoped project,
    # and this invocation's private image. Multiple or mismatched candidates
    # are evidence only and are never mutated.
    server_name="$(<"$OUT/server.name")"
    project_id="$(<"$OUT/project.id")"
    image_id="$(<"$OUT/workload-image.id")"
    server_list="$OUT/cleanup-ambiguous-server-list.json"
    candidate_file="$OUT/cleanup-ambiguous-server-show.json"
    owned_candidate=""
    candidate_seen=0
    reconcile_error=0
    for _ in $(seq 1 "${EA_WORKLOAD_WAIT_ATTEMPTS:-60}"); do
      candidate_error=0
      if ! openstack server list --name "$server_name" -f json >"$server_list" 2>"$OUT/cleanup-ambiguous-server-list.stderr" \
        || ! jq -e 'type == "array"' "$server_list" >/dev/null; then
        cleanup_failed=1
        reconcile_error=1
        break
      fi
      mapfile -t server_candidates < <(jq -r --arg name "$server_name" '.[] | select(.Name == $name) | .ID' "$server_list")
      [[ "${#server_candidates[@]}" -eq 0 ]] || candidate_seen=1
      owned_candidates=()
      for candidate in "${server_candidates[@]}"; do
        [[ -n "$candidate" ]] || continue
        if ! openstack server show "$candidate" -f json >"$candidate_file" 2>"$OUT/cleanup-ambiguous-server-show.stderr"; then
          cleanup_failed=1
          candidate_error=1
          continue
        fi
        if jq -e --arg name "$server_name" --arg project "$project_id" --arg image "$image_id" \
          '.name == $name and .project_id == $project and .image.id == $image' "$candidate_file" >/dev/null; then
          owned_candidates+=("$candidate")
          continue
        fi
        if ! grep -Fxq "$candidate" "$OUT/cleanup-ambiguous-server-unowned.txt" 2>/dev/null; then
          printf '%s\n' "$candidate" >>"$OUT/cleanup-ambiguous-server-unowned.txt"
        fi
      done
      if [[ "$candidate_error" == 1 ]]; then
        reconcile_error=1
        record cleanup_server_create_outcome_candidate_uninspectable
        break
      elif [[ "${#owned_candidates[@]}" -eq 1 ]]; then
        owned_candidate="${owned_candidates[0]}"
        printf '%s\n' "$owned_candidate" >"$OUT/server.id"
        openstack server delete "$owned_candidate" >/dev/null 2>"$OUT/cleanup-ambiguous-server-delete.stderr" || true
        wait_server_absent "$owned_candidate" "$OUT/cleanup-server-final.json" "$OUT/cleanup-server-final.stderr" || cleanup_failed=1
        break
      elif [[ "${#owned_candidates[@]}" -gt 1 ]]; then
        printf '%s\n' "${owned_candidates[@]}" >"$OUT/cleanup-ambiguous-server-owned-candidates.txt"
        cleanup_failed=1
        reconcile_error=1
        record cleanup_server_create_outcome_multiple_owned_candidates
        break
      fi
      sleep 2
    done
    if [[ -z "$owned_candidate" && "$candidate_seen" == 0 && "$reconcile_error" == 0 ]]; then
      record cleanup_server_create_outcome_verified_absent
    elif [[ -z "$owned_candidate" ]]; then
      cleanup_failed=1
      record cleanup_server_create_outcome_unresolved
    fi
  fi
  if [[ -s "$OUT/volume.id" ]]; then
    id="$(<"$OUT/volume.id")"
    native_api -X DELETE "$native_base/volume/volumes/$id" >"$OUT/cleanup-volume-delete.json" 2>"$OUT/cleanup-volume-delete.stderr" || true
    wait_native_absent volumes "$id" "$OUT/cleanup-volume-final.json" || cleanup_failed=1
  fi
  if [[ -s "$OUT/subnet.id" ]]; then
    id="$(<"$OUT/subnet.id")"
    openstack subnet delete "$id" >"$OUT/cleanup-subnet-delete.out" 2>"$OUT/cleanup-subnet-delete.err" || true
    wait_openstack_absent subnet "$id" "$OUT/cleanup-subnet-final.json" "$OUT/cleanup-subnet-final.err" || cleanup_failed=1
  fi
  if [[ -s "$OUT/network.id" ]]; then
    id="$(<"$OUT/network.id")"
    openstack network delete "$id" >"$OUT/cleanup-network-delete.out" 2>"$OUT/cleanup-network-delete.err" || true
    wait_openstack_absent network "$id" "$OUT/cleanup-network-final.json" "$OUT/cleanup-network-final.err" || cleanup_failed=1
  fi
  if [[ -s "$OUT/security-group.id" ]]; then
    id="$(<"$OUT/security-group.id")"
    if [[ -s "$OUT/security-group-rule.id" ]]; then
      local rule_id; rule_id="$(<"$OUT/security-group-rule.id")"
      openstack security group rule delete "$rule_id" >"$OUT/cleanup-security-group-rule-delete.out" 2>"$OUT/cleanup-security-group-rule-delete.err" || true
      wait_openstack_absent security-group-rule "$rule_id" "$OUT/cleanup-security-group-rule-final.json" "$OUT/cleanup-security-group-rule-final.err" || cleanup_failed=1
    fi
    openstack security group delete "$id" >"$OUT/cleanup-security-group-delete.out" 2>"$OUT/cleanup-security-group-delete.err" || true
    wait_openstack_absent security-group "$id" "$OUT/cleanup-security-group-final.json" "$OUT/cleanup-security-group-final.err" || cleanup_failed=1
  fi
  if [[ -s "$OUT/image.id" ]]; then
    id="$(<"$OUT/image.id")"
    openstack image delete "$id" >"$OUT/cleanup-image-delete.out" 2>"$OUT/cleanup-image-delete.err" || true
    wait_openstack_absent image "$id" "$OUT/cleanup-image-final.json" "$OUT/cleanup-image-final.err" || cleanup_failed=1
  fi
  if [[ -s "$OUT/keypair.name" ]]; then
    id="$(<"$OUT/keypair.name")"
    openstack keypair delete "$id" >"$OUT/cleanup-keypair-delete.out" 2>"$OUT/cleanup-keypair-delete.err" || true
    wait_openstack_absent keypair "$id" "$OUT/cleanup-keypair-final.json" "$OUT/cleanup-keypair-final.err" || cleanup_failed=1
  fi
  openstack server list --name "$PREFIX" -f json >"$OUT/cleanup-servers.json" || true
  openstack network list --name "$PREFIX" -f json >"$OUT/cleanup-networks.json" || true
  local cleanup_state
  for cleanup_state in "$OUT"/cleanup-*-final.json.state; do
    [[ -f "$cleanup_state" ]] || continue
    if [[ "$(<"$cleanup_state")" == unknown ]]; then
      record "cleanup_unknown_resource=${cleanup_state##*/}"
    else
      record "cleanup_verified_absent=${cleanup_state##*/}"
    fi
  done
  if [[ "$cleanup_failed" == 0 ]]; then
    printf '%s\n' 'status=passed' >"$OUT/cleanup-result.txt"
    record cleanup
  else
    printf '%s\n' 'status=failed' >"$OUT/cleanup-result.txt"
    record cleanup_leak_or_timeout
    return 1
  fi
}

case "${1:-}" in readiness) readiness ;; run) run ;; cleanup) cleanup ;; guest-target) guest_target "${2:?server id required}" "${3:?network name required}" ;; pin-host-key) pin_guest_host_key_from_console "${2:?server id required}" ;; print-guest-write) guest_write_script "$(printf '%q' "${2:?device required}")" ;; print-guest-reattach) guest_reattach_script "$(printf '%q' "${2:?device required}")" ;; *) echo "usage: $0 readiness|run|cleanup|guest-target|pin-host-key|print-guest-write|print-guest-reattach" >&2; exit 2 ;; esac

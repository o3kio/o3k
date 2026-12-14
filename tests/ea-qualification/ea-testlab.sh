#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
EA_CONFIG_FILE="${EA_CONFIG_FILE:-$ROOT_DIR/tests/ea-qualification/ea-config.env}"
[[ -f "$EA_CONFIG_FILE" && ! -L "$EA_CONFIG_FILE" ]] || {
  echo "qualification config is missing or unsafe: $EA_CONFIG_FILE" >&2
  exit 1
}
# shellcheck source=tests/ea-qualification/ea-config.env
source "$EA_CONFIG_FILE"
source "$ROOT_DIR/tests/ea-qualification/data-disk-serial.sh"
STATE="$EA_POOL_ROOT/.ea-owned"
KNOWN_HOSTS="$EA_POOL_ROOT/known_hosts"
SSH_KEY="$EA_POOL_ROOT/compute_id_ed25519"

validate_config() {
  local variable value
  for variable in EA_RUN_ID EA_NETWORK EA_NETWORK_BRIDGE EA_POOL EA_DOMAIN_PREFIX; do
    value="${!variable}"
    [[ "$value" =~ ^[A-Za-z0-9_.-]{1,64}$ && "$value" != *..* ]] || {
      echo "invalid qualification config value: $variable" >&2
      exit 2
    }
  done
  for variable in EA_NETWORK_UUID EA_POOL_UUID; do
    value="${!variable}"
    [[ "$value" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] || {
      echo "invalid qualification config value: $variable" >&2
      exit 2
    }
  done
  [[ "$EA_NETWORK_BRIDGE" =~ ^[A-Za-z0-9_-]{1,15}$ ]] || {
    echo "invalid qualification bridge name" >&2; exit 2;
  }
  [[ "$EA_IMAGE_ROOT" =~ ^/[A-Za-z0-9_./-]+$ \
    && "$EA_POOL_ROOT" =~ ^/[A-Za-z0-9_./-]+$ \
    && "$EA_BASE_IMAGE" =~ ^/[A-Za-z0-9_./-]+$ ]] || {
    echo "qualification paths may contain only absolute path-safe characters" >&2; exit 2;
  }
  for value in "$EA_IMAGE_ROOT" "$EA_POOL_ROOT" "$EA_BASE_IMAGE"; do
    [[ "$value" != *'/../'* && "$value" != */.. && "$value" != *'/./'* && "$value" != */. ]] || {
      echo "qualification paths must not contain dot components" >&2; exit 2;
    }
  done
  [[ "$EA_BASE_SHA256" =~ ^[0-9a-f]{64}$ ]] || {
    echo "invalid pinned Ubuntu image checksum" >&2; exit 2;
  }
  [[ "$EA_HOSTS" == 1 || "$EA_HOSTS" == 3 || "$EA_HOSTS" == 4 ]] || {
    echo "EA_HOSTS is the total domain count and must be 1, 3, or 4" >&2; exit 2;
  }
  [[ "${EA_LVM_DISK_GIB:-}" =~ ^[1-9][0-9]*$ ]] || {
    echo "EA_LVM_DISK_GIB must be a positive integer number of GiB" >&2; exit 2;
  }
  validate_domain_uuid_plan "$EA_HOSTS"
  python3 - "$EA_NETWORK_CIDR" "$EA_NETWORK_GATEWAY" "$EA_DHCP_START" "$EA_DHCP_END" <<'PY'
import ipaddress
import sys

try:
    network = ipaddress.ip_network(sys.argv[1], strict=True)
    addresses = [ipaddress.ip_address(value) for value in sys.argv[2:]]
except ValueError as error:
    raise SystemExit(f"invalid qualification network config: {error}")
if not isinstance(network, ipaddress.IPv4Network) or any(
    not isinstance(address, ipaddress.IPv4Address) for address in addresses
):
    raise SystemExit("qualification network and addresses must use IPv4")
if network.prefixlen != 24:
    raise SystemExit("qualification network must use the supported /24 prefix")
if any(address not in network for address in addresses):
    raise SystemExit("gateway and DHCP range must be inside the campaign subnet")
if any(
    address in (network.network_address, network.broadcast_address)
    for address in addresses
):
    raise SystemExit("gateway and DHCP range must use assignable host addresses")
if addresses[0] >= addresses[1] or addresses[1] > addresses[2] or len(set(addresses)) != len(addresses):
    raise SystemExit("gateway and DHCP range must be distinct and ordered")
PY
  [[ "$EA_POOL_ROOT" == "$EA_IMAGE_ROOT"/* ]] || {
    echo "qualification pool must be inside its campaign image root" >&2; exit 2;
  }
}

ea_capacity_budget() {
  local requested_hosts="$1" guest_memory_mb host_overhead_mb commit_needed_mb disk_needed_gib
  case "$requested_hosts" in
    1) guest_memory_mb=8192 ;;
    3) guest_memory_mb=20480 ;;
    4) guest_memory_mb=26624 ;;
    *) echo "capacity budget host count must be 1, 3, or 4" >&2; return 2 ;;
  esac
  host_overhead_mb=$((requested_hosts * 1024))
  commit_needed_mb=$((guest_memory_mb + host_overhead_mb))
  disk_needed_gib=$((requested_hosts * (20 + EA_LVM_DISK_GIB) + 1 + 35))
  (( disk_needed_gib < EA_MIN_FREE_GIB )) && disk_needed_gib="$EA_MIN_FREE_GIB"
  printf '%s %s %s\n' "$((guest_memory_mb + host_overhead_mb + 35 * 1024))" \
    "$commit_needed_mb" "$disk_needed_gib"
}

storage_capacity_path() {
  if [[ -d "$EA_POOL_ROOT" && ! -L "$EA_POOL_ROOT" ]]; then
    printf '%s\n' "$EA_POOL_ROOT"
  else
    printf '%s\n' "$EA_IMAGE_ROOT"
  fi
}

admit_capacity() {
  local requested_hosts="$1" available_memory_mb="$2" commit_headroom_mb="$3" available_disk_kib="$4"
  local required_memory_mb required_commit_mb required_disk_gib
  read -r required_memory_mb required_commit_mb required_disk_gib < <(ea_capacity_budget "$requested_hosts")
  if (( available_memory_mb < required_memory_mb )); then
    echo "capacity admission FAIL: MemAvailable ${available_memory_mb} MiB; need ${required_memory_mb} MiB including the 35 GiB reserve and per-domain overhead" >&2
    return 1
  fi
  if (( commit_headroom_mb < required_commit_mb )); then
    echo "capacity admission FAIL: commit headroom ${commit_headroom_mb} MiB; need ${required_commit_mb} MiB for guest memory and per-domain overhead" >&2
    return 1
  fi
  if (( available_disk_kib < required_disk_gib * 1024 * 1024 )); then
    local required_disk_kib=$((required_disk_gib * 1024 * 1024))
    local disk_deficit_kib=$((required_disk_kib - available_disk_kib))
    echo "capacity admission FAIL: disk shortfall ${disk_deficit_kib} KiB; need ${required_disk_gib} GiB including the 35 GiB reserve and campaign growth bound" >&2
    return 1
  fi
  echo "capacity admission PASS: hosts=${requested_hosts} memory_need_mib=${required_memory_mb} commit_need_mib=${required_commit_mb} disk_need_gib=${required_disk_gib}"
}

validate_domain_uuid_plan() {
  local requested_hosts="$1" letter variable value any_configured=false
  local -A seen=()
  case "$requested_hosts" in
    1) local letters=(a) ;;
    3) local letters=(a b c) ;;
    4) local letters=(a b c d) ;;
    *) echo "domain UUID plan host count must be 1, 3, or 4" >&2; return 2 ;;
  esac
  for letter in a b c d; do
    variable="EA_DOMAIN_UUID_${letter^^}"
    value="${!variable:-}"
    [[ -n "$value" ]] || continue
    any_configured=true
    [[ "$value" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] || {
      echo "invalid domain UUID plan value: $variable" >&2
      return 2
    }
    [[ -z "${seen[$value]:-}" ]] || {
      echo "domain UUID plan values must be distinct" >&2
      return 2
    }
    seen[$value]=1
  done
  [[ "$any_configured" == true ]] || return 0
  for letter in "${letters[@]}"; do
    variable="EA_DOMAIN_UUID_${letter^^}"
    [[ -n "${!variable:-}" ]] || {
      echo "domain UUID plan requires $variable for every requested host" >&2
      return 2
    }
  done
}

domain_uuid_for() {
  local letter="$1" variable value
  [[ "$letter" =~ ^[a-d]$ ]] || { echo "invalid domain UUID host letter" >&2; return 2; }
  variable="EA_DOMAIN_UUID_${letter^^}"
  value="${!variable:-}"
  if [[ -z "$value" ]]; then
    value="$(uuidgen)"
  fi
  [[ "$value" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] || {
    echo "invalid domain UUID for host $letter" >&2
    return 2
  }
  printf '%s\n' "$value"
}

verify_domain_uuids_unclaimed() {
  local defined_uuids="$1" uuid
  shift
  for uuid in "$@"; do
    if grep -Fxq "$uuid" <<<"$defined_uuids"; then
      echo "refusing domain UUID already owned by a defined libvirt domain: $uuid" >&2
      return 1
    fi
  done
}
validate_config

virsh_system() {
  virsh -c qemu:///system "$@"
}

usage() {
  echo "usage: $0 inventory|provision [HOST_COUNT: 1|3|4]|ssh HOST COMMAND...|cleanup" >&2
  exit 2
}

owned() {
  [[ -f "$STATE" && ! -L "$STATE" ]] \
    && [[ "$(head -n 1 "$STATE")" == "o3k-ea-qualification-owned-v2" ]] \
    && grep -Fxq "run=$EA_RUN_ID" "$STATE" \
    && grep -Fxq "network=$EA_NETWORK" "$STATE" \
    && grep -Fxq "network_uuid=$EA_NETWORK_UUID" "$STATE" \
    && grep -Fxq "pool=$EA_POOL" "$STATE" \
    && grep -Fxq "pool_uuid=$EA_POOL_UUID" "$STATE"
}

verify_cleanup_paths() {
  local image_root pool_root
  [[ -d "$EA_IMAGE_ROOT" && ! -L "$EA_IMAGE_ROOT" && -d "$EA_POOL_ROOT" && ! -L "$EA_POOL_ROOT" ]] || {
    echo "refusing cleanup: campaign image or pool path is missing or a symlink" >&2
    return 1
  }
  image_root="$(realpath -e -- "$EA_IMAGE_ROOT")" || return 1
  pool_root="$(realpath -e -- "$EA_POOL_ROOT")" || return 1
  [[ "$image_root" == "$EA_IMAGE_ROOT" \
    && "$pool_root" == "$EA_POOL_ROOT" \
    && "$pool_root" == "$image_root/$EA_RUN_ID" ]] || {
    echo "refusing cleanup: campaign paths no longer resolve to their configured locations" >&2
    return 1
  }
}

verify_ids() {
  [[ "$(virsh_system net-uuid "$EA_NETWORK" 2>/dev/null || true)" == "$EA_NETWORK_UUID" ]] \
    && [[ "$(virsh_system pool-uuid "$EA_POOL" 2>/dev/null || true)" == "$EA_POOL_UUID" ]]
}

verify_cleanup_ids() {
  local names
  names="$(virsh_system net-list --all --name)" || {
    echo "refusing cleanup: cannot inspect libvirt networks" >&2; return 1;
  }
  if grep -Fxq "$EA_NETWORK" <<<"$names"; then
    [[ "$(virsh_system net-uuid "$EA_NETWORK")" == "$EA_NETWORK_UUID" ]] || {
      echo "refusing cleanup: campaign network name has a different UUID" >&2; return 1;
    }
  fi
  names="$(virsh_system pool-list --all --name)" || {
    echo "refusing cleanup: cannot inspect libvirt storage pools" >&2; return 1;
  }
  if grep -Fxq "$EA_POOL" <<<"$names"; then
    [[ "$(virsh_system pool-uuid "$EA_POOL")" == "$EA_POOL_UUID" ]] || {
      echo "refusing cleanup: campaign pool name has a different UUID" >&2; return 1;
    }
  fi
}

verify_base_image() {
  [[ -f "$EA_BASE_IMAGE" && ! -L "$EA_BASE_IMAGE" ]] || {
    echo "pinned Ubuntu base image is missing or not a regular file: $EA_BASE_IMAGE" >&2
    exit 1
  }
  [[ "$(sha256sum "$EA_BASE_IMAGE" | awk '{print $1}')" == "$EA_BASE_SHA256" ]] || {
    echo "pinned Ubuntu base image checksum mismatch" >&2
    exit 1
  }
}

inventory() {
  echo "EA run=$EA_RUN_ID network=$EA_NETWORK pool=$EA_POOL"
  virsh_system net-info "$EA_NETWORK" 2>&1 || true
  virsh_system pool-info "$EA_POOL" 2>&1 || true
  virsh_system list --all --name | grep -F "$EA_DOMAIN_PREFIX" || true
  df -h "$EA_IMAGE_ROOT"
  sha256sum "$EA_BASE_IMAGE"
  [[ ! -f "$STATE" ]] || { echo "ownership marker present: $STATE"; sed -n '/^host_[abcd]=/p' "$STATE"; }
}

define_network_and_pool() {
  mkdir -p "$EA_POOL_ROOT"
  [[ "$(realpath -m "$EA_POOL_ROOT")" == "$EA_IMAGE_ROOT/$EA_RUN_ID" ]] || {
    echo "campaign pool path escapes the configured image root" >&2
    exit 1
  }
  local network_names network_name network_xml
  network_xml_dir="$(mktemp -d)"
  network_probe_cleanup() {
    trap - RETURN
    rm -rf -- "$network_xml_dir"
  }
  trap network_probe_cleanup RETURN
  network_names="$(virsh_system net-list --all --name)" || { echo "cannot inspect defined libvirt networks" >&2; exit 1; }
  local network_index=0
  while IFS= read -r network_name; do
    [[ -n "$network_name" && "$network_name" != "$EA_NETWORK" ]] || continue
    network_index=$((network_index + 1))
    network_xml="$network_xml_dir/network-$network_index.xml"
    virsh_system net-dumpxml "$network_name" >"$network_xml" || { echo "cannot inspect network: $network_name" >&2; exit 1; }
  done <<<"$network_names"
  local host_routes
  host_routes="$(ip -o route show table all)" || { echo "cannot inspect host routes" >&2; exit 1; }
  printf '%s\n' "$host_routes" >"$network_xml_dir/routes"
  ip -o -4 addr show >"$network_xml_dir/addresses"
  local network_xml_args=()
  shopt -s nullglob
  network_xml_args=("$network_xml_dir"/*.xml)
  shopt -u nullglob
  cidr_checker="${EA_NETWORK_CIDR_CHECKER:-$(dirname "$0")/check-network-cidr.py}"
  [[ -f "$cidr_checker" && ! -L "$cidr_checker" ]] || { echo "CIDR checker missing" >&2; exit 1; }
  python3 "$cidr_checker" "$EA_NETWORK_CIDR" \
    "${network_xml_args[@]}" "$network_xml_dir/routes" "$network_xml_dir/addresses"
  if virsh_system net-info "$EA_NETWORK" >/dev/null 2>&1; then
    [[ "$(virsh_system net-uuid "$EA_NETWORK")" == "$EA_NETWORK_UUID" ]] || {
      echo "refusing existing network with a different UUID: $EA_NETWORK" >&2; exit 1;
    }
  else
    local network_xml
    network_xml="$(mktemp)"
    cat >"$network_xml" <<XML
<network>
  <name>$EA_NETWORK</name>
  <uuid>$EA_NETWORK_UUID</uuid>
  <forward mode='nat'/>
  <bridge name='$EA_NETWORK_BRIDGE'/>
  <ip address='$EA_NETWORK_GATEWAY' netmask='255.255.255.0'>
    <dhcp><range start='$EA_DHCP_START' end='$EA_DHCP_END'/></dhcp>
  </ip>
</network>
XML
    virsh_system net-define "$network_xml"
    rm -f -- "$network_xml"
    virsh_system net-start "$EA_NETWORK"
    virsh_system net-autostart "$EA_NETWORK"
  fi
  if virsh_system pool-info "$EA_POOL" >/dev/null 2>&1; then
    [[ "$(virsh_system pool-uuid "$EA_POOL")" == "$EA_POOL_UUID" ]] || {
      echo "refusing existing storage pool with a different UUID: $EA_POOL" >&2; exit 1;
    }
    # virsh pool-list lists active pools unless --all is requested.  The
    # state-running option is not supported by the libvirt virsh shipped on
    # the supported Ubuntu/Debian hosts, so keep the portable active-list
    # query and fail closed when the pool is merely defined but inactive.
    virsh_system pool-list --name | grep -Fxq "$EA_POOL" || {
      echo "refusing inactive existing storage pool: $EA_POOL" >&2; exit 1;
    }
    local existing_pool_target
    existing_pool_target="$(virsh_system pool-dumpxml "$EA_POOL" | python3 -c 'import sys,xml.etree.ElementTree as ET; r=ET.fromstring(sys.stdin.read()); print((r.findtext("./name") or "") + "\t" + (r.findtext("./uuid") or "") + "\t" + (r.findtext("./target/path") or ""))')" || {
      echo "refusing unreadable or malformed storage pool XML: $EA_POOL" >&2; exit 1;
    }
    IFS=$'\t' read -r existing_pool_name existing_pool_uuid existing_pool_target <<<"$existing_pool_target"
    [[ "$existing_pool_name" == "$EA_POOL" && "$existing_pool_uuid" == "$EA_POOL_UUID" \
      && -n "$existing_pool_target" && -d "$existing_pool_target" && ! -L "$existing_pool_target" \
      && "$(realpath -e -- "$existing_pool_target")" == "$(realpath -e -- "$EA_POOL_ROOT")" ]] || {
      echo "refusing existing storage pool with an unexpected target: $EA_POOL" >&2; exit 1;
    }
  else
    local pool_xml
    pool_xml="$(mktemp)"
    cat >"$pool_xml" <<XML
<pool type='dir'>
  <name>$EA_POOL</name>
  <uuid>$EA_POOL_UUID</uuid>
  <target><path>$EA_POOL_ROOT</path></target>
</pool>
XML
    virsh_system pool-define "$pool_xml"
    rm -f -- "$pool_xml"
    virsh_system pool-start "$EA_POOL"
    virsh_system pool-autostart "$EA_POOL"
  fi
  verify_ids || { echo "network or pool UUID mismatch" >&2; exit 1; }
}

host_letter() {
  case "$1" in a|b|c|d) printf '%s' "$1" ;; *) echo "invalid host name" >&2; return 2 ;; esac
}

role_for_letter() {
  [[ "$1" == a ]] && printf 'controller' || printf 'compute'
}

lookup_ip() {
  local domain="$1" mac=""
  mac="$(virsh_system domiflist "$domain" | awk 'NR>2 && $2!="" {print $5; exit}')"
  [[ -n "$mac" ]] || return 1
  for _ in $(seq 1 240); do
    local ip
    ip="$(virsh_system net-dhcp-leases "$EA_NETWORK" | awk -v m="$mac" 'tolower($3)==tolower(m) && $4=="ipv4" {sub(/\/24$/, "", $5); print $5; exit}')"
    [[ -n "$ip" ]] && { printf '%s' "$ip"; return 0; }
    sleep 5
  done
  echo "no DHCP lease appeared for $domain" >&2
  return 1
}

ssh_guest() {
  local letter domain ip
  letter="$(host_letter "$1")"
  domain="${EA_DOMAIN_PREFIX}${letter}"
  shift
  ip="$(lookup_ip "$domain")"
  # The connection uses the stable domain alias while the transport reaches
  # the guest through its DHCP address. Keep both names bound to the exact
  # injected key so OpenSSH never falls back to an unpinned IP lookup.
  local pinned
  pinned="$(ssh-keygen -F "$domain" -f "$KNOWN_HOSTS" 2>/dev/null | awk '!/^#/ && NF >= 3 {print $2, $3; exit}')"
  [[ "$pinned" =~ ^ssh-ed25519[[:space:]][A-Za-z0-9+/=]+$ ]] || {
    echo "missing or malformed pinned host key for $domain" >&2
    return 1
  }
  if ! ssh-keygen -F "$ip" -f "$KNOWN_HOSTS" >/dev/null 2>&1; then
    printf '%s,%s %s\n' "$domain" "$ip" "$pinned" >>"$KNOWN_HOSTS"
  fi
  ssh -i "$SSH_KEY" \
    -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$KNOWN_HOSTS" -o HostKeyAlias="$domain" \
    "eaoperator@$ip" "$@"
}

provision() {
  local requested_hosts="${1:-$EA_HOSTS}"
  [[ "$requested_hosts" == 1 || "$requested_hosts" == 3 || "$requested_hosts" == 4 ]] || {
    echo "provision host count must be 1, 3, or 4" >&2; exit 2;
  }
  validate_domain_uuid_plan "$requested_hosts"
  [[ "$(realpath -m -- "$EA_IMAGE_ROOT")" == "$EA_IMAGE_ROOT" \
    && "$(realpath -m -- "$EA_POOL_ROOT")" == "$EA_POOL_ROOT" ]] || {
    echo "refusing provision: configured campaign paths contain symlinked components" >&2
    exit 1
  }
  local hosts=(a)
  [[ "$requested_hosts" == 3 ]] && hosts=(a b c)
  [[ "$requested_hosts" == 4 ]] && hosts=(a b c d)
  verify_base_image
  local required_free_gib="${EA_MIN_FREE_GIB:-20}" available_kib
  [[ "$required_free_gib" =~ ^[1-9][0-9]*$ ]] || { echo 'EA_MIN_FREE_GIB must be a positive integer' >&2; exit 2; }
  EA_MIN_FREE_GIB="$required_free_gib"
  available_kib="$(df --output=avail -k "$(storage_capacity_path)" | awk 'NR==2 {print $1}')"
  [[ "$available_kib" =~ ^[0-9]+$ ]] || { echo "cannot determine available campaign storage under $EA_IMAGE_ROOT" >&2; exit 1; }
  for tool in virsh virt-install qemu-img virt-customize genisoimage ssh ssh-keygen uuidgen; do
    command -v "$tool" >/dev/null || { echo "required host tool is missing: $tool" >&2; exit 1; }
  done
  [[ -c /dev/kvm ]] || { echo "/dev/kvm is unavailable" >&2; exit 1; }
  local required_ram_mb required_vcpus node_mem_mb node_cpus available_mem_mb commit_limit_mb committed_mb commit_headroom_mb
  required_ram_mb=$(( requested_hosts == 1 ? 8192 : 8192 + (requested_hosts - 1) * 6144 ))
  required_vcpus=$(( requested_hosts * 4 ))
  node_mem_mb="$(virsh_system nodeinfo 2>/dev/null | awk -F: '/^Memory size:/ {gsub(/[[:space:]]/, "", $2); print int($2/1024)}')"
  node_cpus="$(virsh_system nodeinfo 2>/dev/null | awk -F: '/^CPU\(s\):/ {gsub(/[[:space:]]/, "", $2); print $2}')"
  available_mem_mb="$(awk '/^MemAvailable:/ {print int($2/1024)}' /proc/meminfo 2>/dev/null || true)"
  commit_limit_mb="$(awk '/^CommitLimit:/ {print int($2/1024)}' /proc/meminfo 2>/dev/null || true)"
  committed_mb="$(awk '/^Committed_AS:/ {print int($2/1024)}' /proc/meminfo 2>/dev/null || true)"
  [[ "$commit_limit_mb" =~ ^[0-9]+$ && "$committed_mb" =~ ^[0-9]+$ ]] || {
    echo "cannot determine host commit headroom" >&2; exit 1;
  }
  commit_headroom_mb=$(( commit_limit_mb > committed_mb ? commit_limit_mb - committed_mb : 0 ))
  [[ "$node_mem_mb" =~ ^[0-9]+$ && "$node_cpus" =~ ^[0-9]+$ && "$available_mem_mb" =~ ^[0-9]+$ \
    && "$node_mem_mb" -ge "$required_ram_mb" \
    && "$node_cpus" -ge "$required_vcpus" ]] || {
    echo "insufficient libvirt host topology (need ${required_vcpus} vCPU/${required_ram_mb} MiB; memory ${node_mem_mb:-unknown} MiB, CPUs ${node_cpus:-unknown})" >&2; exit 1;
  }
  admit_capacity "$requested_hosts" "$available_mem_mb" "$commit_headroom_mb" "$available_kib" || exit 1
  [[ ! -e "$STATE" ]] || { echo "campaign marker already exists; use inventory or cleanup first" >&2; exit 1; }
  for letter in "${hosts[@]}"; do
    local domain disk seed lvmdisk hostkey ip user_pub
    domain="${EA_DOMAIN_PREFIX}${letter}"
    disk="$EA_POOL_ROOT/${domain}.qcow2"
    seed="$EA_POOL_ROOT/${domain}-seed.iso"
    lvmdisk="$EA_POOL_ROOT/${domain}-lvm.qcow2"
    hostkey="$EA_POOL_ROOT/.${domain}-hostkey"
    [[ ! -e "$disk" && ! -e "$seed" && ! -e "$lvmdisk" && ! -e "$hostkey" ]] || {
      echo "refusing preexisting campaign file for $domain" >&2; exit 1;
    }
    if virsh_system dominfo "$domain" >/dev/null 2>&1; then
      echo "refusing preexisting domain $domain" >&2; exit 1;
    fi
  done
  [[ ! -d "$EA_POOL_ROOT" || -z "$(find "$EA_POOL_ROOT" -mindepth 1 -maxdepth 1 -print -quit)" ]] || {
    echo "refusing nonempty campaign directory without its ownership marker" >&2; exit 1;
  }
  local -A host_uuids=()
  local -A used_uuids=()
  for letter in "${hosts[@]}"; do
    local uuid
    uuid="$(domain_uuid_for "$letter")"
    [[ "$uuid" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] || {
      echo "uuidgen returned an invalid domain UUID" >&2; exit 1;
    }
    [[ -z "${used_uuids[$uuid]:-}" ]] || {
      echo "domain UUIDs must be unique within the campaign" >&2; exit 1;
    }
    used_uuids[$uuid]=1
    host_uuids[$letter]="$uuid"
  done
  local defined_uuids
  defined_uuids="$(virsh_system list --all --uuid)" || {
    echo "cannot inspect existing libvirt domain UUIDs" >&2; exit 1;
  }
  local planned_uuids=()
  for letter in "${hosts[@]}"; do
    planned_uuids+=("${host_uuids[$letter]}")
  done
  verify_domain_uuids_unclaimed "$defined_uuids" "${planned_uuids[@]}" || exit 1
  # qemu's confined worker account must be able to traverse the pool path;
  # private credentials and evidence stay in separate 0700/0600 files.
  install -d -m 0755 "$EA_POOL_ROOT"
  chmod 0755 "$EA_POOL_ROOT"
  local state_contents
  umask 077
  state_contents="$(cat <<EOF
o3k-ea-qualification-owned-v2
run=$EA_RUN_ID
network=$EA_NETWORK
network_uuid=$EA_NETWORK_UUID
pool=$EA_POOL
pool_uuid=$EA_POOL_UUID
host_count=$requested_hosts
EOF
  )"
  for letter in "${hosts[@]}"; do
    local domain disk seed lvmdisk uuid
    domain="${EA_DOMAIN_PREFIX}${letter}"
    disk="$EA_POOL_ROOT/${domain}.qcow2"
    seed="$EA_POOL_ROOT/${domain}-seed.iso"
    lvmdisk="$EA_POOL_ROOT/${domain}-lvm.qcow2"
    uuid="${host_uuids[$letter]}"
    state_contents+=$'\n'"host_${letter}=${domain}|$(role_for_letter "$letter")|${uuid}|${disk}|${seed}|${lvmdisk}"
  done
  printf '%s\n' "$state_contents" >"$STATE"
  chmod 0600 "$STATE"

  # Persist campaign ownership before the first libvirt network/pool mutation.
  define_network_and_pool
  install -d -m 0700 "$EA_POOL_ROOT/credentials"
  [[ ! -e "$SSH_KEY" ]] || { echo "refusing preexisting SSH client key" >&2; exit 1; }
  ssh-keygen -q -t ed25519 -N '' -C "$EA_RUN_ID operator" -f "$SSH_KEY"
  chmod 0600 "$SSH_KEY"
  # Provisioning may require root for system libvirt, but subsequent `ssh`
  # actions run as the invoking operator. Keep private campaign credentials
  # readable only by that same operator identity.
  local campaign_uid="${SUDO_UID:-$(id -u)}"
  local campaign_gid="${SUDO_GID:-$(id -g)}"
  chown "$campaign_uid:$campaign_gid" "$SSH_KEY" "$SSH_KEY.pub"
  user_pub="$(cat "$SSH_KEY.pub")"
  : >"$KNOWN_HOSTS"
  chmod 0600 "$KNOWN_HOSTS"
  chown "$campaign_uid:$campaign_gid" "$KNOWN_HOSTS"
  for letter in "${hosts[@]}"; do
    local domain disk seed lvmdisk hostkey hostpub hostcfg userdata metadata uuid ram_mb data_serial
    domain="${EA_DOMAIN_PREFIX}${letter}"
    disk="$EA_POOL_ROOT/${domain}.qcow2"
    seed="$EA_POOL_ROOT/${domain}-seed.iso"
    lvmdisk="$EA_POOL_ROOT/${domain}-lvm.qcow2"
    data_serial="$(o3k_ea_data_disk_serial "$EA_RUN_ID" "$letter")"
    hostkey="$EA_POOL_ROOT/.${domain}-hostkey"
    hostpub="$hostkey.pub"
    hostcfg="$EA_POOL_ROOT/.${domain}-cloud.cfg"
    uuid="$(sed -n "s/^host_${letter}=//p" "$STATE" | cut -d'|' -f3)"
    ram_mb=6144
    [[ "$letter" != a ]] || ram_mb=8192

    # Exact intended identities were persisted before the first VM mutation.
    qemu-img create -q -f qcow2 -F qcow2 -b "$EA_BASE_IMAGE" "$disk" 20G
    ssh-keygen -q -t ed25519 -N '' -C "$domain" -f "$hostkey"
    # cloud-init normally deletes pre-existing host keys on first boot. Preserve
    # the injected per-guest key so strict known_hosts pinning remains valid.
    printf 'ssh_deletekeys: false\n' >"$hostcfg"
    sudo virt-customize -a "$disk" \
      --upload "$hostkey:/etc/ssh/ssh_host_ed25519_key" \
      --upload "$hostcfg:/etc/cloud/cloud.cfg.d/99-o3k-preserve-hostkey.cfg" \
      --run-command 'chown root:root /etc/ssh/ssh_host_ed25519_key /etc/cloud/cloud.cfg.d/99-o3k-preserve-hostkey.cfg && chmod 0600 /etc/ssh/ssh_host_ed25519_key && chmod 0644 /etc/cloud/cloud.cfg.d/99-o3k-preserve-hostkey.cfg'
    sudo chown "$(id -u):$(id -g)" "$disk"
    # Standalone data disk (no backing file) reserved for the in-guest LVM
    # thin pool; it appears as /dev/vdb so /dev/vda stays the cloud image.
    # The EA installer binds its storage transaction to the device identity
    # (ID_SERIAL). Virtio exposes at most 20 serial bytes, so use a deterministic
    # 20-hex-character value derived from the run and host identities.
    qemu-img create -q -f qcow2 "$lvmdisk" "${EA_LVM_DISK_GIB}G"
    printf '%s %s\n' "$domain" "$(awk '{print $1, $2}' "$hostpub")" >>"$KNOWN_HOSTS"
    rm -f -- "$hostkey" "$hostpub" "$hostcfg"

    userdata="$EA_POOL_ROOT/${domain}-user-data"
    metadata="$EA_POOL_ROOT/${domain}-meta-data"
    cat >"$userdata" <<EOF
#cloud-config
hostname: $domain
package_update: true
packages:
  - libvirt-daemon-system
  - libvirt-clients
  - qemu-system-x86
  - qemu-utils
users:
  - name: eaoperator
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    groups: [sudo, kvm, libvirt]
    lock_passwd: true
    ssh_authorized_keys:
      - $user_pub
disable_root: true
ssh_pwauth: false
runcmd:
  - [systemctl, enable, --now, libvirtd]
  - [usermod, -aG, libvirt, eaoperator]
EOF
    printf 'instance-id: %s\nlocal-hostname: %s\n' "$domain" "$domain" >"$metadata"
    # NoCloud requires these exact filenames at the ISO root. The earlier
    # guest-prefixed names silently fell back to DataSourceNone and skipped
    # user creation/authorized_keys, so verify this as a real login below.
    genisoimage -quiet -output "$seed" -volid cidata -joliet -rock \
      -graft-points "user-data=$userdata" "meta-data=$metadata"
    rm -f -- "$userdata" "$metadata"
    virt-install --connect qemu:///system --name "$domain" --uuid "$uuid" --import \
      --ram "$ram_mb" --vcpus 4 --disk "path=$disk,format=qcow2,bus=virtio" \
      --disk "path=$lvmdisk,format=qcow2,bus=virtio,serial=$data_serial" \
      --disk "path=$seed,device=cdrom" --network "network=$EA_NETWORK,model=virtio" \
      --os-variant ubuntu24.04 --cpu host-passthrough --graphics none --noautoconsole --quiet
    printf 'host_%s_files=%s|%s|%s\n' "$letter" \
      "$(stat -c '%d:%i' -- "$disk")" "$(stat -c '%d:%i' -- "$lvmdisk")" \
      "$(stat -c '%d:%i' -- "$seed")" >>"$STATE"
    ip="$(lookup_ip "$domain")"
    for _ in $(seq 1 120); do
      if ssh_guest "$letter" 'test -c /dev/kvm && test -r /dev/kvm && command -v virsh >/dev/null && command -v qemu-img >/dev/null && systemctl is-active --quiet libvirtd.socket && systemctl is-active --quiet libvirtd-ro.socket && virsh -c qemu:///system list --all --name >/dev/null && id -nG | tr " " "\n" | grep -Fxq kvm'; then
        break
      fi
      sleep 5
    done
    ssh_guest "$letter" 'test -c /dev/kvm && test -r /dev/kvm && command -v virsh >/dev/null && command -v qemu-img >/dev/null && systemctl is-active --quiet libvirtd.socket && systemctl is-active --quiet libvirtd-ro.socket && virsh -c qemu:///system list --all --name >/dev/null && id -nG | tr " " "\n" | grep -Fxq kvm' || {
      echo "nested KVM, libvirt/QEMU prerequisite, or SSH identity check failed for $domain ($ip)" >&2; exit 1;
    }
    printf 'host=%s\trole=%s\tip=%s\tuuid=%s\tvcpus=4\tram_mb=%s\tnested_kvm=verified\n' \
      "$domain" "$(role_for_letter "$letter")" "$ip" "$uuid" "$ram_mb" >>"$EA_POOL_ROOT/inventory.tsv"
  done
  echo "$requested_hosts nested Ubuntu 24.04 host(s) provisioned on $EA_NETWORK with pinned SSH host keys."
}

cleanup() {
  verify_cleanup_paths || exit 1
  local hosts=(a)
  owned || { echo "refusing cleanup: campaign ownership marker is missing or mismatched" >&2; exit 1; }
  case "$(sed -n 's/^host_count=//p' "$STATE")" in
    1) hosts=(a) ;;
    3) hosts=(a b c) ;;
    4) hosts=(a b c d) ;;
    *) echo "refusing cleanup: invalid host count in ownership record" >&2; exit 1 ;;
  esac
  verify_cleanup_ids || { echo "refusing cleanup: network/pool ownership mismatch" >&2; exit 1; }
  for letter in "${hosts[@]}"; do
    local record domain role expected_uuid disk seed lvmdisk extra current_uuid sources file_record disk_id lvm_id seed_id
    record="$(sed -n "s/^host_${letter}=//p" "$STATE")"
    [[ -n "$record" ]] || { echo "incomplete ownership record for host $letter" >&2; exit 1; }
    IFS='|' read -r domain role expected_uuid disk seed lvmdisk extra <<<"$record"
    [[ "$role" == "$(role_for_letter "$letter")" && -n "$lvmdisk" && -z "$extra" ]] || {
      echo "unexpected ownership record field count for host $letter" >&2; exit 1;
    }
    file_record="$(sed -n "s/^host_${letter}_files=//p" "$STATE")"
    IFS='|' read -r disk_id lvm_id seed_id extra <<<"$file_record"
    [[ -n "$disk_id" && -n "$lvm_id" && -n "$seed_id" && -z "$extra" ]] || { echo "refusing cleanup: missing file attestation for host $letter" >&2; exit 1; }
    [[ ! -L "$disk" && ! -L "$lvmdisk" && ! -L "$seed" && -e "$disk" && -e "$lvmdisk" && -e "$seed" ]] || { echo "refusing cleanup: campaign file is missing or symlinked for host $letter" >&2; exit 1; }
    [[ "$(stat -c '%d:%i' -- "$disk")" == "$disk_id" && "$(stat -c '%d:%i' -- "$lvmdisk")" == "$lvm_id" && "$(stat -c '%d:%i' -- "$seed")" == "$seed_id" ]] || { echo "refusing cleanup: campaign file identity changed for host $letter" >&2; exit 1; }
    [[ "$domain" == "${EA_DOMAIN_PREFIX}${letter}" \
      && "$disk" == "$EA_POOL_ROOT/$domain.qcow2" \
      && "$seed" == "$EA_POOL_ROOT/$domain-seed.iso" \
      && "$lvmdisk" == "$EA_POOL_ROOT/$domain-lvm.qcow2" ]] || {
      echo "ownership record path/name mismatch for host $letter" >&2; exit 1;
    }
    if virsh_system dominfo "$domain" >/dev/null 2>&1; then
      current_uuid="$(virsh_system domuuid "$domain")"
      [[ "$current_uuid" == "$expected_uuid" && "$(virsh_system domname "$expected_uuid")" == "$domain" ]] || {
        echo "refusing domain UUID mismatch for $domain" >&2; exit 1;
      }
      sources="$(virsh_system domblklist "$domain" --details | awk 'NR>2 && $4!="" {print $4}')"
      if ! grep -Fxq "$disk" <<<"$sources" || ! grep -Fxq "$seed" <<<"$sources" \
        || ! grep -Fxq "$lvmdisk" <<<"$sources"; then
        echo "refusing cleanup: $domain storage mapping differs from ownership record" >&2; exit 1;
      fi
    fi
  done
  for letter in "${hosts[@]}"; do
    local record domain role expected_uuid disk seed lvmdisk
    record="$(sed -n "s/^host_${letter}=//p" "$STATE")"
    IFS='|' read -r domain role expected_uuid disk seed lvmdisk <<<"$record"
    if virsh_system dominfo "$domain" >/dev/null 2>&1; then
      virsh_system destroy "$domain" >/dev/null 2>&1 || true
      virsh_system undefine "$domain" >/dev/null
    fi
    [[ ! -e "$disk" ]] || rm -- "$disk"
    [[ ! -e "$lvmdisk" ]] || rm -- "$lvmdisk"
    [[ ! -e "$seed" ]] || rm -- "$seed"
    [[ ! -e "$EA_POOL_ROOT/.$domain-hostkey" ]] || rm -f -- "$EA_POOL_ROOT/.$domain-hostkey" "$EA_POOL_ROOT/.$domain-hostkey.pub"
  done
  rm -f -- "$STATE" "$SSH_KEY" "$SSH_KEY.pub" "$KNOWN_HOSTS"
  echo "Only recorded EA domains and their recorded campaign disks, LVM data disks, and seeds were removed; pool/network and evidence remain."
}

case "${1:-}" in
  inventory) inventory ;;
  provision) shift; provision "${1:-$EA_HOSTS}" ;;
  ssh) shift; [[ $# -ge 2 ]] || usage; ssh_guest "$@" ;;
  cleanup) cleanup ;;
  *) usage ;;
esac

#!/usr/bin/env bash
# Hardened package provisioning for GitHub-hosted O3K jobs.
#
# Only Ubuntu sources (and domains explicitly listed in
# O3K_CI_APT_REQUIRED_DOMAINS) are made visible to apt.  This prevents
# preinstalled runner-image repositories from influencing unrelated jobs while
# retaining apt's normal signature and hash verification.
set -euo pipefail

usage() {
  echo "usage: $0 render OUTPUT_DIR | update | install PACKAGE..." >&2
  exit 2
}

[[ $# -ge 1 ]] || usage

apt_root=${O3K_CI_APT_ROOT:-/}
required_domains=${O3K_CI_APT_REQUIRED_DOMAINS:-}
apt_etc="${apt_root%/}/etc/apt"
source_list="${apt_etc}/sources.list"
source_parts="${apt_etc}/sources.list.d"

domain_allowed() {
  local host=$1 domain
  case "$host" in
    archive.ubuntu.com|security.ubuntu.com|ports.ubuntu.com|azure.archive.ubuntu.com|*.ubuntu.com)
      return 0 ;;
  esac
  IFS=',' read -r -a domains <<< "$required_domains"
  for domain in "${domains[@]}"; do
    [[ -n "$domain" && ( "$host" == "$domain" || "$host" == *".$domain" ) ]] && return 0
  done
  return 1
}

source_allowed() {
  local file=$1 url host
  if [[ "$file" == *.sources ]]; then
    mapfile -t urls < <(
      awk '
        /^[[:space:]]*#/ { next }
        /^[[:space:]]*$/ { in_uris = 0; next }
        /^[[:space:]]/ {
          if (in_uris) {
            sub(/^[[:space:]]+/, "")
            count = split($0, values, /[[:space:]]+/)
            for (i = 1; i <= count; i++) if (values[i] != "") print values[i]
          }
          next
        }
        {
          in_uris = (tolower($0) ~ /^uris:[[:space:]]*/)
          if (!in_uris) next
          sub(/^[^:]+:[[:space:]]*/, "")
          count = split($0, values, /[[:space:]]+/)
          for (i = 1; i <= count; i++) if (values[i] != "") print values[i]
        }
      ' "$file"
    )
  else
    mapfile -t urls < <(
      awk '
        /^[[:space:]]*#/ { next }
        {
          sub(/[[:space:]]+#.*/, "")
          if ($0 !~ /^[[:space:]]*deb(-src)?[[:space:]]/) next
          sub(/^[[:space:]]*deb(-src)?[[:space:]]+/, "")
          if ($0 ~ /^\[/) sub(/^\[[^]]+\][[:space:]]*/, "")
          split($0, values, /[[:space:]]+/)
          if (values[1] != "") print values[1]
        }
      ' "$file"
    )
  fi
  ((${#urls[@]} > 0)) || return 1
  for url in "${urls[@]}"; do
    case "$url" in
      mirror+file:/etc/apt/apt-mirrors.txt) host=archive.ubuntu.com ;;
      *) host=${url#*://}; host=${host%%/*}; host=${host%%:*} ;;
    esac
    domain_allowed "$host" || return 1
  done
}

render_sources() {
  local output=$1 file base destination
  mkdir -p "$output/parts"
  : > "$output/sources.list"
  for file in "$source_list" "$source_parts"/*.list "$source_parts"/*.sources; do
    [[ -f "$file" ]] || continue
    source_allowed "$file" || continue
    base=$(basename "$file")
    # Normalize the runner's regional Ubuntu mirror without changing trust
    # metadata or disabling apt integrity checks.
    if [[ "$file" == *.sources ]]; then
      destination="$output/parts/$base"
      sed -e 's|mirror+file:/etc/apt/apt-mirrors.txt|https://archive.ubuntu.com/ubuntu|g' \
          -e 's|azure.archive.ubuntu.com|archive.ubuntu.com|g' "$file" > "$destination"
    else
      destination="$output/sources.list"
      sed -e 's|mirror+file:/etc/apt/apt-mirrors.txt|https://archive.ubuntu.com/ubuntu|g' \
          -e 's|azure.archive.ubuntu.com|archive.ubuntu.com|g' "$file" >> "$destination"
      printf '\n' >> "$destination"
    fi
  done
  # GitHub runner images occasionally boot with the Ubuntu source descriptor
  # temporarily absent while cloud-init is still replacing it.  Recover only
  # from the host's authenticated Ubuntu identity, using the official archive
  # for the reported release.  This remains inside the allowlist and apt still
  # performs its normal signature and hash verification.
  if [[ ! -s "$output/sources.list" && -z "$(find "$output/parts" -type f -size +0c -print -quit)" ]]; then
    local os_release="${apt_root%/}/etc/os-release" codename arch archive
    if [[ -r "$os_release" ]]; then
      # Parse the two identity fields instead of sourcing the file.
      local os_id
      os_id=$(sed -n 's/^ID=\("\|\)\([^"[:space:]]*\)\1$/\2/p' "$os_release" | head -n1)
      codename=$(sed -n 's/^VERSION_CODENAME=\("\|\)\([^"[:space:]]*\)\1$/\2/p' "$os_release" | head -n1)
      arch=$(dpkg --print-architecture 2>/dev/null || true)
      if [[ "$os_id" == ubuntu && -n "$codename" && ( "$arch" == amd64 || "$arch" == i386 ) ]]; then
        archive=https://archive.ubuntu.com/ubuntu
        cat > "$output/sources.list" <<EOF
deb $archive $codename main restricted universe multiverse
deb $archive ${codename}-updates main restricted universe multiverse
deb $archive ${codename}-security main restricted universe multiverse
EOF
      elif [[ "$os_id" == ubuntu && -n "$codename" && "$arch" == arm64 ]]; then
        archive=https://ports.ubuntu.com/ubuntu-ports
        cat > "$output/sources.list" <<EOF
deb $archive $codename main restricted universe multiverse
deb $archive ${codename}-updates main restricted universe multiverse
deb $archive ${codename}-security main restricted universe multiverse
EOF
      fi
    fi
  fi
  [[ -s "$output/sources.list" || -n "$(find "$output/parts" -type f -size +0c -print -quit)" ]] || {
    echo "no trusted Ubuntu/required APT sources found" >&2
    return 1
  }
}

run_apt() {
  local command=$1; shift
  local temp_dir source_file
  temp_dir=$(mktemp -d)
  trap 'rm -rf "${temp_dir:-}"' EXIT
  render_sources "$temp_dir"
  source_file="$temp_dir/sources.list"
  local opts=(
    -o "Dir::Etc::sourcelist=$source_file"
    -o "Dir::Etc::sourceparts=$temp_dir/parts"
    -o Acquire::Retries=5
    -o Acquire::ForceIPv4=true
    -o Acquire::http::Timeout=20
    -o Acquire::https::Timeout=20
    -o DPkg::Lock::Timeout=120
  )
  echo "APT sources retained: $(grep -REho 'https?://[^[:space:]">]+' "$temp_dir" | paste -sd, -)"
  if [[ "$command" == install ]]; then
    timeout --foreground 900s sudo -n env DEBIAN_FRONTEND=noninteractive \
      apt-get "${opts[@]}" update
  fi
  timeout --foreground 900s sudo -n env DEBIAN_FRONTEND=noninteractive \
    apt-get "${opts[@]}" "$command" "$@"
}

case "$1" in
  render) shift; (($# == 1)) || usage; render_sources "$1" ;;
  update) shift; (($# == 0)) || usage; run_apt update ;;
  install) shift; (($# > 0)) || usage; run_apt install --no-install-recommends -y "$@" ;;
  *) usage ;;
esac

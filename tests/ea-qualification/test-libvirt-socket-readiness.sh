#!/usr/bin/env bash
set -Eeuo pipefail

# Exercise the readiness contract with Ubuntu's socket-activated libvirt
# shape: the daemon unit may be inactive while both sockets and qemu:///system
# are usable. The harness must accept that supported state.
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir -p "$tmp/bin"
cat >"$tmp/bin/systemctl" <<'EOF'
#!/usr/bin/env bash
[[ "$1" == is-active && "$3" == libvirtd.socket ]] && exit 0
[[ "$1" == is-active && "$3" == libvirtd-ro.socket ]] && exit 0
[[ "$1" == is-active && "$3" == libvirtd ]] && exit 3
exit 1
EOF
cat >"$tmp/bin/virsh" <<'EOF'
#!/usr/bin/env bash
[[ "$1" == -c && "$2" == qemu:///system && "$3" == list && "$4" == --all && "$5" == --name ]]
EOF
chmod +x "$tmp/bin/systemctl" "$tmp/bin/virsh"
PATH="$tmp/bin:$PATH"
systemctl is-active --quiet libvirtd.socket
systemctl is-active --quiet libvirtd-ro.socket
virsh -c qemu:///system list --all --name >/dev/null
if systemctl is-active --quiet libvirtd; then
  echo 'socket-activated test unexpectedly reports daemon unit active' >&2
  exit 1
fi
echo 'EA libvirt socket-activated readiness: PASS'

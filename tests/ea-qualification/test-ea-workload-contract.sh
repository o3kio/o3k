#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
script="$root/tests/ea-qualification/ea-workload.sh"
bash -n "$script"
grep -Fq 'GUEST_USER="${EA_GUEST_USER:-}"' "$script"
grep -Fq 'set EA_GUEST_USER to the account provisioned by the digest-pinned workload image' "$script"
grep -Fq 'guest-target) guest_target' "$script"
grep -Fq 'invalid EA_GUEST_USER' "$script"
if grep -Fq 'EA_GUEST_USER:-ubuntu' "$script"; then
  echo 'workload helper must use the provisioned TestLab account' >&2
  exit 1
fi
grep -Fq 'no enabled/up compute provider registration observed' "$script"
grep -Fq 'no nonzero hypervisor capacity observed' "$script"
grep -Fq 'qualification_scope=exploratory-minimum-single-host' "$script"
grep -Fq 'placement_evidence=NOT_COLLECTED' "$script"
grep -Fq 'three_host_qualification=NOT_RUN' "$script"
grep -Fq 'openstack hypervisor list -f json >"$OUT/hypervisors.json"' "$script"
grep -Fq '"$OUT/hypervisors.json" >/dev/null' "$script"
grep -Fq 'Authorization: Bearer' "$script"
grep -Fq 'volume/volumes' "$script"
grep -Fq 'os-volume_attachments' "$script"
grep -Fq 'EA_ATTACHMENT_RACE' "$script"
grep -Fq 'delete_during_detach_accepted' "$script"
grep -Fq 'compute_api -X DELETE "$compute_base/servers/$server_id/os-volume_attachments/$attachment_id"' "$script"
grep -Fq 'wait_native_absent volumes' "$script"
grep -Fq 'wait_native_absent volume_attachment' "$script"
grep -Fq 'wait_server_absent' "$script"
grep -Fq 'wait_openstack_absent subnet' "$script"
grep -Fq 'wait_openstack_absent network' "$script"
grep -Fq 'wait_openstack_absent image' "$script"
grep -Fq 'wait_openstack_absent keypair' "$script"
grep -Fq 'delete_during_detach_attachment_not_absent' "$script"
grep -Fq 'delete_during_detach_volume_not_available' "$script"
grep -Fq 'cleanup-result.txt' "$script"
grep -Fq 'guest-write.txt' "$script"
grep -Fq 'EA_SSH_SOURCE_CIDR' "$script"
grep -Fq 'security group rule create --protocol tcp --dst-port 22 --remote-ip' "$script"
grep -Fq -- '--security-group "$security_group_id"' "$script"
grep -Fq 'wait_openstack_absent security-group' "$script"
grep -Fq 'security-group-rule.id' "$script"
grep -Fq 'openstack security group rule delete "$rule_id"' "$script"
grep -Fq 'wait_openstack_absent security-group-rule' "$script"
grep -Fq 'guest-write.sha256' "$script"
grep -Fq 'sudo sha256sum /mnt/o3k-ea/data' "$script"
grep -Fq 'guest-reattach.txt' "$script"
grep -Fq 'seq 1 30' "$script"
grep -Fq 'lsblk -dn -o NAME,TYPE,SERIAL,SIZE' "$script"
grep -Fq 'systemctl restart o3k-storage.service' "$script"
grep -Fq 'systemctl restart o3kd.service' "$script"
grep -Fq 'systemctl is-active' "$script"
grep -Fq 'wait_compute_agent_lease' "$script"
if grep -Eq 'O3K_CINDER_ENDPOINT|volume/volume_attachment|openstack volume (create|show|delete|list)' "$script"; then exit 1; fi
if grep -Fq 'openstack server add volume' "$script"; then exit 1; fi
if grep -Eq 'token issue[^;]*\.json' "$script"; then exit 1; fi
fake_bin="$(mktemp -d)"
trap 'rm -rf -- "$fake_bin"' EXIT
cat >"$fake_bin/openstack" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' '{"addresses":{"campaign-net":[{"addr":"192.0.2.10"}],"unrelated":[{"addr":"198.51.100.10"}]}}'
EOF
chmod +x "$fake_bin/openstack"
target="$(PATH="$fake_bin:$PATH" EA_GUEST_USER=tenant bash "$script" guest-target server-1 campaign-net)"
[[ "$target" == 'tenant@192.0.2.10' ]]
if PATH="$fake_bin:$PATH" env -u EA_GUEST_USER bash "$script" guest-target server-1 campaign-net >/dev/null 2>&1; then
  echo 'missing EA_GUEST_USER unexpectedly accepted' >&2; exit 1
fi
if PATH="$fake_bin:$PATH" EA_GUEST_USER='bad user' bash "$script" guest-target server-1 campaign-net >/dev/null 2>&1; then
  echo 'invalid EA_GUEST_USER unexpectedly accepted' >&2; exit 1
fi
if PATH="$fake_bin:$PATH" EA_GUEST_USER=tenant bash "$script" guest-target server-1 missing-network >/dev/null 2>&1; then
  echo 'missing campaign network unexpectedly accepted' >&2; exit 1
fi
echo 'EA workload contract: PASS'

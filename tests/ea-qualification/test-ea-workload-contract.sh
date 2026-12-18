#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
script="$root/tests/ea-qualification/ea-workload.sh"
bash -n "$script"
grep -Fq 'GUEST_USER="${EA_GUEST_USER:-}"' "$script"
grep -Fq 'set EA_FLAVOR to a flavor created through the public tenant-admin API' "$script"
if grep -Fq 'EA_FLAVOR:-test.medium' "$script"; then
  echo 'EA workload must not depend on an implicit TestLab bootstrap flavor' >&2
  exit 1
fi
grep -Fq 'set EA_GUEST_USER to the account provisioned by the digest-pinned workload image' "$script"
grep -Fq 'hostkey_pin_source=authenticated_openstack_server_console_log' "$script"
grep -Fq 'openstack console log show --lines 500' "$script"
grep -Fq -- '-----BEGIN SSH HOST KEY KEYS-----' "$script"
grep -Fq -- '-----END SSH HOST KEY KEYS-----' "$script"
grep -Fq "== '1 1'" "$script"
grep -Fq 'guest-target) guest_target' "$script"
grep -Fq 'invalid EA_GUEST_USER' "$script"
if grep -Fq 'EA_GUEST_USER:-ubuntu' "$script"; then
  echo 'workload helper must use the provisioned TestLab account' >&2
  exit 1
fi
grep -Fq 'qualification_scope=exploratory-minimum-single-host' "$script"
grep -Fq 'placement_evidence=NOT_COLLECTED' "$script"
grep -Fq 'three_host_qualification=NOT_RUN' "$script"
if grep -Eq 'openstack (compute service|hypervisor) list' "$script"; then
  echo 'EA workload readiness must not depend on unprofiled compute-service or hypervisor routes' >&2
  exit 1
fi
grep -Fq 'controller_root="${O3K_CONTROLLER_ENDPOINT:-${native_base%/o3k/v1}}"' "$script"
grep -Fq 'O3K_COMPUTE_HEALTH_ADDR' "$script"
grep -Fq 'O3K_COMPUTE_HEALTH_URL:-http://${compute_health_addr:-127.0.0.1:9100}/readyz' "$script"
grep -Fq 'curl --fail-with-body --silent --show-error' "$script"
grep -Fq 'native_api "$native_base/services"' "$script"
grep -Fq 'native_api "$native_base/resource-types"' "$script"
grep -Fq 'Authorization: Bearer' "$script"
grep -Fq 'volume/volumes' "$script"
grep -Fq 'os-volume_attachments' "$script"
grep -Fq 'EA_DELETE_ATTACHED_VOLUME_CHECK' "$script"
grep -Fq '${EA_ATTACHMENT_RACE:-0}' "$script"
grep -Fq 'server_delete_with_live_attachment_rejected_with_visible_state_unchanged' "$script"
grep -Fq 'server_delete_with_live_attachment_accepted' "$script"
grep -Fq 'delete-attached-server-before.json' "$script"
grep -Fq 'delete-attached-server-after.json' "$script"
grep -Fq '.metadata.id == $volume and .status.state == "in_use"' "$script"
grep -Fq '.volumeAttachment.attachment_id == $attachment' "$script"
grep -Fq 'delete-attached-attachment-before.json' "$script"
grep -Fq 'delete-attached-attachment-after.json' "$script"
grep -Fq 'delete-attached-volume-before.json' "$script"
grep -Fq 'delete-attached-volume-after.json' "$script"
grep -Fq 'cmp -s "$OUT/delete-attached-server-before.state.json" "$OUT/delete-attached-server-after.state.json"' "$script"
grep -Fq 'cmp -s "$OUT/delete-attached-attachment-before.state.json" "$OUT/delete-attached-attachment-after.state.json"' "$script"
grep -Fq 'cmp -s "$OUT/delete-attached-volume-before.state.json" "$OUT/delete-attached-volume-after.state.json"' "$script"
if grep -Fq 'delete-attached-detach' "$script"; then
  echo 'attached-volume deletion acceptance must not race detach against delete' >&2
  exit 1
fi
grep -Fq 'wait_native_absent volumes' "$script"
grep -Fq 'wait_server_absent' "$script"
grep -Fq 'wait_openstack_absent subnet' "$script"
grep -Fq 'wait_openstack_absent network' "$script"
grep -Fq 'wait_openstack_absent image' "$script"
grep -Fq 'image_endpoint="${O3K_IMAGE_ENDPOINT:-${OS_IMAGE_ENDPOINT:-http://127.0.0.1:18080/v2}}"' "$script"
grep -Fq 'image_token="$(openstack token issue -f value -c id)"' "$script"
grep -Fq 'image_endpoint/images" -H '\''Content-Type: application/json'\''' "$script"
grep -Eq 'printf .*image_id.*>"\$OUT/image\.id"' "$script"
grep -Fq 'image_endpoint/images/$image_id/file' "$script"
grep -Fq -- '--upload-file "$image_file"' "$script"
grep -Fq -- "-H 'Content-Type: application/octet-stream'" "$script"
grep -Fq 'curl_measured image-upload' "$script"
grep -Fq 'curl_measured image-download' "$script"
grep -Fq "max_rss_kib=%M" "$script"
grep -Fq -- "-H 'Accept: application/octet-stream'" "$script"
grep -Fq 'download_sha="$(sha256sum "$OUT/image-download.img"' "$script"
grep -Fq 'downloaded image checksum differs from uploaded source' "$script"
python3 - "$script" <<'PY'
import http.server
import pathlib
import subprocess
import sys
import tempfile
import threading

source = open(sys.argv[1], encoding="utf-8").read()
start = source.index("local image_token image_metadata")
end = source.index('rm -f -- "$IMAGE_CFG"\n  IMAGE_CFG=""\n  unset image_token', start)
upload = source[start:end]
assert 'printf \'header = "X-Auth-Token: %s"\\n\'' in upload
assert 'header = "Content-Type: application/json"' not in upload
assert '-H \'Content-Type: application/json\' \\\n    --data "$image_metadata"' in upload
assert '-H \'Content-Type: application/octet-stream\' \\\n    --upload-file "$image_file" "$image_endpoint/images/$image_id/file"' in upload
assert "-H 'Content-Type:'" not in upload

received = []
download_payload = b"bounded image payload"
received_accept = []

class Handler(http.server.BaseHTTPRequestHandler):
    def _capture(self):
        length = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(length)
        received.append(tuple(self.headers.get_all("Content-Type") or ()))
        self.send_response(204)
        self.end_headers()

    do_POST = _capture
    do_PUT = _capture

    def do_GET(self):
        received_accept.append(tuple(self.headers.get_all("Accept") or ()))
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(download_payload)))
        self.end_headers()
        self.wfile.write(download_payload)

    def log_message(self, *_args):
        pass

server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
thread = threading.Thread(target=lambda: [server.handle_request() for _ in range(3)], daemon=True)
thread.start()
with tempfile.TemporaryDirectory() as temp_dir:
    directory = pathlib.Path(temp_dir)
    config = directory / "curl.conf"
    body = directory / "image.bin"
    config.write_text('header = "X-Auth-Token: redacted-test-token"\n', encoding="utf-8")
    body.write_bytes(b"bounded image payload")
    base = f"http://127.0.0.1:{server.server_port}"
    subprocess.run(
        ["curl", "--silent", "--show-error", "--config", str(config), "-X", "POST",
         f"{base}/images", "-H", "Content-Type: application/json", "--data", "{}"],
        check=True,
    )
    subprocess.run(
        ["curl", "--silent", "--show-error", "--config", str(config),
         "-H", "Content-Type: application/octet-stream", "--upload-file", str(body),
         f"{base}/images/id/file"],
        check=True,
    )
    downloaded = directory / "download.bin"
    subprocess.run(
        ["curl", "--silent", "--show-error", "--config", str(config),
         "-H", "Accept: application/octet-stream", "--output", str(downloaded),
         f"{base}/images/id/file"],
        check=True,
    )
    assert downloaded.read_bytes() == download_payload
thread.join(timeout=5)
server.server_close()
assert not thread.is_alive(), "curl header probe server did not stop"
assert received == [("application/json",), ("application/octet-stream",)], received
assert received_accept == [("application/octet-stream",)], received_accept
PY
if grep -Fq 'openstack image create "${PREFIX}-image" --file' "$script"; then
  echo 'workload helper must record metadata image IDs before binary upload' >&2
  exit 1
fi
grep -Fq 'wait_openstack_absent keypair' "$script"
grep -Fq 'cleanup-result.txt' "$script"
grep -Fq 'verified_absent' "$script"
grep -Fq 'cleanup_unknown_resource=' "$script"
grep -Fq 'cleanup_verified_absent=' "$script"
grep -Fq 'guest-write.txt' "$script"
grep -Fq 'EA_SSH_SOURCE_CIDR' "$script"
grep -Fq 'security group rule create --protocol tcp --dst-port 22 --remote-ip' "$script"
grep -Fq -- '--security-group "$security_group_id"' "$script"
grep -Fq 'wait_openstack_absent security-group' "$script"
grep -Fq 'security-group-rule.id' "$script"
grep -Fq 'openstack security group rule delete "$rule_id"' "$script"
grep -Fq 'wait_openstack_absent security-group-rule' "$script"
python3 - "$script" <<'PY'
import sys

source = open(sys.argv[1], encoding="utf-8").read()
create = source.index('openstack server create --image')
server_id = source.index('printf \'%s\\n\' "$server_id" >"$OUT/server.id"', create)
wait = source.index('wait_server "$server_id" ACTIVE', server_id)
preflight = source.index('openstack server list --name "$server" -f json', create - 1200)
assert "--wait" not in source[create:server_id], "server create must return before readiness wait"
assert create < server_id < wait, "server ID must be durably recorded before readiness wait"
assert preflight < create, "server name collision preflight must precede create"
assert '"o3k_ea_campaign=' not in source[create:server_id], "O3K does not expose server metadata"
cleanup = source[source.index('cleanup() {'):source.index('\ncase "${1:-}"')]
assert 'jq -e --arg name "$server_name" --arg project "$project_id" --arg image "$image_id"' in cleanup
assert '.name == $name and .project_id == $project and .image.id == $image' in cleanup
assert '[[ "${#owned_candidates[@]}" -eq 1 ]]' in cleanup, "unknown create cleanup requires one unambiguous owner match"
assert 'cleanup_server_create_outcome_multiple_owned_candidates' in cleanup
assert 'cleanup_server_create_outcome_verified_absent' in cleanup, "authoritative absence after retries is clean"
assert 'openstack server delete "$owned_candidate"' in cleanup, "unknown create outcomes need owned-resource reconciliation"
assert 'for _ in $(seq 1 "${EA_WORKLOAD_WAIT_ATTEMPTS:-60}")' in cleanup
assert 'record cleanup_server_create_outcome_unresolved' in cleanup, "unresolved create outcomes must fail cleanup"
PY
grep -Fq 'guest-write.sha256' "$script"
guest_write_script="$(mktemp)"
EA_GUEST_USER=tenant bash "$script" print-guest-write /dev/vdb >"$guest_write_script"
bash -n "$guest_write_script"
grep -Fq 'test "$dev" != "/dev/$rootpk"' "$guest_write_script"
grep -Fq 'awk -v want=' "$guest_write_script"
grep -Fq "printf '%s\\n' o3k-ea-data" "$guest_write_script"
grep -Fq '[ -n "$rows" ] &&' "$guest_write_script"
grep -Fq "grep -E '^[0-9a-f]{64}  '" "$script"
rm -f -- "$guest_write_script"
guest_reattach_script="$(mktemp)"
EA_GUEST_USER=tenant bash "$script" print-guest-reattach /dev/vdb >"$guest_reattach_script"
bash -n "$guest_reattach_script"
grep -Fq 'sudo sha256sum /mnt/o3k-ea/data' "$guest_reattach_script"
grep -Fq 'awk -v want=' "$guest_reattach_script"
grep -Fq 'test "$dev" != "/dev/$rootpk"' "$guest_reattach_script"
grep -Fq 'sudo mkdir -p /mnt/o3k-ea' "$guest_reattach_script"
grep -Fq '[ -n "$rows" ] &&' "$guest_reattach_script"
rm -f -- "$guest_reattach_script"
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

# Exercise online readiness with fake endpoints: success requires controller,
# compute-agent and authenticated native API checks; failures at each boundary
# must remain unhealthy. The fake token must never appear in output or files.
cat >"$fake_bin/openstack" <<'EOF'
#!/usr/bin/env bash
[[ "$*" == 'token issue' ]] && { printf '%s\n' 'sensitive-test-token'; exit 0; }
[[ "$*" == 'token issue -f value -c id' ]] && { printf '%s\n' 'sensitive-test-token'; exit 0; }
exit 2
EOF
cat >"$fake_bin/curl" <<'EOF'
#!/usr/bin/env bash
url="${!#}"
config=''
while (($#)); do
  if [[ "$1" == --config && $# -ge 2 ]]; then config="$2"; shift 2; else shift; fi
done
if [[ -n "${EA_TEST_FAIL_MATCH:-}" && "$url" == *"$EA_TEST_FAIL_MATCH"* ]]; then
  echo 'injected endpoint failure' >&2
  exit 22
fi
if [[ -n "${EA_TEST_BAD_MATCH:-}" && "$url" == *"$EA_TEST_BAD_MATCH"* ]]; then
  printf '%s\n' '{"status":"unhealthy"}'
  exit 0
fi
case "$url" in
  */healthz) printf '%s\n' '{"status":"ok"}' ;;
  */readyz) printf '%s\n' '{"status":"ready"}' ;;
  */services|*/resource-types)
    [[ -n "$config" ]] && grep -Fq 'Authorization: Bearer sensitive-test-token' "$config" || exit 23
    if [[ "$url" == */services ]]; then printf '%s\n' '{"services":[],"count":0}'; else printf '%s\n' '{"resource_types":[],"count":0}'; fi
    ;;
  *) echo "unexpected endpoint path" >&2; exit 2 ;;
esac
EOF
chmod +x "$fake_bin/openstack" "$fake_bin/curl"
readiness_out="$(mktemp -d)"
trap 'rm -rf -- "$fake_bin" "$readiness_out"' EXIT
if ! PATH="$fake_bin:$PATH" EA_GUEST_USER=tenant O3K_COMPUTE_HEALTH_URL=http://compute.test/readyz EA_EVIDENCE_DIR="$readiness_out/success" bash "$script" readiness >"$readiness_out/stdout" 2>"$readiness_out/stderr"; then
  cat "$readiness_out/stderr" >&2
  exit 1
fi
grep -Fq 'readiness' "$readiness_out/success/events.log"
if rg -l 'sensitive-test-token' "$readiness_out" >/dev/null; then
  echo 'readiness evidence leaked an authentication token' >&2; exit 1
fi
for failure in /healthz /readyz compute.test/readyz /services /resource-types; do
  if PATH="$fake_bin:$PATH" EA_GUEST_USER=tenant O3K_COMPUTE_HEALTH_URL=http://compute.test/readyz EA_EVIDENCE_DIR="$readiness_out/failure" EA_TEST_FAIL_MATCH="$failure" bash "$script" readiness >/dev/null 2>&1; then
    echo "readiness passed despite endpoint failure: $failure" >&2; exit 1
  fi
  rm -rf -- "$readiness_out/failure"
done
for bad_response in /readyz compute.test/readyz /services; do
  if PATH="$fake_bin:$PATH" EA_GUEST_USER=tenant O3K_COMPUTE_HEALTH_URL=http://compute.test/readyz EA_EVIDENCE_DIR="$readiness_out/bad" EA_TEST_BAD_MATCH="$bad_response" bash "$script" readiness >/dev/null 2>&1; then
    echo "readiness passed with invalid response: $bad_response" >&2; exit 1
  fi
  rm -rf -- "$readiness_out/bad"
done

# The CirrOS console projection is the only approved source for a new guest
# host key.  Exercise the production parser with public-only fixture data and
# ensure malformed, missing, and duplicate projections fail closed.
console_fixture="$(mktemp -d)"
trap 'rm -rf -- "$fake_bin" "$readiness_out" "$console_fixture"' EXIT
ssh-keygen -q -t rsa -b 2048 -N '' -f "$console_fixture/rsa" >/dev/null
ssh-keygen -q -t ecdsa -b 256 -N '' -f "$console_fixture/ecdsa" >/dev/null
rsa_pub="$(<"$console_fixture/rsa.pub")"
ecdsa_pub="$(<"$console_fixture/ecdsa.pub")"
cat >"$fake_bin/openstack" <<EOF
#!/usr/bin/env bash
cat "\${EA_CONSOLE_FIXTURE:?}"
EOF
chmod +x "$fake_bin/openstack"
printf '%s\n%s\n%s\n' \
  '-----BEGIN SSH HOST KEY KEYS-----' "$rsa_pub" "$ecdsa_pub" \
  '-----END SSH HOST KEY KEYS-----' >"$console_fixture/valid"
PATH="$fake_bin:$PATH" EA_GUEST_USER=tenant EA_GUEST_HOST_KEY_ALIAS=cirros-test \
  EA_GUEST_KNOWN_HOSTS="$console_fixture/known_hosts" EA_EVIDENCE_DIR="$console_fixture/out" \
  EA_CONSOLE_FIXTURE="$console_fixture/valid" bash "$script" pin-host-key server-1
ssh-keygen -F cirros-test -f "$console_fixture/known_hosts" >/dev/null
for case_name in missing duplicate malformed; do
  case "$case_name" in
    missing) printf '%s\n%s\n' '-----BEGIN SSH HOST KEY KEYS-----' "$rsa_pub" >"$console_fixture/$case_name" ;;
    duplicate) printf '%s\n%s\n%s\n' '-----BEGIN SSH HOST KEY KEYS-----' "$rsa_pub" "$rsa_pub" >"$console_fixture/$case_name" ;;
    malformed) printf '%s\n%s\n' '-----BEGIN SSH HOST KEY KEYS-----' 'ssh-rsa not-a-key' >"$console_fixture/$case_name" ;;
  esac
  if PATH="$fake_bin:$PATH" EA_GUEST_USER=tenant EA_GUEST_HOST_KEY_ALIAS=cirros-test \
    EA_GUEST_KNOWN_HOSTS="$console_fixture/$case_name.known_hosts" EA_EVIDENCE_DIR="$console_fixture/$case_name.out" \
    EA_CONSOLE_FIXTURE="$console_fixture/$case_name" bash "$script" pin-host-key server-1; then
    echo "console host-key parser accepted $case_name fixture" >&2
    exit 1
  fi
done
echo 'EA workload contract: PASS'

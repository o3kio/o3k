#!/usr/bin/env bash
# TestLab-only guest executor.  The host admission verifier must have completed
# first; this script never invokes an installer on the verifier host.
set -Eeuo pipefail
umask 077

die() { echo "dev-package-guest-install: $*" >&2; exit 1; }
usage() { echo "usage: $0 --archive FILE --source-sha SHA --tree-id SHA --statement FILE --signature FILE --public-key FILE --key-sha256 HEX --archive-sha256 HEX --installer-sha256 HEX --target HOST --user USER --key FILE --known-hosts FILE --domain NAME --storage-device DEV --storage-vg NAME --storage-pool NAME --evidence-dir DIR" >&2; exit 2; }
archive=source_sha=tree_id=statement=signature=public_key=key_sha=archive_sha=installer_sha=target=remote_user=ssh_key=known_hosts=domain=storage_device=storage_vg=storage_pool=evidence_dir=''
remote_user=${EA_GUEST_USER:-eaoperator}
while (($#)); do case "$1" in
  --archive) archive=${2:?}; shift 2;; --archive-sha256) archive_sha=${2:?}; shift 2;;
  --source-sha) source_sha=${2:?}; shift 2;; --tree-id) tree_id=${2:?}; shift 2;;
  --installer-sha256) installer_sha=${2:?}; shift 2;;
  --statement) statement=${2:?}; shift 2;; --signature) signature=${2:?}; shift 2;;
  --public-key) public_key=${2:?}; shift 2;; --key-sha256) key_sha=${2:?}; shift 2;;
  --target) target=${2:?}; shift 2;; --user) remote_user=${2:?}; shift 2;; --key) ssh_key=${2:?}; shift 2;;
  --known-hosts) known_hosts=${2:?}; shift 2;; --domain) domain=${2:?}; shift 2;;
  --storage-device) storage_device=${2:?}; shift 2;; --storage-vg) storage_vg=${2:?}; shift 2;;
  --storage-pool) storage_pool=${2:?}; shift 2;;
  --evidence-dir) evidence_dir=${2:?}; shift 2;; *) usage;;
esac; done
[[ -f "$archive" && -f "$ssh_key" && -f "$known_hosts" ]] || die 'regular transfer inputs required'
[[ -f "$statement" && -f "$signature" && -f "$public_key" ]] || die 'signed admission inputs required'
[[ "$archive_sha" =~ ^[0-9a-f]{64}$ ]] || die 'invalid archive digest'
[[ "$installer_sha" =~ ^[0-9a-f]{64}$ ]] || die 'invalid installer digest'
[[ "$source_sha" =~ ^[0-9a-f]{40}$ && "$tree_id" =~ ^[0-9a-f]{40}$ ]] || die 'invalid source identity'
[[ "$key_sha" =~ ^[0-9a-f]{64}$ && "$(sha256sum "$public_key"|awk '{print $1}')" == "$key_sha" ]] || die 'public-key pin mismatch'
[[ "$storage_device" =~ ^/dev/[A-Za-z0-9._/-]+$ && "$storage_vg" =~ ^[A-Za-z0-9_.+~-]+$ && "$storage_pool" =~ ^[A-Za-z0-9_.+~-]+$ ]] || die 'invalid storage selector'
[[ "$storage_device" != */..* ]] || die 'unsafe storage selector'
[[ -n "$evidence_dir" && ! -e "$evidence_dir" ]] || die 'evidence directory must be new'
mkdir -m 700 -- "$evidence_dir"
[[ "$target" =~ ^[A-Za-z0-9_.:-]+$ && "$domain" =~ ^[A-Za-z0-9_.-]+$ \
  && "$remote_user" =~ ^[a-z_][a-z0-9_-]*[$]?$ ]] || die 'invalid target or SSH user'
[[ "$storage_device" =~ ^/dev/[A-Za-z0-9._/-]+$ ]] || die 'invalid storage device'
[[ "$storage_vg" =~ ^[A-Za-z0-9_.+~-]+$ && "$storage_pool" =~ ^[A-Za-z0-9_.+~-]+$ ]] || die 'invalid storage VG or thin pool'
[[ "$key_sha" =~ ^[0-9a-f]{64}$ ]] || die 'invalid public-key digest'
[[ "$(sha256sum "$archive" | awk '{print $1}')" == "$archive_sha" ]] || die 'archive digest changed after admission'
bash "$(dirname "${BASH_SOURCE[0]}")/verify-campaign-storage-device.sh" "$domain" "$storage_device" || die 'storage disk is not the exact campaign-owned guest disk'

ssh_opts=(-i "$ssh_key" -o BatchMode=yes -o StrictHostKeyChecking=yes
  -o UserKnownHostsFile="$known_hosts" -o HostKeyAlias="$domain")
remote() { ssh "${ssh_opts[@]}" "$remote_user@$target" "$@"; }
remote_path="/var/tmp/o3k-ea-${archive_sha}.tar.gz"
# The archive is transferred as bytes over the pinned SSH connection.  It is
# not placed in argv, and the remote file is mode 0600 before verification.
for pair in "$statement:/var/tmp/o3k-ea-statement" "$signature:/var/tmp/o3k-ea-signature" "$public_key:/var/tmp/o3k-ea-public-key"; do
  local_file=${pair%%:*}; remote_file=${pair#*:}
  ssh "${ssh_opts[@]}" "$remote_user@$target" "sudo install -o root -g root -m 0600 /dev/stdin '$remote_file'" <"$local_file"
done
ssh "${ssh_opts[@]}" "$remote_user@$target" "sudo install -o root -g root -m 0600 /dev/stdin '$remote_path'" <"$archive"

set +e
ssh "${ssh_opts[@]}" "$remote_user@$target" "sudo bash -s -- '$remote_path' '$archive_sha' '$installer_sha' '$storage_device' '$storage_vg' '$storage_pool' '$key_sha' '$source_sha' '$tree_id'" <<'REMOTE'
set -Eeuo pipefail
archive=$1; expected=$2; expected_installer=$3; storage_device=$4; storage_vg=$5; storage_pool=$6; expected_key=$7; expected_source=$8; expected_tree=$9
die(){ echo "guest admission: $*" >&2; exit 1; }
# Provisioning cloud-init installs the guest libvirt/QEMU prerequisites and
# can hold the dpkg lock. Wait for its terminal result before package work;
# never race it or continue after a failed provisioning transaction.
command -v cloud-init >/dev/null 2>&1 || die 'cloud-init is required for prerequisite synchronization'
command -v timeout >/dev/null 2>&1 || die 'coreutils timeout is required for prerequisite synchronization'
set +e
timeout --foreground --signal=TERM --kill-after=30s 30m cloud-init status --wait
cloud_init_rc=$?
set -e
case "$cloud_init_rc" in
  0) ;;
  124|137) die 'cloud-init provisioning timed out; guest retained for diagnosis' ;;
  *) die "cloud-init provisioning failed (status $cloud_init_rc)" ;;
esac
test "$(sha256sum "$archive" | awk '{print $1}')" = "$expected" || die 'archive digest mismatch'
test "$(sha256sum /var/tmp/o3k-ea-public-key | awk '{print $1}')" = "$expected_key" || die 'guest key fingerprint mismatch'
openssl pkeyutl -verify -pubin -inkey /var/tmp/o3k-ea-public-key -rawin -in /var/tmp/o3k-ea-statement -sigfile /var/tmp/o3k-ea-signature >/dev/null 2>&1 || die 'admission signature invalid'
python3 - /var/tmp/o3k-ea-statement "$expected" "$expected_installer" "$expected_source" "$expected_tree" <<'PY'
import json,re,sys
def u(p):
 d={}
 for k,v in p:
  if k in d: raise SystemExit('duplicate statement key')
  d[k]=v
 return d
s=json.load(open(sys.argv[1]),object_pairs_hook=u)
fields=('source_sha','tree_id','archive_sha256','bundle_manifest_sha256','installer_sha256','release_acceptance')
if set(s) != set(fields) or s['archive_sha256'] != sys.argv[2] or s['installer_sha256'] != sys.argv[3] or s['source_sha'] != sys.argv[4] or s['tree_id'] != sys.argv[5] or s['release_acceptance'] is not False: raise SystemExit('statement binding mismatch')
if not all(isinstance(s[k],str) and re.fullmatch(r'[0-9a-f]{40}',s[k]) for k in ('source_sha','tree_id')): raise SystemExit('statement source identity invalid')
if not all(isinstance(s[k],str) and re.fullmatch(r'[0-9a-f]{64}',s[k]) for k in ('archive_sha256','bundle_manifest_sha256','installer_sha256')): raise SystemExit('statement digest invalid')
PY
stage=$(mktemp -d /var/tmp/o3k-ea-install.XXXXXX)
ea_pg_side_effect=0
cleanup(){
  local rc=$?
  rm -rf -- "$stage" "$archive" /var/tmp/o3k-ea-statement /var/tmp/o3k-ea-signature /var/tmp/o3k-ea-public-key
  # On failure, remove only the PostgreSQL cluster this attempt created as an
  # apt package side effect: ea-preflight proved no cluster existed before
  # apt ran (ea_pg_side_effect=1). A cluster that predates this attempt, or
  # that holds any non-default database, is foreign or already adopted by
  # install.sh and is never touched. Without this, a retry of a failed
  # attempt would die at ea-preflight on its own previous side effect.
  if (( rc != 0 && ea_pg_side_effect == 1 )) && command -v pg_lsclusters >/dev/null 2>&1; then
    local version cluster port _status _owner rest dbs
    while read -r version cluster port _status _owner rest; do
      [[ "$version" =~ ^[0-9]+$ && -n "$cluster" && "$port" =~ ^[0-9]+$ ]] || continue
      dbs="$(runuser -u postgres -- psql -p "$port" -d postgres -Atqc 'select datname from pg_database order by datname' 2>/dev/null)" || continue
      if [[ "$dbs" == "$(printf 'postgres\ntemplate0\ntemplate1')" ]]; then
        pg_dropcluster --stop "$version" "$cluster" >/dev/null 2>&1 || true
      fi
    done < <(pg_lsclusters --no-header 2>/dev/null)
  fi
  exit "$rc"
}
trap cleanup EXIT
log=/var/tmp/o3k-ea-guest-install.log
exec > >(tee "$log") 2>&1
python3 - "$archive" <<'PY'
import tarfile, pathlib, sys
with tarfile.open(sys.argv[1], 'r:gz') as t:
 roots=set()
 for m in t.getmembers():
  p=pathlib.PurePosixPath(m.name)
  if not m.name.startswith('./') or not p.parts or not p.parts[0].startswith('o3k-') or '..' in p.parts or m.issym() or m.islnk() or not (m.isdir() or m.isfile()): raise SystemExit('unsafe archive member')
  roots.add(p.parts[0])
 if len(roots)!=1: raise SystemExit('archive root mismatch')
PY
tar -xzf "$archive" -C "$stage" --no-same-owner --no-same-permissions
bundle=$(find "$stage" -mindepth 1 -maxdepth 1 -type d -name 'o3k-*' -print -quit)
test -n "$bundle" && test -x "$bundle/packaging/install.sh" || die 'verified installer missing'
python3 - /var/tmp/o3k-ea-statement "$bundle/manifest.json" "$expected_source" "$expected_tree" <<'PY'
import hashlib,json,re,sys
def unique(pairs):
 d={}
 for k,v in pairs:
  if k in d: raise SystemExit('duplicate JSON key')
  d[k]=v
 return d
s=json.load(open(sys.argv[1]),object_pairs_hook=unique)
manifest_bytes=open(sys.argv[2],'rb').read()
digest=hashlib.sha256(manifest_bytes).hexdigest()
if digest != s['bundle_manifest_sha256']: raise SystemExit('bundle manifest digest mismatch')
m=json.loads(manifest_bytes,object_pairs_hook=unique)
if (not isinstance(m,dict) or s['source_sha'] != sys.argv[3] or s['tree_id'] != sys.argv[4]
    or m.get('source_commit') != sys.argv[3] or m.get('source_tree') != sys.argv[4]):
 raise SystemExit('bundle manifest source binding mismatch')
if not all(isinstance(m.get(k),str) and re.fullmatch(r'[0-9a-f]{40}',m[k]) for k in ('source_commit','source_tree')):
 raise SystemExit('bundle manifest source identity invalid')
PY
bash "$bundle/packaging/verify-release-bundle.sh" "$bundle" --integrity-only >/dev/null || die 'bundle integrity failed'
test "$(sha256sum "$bundle/packaging/install.sh" | awk '{print $1}')" = "$expected_installer" || die 'installer digest mismatch'
python3 - "$bundle/manifest.json" <<'PY'
import json, sys
def unique(pairs):
    d={}
    for k,v in pairs:
        if k in d: raise SystemExit('duplicate manifest key')
        d[k]=v
    return d
m=json.load(open(sys.argv[1]), object_pairs_hook=unique)
if (m.get('profile_id'), m.get('installation_security_profile'), m.get('installation_authority')) != ('o3k-early-access-v1','early-access-v1','installation-local'):
    raise SystemExit('bundle is not the EA installation authority')
PY
test -r /etc/os-release && . /etc/os-release && test "$ID" = ubuntu && test "$VERSION_ID" = 24.04 || die 'EA requires Ubuntu 24.04'
test -c /dev/kvm && test -r /dev/kvm || die 'nested KVM unavailable'
bash "$bundle/packaging/ea-preflight.sh"
# ea-preflight refuses any pre-existing cluster, so a cluster appearing from
# this point on can only be this transaction's own package side effect.
ea_pg_side_effect=1
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y ca-certificates curl openssl openssh-client binutils coreutils time libvirt-daemon-system libvirt-clients qemu-utils qemu-kvm iproute2 dnsmasq-base polkitd genisoimage python3 python3-openstackclient postgresql-16 lvm2
systemctl enable --now libvirtd postgresql
bash "$bundle/packaging/preflight.sh" --profile libvirt --data-dir /var/lib/o3k
# Complete artifact admission before the installer is allowed to initialize
# the campaign-owned blank device. No LVM metadata is created by this helper.
bash "$bundle/packaging/verify-release-bundle.sh" "$bundle" || die 'full bundle verification failed'
source "$bundle/packaging/ea-storage-admission.sh"
o3k_check_raw_storage_device "$storage_device" || die 'storage device is not blank, stable, and unambiguous'
export O3K_STORAGE_DEVICE="$storage_device" O3K_LVM_VOLUME_GROUP="$storage_vg" O3K_LVM_THIN_POOL="$storage_pool"
bash "$bundle/packaging/verify-release-bundle.sh" "$bundle"
bash "$bundle/packaging/bootstrap-certs.sh" --output-dir /etc/o3k/tls --server-name o3k-control-plane --agent-id compute-agent
O3K_RELEASE_ARTIFACT_SHA256="$expected" bash "$bundle/packaging/install.sh" \
  --profile libvirt --installation-security-profile early-access-v1 \
  --release-artifact-sha256 "$expected" --defer-compute-start --noninteractive \
  --binary "$bundle/bin/o3kd" --compute-binary "$bundle/bin/o3k-compute" --o3k-binary "$bundle/bin/o3k"
test -x /usr/local/bin/o3k && test -x /usr/local/bin/o3kd || die 'installation incomplete'
mkdir -p /var/lib/o3k/qualification
chmod 700 /var/lib/o3k/qualification
cp --preserve=mode "$log" /var/lib/o3k/qualification/guest-install.log
api=http://127.0.0.1:18080/o3k/v1
for _ in $(seq 1 60); do curl -fsS http://127.0.0.1:18080/healthz >/dev/null && break; sleep 2; done
curl -fsS http://127.0.0.1:18080/healthz >/dev/null || die 'controller health failed'
env_file=/etc/o3k/o3kd.env
secret=$(awk -F= '$1=="O3K_BOOTSTRAP_SECRET"{sub(/^[^=]*=/,"");print;exit}' "$env_file")
agent=$(cat /etc/o3k/tls/agent-id)
install -o o3k -g o3k -m 0600 /dev/null /var/lib/o3k/.installer-bootstrap-secret
printf %s "$secret" >/var/lib/o3k/.installer-bootstrap-secret
runuser -u o3k -- env O3K_API_URL="$api" O3K_BOOTSTRAP_SECRET_FILE=/var/lib/o3k/.installer-bootstrap-secret \
  /usr/local/bin/o3k init --agent-id "$agent" >/var/tmp/o3k-init.json
rm -f /var/lib/o3k/.installer-bootstrap-secret
token=$(python3 -c 'import json; print(json.load(open("/var/tmp/o3k-init.json"))["enrollment_token"])')
rm -f /var/tmp/o3k-init.json
printf %s "$token" >/var/lib/o3k/.installer-enrollment-token; chown o3k:o3k /var/lib/o3k/.installer-enrollment-token; chmod 600 /var/lib/o3k/.installer-enrollment-token
epoch=$(openssl rand -hex 16)
runuser -u o3k -- env O3K_API_URL="$api" O3K_ENROLLMENT_TOKEN_FILE=/var/lib/o3k/.installer-enrollment-token \
  /usr/local/bin/o3k join --agent-id "$agent" --agent-epoch "$epoch" --certificate /etc/o3k/tls/agent.pem \
  --vcpus "$(nproc)" --memory-mb "$(awk '/MemTotal/{print int($2/1024);exit}' /proc/meminfo)" --disk-gb 10 >/var/tmp/o3k-join.json
rm -f /var/lib/o3k/.installer-enrollment-token
O3K_STORAGE_AGENT_EPOCH="$epoch" /usr/local/libexec/o3k-sync-storage-epoch "$epoch"
systemctl start o3k-compute.service
for url in http://127.0.0.1:9100/readyz http://127.0.0.1:18080/readyz; do
  # Service activation can lag the systemd start acknowledgement while the
  # agent reconciles its authenticated epoch. Keep the wait bounded but allow
  # a full six minutes for that supported transient state.
  ready=0
  for _ in $(seq 1 180); do
    if curl -fsS --connect-timeout 2 --max-time 10 "$url" >/dev/null; then ready=1; break; fi
    sleep 2
  done
  [[ "$ready" == 1 ]] || {
    curl -sS --connect-timeout 2 --max-time 10 "$url" || true
    die "readiness failed after 360 seconds: $url"
  }
done
# Supported installation gates are direct, profile-specific observations.  The
# doctor report is retained as diagnostics when available, but its aggregate
# status is not an admission gate because this profile may omit doctor checks.
test -s /etc/o3k/installation-identity.json || die 'installation identity is missing'
systemctl is-active --quiet o3kd.service || die 'controller service is not active'
systemctl is-active --quiet o3k-compute.service || die 'compute service is not active'
systemctl is-active --quiet o3k-storage.service || die 'storage service is not active'
test -s /etc/o3k/tls/agent.pem || die 'storage mTLS agent certificate is missing'
test -s /etc/o3k/tls/ca.pem || die 'storage mTLS CA certificate is missing'
runuser -u o3k -- psql 'postgresql://o3k@%2Fvar%2Frun%2Fpostgresql/o3k' -Atqc 'select count(*) from _sqlx_migrations' | grep -Eq '^[1-9][0-9]*$' || die 'PostgreSQL migrations are not present'
vgs --noheadings --options vg_tags 2>/dev/null | grep -Fq 'o3k_storage_' || die 'no tagged O3K storage VG observed'
lvs --noheadings --options lv_tags 2>/dev/null | grep -Fq 'o3k_pool_' || die 'no tagged O3K storage pool observed'
printf '%s\n' "agent_epoch=$epoch" > /var/lib/o3k/qualification/direct-readiness.txt
doctor_rc=0
runuser -u o3k -- env O3K_DATA_DIR=/var/lib/o3k O3K_DATABASE_BACKEND=postgres \
  O3K_DATABASE_URL='postgresql://o3k@%2Fvar%2Frun%2Fpostgresql/o3k' /usr/local/bin/o3k doctor --json >/var/lib/o3k/qualification/doctor.json || doctor_rc=$?
REMOTE
remote_rc=$?
set +e
# The pre-install log is root-owned in /var/tmp and cannot be fetched with
# scp as the unprivileged qualification account.  Read it through sudo over
# the same pinned SSH connection; after successful install, prefer the
# persistent copy under /var/lib/o3k.
ssh "${ssh_opts[@]}" "$remote_user@$target" 'sudo cat /var/tmp/o3k-ea-guest-install.log' >"$evidence_dir/guest-install.log"
log_rc=$?
if [ "$log_rc" -ne 0 ]; then
  ssh "${ssh_opts[@]}" "$remote_user@$target" 'sudo cat /var/lib/o3k/qualification/guest-install.log' >"$evidence_dir/guest-install.log"
  log_rc=$?
fi
ssh "${ssh_opts[@]}" "$remote_user@$target" 'sudo cat /var/lib/o3k/qualification/doctor.json' >"$evidence_dir/doctor.json"
doctor_rc=$?
set -e
if [ "$remote_rc" -eq 0 ] && { [ "$log_rc" -ne 0 ] || [ "$doctor_rc" -ne 0 ]; }; then
  die 'successful guest install did not yield persistent evidence'
fi
exit "$remote_rc"

#!/usr/bin/env bash
# Unprivileged mock tests for tests/ea-installer-lvm-interruption-guest.sh (#1436).
# Never touches real LVM, loop devices, block devices, or system /etc paths.
set -Eeuo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUNNER="$ROOT_DIR/tests/ea-installer-lvm-interruption-guest.sh"
VALIDATOR="$ROOT_DIR/tests/validate-lvm-interruption-evidence.py"
# shellcheck source=tests/ea-installer-lvm-interruption-guest.sh
source "$RUNNER"

# Production runner must never read O3K_TEST_* path/OS override variables.
if grep -Eq 'O3K_TEST_OS_RELEASE|O3K_TEST_CONFIG_DIR|O3K_TEST_INSTALL_PREFIX|O3K_TEST_SCRATCH_ROOT|O3K_TEST_LOOP_CONTROL' "$RUNNER"; then
  echo "production runner still references forbidden O3K_TEST_* path seams" >&2
  exit 1
fi

apply_test_overrides() {
  is_root_user() { [[ "${MOCK_NONROOT:-0}" != 1 ]]; }
  is_block_device() { [[ "$1" == /dev/vdb && "${MOCK_NONBLOCK:-0}" != 1 ]]; }
  raw_storage_admission() { [[ "${MOCK_BLANK_DEVICE:-1}" == 1 ]]; }
  canary_lv_device_path() { printf '%s/canary-lv.img' "$MOCK_STATE"; }
  os_release_file() { printf '%s\n' "${MOCK_OS_FILE:-$DEFAULT_OS_RELEASE}"; }
  runner_config_dir() { printf '%s\n' "$MOCK_CFG_DIR"; }
  install_prefix() { printf '%s\n' "$MOCK_PREFIX_DIR"; }
  scratch_root_dir() { printf '%s\n' "$MOCK_SCRATCH_DIR"; }
  loop_control_path() { printf '%s\n' "$MOCK_LOOP_CONTROL"; }
}
apply_test_overrides

WORK="$(mktemp -d "${TMPDIR:-/tmp}/o3k-lvm-ir-test.XXXXXX")"
trap 'rm -rf -- "$WORK"' EXIT
mkdir -p "$WORK/bin" "$WORK/cases"

REAL_HEAD="$(git -C "$ROOT_DIR" rev-parse HEAD)"
REAL_TREE="$(git -C "$ROOT_DIR" rev-parse 'HEAD^{tree}')"
ARTIFACT_SHA="$(printf 'a%.0s' {1..64})"
DEFAULT_OS_RELEASE="$WORK/ubuntu-os-release"

cat >"$DEFAULT_OS_RELEASE" <<'EOF'
ID=ubuntu
VERSION_ID="24.04"
EOF
cat >"$WORK/debian-os-release" <<'EOF'
ID=debian
VERSION_ID="12"
EOF
# Direct check_os unit checks against fixture paths (no env seams).
check_os "$DEFAULT_OS_RELEASE"
if check_os "$WORK/debian-os-release" >/dev/null 2>&1; then
  echo "check_os accepted non-Ubuntu fixture" >&2; exit 1
fi

# Entrypoint subprocess check: real unsourced script with missing env exits 77 (or
# 2 if run as root with non-24.04 host OS — assert never PASS). Non-root here: 77.
sub_rc=0
env -i PATH="$PATH" HOME="$HOME" bash "$RUNNER" >"$WORK/subprocess.out" 2>&1 || sub_rc=$?
[[ "$sub_rc" == 77 ]] || { echo "clean subprocess expected NOT_RUN 77 got $sub_rc"; cat "$WORK/subprocess.out" >&2; exit 1; }

cat >"$WORK/bin/udevadm" <<'EOF'
#!/usr/bin/env bash
printf 'ID_SERIAL=MOCKDISKSERIAL01\n'
EOF
cat >"$WORK/bin/truncate" <<'EOF'
#!/usr/bin/env bash
last="${@: -1}"
touch -- "$last"
EOF
cat >"$WORK/bin/losetup" <<'EOF'
#!/usr/bin/env bash
printf '/dev/loop7\n'
EOF
cat >"$WORK/bin/pvs" <<'EOF'
#!/usr/bin/env bash
cat "$MOCK_STATE/pvs.json"
EOF
cat >"$WORK/bin/vgs" <<'EOF'
#!/usr/bin/env bash
cat "$MOCK_STATE/vgs.json"
EOF
cat >"$WORK/bin/lvs" <<'EOF'
#!/usr/bin/env bash
cat "$MOCK_STATE/lvs.json"
EOF
cat >"$WORK/bin/pvcreate" <<'EOF'
#!/usr/bin/env bash
python3 -B - "$MOCK_STATE" <<'PY'
import json, sys
s = sys.argv[1]
p = f"{s}/pvs.json"
d = json.load(open(p))
d["report"][0]["pv"].append({"pv_name": "/dev/loop7", "vg_name": "", "pv_uuid": "CANARY-PV-UUID-01", "pv_size": "100663296"})
open(p, "w").write(json.dumps(d))
PY
EOF
cat >"$WORK/bin/vgcreate" <<'EOF'
#!/usr/bin/env bash
python3 -B - "$MOCK_STATE" "$1" <<'PY'
import json, sys
s, vg = sys.argv[1:3]
pp, vp = f"{s}/pvs.json", f"{s}/vgs.json"
p, v = json.load(open(pp)), json.load(open(vp))
for row in p["report"][0]["pv"]:
    if row["pv_name"] == "/dev/loop7":
        row["vg_name"] = vg
open(pp, "w").write(json.dumps(p))
v["report"][0]["vg"].append({"vg_name": vg, "vg_uuid": "CANARY-VG-UUID-01", "vg_size": "100663296", "vg_attr": "wz--n-"})
open(vp, "w").write(json.dumps(v))
PY
EOF
cat >"$WORK/bin/lvcreate" <<'EOF'
#!/usr/bin/env bash
lvname="" prev=""
for a in "$@"; do [[ "$prev" == "-n" ]] && lvname="$a"; prev="$a"; done
python3 -B - "$MOCK_STATE" "${@: -1}" "$lvname" <<'PY'
import json, sys
s, vg, lv = sys.argv[1:4]
p = f"{s}/lvs.json"
d = json.load(open(p))
d["report"][0]["lv"].append({"lv_name": lv, "vg_name": vg, "lv_uuid": "CANARY-LV-UUID-01", "lv_attr": "-wi-a-----", "lv_size": "16777216"})
open(p, "w").write(json.dumps(d))
open(f"{s}/canary-lv.img", "wb").close()
PY
EOF
chmod 0755 "$WORK/bin/"*
export PATH="$WORK/bin:$PATH"
MOCK_LOOP_CONTROL="$WORK/loop-control"
export MOCK_LOOP_CONTROL
: >"$MOCK_LOOP_CONTROL"

MOCK_INSTALL_BODY="$WORK/mock-install-body.sh"
cat >"$MOCK_INSTALL_BODY" <<'EOF'
#!/usr/bin/env bash
set -uo pipefail
state="$MOCK_STATE"
n=0; [[ -f "$state/calls" ]] && n="$(cat "$state/calls")"
printf '%s\n' "$((n + 1))" >"$state/calls"
printf 'password=hunter2SECRET\n'
printf 'token=abc123SECRET\n' >&2
printf 'O3K_TOKEN=SuperTok123\n'
printf 'O3K_PASSWORD=SuperPass456\n' >&2
if [[ -n "${O3K_TRANSACTION_TESTING+x}" ]]; then
  echo 'O3K_TRANSACTION_TESTING leaked into production run' >&2
  exit 42
fi
if [[ -f "$state/fault-done" ]]; then
  if [[ -n "${O3K_INSTALL_FAULT_INJECTION+x}" || -n "${O3K_INSTALL_FAULT_PHASE+x}" ]]; then
    echo 'fault injection env leaked into retry' >&2
    exit 41
  fi
fi
python3 -B - <<'PY'
import os, sys
state = os.environ["MOCK_STATE"]
cfg = os.environ["MOCK_CFG_DIR"]
prefix = os.environ["MOCK_PREFIX_DIR"]
vg = os.environ["O3K_LVM_VOLUME_GROUP"]
pool = os.environ["O3K_LVM_THIN_POOL"]
phases = ["disk-selected", "pv-created", "vg-created", "pool-created", "owned"]

def load(name):
    import json
    return json.load(open(f"{state}/{name}.json"))
def save(name, doc):
    import json
    open(f"{state}/{name}.json", "w").write(json.dumps(doc))
def ensure_o3k(rank):
    pvs, vgs, lvs = load("pvs"), load("vgs"), load("lvs")
    pvrows = [r for r in pvs["report"][0]["pv"] if r["pv_name"] == "/dev/vdb"]
    if rank >= 1 and not pvrows:
        pvs["report"][0]["pv"].append({"pv_name": "/dev/vdb", "vg_name": "", "pv_uuid": "O3K-PV-UUID-01", "pv_size": "21474836480"})
    for r in pvs["report"][0]["pv"]:
        if r["pv_name"] == "/dev/vdb" and rank >= 2:
            r["vg_name"] = vg
    vgrows = [r for r in vgs["report"][0]["vg"] if r["vg_name"] == vg]
    if rank >= 2 and not vgrows:
        vgs["report"][0]["vg"].append({"vg_name": vg, "vg_uuid": "O3K-VG-UUID-01", "vg_size": "21474836480", "vg_attr": "wz--n-"})
    lvrows = [r for r in lvs["report"][0]["lv"] if r.get("vg_name") == vg and r.get("lv_name") == pool]
    if rank >= 3 and not lvrows:
        lvs["report"][0]["lv"].append({"lv_name": pool, "vg_name": vg, "lv_uuid": "O3K-POOL-UUID-01", "lv_attr": "twi-a-----t", "lv_size": "19327352832"})
    save("pvs", pvs); save("vgs", vgs); save("lvs", lvs)

tx_file = f"{cfg}/storage/.transaction/o3k-storage-transaction"
def write_tx(phase):
    os.makedirs(os.path.dirname(tx_file), mode=0o700, exist_ok=True)
    fields = [
        ("transaction_id", "7" * 64),
        ("installation_id", "11111111-1111-4111-8111-111111111111"),
        ("device", "/dev/vdb"),
        ("phase", phase),
    ]
    if phases.index(phase) >= 1: fields.append(("pv_uuid", "O3K-PV-UUID-01"))
    if phases.index(phase) >= 2: fields.append(("vg_uuid", "O3K-VG-UUID-01"))
    if phases.index(phase) >= 3: fields.append(("pool_uuid", "O3K-POOL-UUID-01"))
    open(tx_file, "w").write("".join(f"{k}={v}\n" for k, v in fields))

def touch_marker():
    path = f"{prefix}/share/o3k/.o3k-installed"
    os.makedirs(os.path.dirname(path), exist_ok=True)
    open(path, "w").write("o3k-installed-v1\n")

if os.environ.get("O3K_INSTALL_FAULT_INJECTION") == "1":
    phase = os.environ["O3K_INSTALL_FAULT_PHASE"]
    ensure_o3k(phases.index(phase))
    write_tx(phase)
    open(f"{state}/fault-done", "w").write("done\n")
    rc = int(os.environ.get("MOCK_FAULT_RC", "97"))
    if rc == 97:
        print(f"deterministic installer fault at {phase}", file=sys.stderr)
    sys.exit(rc)

mode = os.environ.get("MOCK_RETRY_MODE", "resumed")
if mode == "resumed":
    ensure_o3k(4)
    lines = open(tx_file).read().splitlines()
    lines = [("phase=owned" if l.startswith("phase=") else l) for l in lines]
    open(tx_file, "w").write("\n".join(lines) + "\n")
    touch_marker()
    sys.exit(0)
if mode == "clean_rebuild_required":
    if os.environ.get("MOCK_RETRY_MUTATE_LVM") == "1":
        d = load("lvs")
        d["report"][0]["lv"].append({"lv_name": "refusal-mutant", "vg_name": vg, "lv_uuid": "MUTANT-LV-UUID", "lv_attr": "-wi-a-----", "lv_size": "1048576"})
        save("lvs", d)
    print("storage transaction failed closed; deterministic clean rebuild is required", file=sys.stderr)
    sys.exit(2)
if mode == "rc0_no_marker":
    lines = open(tx_file).read().splitlines()
    lines = [("phase=owned" if l.startswith("phase=") else l) for l in lines]
    open(tx_file, "w").write("\n".join(lines) + "\n")
    sys.exit(0)
if mode in ("mutate_canary", "mutate_canary_tail"):
    size = 16 * 1024 * 1024
    offset = 0 if mode == "mutate_canary" else size - 100
    with open(f"{state}/canary-lv.img", "r+b") as f:
        f.seek(offset)
        b = f.read(1)
        f.seek(offset)
        f.write(bytes([b[0] ^ 0xFF]))
    touch_marker()
    sys.exit(0)
if mode == "mutate_canary_size":
    d = load("lvs")
    for r in d["report"][0]["lv"]:
        if r.get("lv_uuid") == "CANARY-LV-UUID-01":
            r["lv_size"] = "8388608"
    save("lvs", d)
    touch_marker()
    sys.exit(0)
if mode == "mutate_canary_uuid":
    d = load("lvs")
    for r in d["report"][0]["lv"]:
        if r.get("lv_uuid") == "CANARY-LV-UUID-01":
            r["lv_uuid"] = "CANARY-LV-UUID-99"
    save("lvs", d)
    touch_marker()
    sys.exit(0)
sys.exit(55)
PY
EOF

TEMPLATE_BUNDLE="$WORK/template-bundle"
mkdir -p "$TEMPLATE_BUNDLE/packaging" "$TEMPLATE_BUNDLE/bin"
cp "$MOCK_INSTALL_BODY" "$TEMPLATE_BUNDLE/packaging/install.sh"
chmod 0755 "$TEMPLATE_BUNDLE/packaging/install.sh"
cat >"$TEMPLATE_BUNDLE/packaging/get-o3k.sh" <<'EOF'
#!/usr/bin/env bash
# Outer get-o3k.sh release installer asset (distinct bytes from bundle install.sh).
echo outer-installer-asset
EOF
chmod 0755 "$TEMPLATE_BUNDLE/packaging/get-o3k.sh"
GET_O3K_SHA="$(sha256sum "$TEMPLATE_BUNDLE/packaging/get-o3k.sh" | awk '{print $1}')"
BUNDLE_INSTALL_SHA="$(sha256sum "$TEMPLATE_BUNDLE/packaging/install.sh" | awk '{print $1}')"
[[ "$GET_O3K_SHA" != "$BUNDLE_INSTALL_SHA" ]]
python3 -B - "$TEMPLATE_BUNDLE/manifest.json" "$REAL_HEAD" "$REAL_TREE" "$GET_O3K_SHA" "$ARTIFACT_SHA" <<'PY'
import json, sys
m = {
    "version": "0.4.1-rc.2",
    "profile": "libvirt",
    "profile_id": "o3k-early-access-v1",
    "source_commit": sys.argv[2],
    "source_tree": sys.argv[3],
    "installer_sha256": sys.argv[4],
    "installer_asset": "install.sh",
    "release_artifact_sha256": sys.argv[5],
}
open(sys.argv[1], "w").write(json.dumps(m) + "\n")
PY
printf 'placeholder bundle sums for mock\n' >"$TEMPLATE_BUNDLE/SHA256SUMS"
cat >"$TEMPLATE_BUNDLE/packaging/verify-release-bundle.sh" <<'EOF'
#!/usr/bin/env bash
[[ "${MOCK_BUNDLE_VERIFY_FAIL:-0}" != 1 ]]
EOF
chmod 0755 "$TEMPLATE_BUNDLE/packaging/verify-release-bundle.sh"

prepare_case() {
  local name="$1"
  local d="$WORK/cases/$name"
  mkdir -p "$d/state" "$d/scratch"
  export MOCK_STATE="$d/state" CASE_DIR="$d"
  export MOCK_CFG_DIR="$d/config" MOCK_PREFIX_DIR="$d/prefix" MOCK_SCRATCH_DIR="$d/scratch"
  export O3K_TEST_BUNDLE="$d/bundle"
  cp -a "$TEMPLATE_BUNDLE" "$O3K_TEST_BUNDLE"
  export O3K_TEST_DEVICE=/dev/vdb O3K_LVM_VOLUME_GROUP=o3kvgtest O3K_LVM_THIN_POOL=o3kpooltest
  export O3K_EA_SOURCE_SHA="$REAL_HEAD" O3K_EA_TREE_SHA="$REAL_TREE" O3K_EA_CANDIDATE_REPO="$ROOT_DIR"
  unset O3K_EA_BIND_FROM_MANIFEST MOCK_OS_FILE MOCK_FAULT_RC MOCK_RETRY_MUTATE_LVM
  export O3K_RELEASE_ARTIFACT_SHA256="$ARTIFACT_SHA" O3K_EXPECTED_INSTALLER_SHA256="$GET_O3K_SHA"
  export O3K_INTERRUPTION_EVIDENCE_DIR="$d/evidence" O3K_TEST_FAULT_PHASE="pv-created"
  printf 'authorized_disposable=true\ncanonical_device=/dev/vdb\nstable_id=MOCKDISKSERIAL01\n' >"$d/attestation"
  export O3K_TEST_DEVICE_ATTESTATION="$d/attestation"
  printf '{"report":[{"pv":[]}]}' >"$MOCK_STATE/pvs.json"
  printf '{"report":[{"vg":[]}]}' >"$MOCK_STATE/vgs.json"
  printf '{"report":[{"lv":[]}]}' >"$MOCK_STATE/lvs.json"
}

assert_no_install_calls() {
  [[ ! -f "$MOCK_STATE/calls" ]] || { echo "installer was invoked unexpectedly" >&2; return 1; }
}

phases=(disk-selected pv-created vg-created pool-created owned)
outcomes=(resumed clean_rebuild_required)
for phase in "${phases[@]}"; do
  for outcome in "${outcomes[@]}"; do
    name="happy-${phase}-${outcome}"
    if ! (
      prepare_case "$name"
      export O3K_TEST_FAULT_PHASE="$phase" MOCK_RETRY_MODE="$outcome"
      expected_binding="git-checkout-and-bundle-manifest"
      expected_artifact_in_manifest="True"
      if [[ "$outcome" == clean_rebuild_required ]]; then
        unset O3K_EA_CANDIDATE_REPO
        export O3K_EA_BIND_FROM_MANIFEST=1
        expected_binding="bundle-manifest"
      fi
      if [[ "$phase" == owned && "$outcome" == clean_rebuild_required ]]; then
        python3 -B - "$O3K_TEST_BUNDLE/manifest.json" <<'PY'
import json, sys
m = json.load(open(sys.argv[1]))
m.pop("release_artifact_sha256")
open(sys.argv[1], "w").write(json.dumps(m))
PY
        expected_artifact_in_manifest="False"
      fi
      rc=0; ( main ) || rc=$?
      [[ "$rc" == 0 ]] || { echo "expected rc 0 got $rc"; exit 1; }
      ev="$O3K_INTERRUPTION_EVIDENCE_DIR"
      python3 -B "$VALIDATOR" "$ev/evidence.json" || exit 1
      grep -Fxq 'result=PASS' "$ev/status" || exit 1
      grep -Fxq "retry_outcome=$outcome" "$ev/status" || exit 1
      (cd "$ev" && sha256sum --check --strict SHA256SUMS >/dev/null) || exit 1
      python3 -B - "$ev/evidence.json" "$O3K_TEST_BUNDLE" "$expected_binding" "$expected_artifact_in_manifest" <<'PY'
import hashlib, json, sys
d = json.load(open(sys.argv[1]))
b = sys.argv[2]
c = d["candidate"]
assert c["source_binding_mode"] == sys.argv[3], c
assert str(c["release_artifact_sha256_in_manifest"]) == sys.argv[4], c
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
assert c["installer_sha256"] == sha(f"{b}/packaging/get-o3k.sh")
assert c["bundle_installer_script_sha256"] == sha(f"{b}/packaging/install.sh")
assert d["canary"]["unchanged"] is True and d["foreign_lvm_unchanged"] is True
PY
      grep -q '<redacted>' "$ev/fault.stderr.log" || exit 1
      if grep -rqE 'abc123SECRET|hunter2SECRET|SuperTok123|SuperPass456' "$ev"; then
        echo "raw secret leaked into evidence directory" >&2; exit 1
      fi
      [[ -z "$(ls -A "$MOCK_SCRATCH_DIR" | grep 'o3k-lvm-scratch' || true)" ]] || exit 1
      echo "$ev" >"$WORK/last-golden-dir"
    ) >"$WORK/cases/${name}.log" 2>&1; then
      cat "$WORK/cases/${name}.log" >&2
      exit 1
    fi
  done
done
GOLDEN_DIR="$(cat "$WORK/last-golden-dir")"
echo "10 phase/outcome happy cases PASS"

# CLI validator tamper checks: copy full golden evidence dir, tamper, regenerate
# SHA256SUMS so structural checks (not checksum mismatches) must reject.
python3 -B - "$GOLDEN_DIR" "$WORK/tampers" <<'PY'
import copy, hashlib, json, pathlib, shutil, sys
src_dir = pathlib.Path(sys.argv[1])
base_root = pathlib.Path(sys.argv[2]); base_root.mkdir(parents=True, exist_ok=True)
base = json.loads((src_dir / "evidence.json").read_text())
tampers = {
    "canary-unchanged-false": lambda d: d["canary"].__setitem__("unchanged", False),
    "byte-sha-mismatch": lambda d: d["canary"].__setitem__("byte_sha256_after", "8" * 64),
    "retry-status-wrong": lambda d: d["retry"].__setitem__("status", 99),
    "first-status-1": lambda d: d["fault"].__setitem__("first_status", 1),
    "non-hex-sha": lambda d: d["candidate"].__setitem__("artifact_sha256", "g" * 64),
    "string-bool": lambda d: d.__setitem__("foreign_lvm_unchanged", "true"),
}
for name, fn in tampers.items():
    d = base_root / name
    shutil.copytree(src_dir, d)
    doc = copy.deepcopy(base)
    fn(doc)
    (d / "evidence.json").write_text(json.dumps(doc))
    names = sorted(p.name for p in d.iterdir() if p.is_file() and p.name != "SHA256SUMS")
    (d / "SHA256SUMS").write_text("".join(f"{hashlib.sha256((d / n).read_bytes()).hexdigest()}  {n}\n" for n in names))
PY
for tamper in canary-unchanged-false byte-sha-mismatch retry-status-wrong first-status-1 non-hex-sha string-bool; do
  if python3 -B "$VALIDATOR" "$WORK/tampers/$tamper/evidence.json" >/dev/null 2>&1; then
    echo "tamper $tamper unexpectedly validated" >&2; exit 1
  fi
done
echo "validator CLI structural tamper checks (with valid SHA256SUMS) PASS"

# Sibling validator missing: isolated runner copy without validator must exit 2
# before LVM/installer invocation and never create PASS evidence.
ISOLATED_DIR="$WORK/isolated/tests"
mkdir -p "$ISOLATED_DIR"
cp "$RUNNER" "$ISOLATED_DIR/ea-installer-lvm-interruption-guest.sh"
if ! (
  # shellcheck source=/dev/null
  source "$ISOLATED_DIR/ea-installer-lvm-interruption-guest.sh"
  apply_test_overrides
  prepare_case missing-sibling-validator
  rc=0; ( main ) || rc=$?
  [[ "$rc" == 2 ]] || { echo "missing sibling validator gave rc=$rc" >&2; exit 1; }
  assert_no_install_calls
  [[ ! -e "$O3K_INTERRUPTION_EVIDENCE_DIR/evidence.json" ]]
) >"$WORK/cases/missing-validator.log" 2>&1; then
  cat "$WORK/cases/missing-validator.log" >&2; exit 1
fi
echo "missing sibling validator fails closed before install PASS"

expect_case_rc() {
  local label="$1" expected="$2"
  if ! (
    prepare_case "$label"
    case "$label" in
      nonroot) export MOCK_NONROOT=1 ;;
      nonubuntu) MOCK_OS_FILE="$WORK/debian-os-release" ;;
      nonblank) export MOCK_BLANK_DEVICE=0 ;;
      attestation-extra) printf 'extra=line\n' >>"$O3K_TEST_DEVICE_ATTESTATION" ;;
      attestation-bad) sed -i 's/stable_id=.*/stable_id=WRONG/' "$O3K_TEST_DEVICE_ATTESTATION" ;;
      missing-bundle) export O3K_TEST_BUNDLE="" ;;
      digest-mismatch) export O3K_EXPECTED_INSTALLER_SHA256="$(printf '0%.0s' {1..63})1" ;;
      bundle-verify-fail) export MOCK_BUNDLE_VERIFY_FAIL=1 ;;
      candidate-mismatch) export O3K_EA_SOURCE_SHA="$(printf '9%.0s' {1..40})" ;;
      manifest-source-mismatch) python3 -B -c 'import json,sys; p=sys.argv[1]; m=json.load(open(p)); m["source_commit"]="9"*40; open(p,"w").write(json.dumps(m))' "$O3K_TEST_BUNDLE/manifest.json" ;;
      manifest-missing) rm -f "$O3K_TEST_BUNDLE/manifest.json" ;;
      manifest-get-o3k-tamper) printf '#tamper\n' >>"$O3K_TEST_BUNDLE/packaging/get-o3k.sh" ;;
      manifest-artifact-mismatch) python3 -B -c 'import json,sys; p=sys.argv[1]; m=json.load(open(p)); m["release_artifact_sha256"]="8"*64; open(p,"w").write(json.dumps(m))' "$O3K_TEST_BUNDLE/manifest.json" ;;
      no-git-no-manifest-optin) unset O3K_EA_CANDIDATE_REPO; unset O3K_EA_BIND_FROM_MANIFEST ;;
      conflicting-binding-modes) export O3K_EA_BIND_FROM_MANIFEST=1 ;;
      fault-not-reached) export MOCK_FAULT_RC=1 ;;
      retry-no-marker) export MOCK_RETRY_MODE=rc0_no_marker ;;
      retry-canary-byte) export MOCK_RETRY_MODE=mutate_canary ;;
      retry-canary-tail) export MOCK_RETRY_MODE=mutate_canary_tail ;;
      retry-canary-uuid) export MOCK_RETRY_MODE=mutate_canary_uuid ;;
      retry-canary-size) export MOCK_RETRY_MODE=mutate_canary_size ;;
      refusal-mutates-lvm) export MOCK_RETRY_MODE=clean_rebuild_required MOCK_RETRY_MUTATE_LVM=1 ;;
    esac
    rc=0; ( main ) || rc=$?
    [[ "$rc" == "$expected" ]] || { echo "$label expected rc=$expected got rc=$rc" >&2; exit 1; }
    case "$label" in
      nonroot|nonubuntu|missing-bundle|attestation-extra|attestation-bad|digest-mismatch|bundle-verify-fail|candidate-mismatch|manifest-source-mismatch|manifest-missing|manifest-get-o3k-tamper|manifest-artifact-mismatch|no-git-no-manifest-optin|conflicting-binding-modes)
        assert_no_install_calls ;;
    esac
    if [[ -f "$O3K_INTERRUPTION_EVIDENCE_DIR/evidence.json" ]]; then
      python3 -B - "$O3K_INTERRUPTION_EVIDENCE_DIR/evidence.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d.get("result") != "PASS", d
PY
      if python3 -B "$VALIDATOR" "$O3K_INTERRUPTION_EVIDENCE_DIR/evidence.json" >/dev/null 2>&1; then
        echo "$label non-pass evidence passed PASS validator" >&2; exit 1
      fi
    fi
  ) >"$WORK/cases/${label}.log" 2>&1; then
    cat "$WORK/cases/${label}.log" >&2
    exit 1
  fi
}

expect_case_rc nonroot 77
expect_case_rc nonubuntu 77
expect_case_rc nonblank 77
expect_case_rc attestation-extra 2
expect_case_rc attestation-bad 2
expect_case_rc missing-bundle 77
expect_case_rc digest-mismatch 2
expect_case_rc bundle-verify-fail 2
expect_case_rc candidate-mismatch 2
expect_case_rc manifest-source-mismatch 2
expect_case_rc manifest-missing 2
expect_case_rc manifest-get-o3k-tamper 2
expect_case_rc manifest-artifact-mismatch 2
expect_case_rc no-git-no-manifest-optin 2
expect_case_rc conflicting-binding-modes 2
expect_case_rc fault-not-reached 2
expect_case_rc retry-no-marker 2
expect_case_rc retry-canary-byte 2
expect_case_rc retry-canary-tail 2
expect_case_rc retry-canary-uuid 2
expect_case_rc retry-canary-size 2
expect_case_rc refusal-mutates-lvm 2
echo "negative/prerequisite/binding/canary exit-code cases PASS"

python3 -B "$VALIDATOR" --self-test
echo "PASS: LVM interruption guest mock suite"

#!/usr/bin/env bash
set -Eeuo pipefail
script="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/packaging/get-o3k.sh"
grep -Fq 'runuser -u o3k -- "$O3K_BIN" doctor --json' "$script"
grep -Fq 'DOCTOR_OUT="$(run_installer_doctor 2>/dev/null)"' "$script"
if grep -Eq 'O3K_DATABASE_(URL|BACKEND)=|O3K_DATA_DIR=' "$script"; then
  echo "installer doctor must not pass profile values through the process environment" >&2
  exit 1
fi
if grep -Fq 'DOCTOR_OUT="$("$O3K_BIN" doctor --json 2>/dev/null)"' "$script"; then
  echo "doctor gate still has an unqualified root invocation" >&2
  exit 1
fi
bash -n "$script"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/bin"
printf '#!/usr/bin/env bash\necho 0\n' >"$work/bin/id"
chmod +x "$work/bin/id"
cat >"$work/bin/runuser" <<'EOF'
#!/usr/bin/env bash
set -eu
[ "$1" = -u ] && [ "$2" = o3k ] && [ "$3" = -- ]
shift 3
env | sort >"$RUNUSER_ENV_CAPTURE"
printf '%s\n' "$@" >"$RUNUSER_ARGS_CAPTURE"
echo '{"overall_status":"healthy"}'
EOF
chmod +x "$work/bin/runuser"
export PATH="$work/bin:$PATH" RUNUSER_ENV_CAPTURE="$work/env" RUNUSER_ARGS_CAPTURE="$work/args"
export O3K_BIN="$work/doctor"
printf '#!/usr/bin/env bash\nexit 99\n' >"$work/doctor"
chmod +x "$work/doctor"
eval "$(sed -n '/^run_installer_doctor()/,/^}/p' "$script")"
output="$(run_installer_doctor)"
grep -Fq 'overall_status' <<<"$output"
grep -Fqx "$work/doctor" "$work/args"
grep -Fqx 'doctor' "$work/args"
grep -Fqx -- '--json' "$work/args"
if grep -Eq '^O3K_DATABASE_(URL|BACKEND)=|^O3K_DATA_DIR=' "$work/env"; then
  echo "doctor process inherited database profile values" >&2
  exit 1
fi
# Reinstallation verifies every existing ownership-ledger digest before this
# projection writer runs. Prove an operator-edited, previously recorded
# projection is rejected and remains unchanged.
mkdir "$work/config"
printf 'original projection\n' >"$work/config/doctor-profile.json"
projection_digest="$(sha256sum "$work/config/doctor-profile.json" | awk '{print $1}')"
printf 'o3k-config-file-v1\tdoctor-profile.json\t%s\n' "$projection_digest" \
  >"$work/config/.o3k-config-files"
printf 'operator replacement\n' >"$work/config/doctor-profile.json"
if ledger_error="$(bash -c 'source "$1/packaging/config-env.sh"; o3k_verify_config_ledger "$2"' \
  _ "$(cd "$(dirname "$script")/.." && pwd)" "$work/config" 2>&1)"; then
  echo "operator-modified doctor projection passed ledger verification" >&2
  exit 1
fi
grep -Fq 'operator-modified configuration file: doctor-profile.json' <<<"$ledger_error"
grep -Fqx 'operator replacement' "$work/config/doctor-profile.json"
echo "installer doctor service-account handoff: PASS"

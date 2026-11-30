#!/usr/bin/env bash
set -Eeuo pipefail
script="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/packaging/get-o3k.sh"
grep -Fq 'runuser -u o3k -- env' "$script"
grep -Fq 'O3K_DATABASE_URL="$doctor_database_url"' "$script"
grep -Fq 'O3K_DATABASE_BACKEND="$doctor_database_backend"' "$script"
grep -Fq 'O3K_DATA_DIR="$doctor_data_dir"' "$script"
grep -Fq 'DOCTOR_OUT="$(run_installer_doctor 2>/dev/null)"' "$script"
if grep -Fq 'DOCTOR_OUT="$("$O3K_BIN" doctor --json 2>/dev/null)"' "$script"; then
  echo "doctor gate still has an unqualified root invocation" >&2
  exit 1
fi
bash -n "$script"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
echo O3K_DATA_DIR=/var/lib/o3k >"$work/o3kd.env"
echo O3K_DATABASE_BACKEND=postgres >>"$work/o3kd.env"
echo O3K_DATABASE_URL=postgresql://o3k@%2Fvar%2Frun%2Fpostgresql/o3k >>"$work/o3kd.env"
mkdir "$work/bin"
printf '#!/usr/bin/env bash\necho 0\n' >"$work/bin/id"
chmod +x "$work/bin/id"
cat >"$work/bin/runuser" <<'EOF'
#!/usr/bin/env bash
set -eu
[ "$1" = -u ] && [ "$2" = o3k ] && [ "$3" = -- ] && [ "$4" = env ]
shift 4
env | sort >"$RUNUSER_ENV_CAPTURE"
echo "$@" >"$RUNUSER_ARGS_CAPTURE"
echo '{"overall_status":"healthy"}'
EOF
chmod +x "$work/bin/runuser"
export PATH="$work/bin:$PATH" RUNUSER_ENV_CAPTURE="$work/env" RUNUSER_ARGS_CAPTURE="$work/args"
export ENV_FILE="$work/o3kd.env" O3K_BIN="$work/doctor"
printf '#!/usr/bin/env bash\nexit 99\n' >"$work/doctor"
chmod +x "$work/doctor"
eval "$(sed -n '/^run_installer_doctor()/,/^}/p' "$script")"
output="$(run_installer_doctor)"
grep -Fq 'overall_status' <<<"$output"
grep -Fq 'O3K_DATABASE_BACKEND=postgres' "$work/args"
grep -Fq 'O3K_DATABASE_URL=postgresql://o3k@%2Fvar%2Frun%2Fpostgresql/o3k' "$work/args"
grep -Fq 'O3K_DATA_DIR=/var/lib/o3k' "$work/args"
grep -Fq 'doctor' "$work/args"
for invalid in \
  'O3K_DATABASE_URL=postgresql://o3k:secret@%2Fvar%2Frun%2Fpostgresql/o3k' \
  'O3K_DATABASE_URL=postgresql://other@%2Fvar%2Frun%2Fpostgresql/o3k' \
  'O3K_DATABASE_BACKEND=postgresql'; do
  printf '%s\n' \
    'O3K_DATA_DIR=/var/lib/o3k' \
    'O3K_DATABASE_BACKEND=postgres' \
    'O3K_DATABASE_URL=postgresql://o3k@%2Fvar%2Frun%2Fpostgresql/o3k' >"$work/o3kd.env"
  key="${invalid%%=*}"
  value="${invalid#*=}"
  sed -i "s|^${key}=.*|${key}=${value}|" "$work/o3kd.env"
  if run_installer_doctor >/dev/null 2>&1; then
    echo "invalid database configuration was forwarded" >&2
    exit 1
  fi
done
echo "installer doctor peer-auth contract: PASS"

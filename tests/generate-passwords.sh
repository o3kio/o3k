#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/o3k-passwords.XXXXXX")"
trap 'rm -rf -- "$WORK_DIR"' EXIT

output="$WORK_DIR/o3kd.env"
kolla="$WORK_DIR/passwords.yml"
printf 'keystone_admin_password: "kolla# shared-password" # ignored comment\n' >"$kolla"

stdout="$WORK_DIR/stdout"
bash "$ROOT_DIR/scripts/generate-passwords.sh" \
  --output "$output" --kolla-password-file "$kolla" >"$stdout"
[[ "$(awk -F= '$1 == "O3K_BOOTSTRAP_PASSWORD" {print substr($0, index($0, "=") + 1)}' "$output")" == 'kolla#\ shared-password' ]]
key="$(awk -F= '$1 == "O3K_TOKEN_SIGNING_KEY" {print substr($0, index($0, "=") + 1)}' "$output")"
[[ "$key" =~ ^[[:xdigit:]]{96}$ ]]
[[ "$(stat -c '%a' "$output")" == 600 ]]
! grep -Fq 'kolla# shared-password' "$stdout"

cp "$output" "$WORK_DIR/first"
bash "$ROOT_DIR/scripts/generate-passwords.sh" \
  --output "$output" --kolla-password-file "$WORK_DIR/missing.yml" >/dev/null
cmp -s "$WORK_DIR/first" "$output"

printf 'O3K_DATA_DIR=%q\n' "$WORK_DIR/data" >>"$output"
grep -Fqx "O3K_DATA_DIR=$WORK_DIR/data" "$output"

printf 'O3K_TOKEN_SIGNING_KEY=short\n' >"$WORK_DIR/weak.env"
if bash "$ROOT_DIR/scripts/generate-passwords.sh" --output "$WORK_DIR/weak.env" >/dev/null 2>&1; then
  echo "generator accepted a weak existing signing key" >&2
  exit 1
fi

ln -s "$output" "$WORK_DIR/output-link"
if bash "$ROOT_DIR/scripts/generate-passwords.sh" --output "$WORK_DIR/output-link" >/dev/null 2>&1; then
  echo "generator accepted a symlink output" >&2
  exit 1
fi

mkdir "$WORK_DIR/parent-target"
ln -s "$WORK_DIR/parent-target" "$WORK_DIR/parent-link"
if bash "$ROOT_DIR/scripts/generate-passwords.sh" --output "$WORK_DIR/parent-link/o3kd.env" >/dev/null 2>&1; then
  echo "generator accepted a symlinked parent" >&2
  exit 1
fi

# Reset+reinstall contract: regenerating over an existing file must be
# byte-idempotent (same values reused, same line positions) so the
# installer's configuration ledger keeps matching across a reinstall. The
# fail-before defect reordered the generated keys and made every reinstall
# fail the operator-modified configuration guard.
before="$(sha256sum "$output" | awk '{print $1}')"
if ! bash "$ROOT_DIR/scripts/generate-passwords.sh" --output "$output" >/dev/null 2>&1; then
  echo "regeneration over an existing file failed" >&2
  exit 1
fi
after="$(sha256sum "$output" | awk '{print $1}')"
[[ "$before" == "$after" ]] || { echo "regeneration changed the credential file" >&2; exit 1; }

# Unsafe parent chains and target posture fail closed without changing files.
mkdir "$WORK_DIR/world-parent"
chmod 0777 "$WORK_DIR/world-parent"
if bash "$ROOT_DIR/scripts/generate-passwords.sh" \
  --output "$WORK_DIR/world-parent/o3kd.env" >/dev/null 2>&1; then
  echo "generator accepted a world-writable parent" >&2
  exit 1
fi
[[ ! -e "$WORK_DIR/world-parent/o3kd.env" ]]

cp "$output" "$WORK_DIR/world-target.env"
chmod 0666 "$WORK_DIR/world-target.env"
before="$(sha256sum "$WORK_DIR/world-target.env" | awk '{print $1}')"
if bash "$ROOT_DIR/scripts/generate-passwords.sh" \
  --output "$WORK_DIR/world-target.env" >/dev/null 2>&1; then
  echo "generator accepted a world-writable target" >&2
  exit 1
fi
[[ "$(sha256sum "$WORK_DIR/world-target.env" | awk '{print $1}')" == "$before" ]]
[[ "$(stat -c '%a' "$WORK_DIR/world-target.env")" == 666 ]]

# A multiply-linked target is rejected without changing either filename.
cp "$output" "$WORK_DIR/hardlink-target.env"
ln "$WORK_DIR/hardlink-target.env" "$WORK_DIR/hardlink-alias.env"
before="$(sha256sum "$WORK_DIR/hardlink-target.env" | awk '{print $1}')"
if bash "$ROOT_DIR/scripts/generate-passwords.sh" \
  --output "$WORK_DIR/hardlink-target.env" >/dev/null 2>&1; then
  echo "generator accepted a multiply-linked target" >&2
  exit 1
fi
[[ "$(sha256sum "$WORK_DIR/hardlink-target.env" | awk '{print $1}')" == "$before" ]]
[[ "$(sha256sum "$WORK_DIR/hardlink-alias.env" | awk '{print $1}')" == "$before" ]]
[[ "$(stat -c '%h' "$WORK_DIR/hardlink-target.env")" == 2 ]]

if [[ $EUID -eq 0 ]]; then
  mkdir "$WORK_DIR/foreign-parent"
  chown 65534:65534 "$WORK_DIR/foreign-parent"
  if bash "$ROOT_DIR/scripts/generate-passwords.sh" \
    --output "$WORK_DIR/foreign-parent/o3kd.env" >/dev/null 2>&1; then
    echo "generator accepted a foreign-owned parent" >&2
    exit 1
  fi
  [[ ! -e "$WORK_DIR/foreign-parent/o3kd.env" ]]
  cp "$output" "$WORK_DIR/foreign-target.env"
  chmod 0600 "$WORK_DIR/foreign-target.env"
  chown 65534:65534 "$WORK_DIR/foreign-target.env"
  before="$(sha256sum "$WORK_DIR/foreign-target.env" | awk '{print $1}')"
  if bash "$ROOT_DIR/scripts/generate-passwords.sh" \
    --output "$WORK_DIR/foreign-target.env" >/dev/null 2>&1; then
    echo "generator accepted a foreign-owned target" >&2
    exit 1
  fi
  [[ "$(sha256sum "$WORK_DIR/foreign-target.env" | awk '{print $1}')" == "$before" ]]
fi

# A freshly allocated staged temporary that is replaced by a symlink, hard link,
# or directory before any secret is written is rejected by the staged posture
# check, without following the link, truncating the victim, or leaving state.
tamper_bin="$WORK_DIR/tamper-bin"
mkdir "$tamper_bin"
cat >"$tamper_bin/mktemp" <<'EOF'
#!/usr/bin/env bash
path="$(/usr/bin/mktemp "$@")" || exit $?
case "${O3K_TEST_TAMPER_KIND:-}" in
  symlink)
    rm -f -- "$path"
    ln -s "$O3K_TEST_TAMPER_VICTIM" "$path"
    ;;
  hardlink)
    rm -f -- "$path"
    ln "$O3K_TEST_TAMPER_VICTIM" "$path"
    ;;
  directory)
    rm -f -- "$path"
    mkdir -- "$path"
    ;;
esac
printf '%s\n' "$path"
EOF
chmod 0755 "$tamper_bin/mktemp"
for kind in symlink hardlink directory; do
  tamper_output="$WORK_DIR/tampered-$kind.env"
  victim="$WORK_DIR/tampered-$kind.victim"
  printf 'victim-%s\n' "$kind" >"$victim"
  victim_before="$(sha256sum "$victim" | awk '{print $1}')"
  if PATH="$tamper_bin:/usr/bin:/bin" O3K_TEST_TAMPER_KIND="$kind" \
    O3K_TEST_TAMPER_VICTIM="$victim" \
    bash "$ROOT_DIR/scripts/generate-passwords.sh" \
    --output "$tamper_output" >/dev/null 2>&1; then
    echo "generator accepted a tampered staged temporary ($kind)" >&2
    exit 1
  fi
  [[ "$(sha256sum "$victim" | awk '{print $1}')" == "$victim_before" ]]
  [[ ! -e "$tamper_output" && ! -L "$tamper_output" ]]
  [[ -z "$(find "$WORK_DIR" -maxdepth 1 -name "tampered-$kind.env.tmp-*" -print -quit)" ]]
done

# The target and parent chain are rechecked after staging; a change made while
# the staged file is being finalized must fail closed.
change_bin="$WORK_DIR/change-bin"
mkdir "$change_bin"
cat >"$change_bin/chmod" <<'EOF'
#!/usr/bin/env bash
/usr/bin/chmod "$@"
if [[ "${O3K_TEST_CHANGE_KIND:-}" == target && "$1" == 0600 && "$2" == *.tmp-* ]]; then
  printf 'intruder\n' >"$O3K_TEST_CHANGE_TARGET"
elif [[ "${O3K_TEST_CHANGE_KIND:-}" == parent && "$1" == 0600 && "$2" == *.tmp-* ]]; then
  mv -- "$O3K_TEST_CHANGE_PARENT" "${O3K_TEST_CHANGE_PARENT}-real"
  ln -s "${O3K_TEST_CHANGE_PARENT}-real" "$O3K_TEST_CHANGE_PARENT"
fi
EOF
chmod 0755 "$change_bin/chmod"

post_target="$WORK_DIR/post-staging-target.env"
if PATH="$change_bin:/usr/bin:/bin" O3K_TEST_CHANGE_KIND=target \
  O3K_TEST_CHANGE_TARGET="$post_target" \
  bash "$ROOT_DIR/scripts/generate-passwords.sh" \
  --output "$post_target" >/dev/null 2>&1; then
  echo "generator overwrote a target changed during staging" >&2
  exit 1
fi
[[ "$(cat "$post_target")" == 'intruder' ]]
[[ -z "$(find "$WORK_DIR" -maxdepth 1 -name 'post-staging-target.env.tmp-*' -print -quit)" ]]

post_parent="$WORK_DIR/post-staging-parent"
mkdir "$post_parent"
if PATH="$change_bin:/usr/bin:/bin" O3K_TEST_CHANGE_KIND=parent \
  O3K_TEST_CHANGE_PARENT="$post_parent" \
  bash "$ROOT_DIR/scripts/generate-passwords.sh" \
  --output "$post_parent/o3kd.env" >/dev/null 2>&1; then
  echo "generator accepted a parent changed to a symlink during staging" >&2
  exit 1
fi
[[ -L "$post_parent" && ! -e "$WORK_DIR/post-staging-parent-real/o3kd.env" ]]

echo "password generator tests passed"

#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "$0")/.." && pwd)
helper="$repo_root/scripts/ci/apt-provision.sh"
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
mkdir -p "$root/etc/apt/sources.list.d"

cat > "$root/etc/apt/sources.list" <<'EOF'
deb http://azure.archive.ubuntu.com/ubuntu noble main # documentation https://packages.example.invalid/not-a-source
deb-src [arch=amd64] http://azure.archive.ubuntu.com/ubuntu noble main # source documentation https://packages.example.invalid/not-a-source
EOF
cat > "$root/etc/apt/sources.list.d/google-chrome.list" <<'EOF'
deb [arch=amd64] https://dl.google.com/linux/chrome/deb stable main
EOF
cat > "$root/etc/apt/sources.list.d/vendor.sources" <<'EOF'
Types: deb
URIs: https://packages.example.invalid/ubuntu
Suites: noble
Components: main
EOF
cat > "$root/etc/apt/sources.list.d/ubuntu.sources" <<'EOF'
Types: deb
URIs: http://archive.ubuntu.com/ubuntu
Suites: noble
Components: main
EOF
cat > "$root/etc/apt/sources.list.d/runner-mirror.sources" <<'EOF'
# Documentation at https://ubuntu.com/server/docs is not an active repository.
Types: deb
URIs: mirror+file:/etc/apt/apt-mirrors.txt
Suites: noble
Components: main
EOF
cat > "$root/etc/apt/sources.list.d/untrusted-mirror.sources" <<'EOF'
Types: deb
URIs: mirror+file:/etc/apt/untrusted-mirrors.txt
Suites: noble
Components: main
EOF
cat > "$root/etc/apt/sources.list.d/untrusted-continuation.sources" <<'EOF'
Types: deb
URIs: http://archive.ubuntu.com/ubuntu
 https://packages.example.invalid/ubuntu
Suites: noble
Components: main
EOF

rendered="$root/rendered.list"
O3K_CI_APT_ROOT="$root" "$helper" render "$rendered"
grep -q 'archive.ubuntu.com/ubuntu noble main' "$rendered/sources.list"
grep -q 'packages.example.invalid/not-a-source' "$rendered/sources.list"
grep -q 'URIs: http://archive.ubuntu.com/ubuntu' "$rendered/parts/ubuntu.sources"
grep -q 'URIs: https://archive.ubuntu.com/ubuntu' "$rendered/parts/runner-mirror.sources"
! grep -R -q 'dl.google.com' "$rendered"
test ! -e "$rendered/parts/vendor.sources"
test ! -e "$rendered/parts/untrusted-continuation.sources"
! grep -R -q 'untrusted-mirrors.txt' "$rendered"

required="$root/required.list"
O3K_CI_APT_ROOT="$root" O3K_CI_APT_REQUIRED_DOMAINS=packages.example.invalid \
  "$helper" render "$required"
grep -R -q 'packages.example.invalid' "$required"

fallback_root="$root/fallback-root"
fallback="$root/fallback-rendered"
mkdir -p "$fallback_root/etc"
cat > "$fallback_root/etc/os-release" <<'EOF'
ID=ubuntu
VERSION_CODENAME=noble
EOF
O3K_CI_APT_ROOT="$fallback_root" "$helper" render "$fallback"
grep -q '^deb https://archive.ubuntu.com/ubuntu noble main restricted universe multiverse$' "$fallback/sources.list"
! grep -R -q 'packages.example.invalid\|dl.google.com' "$fallback"

# Exercise the runner-image recovery path used by arm64 runners. Keep the
# architecture probe local to this test instead of depending on the host's
# architecture.
arm64_bin="$root/arm64-bin"
mkdir -p "$arm64_bin"
cat > "$arm64_bin/dpkg" <<'EOF'
#!/usr/bin/env bash
[[ "$*" == "--print-architecture" ]]
echo arm64
EOF
chmod +x "$arm64_bin/dpkg"
arm64_fallback="$root/arm64-fallback-rendered"
PATH="$arm64_bin:$PATH" O3K_CI_APT_ROOT="$fallback_root" \
  "$helper" render "$arm64_fallback"
grep -q '^deb https://ports.ubuntu.com/ubuntu-ports noble main restricted universe multiverse$' \
  "$arm64_fallback/sources.list"
! grep -R -q 'archive.ubuntu.com/ubuntu noble' "$arm64_fallback"

echo 'APT source hygiene tests: PASS'

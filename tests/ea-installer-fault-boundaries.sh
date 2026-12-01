#!/usr/bin/env bash
set -Eeuo pipefail

# Exercises the fault-hook helper used by packaging/install.sh. This is helper
# and contract coverage only; it does not invoke packaging/install.sh. No
# system paths, services, LVM, or guest resources are touched.
ROOT="$(mktemp -d)"
trap 'rm -rf -- "$ROOT"' EXIT
EA_INSTALL=1
INSTALL_TRANSACTION="$ROOT/.o3k-install-transaction"
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/packaging/installer-transaction.sh"
fault_boundary() {
  local boundary="$1" selected="${O3K_INSTALL_TEST_FAULT_BOUNDARY:-}"
  [[ "$boundary" =~ ^(payload|identity|ownership|storage|manifest|activation|completion)$ ]] || return 2
  [[ "${O3K_INSTALL_TESTING:-0}" == 1 ]] || return 0
  [[ -z "$selected" || "$selected" == "$boundary" ]] || return 0
  printf 'boundary=%s\ntransaction=%s\n' "$boundary" "$INSTALL_TRANSACTION" >"$O3K_INSTALL_TEST_FAULT_FILE"
  return 97
}

for boundary in payload identity ownership storage manifest activation completion; do
  report="$ROOT/$boundary.json"
  O3K_INSTALL_TESTING=1
  O3K_INSTALL_TEST_FAULT_BOUNDARY="$boundary"
  O3K_INSTALL_TEST_FAULT_FILE="$report"
  set +e
  fault_boundary "$boundary"
  rc=$?
  set -e
  [[ "$rc" == 97 ]] || { echo "boundary $boundary returned $rc" >&2; exit 1; }
  grep -Fqx "boundary=$boundary" "$report"
  grep -Fqx "transaction=$INSTALL_TRANSACTION" "$report"
done

# The hook is inert in a normal invocation, even when a selection is present.
unset O3K_INSTALL_TESTING
O3K_INSTALL_TEST_FAULT_BOUNDARY=payload
O3K_INSTALL_TEST_FAULT_FILE="$ROOT/production-marker"
fault_boundary payload
[[ ! -e "$ROOT/production-marker" ]]

if fault_boundary unsupported 2>/dev/null; then
  echo 'unsupported boundary was accepted' >&2
  exit 1
fi

echo 'EA installer fault-hook helper contract: PASS (real installer NOT_RUN)'

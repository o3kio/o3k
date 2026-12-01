#!/usr/bin/env bash
set -Eeuo pipefail

# Exercises the fault-hook helper used by packaging/install.sh. This is helper
# and contract coverage only; it does not invoke packaging/install.sh. No
# system paths, services, LVM, or guest resources are touched.
ROOT="$(mktemp -d)"
trap 'rm -rf -- "$ROOT"' EXIT
INSTALLER="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/packaging/install.sh"
grep -Fqx 'O3K_INSTALL_TEST_SUPPORT=0' <(grep 'O3K_INSTALL_TEST_SUPPORT=' "$INSTALLER") || {
  echo 'production installer test support is not compiled out' >&2
  exit 1
}
storage_line="$(grep -n 'o3k_transaction_fault_boundary storage' "$INSTALLER" | cut -d: -f1)"
payload_line="$(grep -n 'o3k_transaction_fault_boundary payload' "$INSTALLER" | cut -d: -f1)"
[[ "$storage_line" =~ ^[0-9]+$ && "$payload_line" =~ ^[0-9]+$ && "$storage_line" -lt "$payload_line" ]] || {
  echo 'payload boundary must follow storage payload publication' >&2
  exit 1
}
EA_INSTALL=1
INSTALL_TRANSACTION="$ROOT/.o3k-install-transaction"
O3K_INSTALL_TEST_SUPPORT=1
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/packaging/installer-transaction.sh"

for boundary in payload identity ownership storage manifest activation completion; do
  report="$ROOT/$boundary.json"
  O3K_INSTALL_TESTING=1
  O3K_INSTALL_TEST_FAULT_BOUNDARY="$boundary"
  O3K_INSTALL_TEST_FAULT_FILE="$report"
  set +e
  o3k_transaction_fault_boundary "$boundary"
  rc=$?
  set -e
  [[ "$rc" == 97 ]] || { echo "boundary $boundary returned $rc" >&2; exit 1; }
  grep -Fqx "boundary=$boundary" "$report"
  grep -Fqx "transaction=$INSTALL_TRANSACTION" "$report"
done

# The hook is inert in a normal invocation, even when a selection is present.
unset O3K_INSTALL_TESTING
unset O3K_INSTALL_TEST_SUPPORT
O3K_INSTALL_TEST_FAULT_BOUNDARY=payload
O3K_INSTALL_TEST_FAULT_FILE="$ROOT/production-marker"
o3k_transaction_fault_boundary payload
[[ ! -e "$ROOT/production-marker" ]]

if o3k_transaction_fault_boundary unsupported 2>/dev/null; then
  echo 'unsupported boundary was accepted' >&2
  exit 1
fi

echo 'EA installer fault-hook helper contract: PASS (real installer NOT_RUN)'

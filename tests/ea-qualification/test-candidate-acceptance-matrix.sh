#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
python3 "$SCRIPT_DIR/build-candidate-acceptance-matrix.py" --self-test
python3 "$SCRIPT_DIR/test-acceptance-matrix-rc2.py"
python3 "$SCRIPT_DIR/test-acceptance-matrix-rc2.py" --self-test

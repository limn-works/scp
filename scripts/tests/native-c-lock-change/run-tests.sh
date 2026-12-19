#!/usr/bin/env bash
# Runs the cases for scripts/native-c-lock-change.py, the criterion that decides
# whether ci.yml's native-c-* jobs run on a pull request.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
cd "$REPO_ROOT"

PYTHON="python3"
command -v python3.12 >/dev/null 2>&1 && PYTHON="python3.12"

exec "$PYTHON" -m unittest -v scripts/tests/native-c-lock-change/test_native_c_lock_change.py

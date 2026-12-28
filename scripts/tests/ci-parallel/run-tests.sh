#!/usr/bin/env bash
# Runs the cases for scripts/ci-parallel.py, which job docs-checks of ci.yml runs its checks through.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
cd "$REPO_ROOT"

PYTHON="python3"
command -v python3.12 >/dev/null 2>&1 && PYTHON="python3.12"

exec "$PYTHON" -m unittest -v scripts/tests/ci-parallel/test_ci_parallel.py

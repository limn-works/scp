#!/usr/bin/env bash
# Runs the cases for scripts/ci-crate-snapshot.py, which carries the
# workspace crates `main` compiled into ci.yml's jobs.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
cd "$REPO_ROOT"

PYTHON="python3"
command -v python3.12 >/dev/null 2>&1 && PYTHON="python3.12"

exec "$PYTHON" -m unittest -v scripts/tests/ci-crate-snapshot/test_ci_crate_snapshot.py

#!/usr/bin/env bash
# Runs the cases for scripts/ci-await-artifact.py, which ci.yml's jobs call to wait for
# an artifact a job of the same run uploads.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
cd "$REPO_ROOT"

PYTHON="python3"
command -v python3.12 >/dev/null 2>&1 && PYTHON="python3.12"

exec "$PYTHON" -m unittest -v scripts/tests/ci-await-artifact/test_ci_await_artifact.py
